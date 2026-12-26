//! flamejob-runner: drives the hashcat binary as a subprocess and parses its
//! `--status-json` output into StatusUpdate samples. The LocalRunner keeps a
//! registry of live child processes so a task can be cancelled.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use flamejob_core::{
    DeviceSpeed, Result, RunHandle, Runner, RunnerTask, StatusSink, StatusUpdate, TaskState,
};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Filesystem locations for a single task run.
#[derive(Debug, Clone)]
pub struct RunnerPaths {
    pub potfile: PathBuf,
    pub outfile: PathBuf,
    pub restore: PathBuf,
}

pub struct LocalRunner {
    hashcat_bin: String,
    workload: u8,
    data_dir: PathBuf,
    /// How many hashcat subprocesses this box will run at once. Each chunk owns
    /// its own `--session`, outfile and restore file, so concurrent runs are
    /// independent; this bounds contention on the local GPUs.
    parallelism: usize,
    children: Arc<Mutex<HashMap<Uuid, Child>>>,
    /// Jobs whose already-cracked hashes have been reported (`add_known`).
    known_done: Mutex<HashSet<Uuid>>,
}

impl LocalRunner {
    pub fn new(
        hashcat_bin: impl Into<String>,
        workload: u8,
        data_dir: impl Into<PathBuf>,
        parallelism: usize,
    ) -> Self {
        Self {
            hashcat_bin: hashcat_bin.into(),
            workload,
            data_dir: data_dir.into(),
            parallelism: parallelism.max(1),
            children: Arc::new(Mutex::new(HashMap::new())),
            known_done: Mutex::new(HashSet::new()),
        }
    }

    /// Where a task's cracked results are written (read back by the scheduler).
    pub fn outfile_path(data_dir: &Path, task_id: Uuid) -> PathBuf {
        data_dir.join("jobs").join(format!("{task_id}.cracked"))
    }

    fn paths_for(&self, task_id: Uuid) -> RunnerPaths {
        RunnerPaths {
            potfile: self.data_dir.join("flamejob.pot"),
            outfile: Self::outfile_path(&self.data_dir, task_id),
            restore: self
                .data_dir
                .join("restore")
                .join(format!("{task_id}.restore")),
        }
    }
}

/// Build the `hashcat --keyspace` argument vector for a task. Pure.
///
/// It carries the rules and every extra flag the run will get: `-O`, `-S`, `-t`
/// and custom charsets change the keyspace, and so do rules under `-S`. A size
/// measured without them makes the job stop early or run past the end.
pub fn build_keyspace_args(task: &RunnerTask) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--keyspace".into(),
        "-m".into(),
        task.hash_type.to_string(),
        "-a".into(),
        task.attack_mode.to_string(),
        task.primary.clone(),
    ];
    args.extend(task.secondary.iter().cloned());
    for r in &task.rules {
        args.push("-r".into());
        args.push(r.clone());
    }
    args.extend(task.extra_args.iter().cloned());
    args
}

/// Arguments that make hashcat write the hashes of a task it has already cracked to
/// the task's outfile. The job's own flags are about the search and don't apply.
pub fn build_known_args(task: &RunnerTask, paths: &RunnerPaths) -> Vec<String> {
    vec![
        "--show".into(),
        "-m".into(),
        task.hash_type.to_string(),
        task.hash_file.clone(),
        format!("--session={}-known", task.task_id),
        format!("--potfile-path={}", paths.potfile.display()),
        format!("--outfile={}", paths.outfile.display()),
        "--outfile-format=1,2".into(),
        "--quiet".into(),
    ]
}

/// Build the hashcat argument vector for a task. Pure and unit-testable.
pub fn build_args(task: &RunnerTask, paths: &RunnerPaths, session: &str) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-m".into(),
        task.hash_type.to_string(),
        "-a".into(),
        task.attack_mode.to_string(),
        task.hash_file.clone(),
        task.primary.clone(),
    ];
    // Second positional for combinator (-a 1) / hybrid (-a 6/-a 7) attacks.
    if let Some(sec) = &task.secondary {
        args.push(sec.clone());
    }
    for r in &task.rules {
        args.push("-r".into());
        args.push(r.clone());
    }
    args.extend([
        format!("--session={session}"),
        "--status".into(),
        "--status-json".into(),
        "--status-timer=5".into(),
        format!("--potfile-path={}", paths.potfile.display()),
        format!("--outfile={}", paths.outfile.display()),
        "--outfile-format=1,2".into(),
        format!("--restore-file-path={}", paths.restore.display()),
    ]);
    if task.keyspace_len > 0 {
        args.push(format!("--skip={}", task.keyspace_offset));
        args.push(format!("--limit={}", task.keyspace_len));
    }
    args.push("--quiet".into());
    args.extend(task.extra_args.iter().cloned());
    args
}

#[derive(Debug, Deserialize)]
struct HcStatus {
    status: i32,
    progress: Option<[i64; 2]>,
    recovered_hashes: Option<[i64; 2]>,
    devices: Option<Vec<HcDevice>>,
    estimated_stop: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct HcDevice {
    #[serde(default)]
    device_id: i64,
    #[serde(default)]
    speed: i64,
}

/// hashcat status codes: 5 = Exhausted, 6 = Cracked -> Done; others -> Running.
fn status_to_task_state(code: i32) -> TaskState {
    match code {
        5 | 6 => TaskState::Done,
        _ => TaskState::Running,
    }
}

fn parse_status(line: &str, task_id: Uuid) -> Option<StatusUpdate> {
    let s: HcStatus = serde_json::from_str(line).ok()?;
    let progress = s
        .progress
        .filter(|p| p[1] > 0)
        .map(|p| p[0] as f64 / p[1] as f64)
        .unwrap_or(0.0);
    let device_speeds: Vec<DeviceSpeed> = s
        .devices
        .unwrap_or_default()
        .into_iter()
        .map(|d| DeviceSpeed {
            device_id: d.device_id,
            speed: d.speed,
        })
        .collect();
    let speed = device_speeds.iter().map(|d| d.speed).sum();
    let recovered = s.recovered_hashes.map(|r| r[0]).unwrap_or(0);
    // hashcat emits `estimated_stop: 0` (and other non-positive sentinels) when
    // it has no estimate yet; mapping that straight through would land on the
    // Unix epoch (1970) and render as a bogus past ETA. Only accept a positive,
    // future-looking timestamp.
    let eta = s
        .estimated_stop
        .filter(|&ts| ts > 0)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
    Some(StatusUpdate {
        task_id,
        progress,
        speed,
        recovered,
        eta,
        state: status_to_task_state(s.status),
        device_speeds,
        error: None,
    })
}

/// How many of hashcat's last output lines are kept to explain a failure.
const TAIL_LINES: usize = 25;
/// Longest single line kept (hashcat's kernel-build dumps can be huge).
const TAIL_LINE_MAX: usize = 400;

/// A bounded buffer of the last lines hashcat printed that were not status JSON.
#[derive(Default)]
struct OutputTail(std::collections::VecDeque<String>);

impl OutputTail {
    fn push(&mut self, line: &str) {
        let l = line.trim_end();
        if l.trim().is_empty() {
            return;
        }
        let l: String = if l.chars().count() > TAIL_LINE_MAX {
            let mut t: String = l.chars().take(TAIL_LINE_MAX).collect();
            t.push('…');
            t
        } else {
            l.to_string()
        };
        if self.0.len() == TAIL_LINES {
            self.0.pop_front();
        }
        self.0.push_back(l);
    }
    fn text(&self) -> String {
        self.0.iter().cloned().collect::<Vec<_>>().join("\n")
    }
}

/// The task state a finished hashcat process implies, and the reason when it
/// failed. `code` is None when the process was ended by a signal. hashcat exits
/// 0 when all hashes cracked and 1 when the keyspace is exhausted: both mean the
/// chunk was searched. Anything else is a failure, explained with the exit code
/// and the last lines hashcat printed (hash material redacted).
pub fn exit_outcome(
    code: Option<i32>,
    signal: Option<i32>,
    tail: &str,
) -> (TaskState, Option<String>) {
    let head = match code {
        Some(0) | Some(1) => return (TaskState::Done, None),
        Some(c) => format!(
            "hashcat exited with exit code {c} ({})",
            flamejob_core::hashcat_exit_meaning(c)
        ),
        None => match signal {
            Some(s) => format!("hashcat was terminated by signal {s}"),
            None => "hashcat was terminated by a signal".to_string(),
        },
    };
    let tail = flamejob_core::redact_error(tail.trim());
    let msg = if tail.is_empty() {
        format!("{head}; it printed nothing")
    } else {
        format!("{head}:\n{tail}")
    };
    (TaskState::Failed, Some(msg))
}

#[cfg(unix)]
fn exit_signal(st: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    st.signal()
}
#[cfg(not(unix))]
fn exit_signal(_st: &std::process::ExitStatus) -> Option<i32> {
    None
}

#[async_trait]
impl Runner for LocalRunner {
    async fn keyspace(&self, task: &RunnerTask) -> Result<u64> {
        let output = Command::new(&self.hashcat_bin)
            .args(build_keyspace_args(task))
            .output()
            .await
            .map_err(|e| flamejob_core::Error::Runner(e.to_string()))?;
        let s = String::from_utf8_lossy(&output.stdout);
        s.trim().parse::<u64>().map_err(|_| {
            // Say what hashcat said, not just that its output wasn't a number.
            let mut tail = OutputTail::default();
            for l in s
                .lines()
                .chain(String::from_utf8_lossy(&output.stderr).lines())
            {
                tail.push(l);
            }
            let (_, msg) = exit_outcome(
                output.status.code().filter(|c| *c > 1).or(Some(255)),
                exit_signal(&output.status),
                &tail.text(),
            );
            flamejob_core::Error::Runner(format!(
                "keyspace probe failed: {}",
                msg.unwrap_or_default()
            ))
        })
    }

    async fn add_known(&self, job_id: Uuid, task: &RunnerTask) {
        let paths = self.paths_for(task.task_id);
        if !self.known_done.lock().await.insert(job_id) || !paths.potfile.exists() {
            return;
        }
        if let Some(dir) = paths.outfile.parent() {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        // Failing here loses nothing that was not lost before; the chunk still runs.
        let run = Command::new(&self.hashcat_bin)
            .args(build_known_args(task, &paths))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status();
        if !matches!(
            tokio::time::timeout(std::time::Duration::from_secs(600), run).await,
            Ok(Ok(_))
        ) {
            tracing::warn!(%job_id, "could not look up hashes cracked in earlier jobs");
        }
    }

    async fn start(&self, task: &RunnerTask, tx: StatusSink) -> Result<RunHandle> {
        let paths = self.paths_for(task.task_id);
        // ensure output directories exist
        for dir in [paths.outfile.parent(), paths.restore.parent()]
            .into_iter()
            .flatten()
        {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        let session = task.task_id.to_string();
        let mut args = vec![format!("-w{}", self.workload)];
        args.extend(build_args(task, &paths, &session));

        let mut child = Command::new(&self.hashcat_bin)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| flamejob_core::Error::Runner(e.to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| flamejob_core::Error::Runner("no stdout".into()))?;
        let stderr = child.stderr.take();
        let task_id = task.task_id;
        self.children.lock().await.insert(task_id, child);

        // hashcat's errors go to stderr (and a few to stdout); keep the last
        // lines of both so a failed chunk can say why it failed.
        let tail = Arc::new(Mutex::new(OutputTail::default()));
        let err_reader = stderr.map(|se| {
            let tail = tail.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(se).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tail.lock().await.push(&line);
                }
            })
        });

        let children = self.children.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            let mut last = TaskState::Running;
            let mut last_progress = 0.0;
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(update) = parse_status(&line, task_id) {
                    last = update.state;
                    last_progress = update.progress;
                    let _ = tx.send(update).await;
                } else {
                    tail.lock().await.push(&line);
                }
            }
            // stdout closed => process finished; reap it. A cancelled task was
            // already removed (and killed) by cancel(), so there is nothing to
            // report for it.
            let Some(mut child) = children.lock().await.remove(&task_id) else {
                return;
            };
            let status = child.wait().await;
            if let Some(h) = err_reader {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), h).await;
            }
            let (state, error) = match &status {
                Ok(st) => exit_outcome(st.code(), exit_signal(st), &tail.lock().await.text()),
                Err(e) => (
                    TaskState::Failed,
                    Some(format!("could not read hashcat's exit status: {e}")),
                ),
            };
            if state == TaskState::Done && last == TaskState::Done {
                return; // hashcat already reported its final status
            }
            if state == TaskState::Failed {
                tracing::warn!(%task_id, error = error.as_deref().unwrap_or(""), "hashcat run failed");
            }
            let _ = tx
                .send(StatusUpdate {
                    task_id,
                    progress: if state == TaskState::Done {
                        1.0
                    } else {
                        last_progress
                    },
                    speed: 0,
                    recovered: 0,
                    eta: None,
                    state,
                    device_speeds: Vec::new(),
                    error,
                })
                .await;
        });
        Ok(RunHandle { task_id })
    }

    async fn pause(&self, handle: &RunHandle) -> Result<()> {
        // Phase 1: pause == stop the process (a checkpoint restore file is left
        // behind). Resume re-queues the job.
        self.cancel(handle).await
    }

    async fn resume(&self, _handle: &RunHandle) -> Result<()> {
        Ok(())
    }

    async fn cancel(&self, handle: &RunHandle) -> Result<()> {
        if let Some(mut child) = self.children.lock().await.remove(&handle.task_id) {
            let _ = child.kill().await;
        }
        Ok(())
    }

    async fn capacity(&self) -> usize {
        self.parallelism
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_include_core_flags() {
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 1000,
            attack_mode: 0,
            hash_file: "/tmp/hashes".into(),
            primary: "/tmp/rockyou.txt".into(),
            secondary: None,
            rules: vec!["/tmp/best64.rule".into()],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec![],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        let paths = RunnerPaths {
            potfile: "/var/lib/flamejob/flamejob.pot".into(),
            outfile: "/var/lib/flamejob/out".into(),
            restore: "/var/lib/flamejob/restore".into(),
        };
        let args = build_args(&task, &paths, "sess");
        assert!(args.contains(&"--status-json".to_string()));
        assert!(args.contains(&"-m".to_string()));
        assert!(args.iter().any(|a| a == "/tmp/best64.rule"));
    }

    #[test]
    fn keyspace_is_measured_with_the_flags_and_rules_of_the_run() {
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 1000,
            attack_mode: 0,
            hash_file: "/tmp/hashes".into(),
            primary: "/tmp/words.txt".into(),
            secondary: None,
            rules: vec!["/tmp/a.rule".into(), "/tmp/b.rule".into()],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec!["-O".into(), "-S".into(), "-t".into(), "10".into()],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        let k = build_keyspace_args(&task);
        assert_eq!(k[0], "--keyspace");
        // hashcat takes no hash file with --keyspace.
        assert!(!k.iter().any(|a| a == "/tmp/hashes"));
        let paths = RunnerPaths {
            potfile: "/v/pot".into(),
            outfile: "/v/out".into(),
            restore: "/v/restore".into(),
        };
        let run = build_args(&task, &paths, "sess");
        // Everything after `--keyspace` is also in the run, in the same order.
        let mut it = run.iter();
        for a in &k[1..] {
            assert!(it.any(|r| r == a), "{a} missing from the run: {run:?}");
        }
        for a in ["/tmp/a.rule", "/tmp/b.rule", "-O", "-S", "-t", "10"] {
            assert!(k.iter().any(|x| x == a), "{a} missing from {k:?}");
        }
    }

    #[test]
    fn keyspace_of_a_two_input_attack_keeps_both_inputs() {
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 0,
            attack_mode: 7,
            hash_file: "/tmp/hashes".into(),
            primary: "?d?d".into(),
            secondary: Some("/tmp/words.txt".into()),
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec!["-O".into()],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        assert_eq!(
            build_keyspace_args(&task),
            [
                "--keyspace",
                "-m",
                "0",
                "-a",
                "7",
                "?d?d",
                "/tmp/words.txt",
                "-O"
            ]
        );
    }

    #[test]
    fn combinator_appends_second_positional_after_first() {
        // -a 1: both wordlists are positionals, in order (left then right),
        // right after the hash file.
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 0,
            attack_mode: 1,
            hash_file: "/tmp/hashes".into(),
            primary: "/tmp/left.txt".into(),
            secondary: Some("/tmp/right.txt".into()),
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec![],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        let paths = RunnerPaths {
            potfile: "/v/pot".into(),
            outfile: "/v/out".into(),
            restore: "/v/restore".into(),
        };
        let args = build_args(&task, &paths, "sess");
        let hi = args.iter().position(|a| a == "/tmp/hashes").unwrap();
        assert_eq!(args[hi + 1], "/tmp/left.txt");
        assert_eq!(args[hi + 2], "/tmp/right.txt");
    }

    #[test]
    fn exit_codes_map_to_outcomes() {
        assert_eq!(exit_outcome(Some(0), None, "").0, TaskState::Done);
        assert_eq!(exit_outcome(Some(1), None, "").0, TaskState::Done);
        let (st, e) = exit_outcome(Some(255), None, "No hashes loaded.");
        assert_eq!(st, TaskState::Failed);
        let e = e.unwrap();
        assert!(
            e.starts_with("hashcat exited with exit code 255 (error)"),
            "{e}"
        );
        assert!(e.ends_with("No hashes loaded."), "{e}");
        let (_, e) = exit_outcome(None, Some(9), "");
        assert_eq!(
            e.unwrap(),
            "hashcat was terminated by signal 9; it printed nothing"
        );
    }

    #[test]
    fn failure_text_is_redacted_and_bounded() {
        let mut t = OutputTail::default();
        for i in 0..100 {
            t.push(&format!("line {i}"));
        }
        t.push("Hashfile 'h' on line 7 (deadbeef): Token length exception");
        let txt = t.text();
        assert_eq!(txt.lines().count(), TAIL_LINES);
        let (_, e) = exit_outcome(Some(255), None, &txt);
        let e = e.unwrap();
        assert!(!e.contains("deadbeef"));
        assert!(e.contains("on line 7 (…): Token length exception"));
    }

    #[test]
    fn parses_running_status() {
        let line = r#"{"status":3,"progress":[50,100],"recovered_hashes":[2,10],"devices":[{"device_id":1,"speed":1000}],"estimated_stop":1700000000}"#;
        let u = parse_status(line, uuid::Uuid::nil()).unwrap();
        assert!((u.progress - 0.5).abs() < 1e-9);
        assert_eq!(u.speed, 1000);
        assert_eq!(u.recovered, 2);
        assert_eq!(u.state, TaskState::Running);
        assert_eq!(u.device_speeds.len(), 1);
        assert_eq!(u.device_speeds[0].device_id, 1);
        assert_eq!(u.device_speeds[0].speed, 1000);
        assert!(u.eta.is_some(), "a positive estimated_stop yields an eta");
    }

    #[test]
    fn zero_estimated_stop_yields_no_eta() {
        // hashcat's "no estimate yet" (0) must not become the 1970 epoch, which
        // would render as a bogus past ETA ("soon") in the dashboard.
        let line = r#"{"status":3,"progress":[10,100],"devices":[{"device_id":1,"speed":500}],"estimated_stop":0}"#;
        let u = parse_status(line, uuid::Uuid::nil()).unwrap();
        assert!(u.eta.is_none(), "estimated_stop=0 must yield no eta");
    }

    #[test]
    fn keeps_per_device_speeds_and_sums_total() {
        // Two GPUs: the aggregate speed is the sum, and each device is retained
        // so the agent can attribute a hashrate to each card.
        let line = r#"{"status":3,"progress":[25,100],"devices":[{"device_id":1,"speed":1200},{"device_id":2,"speed":800}]}"#;
        let u = parse_status(line, uuid::Uuid::nil()).unwrap();
        assert_eq!(u.speed, 2000);
        assert_eq!(u.device_speeds.len(), 2);
        assert_eq!(u.device_speeds[1].device_id, 2);
        assert_eq!(u.device_speeds[1].speed, 800);
    }
}
