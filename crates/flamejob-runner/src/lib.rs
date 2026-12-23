//! flamejob-runner: drives the hashcat binary as a subprocess and parses its
//! `--status-json` output into StatusUpdate samples. The LocalRunner keeps a
//! registry of live child processes so a task can be cancelled.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use flamejob_core::{
    attack::KEYSPACE_UNSTATED, attack_argv, DeviceSpeed, Result, RunHandle, Runner, RunnerTask,
    StatusSink, StatusUpdate, TaskState,
};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

mod verify;
pub use verify::verify_hashcat;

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
pub fn build_keyspace_args(task: &RunnerTask) -> std::result::Result<Vec<String>, String> {
    let attack = attack_argv(task.attack_mode, &task.inputs)?;
    let mut args: Vec<String> = vec![
        "--keyspace".into(),
        "-m".into(),
        task.hash_type.to_string(),
        "-a".into(),
        task.attack_mode.to_string(),
    ];
    args.extend(attack.positionals);
    args.extend(attack.options);
    for r in &task.rules {
        args.push("-r".into());
        args.push(r.clone());
    }
    args.extend(task.extra_args.iter().cloned());
    Ok(args)
}

/// Attacks whose tables hashcat may shrink to fit a small GPU. That renumbers the
/// keyspace, and hashcat only says so when it is not `--quiet`.
fn watches_layout(attack_mode: i16) -> bool {
    matches!(attack_mode, 4 | 10)
}

/// hashcat's messages for a table it cut, or an engine it changed, to suit the GPU.
/// Positions then no longer mean what the keyspace probe measured.
fn layout_changed(line: &str) -> bool {
    [
        "terminals cut at cost",
        "escape trimmed for the device",
        "escape dropped on the device",
        "the ceiling the pool can hold",
        "the weakest device offers",
    ]
    .iter()
    .any(|m| line.contains(m))
}

/// The largest keyspace handed to the scheduler. PRINCE over a big wordlist counts
/// past 64 bits; no fleet gets near this many positions, and the range arithmetic
/// stays clear of overflow.
pub const MAX_KEYSPACE: u64 = 1 << 62;

/// How long `-a 10` may spend counting its keyspace. On a fast hash hashcat walks
/// the units one by one, which can take minutes before it gives up.
const PRINCE_COUNT_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the hashcat argument vector for a task. Pure and unit-testable.
pub fn build_args(
    task: &RunnerTask,
    paths: &RunnerPaths,
    session: &str,
) -> std::result::Result<Vec<String>, String> {
    let attack = attack_argv(task.attack_mode, &task.inputs)?;
    let mut args: Vec<String> = vec![
        "-m".into(),
        task.hash_type.to_string(),
        "-a".into(),
        task.attack_mode.to_string(),
        task.hash_file.clone(),
    ];
    args.extend(attack.positionals);
    args.extend(attack.options);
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
    if !watches_layout(task.attack_mode) {
        args.push("--quiet".into());
    }
    args.extend(task.extra_args.iter().cloned());
    Ok(args)
}

#[derive(Debug, Deserialize)]
struct HcStatus {
    status: i32,
    // f64: the candidate counts of PCFG and PRINCE runs pass 64 bits.
    progress: Option<[f64; 2]>,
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
    // Without --quiet hashcat clears its prompt line first, so the JSON may follow
    // a carriage return and spaces.
    let s: HcStatus = serde_json::from_str(line.get(line.find('{')?..)?).ok()?;
    let progress = s
        .progress
        .filter(|p| p[1] > 0.0)
        .map(|p| p[0] / p[1])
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

/// Why a chunk is failed rather than searched at the wrong positions.
const RENUMBERED: &str =
    "this GPU can't hold the attack's tables, so hashcat changed the keyspace \
     and this chunk would have searched the wrong part of it";

async fn stop_renumbered(flag: &AtomicBool, children: &Mutex<HashMap<Uuid, Child>>, task_id: Uuid) {
    flag.store(true, Ordering::SeqCst);
    if let Some(c) = children.lock().await.get_mut(&task_id) {
        let _ = c.start_kill();
    }
}

#[async_trait]
impl Runner for LocalRunner {
    async fn keyspace(&self, task: &RunnerTask) -> Result<u64> {
        let mut args = build_keyspace_args(task).map_err(flamejob_core::Error::Runner)?;
        // hashcat locks its session name, and two probes can overlap.
        args.push(format!("--session=probe-{}", Uuid::new_v4()));
        let probe = Command::new(&self.hashcat_bin)
            .args(args)
            .kill_on_drop(true)
            .output();
        let output = if task.attack_mode == 10 {
            match tokio::time::timeout(PRINCE_COUNT_TIMEOUT, probe).await {
                Ok(o) => o,
                Err(_) => {
                    return Err(flamejob_core::Error::Runner(format!(
                        "keyspace probe failed: the {KEYSPACE_UNSTATED} (counting took too long)"
                    )))
                }
            }
        } else {
            probe.await
        }
        .map_err(|e| flamejob_core::Error::Runner(e.to_string()))?;
        let s = String::from_utf8_lossy(&output.stdout);
        let parsed = s.trim().parse::<u128>();
        parsed
            .map(|k| k.min(MAX_KEYSPACE as u128) as u64)
            .map_err(|_| {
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
        args.extend(build_args(task, &paths, &session).map_err(flamejob_core::Error::Runner)?);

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
        // Set when hashcat renumbered the keyspace for this GPU; the run is stopped.
        let renumbered = Arc::new(AtomicBool::new(false));
        let watch = watches_layout(task.attack_mode);
        let err_reader = stderr.map(|se| {
            let tail = tail.clone();
            let (renumbered, children) = (renumbered.clone(), self.children.clone());
            tokio::spawn(async move {
                let mut lines = BufReader::new(se).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if watch && layout_changed(&line) {
                        stop_renumbered(&renumbered, &children, task_id).await;
                    }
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
                    if watch && layout_changed(&line) {
                        stop_renumbered(&renumbered, &children, task_id).await;
                    }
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
                _ if renumbered.load(Ordering::SeqCst) => {
                    (TaskState::Failed, Some(RENUMBERED.to_string()))
                }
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
    use flamejob_core::AttackInputs;

    fn wordlist(p: &str) -> AttackInputs {
        AttackInputs {
            wordlist: Some(p.into()),
            ..Default::default()
        }
    }

    #[test]
    fn args_include_core_flags() {
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 1000,
            attack_mode: 0,
            hash_file: "/tmp/hashes".into(),
            inputs: wordlist("/tmp/rockyou.txt"),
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
        let args = build_args(&task, &paths, "sess").unwrap();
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
            inputs: wordlist("/tmp/words.txt"),
            rules: vec!["/tmp/a.rule".into(), "/tmp/b.rule".into()],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec!["-O".into(), "-S".into(), "-t".into(), "10".into()],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        let k = build_keyspace_args(&task).unwrap();
        assert_eq!(k[0], "--keyspace");
        // hashcat takes no hash file with --keyspace.
        assert!(!k.iter().any(|a| a == "/tmp/hashes"));
        let paths = RunnerPaths {
            potfile: "/v/pot".into(),
            outfile: "/v/out".into(),
            restore: "/v/restore".into(),
        };
        let run = build_args(&task, &paths, "sess").unwrap();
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
            inputs: AttackInputs {
                mask: Some("?d?d".into()),
                ..wordlist("/tmp/words.txt")
            },
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec!["-O".into()],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        assert_eq!(
            build_keyspace_args(&task).unwrap(),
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
            inputs: AttackInputs {
                wordlist2: Some("/tmp/right.txt".into()),
                ..wordlist("/tmp/left.txt")
            },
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
        let args = build_args(&task, &paths, "sess").unwrap();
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

    fn new_mode(attack_mode: i16, inputs: AttackInputs) -> (Vec<String>, Vec<String>) {
        let task = RunnerTask {
            task_id: uuid::Uuid::nil(),
            hash_type: 0,
            attack_mode,
            hash_file: "/tmp/hashes".into(),
            inputs,
            rules: vec![],
            keyspace_offset: 5,
            keyspace_len: 10,
            extra_args: vec!["-n".into(), "4".into()],
            pinned_agent_id: None,
            allowed_agents: None,
        };
        let paths = RunnerPaths {
            potfile: "/v/pot".into(),
            outfile: "/v/out".into(),
            restore: "/v/restore".into(),
        };
        (
            build_keyspace_args(&task).unwrap(),
            build_args(&task, &paths, "sess").unwrap(),
        )
    }

    #[test]
    fn a_token_mask_sizes_and_runs_with_the_same_token_files() {
        let (k, run) = new_mode(
            13,
            AttackInputs {
                wordlist2: Some("/c/t2".into()),
                mask: Some("?1?2".into()),
                ..wordlist("/c/t1")
            },
        );
        let want = ["?1?2", "-1", "/c/t1", "-2", "/c/t2", "-n", "4"];
        assert_eq!(k[5..], want);
        assert_eq!(
            run[4..10],
            ["/tmp/hashes", "?1?2", "-1", "/c/t1", "-2", "/c/t2"]
        );
        assert!(run.iter().any(|a| a == "--quiet"));
    }

    #[test]
    fn pcfg_and_prince_run_unquiet_so_a_changed_layout_is_seen() {
        let (k, run) = new_mode(4, AttackInputs::default());
        assert_eq!(k, ["--keyspace", "-m", "0", "-a", "4", "-n", "4"]);
        assert!(!run.iter().any(|a| a == "--quiet"));
        let (_, run) = new_mode(10, wordlist("/w"));
        assert!(!run.iter().any(|a| a == "--quiet"));
        assert!(layout_changed(
            "pcfg: terminals cut at cost 40 instead of 64, 3 lists shorter, 100 MiB instead of 761 MiB"
        ));
        assert!(layout_changed("prince: the pool needs 900 MiB and the weakest device offers 512 MiB, so the host engine takes the run"));
        // Said on every slow hash, and the same on every machine.
        assert!(!layout_changed(
            "pcfg: host engine, every candidate is built here and copied over"
        ));
    }

    #[test]
    fn status_is_read_after_a_prompt_and_past_64_bits() {
        let line = "\r      \r{ \"status\": 3, \"progress\": [112266638628445611823, 224533277256891223646] }";
        let u = parse_status(line, uuid::Uuid::nil()).unwrap();
        assert!((u.progress - 0.5).abs() < 1e-9);
        assert!(parse_status("no json here", uuid::Uuid::nil()).is_none());
    }
}
