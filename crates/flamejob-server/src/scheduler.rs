//! Scheduler with server-side keyspace chunking and many-job, many-agent
//! parallelism.
//!
//! A job's keyspace (from `hashcat --keyspace`) is divided into chunk tasks,
//! each run with `--skip`/`--limit`. The scheduler admits up to
//! `[scheduler].max_concurrent_jobs` jobs at once and then distributes the
//! fleet's whole chunk capacity (`Runner::capacity` — agent free-slots, or the
//! local parallelism) across every admitted job: each tick it fills free
//! capacity by taking one pending chunk from each running job in priority order,
//! round-robin, so several jobs make progress at once and a single job still
//! fans across every agent. A job finishes early as soon as every hash is
//! cracked, and is finalized independently when its own chunks are all done.
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use chrono::{DateTime, Utc};
use flamejob_api::{Event, FanoutMode, JobConfig};
use flamejob_core::{
    attack::{is_release_ordered, KEYSPACE_UNSTATED},
    AttackInputs, JobState, RunHandle, Runner, RunnerTask, StatusUpdate, TaskState,
};
use flamejob_runner::LocalRunner;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

use crate::fill_plan::{self, plan_fill_pass, Assignment, JobSlot, Sizing};
use crate::preempt::{MIN_RUN_SECS, SHIELD_FRAC};
use crate::reservoir::{KeyRange, Reservoir};
use crate::state::AppState;

/// Per-job inputs shared by every chunk of that job.
struct JobInputs {
    hash_type: i32,
    attack_mode: i16,
    hash_file: String,
    attack: AttackInputs,
    rules: Vec<String>,
    extra_args: Vec<String>,
    total_keyspace: i64,
    /// Set for attacks ordered by hashcat's own algorithm and data: only agents on
    /// this release may search the job, or their offsets would mean other candidates.
    hashcat_version: Option<String>,
}

/// A chunk task currently executing.
struct Inflight {
    job_id: Uuid,
    handle: RunHandle,
}

/// Per-job ETA estimator state: the last observed overall progress and when it
/// was seen, plus a smoothed completion rate (progress fraction per second).
#[derive(Clone, Copy)]
struct EtaState {
    progress: f64,
    at: DateTime<Utc>,
    rate: f64,
}

/// EMA weight for a fresh rate sample (vs. the retained smoothed rate).
/// How many times a job's keyspace probe may go unanswered (or come back as 0)
/// before the job is failed. Waiting for a free agent does not count.
const MAX_SIZING_FAILURES: u32 = 3;

/// A fleet job could not be sized, so it must not be admitted: under the
/// reservoir model an unknown keyspace would read as "nothing to search" and the
/// job would be finalized as exhausted without running.
#[derive(Debug)]
struct SizingUnavailable {
    /// True when no agent was free to take the probe (wait; not a failure).
    waiting: bool,
    reason: String,
}
impl std::fmt::Display for SizingUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not size the job: {}", self.reason)
    }
}
impl std::error::Error for SizingUnavailable {}

/// The job error recorded when a chunk fails on every attempt (pure). Keeps the
/// old leading phrase so existing searches and alerts still match it.
fn chunk_failure_message(attempts: u32, reason: &str) -> String {
    format!(
        "chunk failed after retries ({attempts} attempt{}); last error: {reason}",
        if attempts == 1 { "" } else { "s" }
    )
}

/// What to do with a job whose keyspace could not be determined (pure).
#[derive(Debug, PartialEq, Eq)]
enum SizingOutcome {
    /// Put it back in the queue and try again on a later pass.
    Requeue,
    /// Give up and mark the job as an error.
    Fail,
}
fn sizing_outcome(waiting: bool, failures_so_far: u32) -> SizingOutcome {
    if waiting || failures_so_far < MAX_SIZING_FAILURES {
        SizingOutcome::Requeue
    } else {
        SizingOutcome::Fail
    }
}

const ETA_EMA_ALPHA: f64 = 0.4;
/// Minimum elapsed time between rate samples; shorter gaps are too noisy to
/// divide by, so we keep accumulating against the previous sample.
const ETA_MIN_DT_SECS: f64 = 0.75;
/// A gap longer than this (seconds) is treated as a discontinuity (pause/resume,
/// scheduler restart): the rate is re-baselined rather than inferred from it.
const ETA_RESET_SECS: i64 = 20;

pub struct Scheduler {
    state: AppState,
    runner: Arc<dyn Runner>,
    inflight: Mutex<HashMap<Uuid, Inflight>>, // task_id -> running chunk
    inputs: Mutex<HashMap<Uuid, Arc<JobInputs>>>, // job_id -> shared inputs
    progress: Mutex<HashMap<Uuid, (f64, i64)>>, // task_id -> (progress, speed) for live ETA
    eta: Mutex<HashMap<Uuid, EtaState>>,      // job_id -> progress-rate ETA state
    retries: Mutex<HashMap<Uuid, u32>>,       // task_id -> attempts
    sizing_failures: Mutex<HashMap<Uuid, u32>>, // job_id -> failed keyspace probes
    max_retries: u32,
    chunk_size: i64,
    max_chunks: i64,
    /// How many jobs may be admitted (running) at once. 0 = unlimited.
    max_concurrent_jobs: usize,
    // --- v2.7.0 Phase 2: reservoir fan-out (remote fleet) ---
    /// Whether the scheduler drives the remote fleet via the reservoir model.
    /// The local single-box runner keeps the pre-v2.7.0 `plan_chunks` path.
    remote_fleet: bool,
    /// Target chunk duration; reservoir chunk size = `rate * target_secs` clamped
    /// to `[t_pmin_len, t_pmax_len]`.
    target_secs: u64,
    t_pmin_len: u64,
    t_pmax_len: u64,
    /// Conservative keyspace-index/sec used to size an agent's FIRST chunk before
    /// the observed-rate EMA has a sample.
    cold_rate: u64,
    /// Minimum seconds between speculative re-slices for one job (D2 anti-thrash).
    reslice_cooldown_secs: i64,
    /// job_id -> last speculative re-slice time (the clock lives here; the pure
    /// reservoir/planner stay clock-free).
    reslice_cooldown: Mutex<HashMap<Uuid, DateTime<Utc>>>,
}

/// Update a job's smoothed completion rate from a new progress observation and
/// return (new_rate, remaining_secs). `rate` is progress fraction per second.
/// When `dt_secs` is too small to measure, the previous rate is retained.
/// Pure so it can be unit-tested without a scheduler/DB.
fn project_eta(
    prev_progress: f64,
    prev_rate: f64,
    overall: f64,
    dt_secs: f64,
) -> (f64, Option<f64>) {
    let mut rate = prev_rate;
    if dt_secs >= ETA_MIN_DT_SECS {
        let inst = (overall - prev_progress) / dt_secs;
        if inst > 0.0 {
            rate = if prev_rate > 0.0 {
                ETA_EMA_ALPHA * inst + (1.0 - ETA_EMA_ALPHA) * prev_rate
            } else {
                inst
            };
        }
    }
    let remaining = if rate > 0.0 && overall < 1.0 {
        let r = (1.0 - overall) / rate;
        r.is_finite().then_some(r)
    } else {
        None
    };
    (rate, remaining)
}

pub fn spawn(state: AppState) {
    let runner: Arc<dyn Runner> = if state.cfg.scheduler.runner == "remote" {
        tracing::info!("scheduler using RemoteRunner (agent dispatch)");
        Arc::new(crate::agent::RemoteRunner::new(state.agents.clone()))
    } else {
        Arc::new(LocalRunner::new(
            state.cfg.hashcat.binary.clone(),
            state.cfg.hashcat.workload,
            state.cfg.hashcat.data_dir.clone(),
            state.cfg.scheduler.local_parallelism,
        ))
    };
    let chunk_size = state.cfg.scheduler.chunk_size;
    let max_chunks = state.cfg.scheduler.max_chunks.max(1);
    let state_cfg_max_concurrent_jobs = state.cfg.scheduler.max_concurrent_jobs;
    let remote_fleet = state.cfg.scheduler.runner == "remote";
    let target_secs = state.cfg.scheduler.target_secs.max(1);
    let t_pmin_len = state.cfg.scheduler.chunk_min_len.max(1);
    let t_pmax_len = state.cfg.scheduler.chunk_max_len.max(t_pmin_len);
    let cold_rate = state.cfg.scheduler.cold_rate.max(1);
    let reslice_cooldown_secs = state.cfg.scheduler.reslice_cooldown_secs.max(0);
    let sched = Arc::new(Scheduler {
        state,
        runner,
        inflight: Mutex::new(HashMap::new()),
        inputs: Mutex::new(HashMap::new()),
        progress: Mutex::new(HashMap::new()),
        eta: Mutex::new(HashMap::new()),
        retries: Mutex::new(HashMap::new()),
        sizing_failures: Mutex::new(HashMap::new()),
        max_retries: 2,
        chunk_size,
        max_chunks,
        max_concurrent_jobs: state_cfg_max_concurrent_jobs,
        remote_fleet,
        target_secs,
        t_pmin_len,
        t_pmax_len,
        cold_rate,
        reslice_cooldown_secs,
        reslice_cooldown: Mutex::new(HashMap::new()),
    });
    metrics::gauge!("flamejob_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
    tokio::spawn(sched.run());
}

fn task_state_str(s: TaskState) -> &'static str {
    match s {
        TaskState::Pending => "pending",
        TaskState::Running => "running",
        TaskState::Paused => "paused",
        TaskState::Done => "done",
        TaskState::Failed => "failed",
    }
}

/// The state a live status update may write to a chunk's row. A chunk's last
/// update is stored as still `running`: `finalize_chunk` alone decides whether it
/// is done, retried or failed. Otherwise the tick loop can run in between, find no
/// open chunk, and finalize a job whose chunk was about to be retried.
fn streamed_task_state(s: TaskState) -> TaskState {
    match s {
        TaskState::Done | TaskState::Failed => TaskState::Running,
        other => other,
    }
}

/// What the backstop does with a running job that has no open chunk left.
#[derive(Debug, PartialEq, Eq)]
enum Backstop {
    Finalize(&'static str),
    /// Keyspace is left to hand out: the job is only waiting for a slot.
    Wait,
    /// The keyspace is unknown (inputs lost to a restart): size the job again.
    Resize,
}

/// `drawn`: whether the whole keyspace was handed out; `None` = keyspace unknown.
fn backstop_action(total: i32, cracked: i32, drawn: Option<bool>) -> Backstop {
    if total > 0 && cracked >= total {
        return Backstop::Finalize("completed");
    }
    match drawn {
        Some(true) => Backstop::Finalize("exhausted"),
        Some(false) => Backstop::Wait,
        None => Backstop::Resize,
    }
}

/// Split `total` keyspace into (offset, len) chunks. total <= 0 (unknown) yields
/// a single full-run chunk (len 0 => no --skip/--limit).
fn plan_chunks(total: i64, chunk_size: i64, max_chunks: i64) -> Vec<(i64, i64)> {
    if total <= 0 || chunk_size <= 0 {
        return vec![(0, 0)];
    }
    let mut size = chunk_size;
    let count = (total + size - 1) / size;
    if count > max_chunks {
        size = (total + max_chunks - 1) / max_chunks;
    }
    let mut chunks = Vec::new();
    let mut off = 0;
    while off < total {
        let len = size.min(total - off);
        chunks.push((off, len));
        off += len;
    }
    chunks
}

impl Scheduler {
    async fn run(self: Arc<Self>) {
        loop {
            if let Err(e) = self.tick().await {
                tracing::warn!(error = %e, "scheduler tick failed");
            }
            // Event-driven (build plan §1.3): wake on the next free-eligible-slot
            // event (agent enroll / Ready / finish / disconnect, or a submit), or
            // after a backstop interval, whichever comes first. The backstop still
            // drains a lost notification or a crash-recovered state.
            tokio::select! {
                _ = self.state.agents.dispatch.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    async fn tick(self: &Arc<Self>) -> anyhow::Result<()> {
        // 1) Reconcile cancel/pause against the live chunk processes of each job
        //    that currently has work in flight.
        for job_id in self.inflight_jobs().await {
            let st = self.job_state(job_id).await;
            if st == "cancelled" || st == "paused" {
                for h in self.inflight_handles_for(job_id).await {
                    let _ = self.runner.cancel(&h).await;
                }
            }
        }

        // 2) Backstop: finalize any running job whose chunks are all terminal
        //    (covers a mid-job restart where the consume loops were lost).
        self.finalize_completed_jobs().await;

        // 3) Re-queue any running job whose in-memory inputs were lost to a
        //    restart (so it is rebuilt), admit queued jobs up to the concurrency
        //    cap, then distribute the fleet's capacity across every running job.
        self.requeue_orphaned_running().await;
        // Resume preempt-requeued jobs whose chunks have stopped: split the
        // stopped chunks at their offset and re-dispatch the remainder (keyspace
        // handoff, possibly to a new pool) without re-planning from scratch.
        self.resume_preempted_jobs().await;
        self.promote_queued_jobs().await?;
        self.fill_fleet().await;
        // Publish per-cloud-pool job-scoped burst demand for the cloud scaler to
        // fold into the pure planner (v2.7.0 Phase 3). Read-only w.r.t. dispatch:
        // it computes `reservoir.remaining_chunks` (K lives here) and writes a
        // shared map; it never changes a placement, so fairness is untouched.
        self.publish_burst_demand().await;

        self.refresh_metrics().await;
        Ok(())
    }

    async fn claim_and_start(self: &Arc<Self>) -> anyhow::Result<bool> {
        // A fleet job is sized by asking a free agent. With none free, leave the
        // queue alone until one is (the next free-slot event wakes this loop).
        if self.remote_fleet
            && !self
                .state
                .agents
                .free_slots_by_agent()
                .await
                .values()
                .any(|slots| *slots > 0)
        {
            return Ok(false);
        }
        let mut tx = self.state.db.begin().await?;
        let row: Option<(Uuid, Uuid, i16, serde_json::Value)> = sqlx::query_as(
            "SELECT id, hashlist_id, attack_mode, config FROM jobs \
             WHERE state = 'queued' ORDER BY COALESCE(priority_override, priority), created_at \
             FOR UPDATE SKIP LOCKED LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some((job_id, hashlist_id, attack_mode, config)) = row else {
            tx.rollback().await?;
            return Ok(false);
        };
        sqlx::query("UPDATE jobs SET state = 'assigned' WHERE id = $1")
            .bind(job_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        if let Err(e) = self.launch(job_id, hashlist_id, attack_mode, config).await {
            if let Some(su) = e.downcast_ref::<SizingUnavailable>() {
                let failures = {
                    let mut m = self.sizing_failures.lock().await;
                    let n = m.entry(job_id).or_insert(0);
                    if !su.waiting {
                        *n += 1;
                    }
                    *n
                };
                if sizing_outcome(su.waiting, failures) == SizingOutcome::Requeue {
                    tracing::warn!(%job_id, reason = %su.reason, failures, "job not sized yet; back to the queue");
                    let _ = sqlx::query(
                        "UPDATE jobs SET state = 'queued' WHERE id = $1 AND state = 'assigned'",
                    )
                    .bind(job_id)
                    .execute(&self.state.db)
                    .await;
                    self.cleanup(job_id).await;
                    // Stop promoting for this pass; retry on the next one.
                    return Ok(false);
                }
            }
            self.sizing_failures.lock().await.remove(&job_id);
            tracing::error!(%job_id, error = %e, "failed to launch job");
            let _ = sqlx::query(
                "UPDATE jobs SET state = 'error', error = $2, finished_at = now() WHERE id = $1",
            )
            .bind(job_id)
            .bind(flamejob_core::redact_error(&e.to_string()))
            .execute(&self.state.db)
            .await;
            self.cleanup(job_id).await;
        }
        Ok(true)
    }

    async fn launch(
        self: &Arc<Self>,
        job_id: Uuid,
        hashlist_id: Uuid,
        attack_mode: i16,
        config: serde_json::Value,
    ) -> anyhow::Result<()> {
        let inputs = Arc::new(
            self.prepare_inputs(job_id, hashlist_id, attack_mode, config)
                .await?,
        );

        // Fresh set of chunk tasks (also clears a previous run on re-queue).
        sqlx::query("DELETE FROM tasks WHERE job_id = $1")
            .bind(job_id)
            .execute(&self.state.db)
            .await?;

        if self.remote_fleet {
            // Reservoir model (v2.7.0 Phase 2): do NOT pre-partition the keyspace.
            // The job holds [0, K) as its reservoir; `fill_fleet` draws target-
            // duration chunks lazily on the free-eligible-slot event. dispatch_hw
            // materializes to 0 from the now-empty `tasks` set. The next pass draws
            // this job's first chunks (looped to fill every free eligible slot =
            // fan-out at t=0).
            tracing::info!(
                %job_id,
                keyspace = inputs.total_keyspace,
                "job admitted (reservoir)"
            );
        } else {
            // Local single-box runner: keep the pre-v2.7.0 pre-planned chunk set.
            let chunks = plan_chunks(inputs.total_keyspace, self.chunk_size, self.max_chunks);
            for (off, len) in &chunks {
                sqlx::query(
                    "INSERT INTO tasks (id, job_id, runner_id, keyspace_offset, keyspace_len, state) \
                     VALUES ($1, $2, 'local', $3, $4, 'pending')",
                )
                .bind(Uuid::new_v4())
                .bind(job_id)
                .bind(off)
                .bind(len)
                .execute(&self.state.db)
                .await?;
            }
            tracing::info!(%job_id, chunks = chunks.len(), "job admitted (chunked)");
        }

        self.sizing_failures.lock().await.remove(&job_id);
        let total = inputs.total_keyspace;
        self.inputs.lock().await.insert(job_id, inputs);
        sqlx::query(
            "UPDATE jobs SET state = 'running', started_at = now(), total_keyspace = $2 \
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(total)
        .execute(&self.state.db)
        .await?;
        self.state.publish(Event::JobUpdated {
            job_id,
            state: JobState::Running,
        });
        // The next fill_fleet pass starts this job's chunks alongside the others.
        self.state.agents.dispatch.notify_one();
        Ok(())
    }

    /// Admit queued jobs (lowest priority number first) into the running set
    /// until the concurrency cap is reached or nothing is queued.
    async fn promote_queued_jobs(self: &Arc<Self>) -> anyhow::Result<()> {
        loop {
            if self.max_concurrent_jobs > 0 {
                let active: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM jobs WHERE state IN ('assigned','running')",
                )
                .fetch_one(&self.state.db)
                .await
                .unwrap_or(0);
                if active as usize >= self.max_concurrent_jobs {
                    break;
                }
            }
            if !self.claim_and_start().await? {
                break;
            }
        }
        Ok(())
    }

    /// Re-queue running jobs whose shared inputs are missing from memory (a
    /// restart mid-job); `promote`/`launch` then rebuilds their chunk set.
    async fn requeue_orphaned_running(&self) {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT j.id FROM jobs j WHERE j.state = 'running' \
             AND EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id \
                         AND t.state IN ('pending','running'))",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();
        let missing: Vec<Uuid> = {
            let inputs = self.inputs.lock().await;
            ids.into_iter()
                .filter(|id| !inputs.contains_key(id))
                .collect()
        };
        for job_id in missing {
            let _ = sqlx::query("UPDATE jobs SET state = 'queued' WHERE id = $1")
                .bind(job_id)
                .execute(&self.state.db)
                .await;
        }
    }

    /// Resume preempt-requeued jobs that have fully stopped: hand the unfinished
    /// keyspace of each stopped chunk to the (possibly new) pool by splitting it
    /// at its last progress offset and re-dispatching the remainder — the handoff
    /// Slurm can't do (it restarts the whole job). Rebuilds inputs WITHOUT
    /// re-planning chunks (which would wipe the split), then flips back to running.
    async fn resume_preempted_jobs(self: &Arc<Self>) {
        let rows: Vec<(Uuid, Uuid, i16, serde_json::Value)> = sqlx::query_as(
            "SELECT j.id, j.hashlist_id, j.attack_mode, j.config FROM jobs j \
             WHERE j.preempt_state = 'requeued' AND j.state = 'paused' \
               AND (j.resume_after IS NULL OR j.resume_after <= now()) \
               AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id AND t.state = 'running')",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();

        for (job_id, hashlist_id, attack_mode, config) in rows {
            if self.inflight_count_for(job_id).await > 0 {
                continue; // an in-flight handle isn't torn down yet; wait a tick
            }
            // Split each stopped (paused) chunk at its last progress offset.
            let tasks: Vec<(Uuid, i64, i64, f64)> = sqlx::query_as(
                "SELECT id, keyspace_offset, keyspace_len, progress FROM tasks \
                 WHERE job_id = $1 AND state = 'paused'",
            )
            .bind(job_id)
            .fetch_all(&self.state.db)
            .await
            .unwrap_or_default();
            for (tid, off, len, prog) in tasks {
                let (noff, nlen) = crate::preempt::remaining_window(off, len, prog);
                if len > 0 && nlen <= 0 {
                    let _ = self.set_task(tid, "done").await;
                } else {
                    let _ = sqlx::query(
                        "UPDATE tasks SET keyspace_offset = $2, keyspace_len = $3, \
                         state = 'pending', progress = 0 WHERE id = $1",
                    )
                    .bind(tid)
                    .bind(noff)
                    .bind(nlen)
                    .execute(&self.state.db)
                    .await;
                }
            }
            // Rebuild inputs (hash file + keyspace probe) WITHOUT re-planning.
            match self
                .prepare_inputs(job_id, hashlist_id, attack_mode, config)
                .await
            {
                Ok(inputs) => {
                    self.inputs.lock().await.insert(job_id, Arc::new(inputs));
                }
                Err(e) => {
                    // Not sizable right now (no agent free, or no answer): the
                    // job stays as it is and the next pass tries again.
                    if e.downcast_ref::<SizingUnavailable>().is_some() {
                        tracing::debug!(%job_id, error = %e, "preempt-resume: waiting to size the job");
                    } else {
                        tracing::error!(%job_id, error = %e, "preempt-resume: failed to rebuild inputs");
                    }
                    continue;
                }
            }
            let _ = sqlx::query(
                "UPDATE jobs SET state = 'running', preempt_state = NULL, \
                 est_completion = NULL WHERE id = $1",
            )
            .bind(job_id)
            .execute(&self.state.db)
            .await;
            self.state.publish(Event::JobUpdated {
                job_id,
                state: JobState::Running,
            });
            tracing::info!(%job_id, "preempted job resumed (keyspace handoff)");
        }
    }

    /// Distribute the fleet's chunk capacity across all admitted jobs using
    /// weighted fair-share across the owning directory groups (PR3): each free
    /// slot goes to the fairest group's next job (see `crate::fairness`), which
    /// for a single ungrouped tenant degenerates to the previous per-job
    /// round-robin. Stops at `Runner::capacity`, when nothing is pending, or when
    /// every eligible group is at its ceiling.
    /// Distribute capacity: the reservoir fan-out planner on the remote fleet
    /// (v2.7.0 Phase 2), or the pre-v2.7.0 pending-chunk round-robin on the local
    /// single-box runner.
    async fn fill_fleet(self: &Arc<Self>) {
        if self.remote_fleet {
            self.fill_fleet_reservoir().await;
        } else {
            self.fill_fleet_local().await;
        }
    }

    async fn fill_fleet_local(self: &Arc<Self>) {
        let want = self.runner.capacity().await.max(1);
        let quotas = self.load_quotas().await;
        loop {
            if self.inflight.lock().await.len() >= want {
                break;
            }

            // In-flight chunk counts per job and per owning group, from the live
            // in-memory dispatch map (authoritative for what the scheduler has
            // placed), mapped to groups via the active jobs' owner_group_sid.
            let job_group = self.active_group_map().await;
            let (if_job, if_group) = {
                let inflight = self.inflight.lock().await;
                let mut ij: HashMap<Uuid, i64> = HashMap::new();
                for v in inflight.values() {
                    *ij.entry(v.job_id).or_insert(0) += 1;
                }
                let mut ig: HashMap<String, i64> = HashMap::new();
                for (job, n) in &ij {
                    let g = job_group.get(job).cloned().unwrap_or_default();
                    *ig.entry(g).or_insert(0) += n;
                }
                (ij, ig)
            };

            // Candidates: running jobs with a pending chunk AND ready inputs.
            let rows = self.fillable_candidate_rows().await;
            let cands: Vec<crate::fairness::Candidate> = {
                let ready = self.inputs.lock().await;
                rows.into_iter()
                    .filter(|(id, _, _, _)| ready.contains_key(id))
                    .map(
                        |(id, group, priority, created_at)| crate::fairness::Candidate {
                            job_id: id,
                            group,
                            priority,
                            created_at,
                            in_flight_job: *if_job.get(&id).unwrap_or(&0),
                        },
                    )
                    .collect()
            };
            if cands.is_empty() {
                break;
            }

            let Some(job_id) = crate::fairness::select_job(&cands, &if_group, &quotas) else {
                break; // every eligible group is at its ceiling
            };
            match self.next_pending_chunk(job_id).await {
                Some((task_id, off, len)) => {
                    if !self.start_chunk(job_id, task_id, off, len).await {
                        break;
                    }
                }
                None => break,
            }
        }
    }

    /// Target-duration sizing bundle for the pure planner.
    fn sizing(&self) -> Sizing {
        Sizing {
            target_secs: self.target_secs,
            min_len: self.t_pmin_len,
            max_len: self.t_pmax_len,
        }
    }

    /// Reservoir fan-out pass (v2.7.0 Phase 2): snapshot → plan (pure) → execute.
    /// The fair-share spine lives in `fill_plan::plan_fill_pass` (which calls the
    /// identical `fairness::select_job`); this shell only gathers live state and
    /// persists + dispatches the planner's assignments. Fan-out at t=0 is the
    /// planner filling every free eligible slot in one pass.
    async fn fill_fleet_reservoir(self: &Arc<Self>) {
        let want = self.runner.capacity().await.max(1);
        let quotas = self.load_quotas().await;
        let free = self.state.agents.free_slots_by_agent().await;

        // Current per-job in-flight counts (authoritative in-memory dispatch map).
        let if_job: HashMap<Uuid, i64> = {
            let inflight = self.inflight.lock().await;
            let mut m: HashMap<Uuid, i64> = HashMap::new();
            for v in inflight.values() {
                *m.entry(v.job_id).or_insert(0) += 1;
            }
            m
        };

        // Running jobs with ready inputs → a JobSlot per job for the planner.
        let rows = self.fillable_candidate_rows_v2().await; // (id, group, prio, created_at)
        let ready: HashSet<Uuid> = self.inputs.lock().await.keys().copied().collect();
        let mut slots: Vec<JobSlot> = Vec::new();
        for (job_id, group, priority, created_at) in rows {
            if !ready.contains(&job_id) {
                continue;
            }
            let Some((total_keyspace, fanout)) = self.job_sizing(job_id).await else {
                continue;
            };
            let allowed = self.eligible_agents_for(job_id).await; // server-derived
            let reservoir = self.reservoir_for(job_id, total_keyspace).await;
            let rate = self.rate_estimate_for(job_id).await;
            let pending = self.pending_ranges(job_id).await;
            let reslice_ready = self.reslice_ready(job_id).await;
            slots.push(JobSlot {
                job_id,
                group,
                priority,
                created_at,
                fanout,
                allowed_agents: allowed,
                rate,
                pending,
                reservoir,
                in_flight_seed: *if_job.get(&job_id).unwrap_or(&0),
                reslice_ready,
            });
        }

        // The pure pass decision (fairness + eligibility + fan-out + re-slice).
        let assignments = plan_fill_pass(
            &mut slots,
            &free,
            &quotas,
            self.sizing(),
            SHIELD_FRAC,
            want,
            Uuid::new_v4, // production ids; the unit tests inject a seeded minter
        );

        // Execute each placement (one txn each — I3). A speculative placement is
        // re-validated against its chosen parent's MIN_RUN_SECS before dispatch.
        for a in assignments {
            self.execute_assignment(a).await;
        }
    }

    /// Publish per-cloud-pool job-scoped burst demand (v2.7.0 Phase 3).
    ///
    /// For every running job carrying an active `config.burst` policy whose target
    /// is a configured cloud pool, compute the frozen `reservoir.remaining_chunks`
    /// demand signal (K lives here, in the in-memory `inputs`), apply every pure
    /// guard — the double-count subtraction of the job's own pending chunks, the
    /// per-job `max_instances` cap, the per-job `max_spend` cap, the sensitive-
    /// hashlist un-burstable gate, and the `SHIELD_FRAC` near-completion shield
    /// (job-bound lifecycle) — and sum the result per cloud pool. The cloud scaler
    /// reads the published map and folds it into `cloud::plan::plan_with_burst`.
    async fn publish_burst_demand(&self) {
        use std::collections::HashMap as Map;
        let pools = &self.state.cfg.cloud.pools;
        // Nothing to do when no cloud pools are configured.
        if pools.is_empty() {
            let mut d = self.state.burst_demand.write().await;
            if !d.is_empty() {
                d.clear();
            }
            return;
        }

        // Map each configured cloud pool's agent-pool name → its id + the sizing
        // inputs for the spend cap (gpus/instance, min lifetime, price/hr).
        let mut cloud_by_pool_id: Map<Uuid, (u64, u64, f64)> = Map::new();
        for p in pools {
            if let Ok(Some(pid)) =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM agent_pools WHERE name = $1")
                    .bind(&p.agent_pool)
                    .fetch_optional(&self.state.db)
                    .await
            {
                cloud_by_pool_id.insert(
                    pid,
                    (
                        p.gpus_per_instance.max(1) as u64,
                        p.min_lifetime_secs,
                        p.usd_per_hour,
                    ),
                );
            }
        }
        if cloud_by_pool_id.is_empty() {
            let mut d = self.state.burst_demand.write().await;
            d.clear();
            return;
        }

        // Running jobs that carry a burst policy, with their hashlist sensitivity.
        let rows: Vec<(Uuid, serde_json::Value, bool)> = sqlx::query_as(
            "SELECT j.id, j.config, h.sensitive FROM jobs j \
             JOIN hashlists h ON h.id = j.hashlist_id WHERE j.state = 'running'",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();

        let mut demand: Map<Uuid, i64> = Map::new();
        for (job_id, cfg_json, sensitive) in rows {
            let Ok(cfg) = serde_json::from_value::<JobConfig>(cfg_json) else {
                continue;
            };
            let Some(burst) = cfg.burst else { continue };
            let Some(&(gpus_per_instance, min_lifetime_secs, usd_per_hour)) =
                cloud_by_pool_id.get(&burst.pool_id)
            else {
                continue; // burst target is not a (current) cloud pool
            };

            // K from the in-memory inputs; skip a job whose inputs aren't ready.
            let Some((total_keyspace, _fanout)) = self.job_sizing(job_id).await else {
                continue;
            };
            let reservoir = self.reservoir_for(job_id, total_keyspace).await;
            // Near-completion shield: a job-bound burst ends at SHIELD_FRAC.
            if reservoir.searched_fraction() >= SHIELD_FRAC {
                continue;
            }
            let rate = self.rate_estimate_for(job_id).await;
            let clen = crate::reservoir::chunk_len(
                rate,
                self.target_secs,
                self.t_pmin_len,
                self.t_pmax_len,
            );
            let g = gpus_per_instance.max(1);
            // Reservoir demand in instance units (ceil-divide chunks by GPUs/inst).
            let chunks = reservoir.remaining_chunks(clen);
            let reservoir_instances = crate::reservoir::ceil_div(chunks, g);

            // The job's own pending chunks already counted in the pool aggregate,
            // in instance units — the double-count guard.
            let pending_chunks: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM tasks WHERE job_id = $1 AND state = 'pending'",
            )
            .bind(job_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or(0);
            let pending_instances = (pending_chunks + g as i64 - 1) / g as i64;

            let spend_cap = crate::cloud::plan::spend_cap_instances(
                burst.max_spend,
                usd_per_hour,
                min_lifetime_secs,
            );
            let want = crate::cloud::plan::job_burst_instances(
                reservoir_instances,
                pending_instances,
                burst.max_instances,
                spend_cap,
                sensitive,
            );
            if want > 0 {
                *demand.entry(burst.pool_id).or_insert(0) += want;
            }
        }

        *self.state.burst_demand.write().await = demand;
    }

    /// Read the job's `tasks` rows and reconstruct its in-memory `Reservoir` (the
    /// materialization decision — reconstructed, NO new column; the round-trip is
    /// unit-tested on the pure `fill_plan::reservoir_from_rows`).
    async fn reservoir_for(&self, job_id: Uuid, total_keyspace: i64) -> Reservoir {
        let rows: Vec<fill_plan::TaskRow> = sqlx::query_as::<
            _,
            (Uuid, i64, i64, f64, String, bool, Option<Uuid>),
        >(
            "SELECT id, keyspace_offset, keyspace_len, progress, state::text, \
                        speculative, parent_task_id \
                 FROM tasks WHERE job_id = $1",
        )
        .bind(job_id)
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(
            |(id, offset, len, progress, state, speculative, parent_task_id)| fill_plan::TaskRow {
                id,
                offset,
                len,
                progress,
                state,
                speculative,
                parent_task_id,
            },
        )
        .collect();
        fill_plan::reservoir_from_rows(&rows, total_keyspace)
    }

    /// Observed keyspace-index rate (indices/sec) for a job, from the observed-
    /// rate EMA mirrored in the in-memory `progress` map as `(fraction, speed)`.
    /// MAX observed speed across the job's live chunks; a fresh agent with no
    /// sample uses the cold default (`pick_rate`).
    async fn rate_estimate_for(&self, job_id: Uuid) -> u64 {
        let task_ids: Vec<Uuid> = {
            let inflight = self.inflight.lock().await;
            inflight
                .iter()
                .filter(|(_, i)| i.job_id == job_id)
                .map(|(t, _)| *t)
                .collect()
        };
        let observed = {
            let prog = self.progress.lock().await;
            task_ids
                .iter()
                .filter_map(|t| prog.get(t).map(|(_, speed)| *speed))
                .filter(|s| *s > 0)
                .max()
                .map(|s| s as u64)
        };
        fill_plan::pick_rate(observed, self.cold_rate)
    }

    /// Existing `pending` task rows for a job, oldest-offset first, each with its
    /// real `tasks.id` so the IO shell adopts (re-runs) the row in place.
    async fn pending_ranges(&self, job_id: Uuid) -> VecDeque<(Uuid, KeyRange)> {
        let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
            "SELECT id, keyspace_offset, keyspace_len FROM tasks \
             WHERE job_id = $1 AND state = 'pending' AND keyspace_len > 0 \
             ORDER BY keyspace_offset",
        )
        .bind(job_id)
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();
        rows.into_iter()
            .map(|(id, o, l)| (id, KeyRange::new(o.max(0) as u64, (o + l).max(0) as u64)))
            .collect()
    }

    /// The job-level clock-bound D2 gate (per-job cooldown + the SQL
    /// `overall_progress` near-completion shield). The per-PARENT MIN_RUN_SECS
    /// (`started_at`) check is applied in `execute_assignment` on the parent the
    /// pure planner actually chose.
    async fn reslice_ready(&self, job_id: Uuid) -> bool {
        if !self.state.cfg.scheduler.reslice_enabled {
            return false;
        }
        {
            let cd = self.reslice_cooldown.lock().await;
            if let Some(last) = cd.get(&job_id) {
                if (Utc::now() - *last).num_seconds() < self.reslice_cooldown_secs {
                    return false;
                }
            }
        }
        // Richer near-completion shield (partial progress of running chunks, not
        // just `done` ranges).
        crate::preempt::overall_progress(&self.state, job_id).await < SHIELD_FRAC
    }

    /// Persist + dispatch ONE planned assignment. Each is one txn (I3). A draw /
    /// speculative carve is a fresh `running` row (the INSERT is the durable
    /// dispatch_hw advance); a pending `adopt` re-runs the existing row in place.
    /// Dispatch happens only after the commit.
    async fn execute_assignment(self: &Arc<Self>, a: Assignment) {
        let off = a.range.start as i64; // < 2^63 (K << i64::MAX)
        let len = a.range.len() as i64;

        // (a) Adopt an existing pending row (retry / preempt-resume tail): reuse
        // its id, mark running + stamp started_at, dispatch. No new row.
        if a.adopt {
            self.start_chunk(a.job_id, a.chunk_id, off, len).await;
            return;
        }

        let allowed = self.eligible_agents_for(a.job_id).await; // re-derive at dispatch

        if a.speculative {
            // Per-parent MIN_RUN_SECS, on the parent the planner chose — the one
            // clock-bound, per-parent guard, kept in IO. Measured from started_at,
            // not updated_at (progress writes bump updated_at every frame).
            if !self.parent_ran_long_enough(a.parent).await {
                return; // slot goes unused this pass; the next event retries
            }
            let mut tx = match self.state.db.begin().await {
                Ok(t) => t,
                Err(_) => return,
            };
            if sqlx::query(
                "INSERT INTO tasks (id, job_id, runner_id, keyspace_offset, keyspace_len, \
                                    state, speculative, parent_task_id, started_at) \
                 VALUES ($1, $2, 'remote', $3, $4, 'running', true, $5, now())",
            )
            .bind(a.chunk_id)
            .bind(a.job_id)
            .bind(off)
            .bind(len)
            .bind(a.parent)
            .execute(&mut *tx)
            .await
            .is_err()
            {
                let _ = tx.rollback().await;
                return;
            }
            // Audit in the SAME txn (invariant §2).
            if sqlx::query(
                "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
                 VALUES (NULL, 'schedule.reslice', 'job', $1, 'ok', $2)",
            )
            .bind(a.job_id.to_string())
            .bind(serde_json::json!({
                "parent_task_id": a.parent,
                "speculative_task_id": a.chunk_id,
                "keyspace_offset": off,
                "keyspace_len": len,
                "reason": "reservoir dry; carve idle-agent tail",
            }))
            .execute(&mut *tx)
            .await
            .is_err()
            {
                let _ = tx.rollback().await;
                return;
            }
            if tx.commit().await.is_err() {
                return;
            }
            self.reslice_cooldown
                .lock()
                .await
                .insert(a.job_id, Utc::now());
        } else {
            // Reservoir draw: one INSERT = the durable dispatch_hw advance.
            let mut tx = match self.state.db.begin().await {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!(job_id = %a.job_id, error = %e, "draw: begin txn failed");
                    return;
                }
            };
            if let Err(e) = sqlx::query(
                "INSERT INTO tasks (id, job_id, runner_id, keyspace_offset, keyspace_len, \
                                    state, speculative, started_at) \
                 VALUES ($1, $2, 'remote', $3, $4, 'running', false, now()) \
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(a.chunk_id)
            .bind(a.job_id)
            .bind(off)
            .bind(len)
            .execute(&mut *tx)
            .await
            {
                tracing::error!(job_id = %a.job_id, error = %e, "draw: insert task failed");
                let _ = tx.rollback().await;
                return;
            }
            if let Err(e) = tx.commit().await {
                tracing::error!(job_id = %a.job_id, error = %e, "draw: commit failed");
                return;
            }
        }

        // Dispatch AFTER commit (ordinary RunnerTask; shared constructor).
        self.dispatch_task(a.job_id, a.chunk_id, off, len, allowed)
            .await;
    }

    /// MIN_RUN_SECS guard for a re-slice parent, measured from `started_at` (the
    /// exact →running time; NOT `updated_at`, which progress writes bump every
    /// frame). NULL `started_at` (never actually ran) ⇒ conservatively false.
    async fn parent_ran_long_enough(&self, parent: Option<Uuid>) -> bool {
        let Some(pid) = parent else { return false };
        let run_secs: Option<i64> = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM (now() - started_at))::bigint FROM tasks \
             WHERE id = $1 AND state = 'running' AND started_at IS NOT NULL",
        )
        .bind(pid)
        .fetch_optional(&self.state.db)
        .await
        .ok()
        .flatten();
        run_secs.map(|s| s >= MIN_RUN_SECS).unwrap_or(false)
    }

    /// `(job_id) -> (total_keyspace, fanout)`: K from the cached inputs, fanout
    /// from the job's `config` JSON (`config.fanout`, #[serde(default)] = Spread).
    async fn job_sizing(&self, job_id: Uuid) -> Option<(i64, FanoutMode)> {
        let total = self
            .inputs
            .lock()
            .await
            .get(&job_id)
            .map(|i| i.total_keyspace)?;
        let cfg: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT config FROM jobs WHERE id = $1")
                .bind(job_id)
                .fetch_optional(&self.state.db)
                .await
                .ok()
                .flatten();
        let fanout = cfg
            .and_then(|v| serde_json::from_value::<JobConfig>(v).ok())
            .map(|c| c.fanout)
            .unwrap_or_default();
        Some((total, fanout))
    }

    /// Candidate rows for the reservoir pass: every running job (the precise
    /// reservoir/reslice decision is the planner's; `blocked` prunes empties).
    async fn fillable_candidate_rows_v2(&self) -> Vec<(Uuid, String, i32, i64)> {
        sqlx::query_as(
            "SELECT j.id, COALESCE(j.owner_group_sid, ''), \
                    COALESCE(j.priority_override, j.priority), \
                    EXTRACT(EPOCH FROM j.created_at)::bigint \
             FROM jobs j WHERE j.state = 'running'",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default()
    }

    /// Build the RunnerTask (server-derived pin + eligibility), start it on the
    /// runner, register it in-flight, and spawn the consume loop. Does NOT set the
    /// row's state (callers do: `start_chunk` → the running UPDATE; draw/reslice →
    /// the INSERT). The only RunnerTask constructor on the reservoir path, so pin
    /// + eligibility stay server-derived for every path.
    async fn dispatch_task(
        self: &Arc<Self>,
        job_id: Uuid,
        task_id: Uuid,
        offset: i64,
        len: i64,
        allowed_agents: Option<Vec<Uuid>>,
    ) -> bool {
        let inputs = match self.inputs.lock().await.get(&job_id).cloned() {
            Some(i) => i,
            None => return false,
        };
        let pinned_agent_id: Option<Uuid> =
            sqlx::query_scalar::<_, Option<Uuid>>("SELECT pinned_agent_id FROM jobs WHERE id = $1")
                .bind(job_id)
                .fetch_one(&self.state.db)
                .await
                .unwrap_or(None);
        let task = RunnerTask {
            task_id,
            hash_type: inputs.hash_type,
            attack_mode: inputs.attack_mode,
            hash_file: inputs.hash_file.clone(),
            inputs: inputs.attack.clone(),
            rules: inputs.rules.clone(),
            keyspace_offset: offset,
            keyspace_len: len,
            extra_args: inputs.extra_args.clone(),
            pinned_agent_id,
            allowed_agents,
        };
        let (tx, rx) = mpsc::channel(64);
        match self.runner.start(&task, tx).await {
            Ok(handle) => {
                self.inflight
                    .lock()
                    .await
                    .insert(task_id, Inflight { job_id, handle });
                self.progress.lock().await.insert(task_id, (0.0, 0));
                let me = self.clone();
                tokio::spawn(me.consume(job_id, task_id, rx));
                tracing::info!(%job_id, %task_id, offset, len, "chunk running");
                true
            }
            Err(e) => {
                tracing::error!(%job_id, %task_id, error = %e, "chunk failed to start");
                // Leave the range COVERED (row exists) and re-dispatchable: flip it
                // back to pending. dispatch_hw does NOT rewind (monotonic) — the
                // range stays owned, preserving I1 (no skip).
                let _ = self.set_task(task_id, "pending").await;
                let reason = format!("the chunk could not be started: {e}");
                self.handle_chunk_failure(job_id, task_id, Some(reason))
                    .await;
                false
            }
        }
    }

    /// Cancel-the-loser (D2 step 4): when a speculative tail `[M, end)` and its
    /// parent both cover `[M, end)`, cancel whichever side's cursor is behind once
    /// a winner is clear and still short of `end`. Keyspace handoff is exhaustion-
    /// safe (`reservoir::cancel` marks only the searched head), so no gap (I1).
    /// Invoked from `consume` after each progress write and from `finalize_chunk`.
    async fn maybe_cancel_overlap_loser(self: &Arc<Self>, job_id: Uuid) {
        let pairs: Vec<(Uuid, Uuid, i64, f64, f64)> = sqlx::query_as(
            "SELECT s.id, s.parent_task_id, s.keyspace_offset, \
                    s.progress, COALESCE(p.progress, 0) \
             FROM tasks s JOIN tasks p ON p.id = s.parent_task_id \
             WHERE s.job_id = $1 AND s.speculative = true \
               AND s.state = 'running' AND p.state = 'running'",
        )
        .bind(job_id)
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();

        for (spec_id, parent_id, m, spec_prog, parent_prog) in pairs {
            let spec_len: i64 = self.task_len(spec_id).await; // end - M
            let end = m + spec_len;
            let spec_abs = m + ((spec_len as f64) * spec_prog.clamp(0.0, 1.0)).floor() as i64;
            let (p_off, p_len) = self.task_range(parent_id).await;
            let parent_abs = p_off + ((p_len as f64) * parent_prog.clamp(0.0, 1.0)).floor() as i64;

            // If either side has already crossed `end`, nature took its course.
            if parent_abs >= end || spec_abs >= end {
                continue;
            }
            if parent_abs > spec_abs {
                // Parent is winning the tail → cancel the speculative loser.
                self.cancel_one_chunk(job_id, spec_id).await;
            } else if spec_abs > parent_abs {
                // Speculative is winning → cancel the parent's overlap. The
                // parent's head [p_off, M) is already searched by the time its
                // cursor reaches M, so cancelling at M forfeits no work; the spec
                // row carries [M, end) to completion.
                self.cancel_one_chunk(job_id, parent_id).await;
            }
        }
    }

    /// Scoped-cancel one chunk (reuse of the existing cancel path) and retire its
    /// row `done` — for an overlap loser the winner already covers the remainder,
    /// so no re-dispatch occurs and no gap is left.
    async fn cancel_one_chunk(self: &Arc<Self>, job_id: Uuid, task_id: Uuid) {
        for h in self.inflight_handles_for(job_id).await {
            if h.task_id == task_id {
                let _ = self.runner.cancel(&h).await; // existing scoped cancel
            }
        }
        let _ = self.set_task(task_id, "done").await;
        self.inflight.lock().await.remove(&task_id);
        self.progress.lock().await.remove(&task_id);
    }

    async fn task_len(&self, task_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT keyspace_len FROM tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or(0)
    }

    async fn task_range(&self, task_id: Uuid) -> (i64, i64) {
        sqlx::query_as("SELECT keyspace_offset, keyspace_len FROM tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or((0, 0))
    }

    /// owner group SID (``"" `` = ungrouped) for every active job, for in-flight
    /// accounting.
    async fn active_group_map(&self) -> HashMap<Uuid, String> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, COALESCE(owner_group_sid, '') FROM jobs \
             WHERE state IN ('running','assigned')",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();
        rows.into_iter().collect()
    }

    /// Running jobs that still have a pending chunk, with their group, priority
    /// and creation epoch (for the fair-share selector).
    async fn fillable_candidate_rows(&self) -> Vec<(Uuid, String, i32, i64)> {
        sqlx::query_as(
            "SELECT j.id, COALESCE(j.owner_group_sid, ''), \
                    COALESCE(j.priority_override, j.priority), \
                    EXTRACT(EPOCH FROM j.created_at)::bigint \
             FROM jobs j WHERE j.state = 'running' \
             AND EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id AND t.state = 'pending')",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default()
    }

    /// Per-group fair-share policy from `group_quota` (groups without a row use
    /// the defaults via the selector).
    async fn load_quotas(&self) -> HashMap<String, crate::fairness::Quota> {
        let rows: Vec<(String, i32, i32, Option<i32>)> =
            sqlx::query_as("SELECT group_sid, weight, floor_slots, ceil_slots FROM group_quota")
                .fetch_all(&self.state.db)
                .await
                .unwrap_or_default();
        rows.into_iter()
            .map(|(sid, w, fl, cl)| {
                (
                    sid,
                    crate::fairness::Quota {
                        weight: (w as f64).max(1.0),
                        floor: fl as i64,
                        ceil: cl.map(|c| c as i64),
                    },
                )
            })
            .collect()
    }

    async fn prepare_inputs(
        &self,
        job_id: Uuid,
        hashlist_id: Uuid,
        attack_mode: i16,
        config: serde_json::Value,
    ) -> anyhow::Result<JobInputs> {
        let cfg: JobConfig = serde_json::from_value(config)?;
        let hash_type: i32 = sqlx::query_scalar("SELECT hash_type FROM hashlists WHERE id = $1")
            .bind(hashlist_id)
            .fetch_one(&self.state.db)
            .await?;

        let hashes: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT hash, salt FROM hashes WHERE hashlist_id = $1")
                .bind(hashlist_id)
                .fetch_all(&self.state.db)
                .await?;
        let data_dir = PathBuf::from(&self.state.cfg.hashcat.data_dir);
        let hash_file = data_dir.join("jobs").join(format!("{job_id}.hashes"));
        if let Some(parent) = hash_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut body = String::new();
        for (h, s) in &hashes {
            match s {
                Some(salt) if !salt.is_empty() => {
                    body.push_str(h);
                    body.push(':');
                    body.push_str(salt);
                }
                _ => body.push_str(h),
            }
            body.push('\n');
        }
        tokio::fs::write(&hash_file, body).await?;

        // Resolve the wordlists. `attack_argv` turns the inputs into arguments, here
        // for the local runner and on the agent alike, so the two can't diverge.
        let dict1 = match cfg.wordlist_file_id {
            Some(wid) => Some(
                file_path(&self.state.db, wid)
                    .await?
                    .ok_or_else(|| anyhow!("wordlist file {wid} not found"))?,
            ),
            None => None,
        };
        let dict2 = match cfg.wordlist_file_id2 {
            Some(wid) => Some(
                file_path(&self.state.db, wid)
                    .await?
                    .ok_or_else(|| anyhow!("wordlist file {wid} not found"))?,
            ),
            None => None,
        };
        let attack = AttackInputs {
            wordlist: dict1,
            wordlist2: dict2,
            mask: cfg.mask.clone(),
            feed_args: cfg.feed_args.clone(),
        };
        flamejob_core::attack_argv(attack_mode, &attack).map_err(|e| anyhow!(e))?;
        let mut rules = Vec::new();
        for rid in &cfg.rule_file_ids {
            if let Some(p) = file_path(&self.state.db, *rid).await? {
                rules.push(p);
            }
        }

        let hash_file = hash_file.display().to_string();
        // Size a release-ordered attack on the newest hashcat among the agents that
        // may run it, and keep the job to that release.
        let (hashcat_version, probe_agents) =
            if self.remote_fleet && is_release_ordered(attack_mode) {
                let eligible = self.eligible_agents_for(job_id).await;
                match self.state.agents.newest_release(eligible.as_deref()).await {
                    Some((v, ids)) => (Some(v), Some(ids)),
                    None => (None, None),
                }
            } else {
                (None, None)
            };
        let mut probe = RunnerTask {
            task_id: Uuid::nil(),
            hash_type,
            attack_mode,
            hash_file: hash_file.clone(),
            inputs: attack.clone(),
            rules: rules.clone(),
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: cfg.extra_args.clone(),
            pinned_agent_id: None, // keyspace probe: any agent may answer
            // Metadata-only, so blind to pools; bound only to the release chosen above.
            allowed_agents: probe_agents,
        };
        let mut sized = self.runner.keyspace(&probe).await;
        // On a fast hash, PRINCE over a large wordlist has no countable keyspace: the
        // GPU expands blocks of uneven size. Built on the CPU (-S) every candidate is
        // one position, which can be split. Slower, but the job runs and is complete.
        if attack_mode == 10
            && matches!(&sized, Err(e) if e.to_string().contains(KEYSPACE_UNSTATED))
            && !probe
                .extra_args
                .iter()
                .any(|a| a == "-S" || a == "--slow-candidates")
        {
            tracing::info!(%job_id, "PRINCE keyspace can't be counted on the GPU; using --slow-candidates");
            probe.extra_args.push("-S".into());
            sized = self.runner.keyspace(&probe).await;
        }
        let total_keyspace = match sized {
            // The fleet must know the keyspace before it can admit the job. An
            // agent answering 0 means its own probe failed (it reports 0 on any
            // error), which is as unknown as no answer at all.
            Ok(0) if self.remote_fleet => {
                return Err(anyhow::Error::new(SizingUnavailable {
                    waiting: false,
                    reason: "an agent reported an empty keyspace (its probe failed, or there is nothing to try)".into(),
                }))
            }
            Ok(k) => k as i64,
            Err(e) if self.remote_fleet => {
                let reason = e.to_string();
                return Err(anyhow::Error::new(SizingUnavailable {
                    waiting: reason.contains(crate::agent::KEYSPACE_NO_AGENT_FREE),
                    reason,
                }));
            }
            // Local single-box runner: an unknown keyspace still runs as one
            // whole-job chunk (plan_chunks handles 0).
            Err(_) => 0,
        };

        Ok(JobInputs {
            hash_type,
            attack_mode,
            hash_file,
            attack,
            rules,
            extra_args: probe.extra_args,
            total_keyspace,
            hashcat_version,
        })
    }

    /// The agent-id allow-set for a job, re-derived live from its snapshotted
    /// eligible pools. `None` = unrestricted (empty `eligible_pool_ids`, i.e. a
    /// local/unpooled job). `Some(set)` = members of those pools right now (may
    /// be empty, in which case the chunk waits for an authorized agent).
    async fn eligible_agents_for(&self, job_id: Uuid) -> Option<Vec<Uuid>> {
        let base = self.pool_agents_for(job_id).await;
        let release = {
            let inputs = self.inputs.lock().await;
            inputs.get(&job_id).and_then(|i| i.hashcat_version.clone())
        };
        let Some(release) = release else {
            return base;
        };
        let same = self.state.agents.agents_on_release(&release).await;
        Some(match base {
            Some(b) => b.into_iter().filter(|a| same.contains(a)).collect(),
            None => same,
        })
    }

    /// The pool and sensitivity part of `eligible_agents_for`.
    async fn pool_agents_for(&self, job_id: Uuid) -> Option<Vec<Uuid>> {
        let pools: Vec<Uuid> =
            sqlx::query_scalar("SELECT eligible_pool_ids FROM jobs WHERE id = $1")
                .bind(job_id)
                .fetch_one(&self.state.db)
                .await
                .unwrap_or_default();
        let cloud_agents = self.cloud_agents_barred_for(job_id).await;
        if pools.is_empty() {
            // Unrestricted — unless the hashlist is sensitive and cloud agents
            // exist, in which case every enrolled agent EXCEPT those is allowed.
            let barred = cloud_agents?;
            let all: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM agents")
                .fetch_all(&self.state.db)
                .await
                .unwrap_or_default();
            return Some(crate::rerun_prefill::exclude_agents(all, &barred));
        }
        let agents: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT agent_id FROM agent_pool_members WHERE pool_id = ANY($1)",
        )
        .bind(&pools)
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();
        Some(match cloud_agents {
            Some(barred) => crate::rerun_prefill::exclude_agents(agents, &barred),
            None => agents,
        })
    }

    /// Cloud-backed agents this job must not run on, or `None` when no bar
    /// applies (the hashlist is not sensitive, or there are no cloud agents).
    ///
    /// A sensitive hashlist stays off rented hardware. Re-derived at every
    /// dispatch, so marking a hashlist sensitive mid-job stops further chunks
    /// going to cloud agents (chunks already running there finish). An agent is
    /// cloud-backed if it is a member of a pool named by `[[cloud.pools]]`, or is
    /// correlated to a launched instance in `cloud_instances`.
    ///
    /// Fails closed: if the hashlist is sensitive and the cloud-agent lookup
    /// errors, every agent is barred, so the chunk waits instead of leaking.
    async fn cloud_agents_barred_for(&self, job_id: Uuid) -> Option<Vec<Uuid>> {
        let sensitive: bool = sqlx::query_scalar(
            "SELECT h.sensitive FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1",
        )
        .bind(job_id)
        .fetch_optional(&self.state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
        if !sensitive {
            return None;
        }
        let pool_names: Vec<String> = self
            .state
            .cfg
            .cloud
            .pools
            .iter()
            .map(|p| p.agent_pool.clone())
            .collect();
        let barred: Result<Vec<Uuid>, sqlx::Error> = sqlx::query_scalar(
            "SELECT m.agent_id FROM agent_pool_members m \
               JOIN agent_pools p ON p.id = m.pool_id WHERE p.name = ANY($1) \
             UNION \
             SELECT agent_id FROM cloud_instances WHERE agent_id IS NOT NULL",
        )
        .bind(&pool_names)
        .fetch_all(&self.state.db)
        .await;
        match barred {
            Ok(v) if v.is_empty() => None,
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(%job_id, error = %e, "sensitive hashlist: cloud-agent lookup failed; holding chunk");
                Some(
                    sqlx::query_scalar("SELECT id FROM agents")
                        .fetch_all(&self.state.db)
                        .await
                        .unwrap_or_default(),
                )
            }
        }
    }

    async fn next_pending_chunk(&self, job_id: Uuid) -> Option<(Uuid, i64, i64)> {
        sqlx::query_as(
            "SELECT id, keyspace_offset, keyspace_len FROM tasks \
             WHERE job_id = $1 AND state = 'pending' ORDER BY keyspace_offset LIMIT 1",
        )
        .bind(job_id)
        .fetch_optional(&self.state.db)
        .await
        .ok()
        .flatten()
    }

    /// Launch one specific EXISTING pending chunk (local round-robin, or a
    /// reservoir pending-row adopt). Returns true if it is now in flight.
    ///
    /// Marks the row running and stamps `started_at = now()` in one dedicated
    /// UPDATE (NOT the generic `set_task`, which is reused for
    /// done/failed/paused/pending and must not touch `started_at`), so the exact
    /// →running time backs the MIN_RUN_SECS speculative guard. Then dispatches via
    /// the shared `dispatch_task` constructor (server-derived pin + eligibility).
    async fn start_chunk(
        self: &Arc<Self>,
        job_id: Uuid,
        task_id: Uuid,
        offset: i64,
        len: i64,
    ) -> bool {
        let allowed_agents = self.eligible_agents_for(job_id).await;
        let _ = sqlx::query(
            "UPDATE tasks SET state = 'running', started_at = now(), updated_at = now() \
             WHERE id = $1",
        )
        .bind(task_id)
        .execute(&self.state.db)
        .await;
        self.dispatch_task(job_id, task_id, offset, len, allowed_agents)
            .await
    }

    async fn consume(
        self: Arc<Self>,
        job_id: Uuid,
        task_id: Uuid,
        mut rx: mpsc::Receiver<StatusUpdate>,
    ) {
        let mut last = TaskState::Running;
        let mut last_error: Option<String> = None;
        while let Some(u) = rx.recv().await {
            if let Some(e) = &u.error {
                last_error = Some(e.clone());
            }
            let _ = sqlx::query(
                "UPDATE tasks SET progress = $1, speed = $2, state = $3::task_state, updated_at = now() WHERE id = $4",
            )
            .bind(u.progress)
            .bind(u.speed)
            .bind(task_state_str(streamed_task_state(u.state)))
            .bind(task_id)
            .execute(&self.state.db)
            .await;
            self.progress
                .lock()
                .await
                .insert(task_id, (u.progress, u.speed));
            // D2 cancel-the-loser: as a speculative pair advances, cancel whichever
            // side falls behind at the carve boundary (reservoir path only).
            if self.remote_fleet {
                self.maybe_cancel_overlap_loser(job_id).await;
            }
            // Observed-rate ETA first; fall back to hashcat's own estimate only
            // when it's actually in the future. Never store a past timestamp —
            // that's what rendered as "soon".
            let now = Utc::now();
            let eta = self
                .compute_job_eta(job_id)
                .await
                .or_else(|| u.eta.filter(|e| *e > now));
            if let Some(eta) = eta.filter(|e| *e > now) {
                let _ = sqlx::query("UPDATE jobs SET est_completion = $1 WHERE id = $2")
                    .bind(eta)
                    .bind(job_id)
                    .execute(&self.state.db)
                    .await;
            }
            self.state.publish(Event::TaskUpdated {
                job_id,
                task_id,
                progress: u.progress,
                speed: u.speed,
                eta: u.eta,
            });
            last = u.state;
        }
        self.finalize_chunk(job_id, task_id, last, last_error).await;
    }

    async fn finalize_chunk(
        self: &Arc<Self>,
        job_id: Uuid,
        task_id: Uuid,
        last: TaskState,
        error: Option<String>,
    ) {
        // This chunk is no longer running.
        self.inflight.lock().await.remove(&task_id);
        self.progress.lock().await.remove(&task_id);

        // D2 cancel-the-loser: a chunk that just crossed the carve boundary retires
        // its overlapping speculative partner (reservoir path only).
        if self.remote_fleet {
            self.maybe_cancel_overlap_loser(job_id).await;
        }

        match self.job_state(job_id).await.as_str() {
            "cancelled" => {
                let _ = self.set_task(task_id, "failed").await;
                self.maybe_release_inputs(job_id).await;
                return;
            }
            "paused" => {
                let _ = self.set_task(task_id, "paused").await;
                self.maybe_release_inputs(job_id).await;
                return;
            }
            // Job already finalized by another chunk (early finish, error): just
            // record this chunk's terminal state.
            "completed" | "exhausted" | "error" => {
                let s = if last == TaskState::Done {
                    "done"
                } else {
                    "failed"
                };
                let _ = self.set_task(task_id, s).await;
                self.maybe_release_inputs(job_id).await;
                return;
            }
            _ => {}
        }

        let _ = self.import_cracked(job_id, task_id).await;

        // Finish early if every hash is cracked.
        let (total, cracked) = self.counts(job_id).await;
        if total > 0 && cracked >= total {
            let _ = self.set_task(task_id, "done").await;
            self.cancel_inflight_for(job_id).await;
            self.set_job_terminal(job_id, "completed", None).await;
            return;
        }

        if last == TaskState::Done {
            let _ = self.set_task(task_id, "done").await;
            // The order of these checks matters, because the tick loop may be drawing
            // the last chunk right now. Ask first whether the whole keyspace was
            // handed out: once it was, no new chunk can appear, so the count that
            // follows cannot miss one. `running` rows count as open too, since a
            // drawn chunk is committed before it is registered in-flight. On a DB
            // error assume work is left; the backstop finalizes on a later tick.
            let drawn = self.keyspace_drawn(job_id).await == Some(true);
            let open: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM tasks WHERE job_id = $1 AND state IN ('pending','running')",
            )
            .bind(job_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or(1);
            let others = self.inflight_count_for(job_id).await;
            if drawn && open == 0 && others == 0 {
                // Last chunk of the job done: finalize the whole job.
                let (total, cracked) = self.counts(job_id).await;
                let st = if total > 0 && cracked >= total {
                    "completed"
                } else {
                    "exhausted"
                };
                self.set_job_terminal(job_id, st, None).await;
            }
            // else: the tick loop fills the next pending chunk into the free slot.
        } else {
            self.handle_chunk_failure(job_id, task_id, error).await;
        }
    }

    /// Retry a failed chunk, or fail the whole job once retries are exhausted.
    /// `error` is why this attempt failed, when known; it is kept on the chunk
    /// (for the job's diagnosis) and becomes part of the job's error.
    async fn handle_chunk_failure(
        self: &Arc<Self>,
        job_id: Uuid,
        task_id: Uuid,
        error: Option<String>,
    ) {
        let reason = error.unwrap_or_else(|| "no reason was reported".to_string());
        let _ = sqlx::query(
            "UPDATE tasks SET last_error = $2, failures = failures + 1, \
               last_error_agent = CASE WHEN $3 THEN COALESCE(last_error_agent, 'this server') \
                                       ELSE last_error_agent END \
             WHERE id = $1",
        )
        .bind(task_id)
        .bind(&reason)
        .bind(!self.remote_fleet)
        .execute(&self.state.db)
        .await;
        let attempts = {
            let mut m = self.retries.lock().await;
            let e = m.entry(task_id).or_insert(0);
            *e += 1;
            *e
        };
        if attempts <= self.max_retries {
            let _ = self.set_task(task_id, "pending").await; // re-run this chunk
            tracing::warn!(%job_id, %task_id, attempts, %reason, "chunk failed; retrying");
        } else {
            // The job's state first: its row is still `running` here, so the
            // backstop cannot finalize the job as exhausted in between.
            let msg = chunk_failure_message(attempts, &reason);
            self.set_job_terminal(job_id, "error", Some(&msg)).await;
            let _ = self.set_task(task_id, "failed").await;
            self.cancel_inflight_for(job_id).await;
        }
    }

    /// Per-job ETA from *observed progress over wall-clock time*. The job's
    /// overall keyspace-weighted progress is sampled on each update; the rate at
    /// which that percentage climbs (smoothed) is projected to 100%. This
    /// reflects real throughput — unlike remaining-keyspace ÷ reported-speed,
    /// which is wildly optimistic for small/fast jobs (a 23 GH/s rig "finishes"
    /// an 81M keyspace in milliseconds even while the run visibly takes minutes)
    /// and so always rounded to "soon". Returns None until a rate is established.
    async fn compute_job_eta(&self, job_id: Uuid) -> Option<DateTime<Utc>> {
        let rows: Vec<(Uuid, String, i64)> =
            sqlx::query_as("SELECT id, state::text, keyspace_len FROM tasks WHERE job_id = $1")
                .bind(job_id)
                .fetch_all(&self.state.db)
                .await
                .ok()?;
        let whole: Option<i64> =
            sqlx::query_scalar("SELECT total_keyspace FROM jobs WHERE id = $1")
                .bind(job_id)
                .fetch_optional(&self.state.db)
                .await
                .ok()?
                .flatten();
        // Overall progress = done keyspace / the job's whole keyspace. The chunks
        // add up to less than that until the last one has been handed out.
        let prog = self.progress.lock().await;
        let mut total = 0f64;
        let mut done = 0f64;
        for (id, state, len) in &rows {
            if *len <= 0 {
                continue;
            }
            let l = *len as f64;
            total += l;
            if state == "done" {
                done += l;
            } else {
                let (p, _) = prog.get(id).copied().unwrap_or((0.0, 0));
                done += l * p.clamp(0.0, 1.0);
            }
        }
        drop(prog);
        let total = total.max(whole.unwrap_or(0) as f64);
        if total <= 0.0 {
            return None;
        }
        let overall = (done / total).clamp(0.0, 1.0);
        if overall >= 1.0 {
            return None;
        }

        let now = Utc::now();
        let mut states = self.eta.lock().await;
        let remaining_secs = match states.get(&job_id).copied() {
            // A long gap (e.g. the job was paused and resumed) makes the old
            // sample meaningless — re-baseline instead of inferring a near-zero
            // rate from the elapsed wall time.
            Some(prev) if (now - prev.at).num_seconds() > ETA_RESET_SECS => {
                states.insert(
                    job_id,
                    EtaState {
                        progress: overall,
                        at: now,
                        rate: 0.0,
                    },
                );
                None
            }
            Some(prev) => {
                let dt = (now - prev.at).num_milliseconds() as f64 / 1000.0;
                let (rate, remaining) = project_eta(prev.progress, prev.rate, overall, dt);
                // Only advance the stored sample once enough time has elapsed to
                // measure, so sub-second bursts of updates don't reset the window.
                if dt >= ETA_MIN_DT_SECS {
                    states.insert(
                        job_id,
                        EtaState {
                            progress: overall,
                            at: now,
                            rate,
                        },
                    );
                }
                remaining
            }
            None => {
                states.insert(
                    job_id,
                    EtaState {
                        progress: overall,
                        at: now,
                        rate: 0.0,
                    },
                );
                None // need a second sample before we can estimate a rate
            }
        };
        drop(states);
        let remaining_secs = remaining_secs?;
        if remaining_secs <= 0.0 {
            return None;
        }
        Some(now + chrono::Duration::milliseconds((remaining_secs * 1000.0) as i64))
    }

    /// Finalize any job stuck in `running` with no pending/running chunks left
    /// and nothing in flight (a backstop for finalize_chunk, e.g. after restart).
    /// Having no open chunk is not enough: keyspace that was never handed out must
    /// not be reported as searched (see [`backstop_action`]).
    /// Runs on the tick loop, which is also the only place that draws chunks, so none
    /// can appear between the checks.
    async fn finalize_completed_jobs(&self) {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT j.id FROM jobs j WHERE j.state = 'running' \
             AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id \
                             AND t.state IN ('pending','running'))",
        )
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default();
        for job_id in ids {
            if self.inflight_count_for(job_id).await > 0 {
                continue;
            }
            let (total, cracked) = self.counts(job_id).await;
            match backstop_action(total, cracked, self.keyspace_drawn(job_id).await) {
                Backstop::Finalize(st) => self.set_job_terminal(job_id, st, None).await,
                Backstop::Wait => {}
                Backstop::Resize => {
                    let _ = sqlx::query(
                        "UPDATE jobs SET state = 'queued' WHERE id = $1 AND state = 'running'",
                    )
                    .bind(job_id)
                    .execute(&self.state.db)
                    .await;
                }
            }
        }
    }

    /// Whether every keyspace unit of a job has been handed out as a chunk.
    /// `None` = the keyspace is not known (inputs not in memory). The local
    /// runner plans all its chunks up front, so it is always `Some(true)`.
    async fn keyspace_drawn(&self, job_id: Uuid) -> Option<bool> {
        if !self.remote_fleet {
            return Some(true);
        }
        let (total_keyspace, _) = self.job_sizing(job_id).await?;
        Some(
            !self
                .reservoir_for(job_id, total_keyspace)
                .await
                .has_reservoir(),
        )
    }

    async fn set_job_terminal(&self, job_id: Uuid, state: &str, error: Option<&str>) {
        // Idempotent: only the first transition out of a non-terminal state wins,
        // so concurrent chunk finalizers don't double-finalize or double-publish.
        let changed = sqlx::query(
            "UPDATE jobs SET state = $2::job_state, error = $3, finished_at = now(), \
             est_completion = NULL \
             WHERE id = $1 AND state NOT IN ('completed','exhausted','cancelled','error')",
        )
        .bind(job_id)
        .bind(state)
        .bind(error)
        .execute(&self.state.db)
        .await
        .map(|r| r.rows_affected() > 0)
        .unwrap_or(false);
        if changed {
            if let Ok(js) =
                serde_json::from_value::<JobState>(serde_json::Value::String(state.to_string()))
            {
                self.state.publish(Event::JobUpdated { job_id, state: js });
            }
            tracing::info!(%job_id, state, "job finalized");
        }
        self.cleanup(job_id).await;
    }

    async fn cleanup(&self, job_id: Uuid) {
        self.inflight.lock().await.retain(|_, i| i.job_id != job_id);
        self.inputs.lock().await.remove(&job_id);
        self.eta.lock().await.remove(&job_id);
    }

    /// Drop a finished job's shared inputs once no chunk of it is still running.
    async fn maybe_release_inputs(&self, job_id: Uuid) {
        if self.inflight_count_for(job_id).await == 0 {
            self.inputs.lock().await.remove(&job_id);
        }
    }

    async fn inflight_jobs(&self) -> Vec<Uuid> {
        let g = self.inflight.lock().await;
        let mut v: Vec<Uuid> = g.values().map(|i| i.job_id).collect();
        v.sort();
        v.dedup();
        v
    }

    async fn inflight_handles_for(&self, job_id: Uuid) -> Vec<RunHandle> {
        self.inflight
            .lock()
            .await
            .values()
            .filter(|i| i.job_id == job_id)
            .map(|i| i.handle.clone())
            .collect()
    }

    async fn inflight_count_for(&self, job_id: Uuid) -> usize {
        self.inflight
            .lock()
            .await
            .values()
            .filter(|i| i.job_id == job_id)
            .count()
    }

    async fn cancel_inflight_for(&self, job_id: Uuid) {
        for h in self.inflight_handles_for(job_id).await {
            let _ = self.runner.cancel(&h).await;
        }
    }

    async fn counts(&self, job_id: Uuid) -> (i32, i32) {
        sqlx::query_as(
            "SELECT h.total, h.cracked FROM hashlists h JOIN jobs j ON j.hashlist_id = h.id WHERE j.id = $1",
        )
        .bind(job_id)
        .fetch_one(&self.state.db)
        .await
        .unwrap_or((0, 0))
    }

    async fn job_state(&self, job_id: Uuid) -> String {
        sqlx::query_scalar("SELECT state::text FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or_else(|_| "error".into())
    }

    async fn set_task(&self, task_id: Uuid, state: &str) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE tasks SET state = $2::task_state, updated_at = now() WHERE id = $1")
            .bind(task_id)
            .bind(state)
            .execute(&self.state.db)
            .await
            .map(|_| ())
    }

    async fn import_cracked(&self, job_id: Uuid, task_id: Uuid) -> anyhow::Result<()> {
        let data_dir = PathBuf::from(&self.state.cfg.hashcat.data_dir);
        let outfile = LocalRunner::outfile_path(&data_dir, task_id);
        let content = match tokio::fs::read_to_string(&outfile).await {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        let hashlist_id: Uuid = sqlx::query_scalar("SELECT hashlist_id FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&self.state.db)
            .await?;
        for line in content.lines() {
            let line = line.trim();
            let Some((hash, plain)) = line.rsplit_once(':') else {
                continue;
            };
            let ct = self.state.cipher.encrypt(plain.as_bytes());
            let _ = sqlx::query(
                "UPDATE hashes SET plain = $1, cracked_at = now() \
                 WHERE hashlist_id = $2 AND hash = $3 AND plain IS NULL",
            )
            .bind(ct)
            .bind(hashlist_id)
            .bind(hash)
            .execute(&self.state.db)
            .await;
            self.state.publish(Event::HashCracked {
                hashlist_id,
                hash: hash.to_string(),
            });
        }
        let _ = sqlx::query(
            "UPDATE hashlists SET cracked = \
             (SELECT count(*) FROM hashes WHERE hashlist_id = $1 AND plain IS NOT NULL) WHERE id = $1",
        )
        .bind(hashlist_id)
        .execute(&self.state.db)
        .await;
        Ok(())
    }

    async fn refresh_metrics(&self) {
        if let Ok(by_state) = flamejob_db::count_jobs_by_state(&self.state.db).await {
            for (state, n) in by_state {
                metrics::gauge!("flamejob_jobs", "state" => state).set(n as f64);
            }
        }
        let running = self.inflight.lock().await.len() as f64;
        metrics::gauge!("flamejob_tasks_running").set(running);
        let agents = self.state.agents.connected_count().await as f64;
        metrics::gauge!("flamejob_agents_connected").set(agents);
    }
}

async fn file_path(db: &flamejob_db::Db, id: Uuid) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT path FROM files WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?)
}

#[cfg(test)]
mod tests {
    #[test]
    fn chunk_failure_message_keeps_prefix_and_reason() {
        let m = super::chunk_failure_message(
            3,
            "hashcat exited with exit code 255 (error):\nNo hashes loaded.",
        );
        assert!(
            m.starts_with("chunk failed after retries (3 attempts); last error: hashcat exited")
        );
        assert!(m.ends_with("No hashes loaded."));
        assert!(super::chunk_failure_message(1, "x").contains("(1 attempt)"));
    }

    use super::{
        backstop_action, plan_chunks, project_eta, sizing_outcome, streamed_task_state, Backstop,
        SizingOutcome, MAX_SIZING_FAILURES,
    };
    use flamejob_core::TaskState;

    #[test]
    fn backstop_never_exhausts_a_job_with_keyspace_left() {
        // Keyspace not handed out yet: wait for a slot, whatever was cracked.
        assert_eq!(backstop_action(10, 0, Some(false)), Backstop::Wait);
        assert_eq!(backstop_action(10, 9, Some(false)), Backstop::Wait);
        // Unknown keyspace (after a restart) is not a finished job either.
        assert_eq!(backstop_action(10, 0, None), Backstop::Resize);
        // Everything handed out and nothing open.
        assert_eq!(
            backstop_action(10, 9, Some(true)),
            Backstop::Finalize("exhausted")
        );
        // Every hash cracked: done, however much keyspace is left.
        for drawn in [Some(true), Some(false), None] {
            assert_eq!(
                backstop_action(10, 10, drawn),
                Backstop::Finalize("completed")
            );
        }
        // An empty hashlist is never "completed".
        assert_eq!(backstop_action(0, 0, Some(false)), Backstop::Wait);
    }

    #[test]
    fn a_chunks_last_update_leaves_its_row_open() {
        assert_eq!(streamed_task_state(TaskState::Done), TaskState::Running);
        assert_eq!(streamed_task_state(TaskState::Failed), TaskState::Running);
        assert_eq!(streamed_task_state(TaskState::Running), TaskState::Running);
        assert_eq!(streamed_task_state(TaskState::Paused), TaskState::Paused);
    }

    #[test]
    fn unsized_job_waits_for_an_agent_and_fails_only_after_repeated_silence() {
        // No agent free: always wait, however often it has happened.
        assert_eq!(sizing_outcome(true, 0), SizingOutcome::Requeue);
        assert_eq!(sizing_outcome(true, 99), SizingOutcome::Requeue);
        // Probe unanswered: retry, then give up at the limit.
        assert_eq!(sizing_outcome(false, 1), SizingOutcome::Requeue);
        assert_eq!(
            sizing_outcome(false, MAX_SIZING_FAILURES - 1),
            SizingOutcome::Requeue
        );
        assert_eq!(
            sizing_outcome(false, MAX_SIZING_FAILURES),
            SizingOutcome::Fail
        );
    }

    #[test]
    fn eta_projects_from_observed_rate() {
        // No prior rate: first real sample (10% over 10s) -> ~1%/s, ~90s left.
        let (rate, remaining) = project_eta(0.0, 0.0, 0.10, 10.0);
        assert!((rate - 0.01).abs() < 1e-9);
        let r = remaining.expect("rate established -> an estimate");
        assert!((r - 90.0).abs() < 1e-6, "got {r}");

        // A sub-threshold gap keeps the previous rate and still projects.
        let (rate2, remaining2) = project_eta(0.10, 0.01, 0.1001, 0.1);
        assert!((rate2 - 0.01).abs() < 1e-9, "tiny dt retains the rate");
        assert!(remaining2.unwrap() > 0.0);

        // No progress yet (rate stays 0) -> no estimate.
        assert_eq!(project_eta(0.0, 0.0, 0.0, 5.0).1, None);
    }

    #[test]
    fn chunking_splits_keyspace() {
        assert_eq!(plan_chunks(40, 15, 500), vec![(0, 15), (15, 15), (30, 10)]);
        assert_eq!(plan_chunks(0, 15, 500), vec![(0, 0)]); // unknown keyspace -> one chunk
        assert_eq!(plan_chunks(10, 15, 500), vec![(0, 10)]); // smaller than chunk size
                                                             // max_chunks cap widens the chunk size
        let c = plan_chunks(1000, 1, 4);
        assert!(c.len() <= 4);
        assert_eq!(c.iter().map(|(_, l)| l).sum::<i64>(), 1000);
    }
}
