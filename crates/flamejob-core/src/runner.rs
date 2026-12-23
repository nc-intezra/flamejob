use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{AttackInputs, Result, TaskState};

/// The unit of work a Runner executes. In Phase 1 the LocalRunner runs it as a
/// hashcat subprocess; in Phase 3 a RemoteRunner ships it to an agent.
#[derive(Debug, Clone)]
pub struct RunnerTask {
    pub task_id: Uuid,
    pub hash_type: i32,
    pub attack_mode: i16,
    pub hash_file: String,
    /// Wordlists, mask and attack settings; `attack_argv` turns them into arguments.
    pub inputs: AttackInputs,
    pub rules: Vec<String>,
    pub keyspace_offset: i64,
    pub keyspace_len: i64,
    pub extra_args: Vec<String>,
    /// When set, this chunk may only run on the agent with this id (a job pinned
    /// to a specific agent). `None` means any free agent. Ignored by LocalRunner.
    pub pinned_agent_id: Option<Uuid>,
    /// Pool eligibility (v2.0): when `Some`, this chunk may only run on an agent
    /// whose id is in this set (the members of the pools the job's owner's groups
    /// are granted). `None` means unrestricted (no pool enforcement). Intersected
    /// with `pinned_agent_id` when both are set. Ignored by LocalRunner.
    pub allowed_agents: Option<Vec<Uuid>>,
}

/// Per-compute-device speed, as reported in hashcat's `--status-json` `devices`
/// array. `device_id` is hashcat's 1-based device index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSpeed {
    pub device_id: i64,
    pub speed: i64,
}

/// A status sample derived from hashcat's `--status-json` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusUpdate {
    pub task_id: Uuid,
    pub progress: f64,
    pub speed: i64,
    pub recovered: i64,
    pub eta: Option<chrono::DateTime<chrono::Utc>>,
    pub state: TaskState,
    /// Per-device speeds (empty when hashcat reported none, or on the remote
    /// control-plane path where only the aggregate `speed` is known). Used by
    /// the agent to attribute each GPU's hashrate to its own device metric.
    #[serde(default)]
    pub device_speeds: Vec<DeviceSpeed>,
    /// Why the run failed, when `state` is `Failed` and the cause is known:
    /// hashcat's exit code and the last lines it printed, or the agent's own
    /// reason (file fetch, overheat, start failure). Shown to the user in the
    /// job's error diagnosis.
    #[serde(default)]
    pub error: Option<String>,
}

pub type StatusSink = mpsc::Sender<StatusUpdate>;

#[derive(Debug, Clone)]
pub struct RunHandle {
    pub task_id: Uuid,
}

#[async_trait]
pub trait Runner: Send + Sync {
    async fn keyspace(&self, task: &RunnerTask) -> Result<u64>;
    async fn start(&self, task: &RunnerTask, tx: StatusSink) -> Result<RunHandle>;
    async fn pause(&self, handle: &RunHandle) -> Result<()>;
    async fn resume(&self, handle: &RunHandle) -> Result<()>;
    async fn cancel(&self, handle: &RunHandle) -> Result<()>;

    /// How many chunk tasks may be in flight concurrently right now.
    ///
    /// The scheduler uses this to fan a single job's chunks across the available
    /// compute: for the local runner it is a fixed parallelism, for the remote
    /// runner it tracks the fleet's current slot capacity and so grows and
    /// shrinks as agents connect, disconnect and report free slots. The default
    /// of `1` preserves strictly serial, one-chunk-at-a-time execution.
    async fn capacity(&self) -> usize {
        1
    }
}
