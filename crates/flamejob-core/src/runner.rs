use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{Result, TaskState};

/// The unit of work a Runner executes. In Phase 1 the LocalRunner runs it as a
/// hashcat subprocess; in Phase 3 a RemoteRunner ships it to an agent.
#[derive(Debug, Clone)]
pub struct RunnerTask {
    pub task_id: Uuid,
    pub hash_type: i32,
    pub attack_mode: i16,
    pub hash_file: String,
    /// First hashcat positional: a wordlist path or a mask, depending on attack
    /// mode (see `order_positionals`).
    pub primary: String,
    /// Second hashcat positional, for attacks that take two (combinator `-a 1`:
    /// the right wordlist; hybrid `-a 6`: the mask; hybrid `-a 7`: the wordlist).
    /// `None` for single-positional attacks (`-a 0`, `-a 3`).
    pub secondary: Option<String>,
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

/// Order the hashcat positionals (after the hash file) for an attack mode, given
/// the already-resolved dictionary path(s) and mask string. Returns
/// `(primary, secondary)`:
///   - `-a 0` wordlist:        `(dict1, None)`
///   - `-a 1` combinator:      `(dict1, dict2)`
///   - `-a 3` mask:            `(mask,  None)`
///   - `-a 6` hybrid dict+mask:`(dict1, mask)`
///   - `-a 7` hybrid mask+dict:`(mask,  dict1)`
///
/// This is the single source of truth for positional ordering, shared by the
/// control plane (`prepare_inputs`) and the remote agent so they can't diverge.
/// Inputs that the mode doesn't use are ignored; a missing required input yields
/// `None` in that slot (callers validate before dispatch).
pub fn order_positionals(
    attack_mode: i16,
    dict1: Option<String>,
    dict2: Option<String>,
    mask: Option<String>,
) -> (Option<String>, Option<String>) {
    match attack_mode {
        1 => (dict1, dict2),
        3 => (mask, None),
        6 => (dict1, mask),
        7 => (mask, dict1),
        // `-a 0` and any other single-positional mode: the one dictionary.
        _ => (dict1, None),
    }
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

    /// Called before each chunk of a job. On the first one, a runner that remembers
    /// cracks between jobs adds those that apply to this job to the chunk's results,
    /// because hashcat skips them without reporting them.
    async fn add_known(&self, _job_id: uuid::Uuid, _task: &RunnerTask) {}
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

#[cfg(test)]
mod tests {
    use super::order_positionals;

    fn s(x: &str) -> Option<String> {
        Some(x.to_string())
    }

    #[test]
    fn wordlist_mode_single_dict() {
        assert_eq!(
            order_positionals(0, s("d1"), s("d2"), s("m")),
            (s("d1"), None)
        );
    }

    #[test]
    fn mask_mode_single_mask() {
        assert_eq!(
            order_positionals(3, s("d1"), None, s("?a?a")),
            (s("?a?a"), None)
        );
    }

    #[test]
    fn combinator_mode_two_dicts() {
        assert_eq!(
            order_positionals(1, s("left"), s("right"), None),
            (s("left"), s("right"))
        );
    }

    #[test]
    fn hybrid_dict_then_mask() {
        assert_eq!(
            order_positionals(6, s("dict"), None, s("?d?d")),
            (s("dict"), s("?d?d"))
        );
    }

    #[test]
    fn hybrid_mask_then_dict() {
        assert_eq!(
            order_positionals(7, s("dict"), None, s("?d?d")),
            (s("?d?d"), s("dict"))
        );
    }
}
