//! Phase 3 distributed-agent protocol: the enrollment DTOs (HTTP) and the
//! WebSocket task protocol shared by flamejobd and flamejob-agent.
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

// ---- enrollment (HTTP) ----

/// Admin-created one-time claim token used once to enroll an agent.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentClaimCreate {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentClaim {
    pub claim_token: String,
    pub name: String,
}

/// Enrollment request: a one-time claim token plus the agent's CSR (PEM). The
/// agent keeps the matching private key; only the CSR leaves the worker.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EnrollRequest {
    pub claim_token: String,
    pub name: String,
    pub csr_pem: String,
}

/// Enrollment response: the CA-signed client certificate and the CA cert so the
/// agent can verify the server in turn (mutual TLS).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EnrollResponse {
    pub agent_id: Uuid,
    pub cert_pem: String,
    pub ca_pem: String,
}

/// A view of an enrolled agent for the admin/ops API.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentInfo {
    pub id: Uuid,
    pub name: String,
    /// Live status, one of: `online` (connected and usable), `away` (enrolled
    /// but not currently connected), `error` (reported an error, or revoked),
    /// or `busy` (a multi-slot agent that is fully loaded / near overloaded).
    pub status: String,
    pub enrolled_at: chrono::DateTime<chrono::Utc>,
    pub last_seen: Option<chrono::DateTime<chrono::Utc>>,
    /// The agent's reported operating system (`linux`, `windows`, `macos`, …),
    /// or `None` for an agent that enrolled before OS reporting or has not
    /// reconnected since. Lets the dashboard show an OS-specific status icon.
    #[serde(default)]
    pub os: Option<String>,
    /// The hashcat release a connected agent runs; `None` while it is away.
    #[serde(default)]
    pub hashcat_version: Option<String>,
}

// ---- WebSocket task protocol ----

/// A chunk of work dispatched to an agent. The hash lines travel inline, and a
/// mask (for mask attacks) travels inline too. Wordlist and rule files are
/// referenced by id: the agent fetches them from the control plane over
/// `GET /agent/files/{id}` and caches them locally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTask {
    pub task_id: Uuid,
    pub hash_type: i32,
    pub attack_mode: i16,
    /// Raw `hash` or `hash:salt` lines.
    pub hashes: Vec<String>,
    /// Mask string for mask attacks (inline).
    pub mask: Option<String>,
    /// Wordlist file id the agent downloads from the control plane.
    pub wordlist: Option<Uuid>,
    /// Second wordlist file id, for attacks that take two. The agent builds the
    /// command line from `attack_mode` (see `flamejob_core::attack_argv`).
    #[serde(default)]
    pub wordlist2: Option<Uuid>,
    /// Settings of `-a 4` and `-a 10`.
    #[serde(default)]
    pub feed_args: Vec<String>,
    /// Rule file ids the agent downloads from the control plane.
    pub rules: Vec<Uuid>,
    pub keyspace_offset: i64,
    pub keyspace_len: i64,
    pub extra_args: Vec<String>,
}

/// A cracked hash reported by an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrackedItem {
    pub hash: String,
    pub plain: String,
}

/// A telemetry sample reported by an agent (mirrors the server's DeviceView).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMetric {
    pub name: String,
    pub kind: String,
    pub temp: i32,
    pub util: i32,
    pub mem_used: i64,
    pub mem_total: i64,
    pub pstate: String,
    pub power_w: i32,
    pub fan: i32,
    pub clock_mhz: i32,
    pub mem_clock_mhz: i32,
    pub hashrate: i64,
}

/// Agent → server messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMsg {
    /// First frame: identify and present the issued client certificate. `os` is
    /// the agent's operating system (`std::env::consts::OS`: `linux`, `windows`,
    /// `macos`, …), surfaced on the dashboard as an OS-specific status icon;
    /// defaulted so pre-OS-reporting agents still handshake.
    Hello {
        name: String,
        cert_pem: String,
        #[serde(default)]
        os: String,
        /// Launch-time cloud correlation token (v2.7.0 Phase 3). A cloud-burst
        /// instance echoes the single-use token it was booted with so the server
        /// can tie this now-enrolled agent to its durable `cloud_instances` row —
        /// enabling a termination to target a provably-idle, correlated instance.
        /// Additive + optional: on-prem and pre-Phase-3 agents omit it and the
        /// handshake is unchanged (protocol backward-tolerant, IF-02).
        #[serde(default)]
        instance_token: Option<String>,
        /// What the agent's hashcat reports for `--version`, checked at startup.
        /// Agents built before this field omit it, and the server turns them away: it can't tell
        /// whether their hashcat can run the attacks.
        #[serde(default)]
        hashcat_version: Option<String>,
    },
    /// Advertise free capacity (number of tasks the agent can accept).
    Ready { slots: u32 },
    /// Reply to ComputeKeyspace. `error` says why the probe failed (value 0);
    /// additive + optional, so older agents that omit it still parse.
    Keyspace {
        req_id: Uuid,
        value: u64,
        #[serde(default)]
        error: Option<String>,
        /// The keyspace was measured with the task's `extra_args` and rules.
        /// Agents up to 2.7.3 leave them out and omit this field, so their answer
        /// is wrong for jobs whose flags change the keyspace (e.g. `-O`).
        #[serde(default)]
        with_flags: bool,
    },
    /// Live progress for a running task.
    Progress {
        task_id: Uuid,
        progress: f64,
        speed: i64,
        recovered: i64,
        state: String,
        /// hashcat's estimated completion time for this chunk, if it reports one.
        /// Forwarded so the server can show an ETA even when it can't derive one
        /// from keyspace/speed (e.g. a single unknown-keyspace chunk).
        #[serde(default)]
        eta: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Cracked hashes for a task.
    Cracked {
        task_id: Uuid,
        items: Vec<CrackedItem>,
    },
    /// Device telemetry from the worker node.
    Metrics { samples: Vec<AgentMetric> },
    /// Terminal state for a task. `error` carries hashcat's exit code and last
    /// output lines (or the agent's own reason) when the task failed; additive +
    /// optional, so older agents that omit it still parse.
    TaskDone {
        task_id: Uuid,
        state: String,
        #[serde(default)]
        error: Option<String>,
    },
    /// A keyspace probe or task run failed.
    Error {
        task_id: Option<Uuid>,
        message: String,
    },
}

/// Server → agent messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// Accepted; the agent is enrolled and authenticated.
    Welcome { agent_id: Uuid },
    /// Compute `hashcat --keyspace` for this task and reply with Keyspace.
    ComputeKeyspace { req_id: Uuid, task: AgentTask },
    /// Run this chunk and stream Progress/Cracked/TaskDone.
    Assign { task: AgentTask },
    /// Stop a running task.
    Cancel { task_id: Uuid },
    /// Liveness ping.
    Heartbeat,
    /// Authentication or enrollment check failed; the socket will close.
    Rejected { reason: String },
}
