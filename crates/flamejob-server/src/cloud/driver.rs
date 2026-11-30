//! The provider-agnostic cloud-GPU driver boundary. A `CloudDriver` launches,
//! lists, and terminates GPU instances that boot a flamejob-agent image and
//! dial back in over the WebSocket control channel. The scaler loop talks only
//! to this trait, so adding a provider (Nebius, Vast.ai, a hyperscaler ASG) is
//! a new `impl`, not a scheduler change — the same shape the connection-methods
//! research recommended (a thin per-provider driver behind one loop).
//!
//! All network I/O lives behind this trait; the scaling *decision* is pure
//! (`crate::cloud::plan`). Concrete drivers isolate their request-building into
//! pure, unit-tested helpers and keep only the actual HTTP call un-tested
//! (matching the repo's pure-render + hand-verified-I/O convention, e.g.
//! `flamejob-agent/src/xorg.rs`).

use async_trait::async_trait;

/// What to launch: a single GPU instance that boots the agent image and enrolls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudInstanceSpec {
    /// Provider GPU identifier/type (e.g. a RunPod `gpuTypeId`).
    pub gpu: String,
    /// GPUs per instance (usually 1 — flamejob runs one agent per GPU).
    pub count: u32,
    /// Container image / template carrying NVIDIA driver + hashcat + fj-agent.
    pub image: String,
    /// Human-facing name prefix (provider appends its own id).
    pub name_prefix: String,
    /// Environment handed to the booting agent: the server WSS endpoint, the
    /// one-time enrollment token, and the pool tag it should join. Ordered for
    /// deterministic request bodies (unit-testable).
    pub env: Vec<(String, String)>,
    /// Request the cheaper interruptible / spot / community tier. Reclaim on
    /// these is survived by flamejob's keyspace handoff (#48).
    pub interruptible: bool,
}

/// Lifecycle state of a cloud instance as the provider reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceState {
    /// Provisioning / booting — not yet running work.
    Pending,
    /// Running (the agent should be, or is about to be, connected).
    Running,
    /// Stopped/terminated/exited — no longer billable compute.
    Stopped,
}

/// A cloud instance the driver knows about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudInstance {
    /// Provider-assigned instance/pod id (opaque; used for terminate/list).
    pub id: String,
    pub state: InstanceState,
}

impl CloudInstance {
    /// Counts toward owned capacity: provisioning or running (not stopped).
    pub fn is_live(&self) -> bool {
        matches!(self.state, InstanceState::Pending | InstanceState::Running)
    }
}

/// A cloud GPU provider flamejob can burst agents onto.
#[async_trait]
pub trait CloudDriver: Send + Sync {
    /// Short provider id for logs/audit (e.g. `"runpod"`).
    fn provider(&self) -> &'static str;
    /// Launch one instance from `spec`; returns the provider's handle for it.
    async fn launch(&self, spec: &CloudInstanceSpec) -> anyhow::Result<CloudInstance>;
    /// Terminate the instance with this id (idempotent: terminating an
    /// already-gone instance is not an error).
    async fn terminate(&self, id: &str) -> anyhow::Result<()>;
    /// List the instances this driver can see for the configured account/scope.
    async fn list(&self) -> anyhow::Result<Vec<CloudInstance>>;
}
