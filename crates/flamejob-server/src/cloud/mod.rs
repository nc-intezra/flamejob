//! Cloud GPU burst autoscaler (flamejob cloud, PR1).
//!
//! flamejob's agent is already the ideal cloud-burst worker — ephemeral,
//! outbound-dial, cert-identified, no inbound ports — so the cloud layer only
//! has to (1) boot a node running `fj-agent`, (2) change how many exist, and
//! (3) survive reclaim (keyspace handoff, #48, already does this). This module
//! implements (1) and (2):
//!
//! - [`plan`] — the pure, unit-tested scaling decision (grow on unmet demand,
//!   release idle slack, clamp to `[min, max]`).
//! - [`driver`] — the provider-agnostic `CloudDriver` boundary (launch / list /
//!   terminate); all network I/O lives behind it.
//! - [`runpod`] — a concrete driver (RunPod tops the on-demand $/hash ranking).
//! - [`nebius`] — a concrete driver (Nebius tops the *spot* $/hash ranking).
//! - [`scaler`] — the background loop that snapshots per-pool demand, calls the
//!   planner, and acts through the driver, with cooldown / minimum-lifetime
//!   guards and audited scale actions.
//!
//! Enabled per-pool via `[cloud]` config; a no-op when `cloud.enabled` is false
//! or no pools are configured. See `claude/flamejob-cloud-provider-landscape.md`
//! and `claude/flamejob-cloud-gpu-integration-research.md`.

pub mod driver;
pub mod nebius;
pub mod plan;
pub mod runpod;
mod scaler;

pub use scaler::spawn;
