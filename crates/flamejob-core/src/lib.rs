//! flamejob-core: pure domain model, state machines and the Runner trait.
//! No IO beyond the async channel used to stream runner status.
pub mod attack;
pub mod diagnose;
pub mod error;
pub mod hash_detect;
mod hash_formats;
pub mod hash_types;
pub mod hashcat;
pub mod model;
pub mod runner;

pub use attack::{attack_argv, attack_uses, AttackArgv, AttackInputs, AttackUses, Need};
pub use diagnose::{diagnose, hashcat_exit_meaning, redact_error, Diagnosis};
pub use error::{Error, Result};
pub use hash_types::{hash_type_label, hash_type_name, hash_types};
pub use hashcat::{check_hashcat_version, min_hashcat_str, MIN_HASHCAT};
pub use model::{can_grant_role, roles_have, Capability, JobState, Role, TaskState};
pub use runner::{DeviceSpeed, RunHandle, Runner, RunnerTask, StatusSink, StatusUpdate};
