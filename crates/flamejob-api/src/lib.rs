//! flamejob-api: the wire contract. Every DTO derives `ToSchema`; `ApiDoc`
//! aggregates them so the OpenAPI document is generated from these types.
use chrono::{DateTime, Utc};
use flamejob_core::{Capability, JobState, Role, TaskState};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

pub mod agent;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginResponse {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    #[schema(value_type = Vec<String>)]
    pub roles: Vec<Role>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MeResponse {
    pub id: Uuid,
    pub username: String,
    #[schema(value_type = Vec<String>)]
    pub roles: Vec<Role>,
    /// What those roles allow, so a client can hide what the user can't do
    /// without keeping its own copy of the role table. Empty when talking to a
    /// server older than this field.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub capabilities: Vec<Capability>,
}

/// Which argument-composition mode produced this job's config. `Structured`
/// (the default, and what every pre-existing job deserializes to) means the
/// dropdowns alone built the config; `SemiCustom` means vetted tuning flags were
/// added in `extra_args`; `FullCustom` means the whole command was typed and the
/// structured fields were derived from it. The server always re-derives and
/// re-validates on submit — this field is provenance, not a trust input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArgMode {
    #[default]
    Structured,
    SemiCustom,
    FullCustom,
}

/// How a job fans its chunks across the fleet (v2.7.0 Phase 2). `Spread` (the
/// default, and what every pre-existing job deserializes to) lets the reservoir
/// scheduler draw a chunk onto every free eligible agent slot at once — fan-out
/// at t=0, bounded by fair-share. `Single` is the pre-v2.7.0 behaviour: at most
/// one chunk of this job in flight at a time (the opt-out that neutralises the
/// changed default — see the build plan §6). Server-side scheduling policy only;
/// it never selects which agent runs the job (that stays server-derived via
/// `compute_eligibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FanoutMode {
    #[default]
    Spread,
    Single,
}

/// Per-job elastic cloud-burst policy (v2.7.0 Phase 3). Set by `POST
/// /jobs/{id}/scale` with a `burst` block and folded into the job's `config`
/// JSON (serde-default `None` ⇒ no burst, which is every existing and new job).
/// Its presence is the job-scoped demand term the cloud autoscaler folds into
/// the pure planner; the lifecycle is job-bound (the term drops to zero once the
/// job drains or crosses the `SHIELD_FRAC` near-completion shield). No field
/// selects an agent — attribution is emergent via fair-share, and eligibility
/// (incl. the sensitive-hashlist gate) is re-derived server-side.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct JobBurstPolicy {
    /// The cloud-backed agent pool to burst onto (a configured `[[cloud.pools]]`
    /// agent pool). Validated at scale time; the server never trusts it to pick
    /// an agent, only to size demand against that pool.
    pub pool_id: Uuid,
    /// Per-job instance cap: the job's reservoir demand is clamped to this many
    /// cloud instances (the first of the two cost ceilings).
    pub max_instances: i64,
    /// Per-job spend ceiling in whole currency units (e.g. USD): the second cost
    /// ceiling, enforced alongside the per-pool `max`. `0` ⇒ no budget (no burst).
    pub max_spend: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobConfig {
    pub wordlist_file_id: Option<Uuid>,
    /// Second wordlist, for combinator attacks (`-a 1`): the right-hand
    /// dictionary. `None` for every other attack mode.
    #[serde(default)]
    pub wordlist_file_id2: Option<Uuid>,
    #[serde(default)]
    pub rule_file_ids: Vec<Uuid>,
    pub mask: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// The custom command/flags as the operator typed them (semi- or
    /// full-custom mode), kept for audit and to re-populate the field when a job
    /// is cloned or edited. Null in structured mode.
    #[serde(default)]
    pub custom_raw: Option<String>,
    /// How this config was composed. Defaults to `Structured` for back-compat.
    #[serde(default)]
    pub arg_mode: ArgMode,
    /// Fleet fan-out policy (v2.7.0 Phase 2). Defaults to `Spread` for every
    /// existing and new job; set `single` to keep the pre-v2.7.0 one-chunk-at-a-
    /// time behaviour.
    #[serde(default)]
    pub fanout: FanoutMode,
    /// Active elastic cloud-burst policy (v2.7.0 Phase 3), or `None` (the default
    /// for every existing and new job). Set via `POST /jobs/{id}/scale`.
    #[serde(default)]
    pub burst: Option<JobBurstPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobCreate {
    pub name: String,
    pub hashlist_id: Uuid,
    pub attack_mode: i16,
    pub priority: Option<i32>,
    pub config: JobConfig,
}

/// Request to live-validate a free-form hashcat argument string before a job is
/// submitted (semi-custom mode). The validator has no side effects; the
/// authoritative check runs again at submit time in `create_job`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArgValidateRequest {
    /// The raw text from the custom-args field, exactly as typed.
    pub raw: String,
    /// The attack mode chosen in the dropdown (`-a`), used in semi-custom mode to
    /// cross-check flags (e.g. increment/charset options require a mask attack).
    /// Ignored in full-custom mode, where `-a` comes from the typed command.
    pub attack_mode: i16,
    /// Which mode to validate as. Defaults to `semi_custom` for back-compat.
    #[serde(default = "default_semi")]
    pub mode: ArgMode,
    /// Full-custom only: the selected hashlist, so a typed `-m` can be checked
    /// against its hash type and resources resolved for the caller's files.
    #[serde(default)]
    pub hashlist_id: Option<Uuid>,
}

fn default_semi() -> ArgMode {
    ArgMode::SemiCustom
}

/// One resource reference parsed from a full-custom command, with the outcome of
/// resolving its name against the caller's ingested files.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ResolvedResource {
    /// The name (or `@kind:<id>` reference) as typed.
    pub raw: String,
    /// The resolved file id, when exactly one ingested file matched.
    pub file_id: Option<Uuid>,
    /// `resolved` | `ambiguous` | `not_found` | `wrong_kind`.
    pub status: String,
}

/// What a full-custom command parsed and resolved to, for the UI's read-only
/// derived dropdowns. Present only when the request `mode` is `full_custom`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DerivedConfig {
    /// Attack mode parsed from `-a`.
    pub attack_mode: i16,
    /// Hash type parsed from `-m`, if the command set one.
    pub hash_type: Option<i32>,
    /// The (first) wordlist positional, resolved; null for a pure mask attack.
    pub wordlist: Option<ResolvedResource>,
    /// The second wordlist, for combinator (`-a 1`); null otherwise.
    pub wordlist2: Option<ResolvedResource>,
    /// Rule files from `-r`, resolved in order.
    pub rules: Vec<ResolvedResource>,
    /// The literal mask (for `-a 3`, or the mask side of a hybrid attack); null
    /// otherwise.
    pub mask: Option<String>,
}

/// One rejected token in an argument-validation response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArgDiagnostic {
    /// Position of the offending token within the parsed argument list.
    pub index: usize,
    /// The token as supplied.
    pub token: String,
    /// Why it was rejected, in plain language.
    pub reason: String,
}

/// Result of validating a custom hashcat argument string. `ok` is the verdict;
/// `normalized` is the accepted token list (empty when not ok);
/// `effective_preview` is a representative full argv the runner would assemble
/// (flamejob-managed core + the accepted flags), for display in the UI.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArgValidateResponse {
    pub ok: bool,
    pub normalized: Vec<String>,
    pub effective_preview: Vec<String>,
    pub errors: Vec<ArgDiagnostic>,
    /// Full-custom only: the parsed + resolved config for the derived dropdowns.
    #[serde(default)]
    pub derived: Option<DerivedConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobView {
    pub id: Uuid,
    pub name: String,
    /// The hashlist this job cracks (use `GET /hashlists/{id}/cracked`).
    pub hashlist_id: Uuid,
    /// hashcat hash type (`-m`) of the job's hashlist. Null only when talking to
    /// a server older than this field.
    #[serde(default)]
    pub hash_type: Option<i32>,
    /// hashcat's name for `hash_type` (e.g. "NTLM"); null for a mode flamejob has
    /// no name for.
    #[serde(default)]
    pub hash_type_name: Option<String>,
    #[schema(value_type = String)]
    pub state: JobState,
    pub priority: i32,
    /// One-off priority override (PR4); null = none. Effective priority is
    /// COALESCE(priority_override, priority); lower number = higher priority.
    #[serde(default)]
    pub priority_override: Option<i32>,
    /// Preemption marker (PR4): null | "requeued" (evicted, resuming) |
    /// "cancelled" (evicted, terminal).
    #[serde(default)]
    pub preempt_state: Option<String>,
    pub created_at: DateTime<Utc>,
    pub est_completion: Option<DateTime<Utc>>,
    pub progress: f64,
    pub speed: i64,
    pub cracked: i32,
    pub total: i32,
    /// Agent this job is pinned to (runs only there), if any. Set via
    /// `POST /jobs/{id}/pin`; requires the ManageAgents capability.
    pub pinned_agent_id: Option<Uuid>,
    /// Display name of the pinned agent, resolved from `pinned_agent_id`.
    pub pinned_agent: Option<String>,
    /// Names of the agent(s) (or the local host) currently running this job's
    /// chunks — for showing where a job is executing.
    #[serde(default)]
    pub running_agents: Vec<String>,
    /// The job this one was cloned from via re-run/extend (v2.7.0 Phase 1); null
    /// for an original submit. Lets the queue row badge "re-run of #N" without a
    /// second fetch (full lineage is served by `GET /jobs/{id}/lineage`).
    #[serde(default)]
    pub parent_job_id: Option<Uuid>,
    /// User name of whoever started the job.
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
}

/// A finished job as shown in the dashboard's "Completed" tab. Covers jobs that
/// are still in the live queue in a terminal state AND jobs that were removed by
/// "Clear finished" (kept in `job_history`). The `hashlist_id` stays valid in
/// both cases, so the cracked plaintext remains reachable via
/// `GET /hashlists/{id}/cracked`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobHistoryView {
    pub id: Uuid,
    pub name: String,
    /// The hashlist this job cracked (use `GET /hashlists/{id}/cracked`).
    pub hashlist_id: Uuid,
    /// hashcat hash type (`-m`) of the job's hashlist. Null only when talking to
    /// a server older than this field.
    #[serde(default)]
    pub hash_type: Option<i32>,
    /// hashcat's name for `hash_type` (e.g. "NTLM"); null for a mode flamejob has
    /// no name for.
    #[serde(default)]
    pub hash_type_name: Option<String>,
    #[schema(value_type = String)]
    pub state: JobState,
    pub cracked: i32,
    pub total: i32,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// `true` when the job has been cleared from the live queue and now exists
    /// only in `job_history`; `false` while it is still a terminal live job.
    pub archived: bool,
    /// User name of whoever started the job.
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskView {
    pub id: Uuid,
    pub job_id: Uuid,
    #[schema(value_type = String)]
    pub state: TaskState,
    pub progress: f64,
    pub speed: i64,
    pub keyspace_offset: i64,
    pub keyspace_len: i64,
    pub eta: Option<DateTime<Utc>>,
}

/// A hash type hashcat knows (`GET /hash-types`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashTypeView {
    /// hashcat's `-m` number.
    pub mode: i32,
    /// hashcat's name for it.
    pub name: String,
    /// One of the types people use most.
    pub common: bool,
}

/// Sample lines to identify (`POST /hash-types/detect`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashDetectRequest {
    /// Whole lines from a hash file. Only the first 50 non-blank ones are read.
    pub lines: Vec<String>,
}

/// What the sample lines could be. Nothing is stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashDetectResponse {
    /// Types that every line fits, likeliest first. Empty when none does.
    pub candidates: Vec<HashTypeView>,
    /// The type to preselect, when one stands out. Null means a person has to
    /// choose: for example, MD5 and NTLM hashes look the same.
    pub suggested: Option<i32>,
    /// Set when the lines don't share a type: the first line (counting from 1,
    /// skipping blank ones) that doesn't fit the lines before it.
    pub mixed_at: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashlistCreate {
    pub name: String,
    pub hash_type: i32,
    /// Mark the hashlist sensitive at creation (see `HashlistView::sensitive`).
    /// Defaults to `false`.
    #[serde(default)]
    pub sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashlistView {
    pub id: Uuid,
    pub name: String,
    pub hash_type: i32,
    pub total: i32,
    pub cracked: i32,
    /// A sensitive hashlist stays off rented hardware: its jobs cannot be burst
    /// to a cloud pool, the autoscaler does not count their demand, and their
    /// chunks are not dispatched to agents in a cloud-backed pool. Set with
    /// `PUT /hashlists/{id}/sensitive`.
    #[serde(default)]
    pub sensitive: bool,
}

/// Body of `PUT /hashlists/{id}/sensitive`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HashlistSensitiveUpdate {
    pub sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CrackedHash {
    pub hash: String,
    pub salt: Option<String>,
    pub plain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FileView {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub size_bytes: i64,
    pub sha256: String,
}

/// Total-storage usage for the dashboard's upload-corpus gauge: how much all
/// uploaded files occupy, against the configured quota (if any) and the physical
/// volume behind `data_dir/files` for context. `quota_bytes == 0` means no quota
/// is configured (unlimited); `disk_total_bytes == 0` means the volume couldn't
/// be sampled.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageUsageView {
    /// Sum of all uploaded files (wordlists/rules/masks/other), in bytes.
    pub files_bytes: i64,
    /// Number of uploaded files.
    pub file_count: i64,
    /// Configured total-storage cap in bytes; 0 = unlimited.
    pub quota_bytes: i64,
    /// Capacity of the volume holding the uploads directory, in bytes (0 if
    /// it couldn't be sampled).
    pub disk_total_bytes: i64,
    /// Free space on that volume, in bytes.
    pub disk_available_bytes: i64,
    /// The uploads directory the figures describe.
    pub path: String,
}

/// Live status of one cloud-backed pool, as the burst autoscaler last observed
/// it. All instance counts are whole cloud instances.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CloudPoolStatusView {
    /// Cloud pool id (the `[[cloud.pools]]` name).
    pub name: String,
    /// Provider id (`runpod`, `nebius`, …).
    pub provider: String,
    /// The flamejob agent pool these instances join.
    pub agent_pool: String,
    /// Warm floor / cost ceiling (owned instances are kept within).
    pub min: i64,
    pub max: i64,
    /// Instances the autoscaler currently owns for this pool.
    pub owned: i64,
    /// Of `owned`, how many the provider reports as running (vs provisioning).
    pub running: i64,
    /// Unmet demand this tick, in instances (pending chunks the pool is eligible
    /// for, over its live free slots; 0 when demand is met).
    pub pending: i64,
    /// Free GPU slots currently available in the pool, in instances.
    pub free: i64,
    /// Last scale action: `scale_up` / `scale_down`, its instance count, and the
    /// Unix epoch (seconds) it happened — all null if none yet this run.
    pub last_action: Option<String>,
    pub last_action_count: Option<i64>,
    pub last_action_at: Option<i64>,
}

/// The cloud burst autoscaler's status for the dashboard panel. `enabled`
/// reflects `[cloud].enabled`; `pools` is empty when disabled or none are
/// configured.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CloudStatusView {
    pub enabled: bool,
    /// Autoscaler tick interval, seconds.
    pub poll_secs: u64,
    pub pools: Vec<CloudPoolStatusView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserCreate {
    pub username: String,
    pub password: String,
    #[schema(value_type = Vec<String>)]
    pub roles: Vec<Role>,
}

/// Result of clearing finished jobs from the queue.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ClearedJobs {
    /// Number of finished jobs (and their tasks) removed.
    pub cleared: i64,
}

/// Sitewide settings as shown to a superadmin/admin. The private key is never
/// returned; only whether one is stored and the certificate's fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SiteSettingsView {
    /// Whether the HTTPS-on-443 dashboard listener is enabled.
    pub https_enabled: bool,
    /// Whether a certificate is stored.
    pub has_cert: bool,
    /// Whether a private key is stored.
    pub has_key: bool,
    /// Whether the :443 listener is actually serving right now (false if enabled
    /// but the bind failed, e.g. the process lacks permission for port 443).
    pub https_listening: bool,
    /// Address the HTTPS listener binds (e.g. `0.0.0.0:443`).
    pub https_bind: String,
    /// SHA-256 fingerprint of the stored certificate, for display.
    pub cert_fingerprint: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    /// Username of whoever saved last (null if never saved by a user).
    pub updated_by: Option<String>,
    /// Counts saves of these settings. Send it back as `version` on `PUT` so a
    /// save made from a stale copy is refused (409) instead of overwriting.
    pub version: i64,
}

/// Update to the sitewide settings. A `null`/omitted `tls_cert_pem` or
/// `tls_key_pem` keeps the currently stored value; send a new PEM to replace it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SiteSettingsUpdate {
    pub https_enabled: bool,
    #[serde(default)]
    pub tls_cert_pem: Option<String>,
    #[serde(default)]
    pub tls_key_pem: Option<String>,
    /// The `version` from the `GET` this edit started from. If the settings
    /// were saved since, the update is refused with 409 and nothing changes.
    /// Omit it to save without that check (the last save wins).
    #[serde(default)]
    pub version: Option<i64>,
}

// ---- Directory (AD/LDAP) — Phase 5 ----

/// Directory connection config as shown to an admin/superadmin. The service
/// bind password is never returned — only whether one is stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryConfigView {
    pub enabled: bool,
    /// `ldaps` | `starttls` | `plaintext`.
    pub transport: String,
    /// `srv` | `static`.
    pub discovery: String,
    pub domain: Option<String>,
    pub servers: Vec<String>,
    pub use_global_catalog: bool,
    pub base_dn: Option<String>,
    pub bind_dn: Option<String>,
    /// Whether a service bind password is stored (the secret is never returned).
    pub has_bind_password: bool,
    pub user_filter: String,
    pub login_attributes: Vec<String>,
    pub has_ca_bundle: bool,
    pub verify_hostname: bool,
    pub allow_insecure_tls: bool,
    pub plaintext_ack: bool,
    pub group_source: String,
    pub cache_ttl_secs: i32,
    pub on_directory_down: String,
    #[schema(value_type = Option<String>)]
    pub default_role: Option<Role>,
    pub jwt_ttl_hours: i32,
    pub last_test_ok_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    /// Username of whoever saved last (null if never saved by a user).
    pub updated_by: Option<String>,
    /// Counts changes to the config: each save (`PUT`), enable and disable. A
    /// connection test does not change it. Send it back as `version` on `PUT`,
    /// and as `?version=` on enable, so a stale copy is refused (409).
    pub version: i64,
}

/// Update to the directory connection config. A blank/omitted `bind_password`
/// keeps the stored one; set `clear_bind_password` to remove it. `enabled` is
/// NOT set here — use the separate enable/disable endpoints (test-before-enable).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryConfigUpdate {
    pub transport: String,
    pub discovery: String,
    pub domain: Option<String>,
    pub servers: Vec<String>,
    pub use_global_catalog: bool,
    pub base_dn: Option<String>,
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub bind_password: Option<String>,
    #[serde(default)]
    pub clear_bind_password: bool,
    pub user_filter: String,
    pub login_attributes: Vec<String>,
    /// CA certificates (PEM) to trust. Blank/omitted keeps the stored bundle; set
    /// `clear_ca_bundle` to remove it.
    #[serde(default)]
    pub ca_bundle_pem: Option<String>,
    #[serde(default)]
    pub clear_ca_bundle: bool,
    pub verify_hostname: bool,
    pub allow_insecure_tls: bool,
    pub plaintext_ack: bool,
    pub group_source: String,
    pub cache_ttl_secs: i32,
    pub on_directory_down: String,
    #[schema(value_type = Option<String>)]
    pub default_role: Option<Role>,
    pub jwt_ttl_hours: i32,
    /// The `version` from the `GET` this edit started from. If the config
    /// changed since, the update is refused with 409 and nothing changes. Omit
    /// it to save without that check (the last save wins).
    #[serde(default)]
    pub version: Option<i64>,
}

/// Request body for a staged connection test (runs against the saved config).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryTestRequest {
    /// Optional identifier to run the user search filter against.
    #[serde(default)]
    pub sample_user: Option<String>,
}

/// One stage of a connection test.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryTestStep {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Staged connection-test result.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryTestResult {
    pub ok: bool,
    pub steps: Vec<DirectoryTestStep>,
}

/// Dry-run of a full user login (superadmin): search-then-bind + resolution.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryTestLoginRequest {
    pub username: String,
    pub password: String,
}

/// Result of a login dry-run: the resolved SID, groups and mapped roles.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryTestLoginResult {
    pub ok: bool,
    pub detail: String,
    pub dn: Option<String>,
    pub sid: Option<String>,
    pub group_sids: Vec<String>,
    #[schema(value_type = Vec<String>)]
    pub roles: Vec<Role>,
}

/// A `group_sid -> role` mapping row (group_cn is display-only).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryRoleMapEntry {
    pub group_sid: String,
    #[schema(value_type = String)]
    pub role: Role,
    pub group_cn: Option<String>,
}

// ---- Agent pools & directory grants (Phase 5 — PR2) ----

/// An agent pool and its current members.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolView {
    pub id: Uuid,
    pub name: String,
    pub agent_ids: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Create a pool.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolCreate {
    pub name: String,
}

/// Add/remove an agent to/from a pool.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolMemberUpdate {
    pub agent_id: Uuid,
}

/// A `group_sid -> pool` grant (pool_name/group_cn display-only).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectoryGrantEntry {
    pub group_sid: String,
    pub pool_id: Uuid,
    pub pool_name: Option<String>,
    pub group_cn: Option<String>,
}

/// Set or clear a job's one-off priority override (PR4). `priority_override`
/// null clears it; lower number = higher priority.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PriorityOverrideRequest {
    pub priority_override: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Preempt a running job (PR4). `mode` = "requeue" (evict + resume later, with the
/// unfinished keyspace handed to `target_pool_id` if given) or "cancel" (hard
/// stop). `force` bypasses the min-run-time / near-completion guards.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreemptRequest {
    pub mode: String,
    #[serde(default)]
    pub target_pool_id: Option<Uuid>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub force: bool,
}

/// Scale a running job (v2.7.0 Phase 3): widen it onto more local capacity
/// and/or burst it onto a cloud pool. Intent only — no field names an agent; the
/// server re-derives eligibility (incl. the sensitive-hashlist gate) and sizes
/// demand itself. `add_local` is gated `ManageScheduling`; a `burst` block
/// additionally requires `ManageCloud`. Audited (`job.scale`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, Default)]
pub struct ScaleRequest {
    /// Nudge the job into the free-eligible-slot draw more aggressively (fair-
    /// share still governs; newly-free agents draw from its reservoir, and a dry
    /// reservoir falls back to the Phase-2 speculative tail re-slice).
    #[serde(default)]
    pub add_local: Option<bool>,
    /// Enroll (or update) an elastic cloud burst for this job. `None` leaves any
    /// existing burst untouched; send a block to set it, or `max_spend = 0` /
    /// `max_instances = 0` to effectively disable it.
    #[serde(default)]
    pub burst: Option<JobBurstPolicy>,
    /// Audit note (who/what/why).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Result of `POST /jobs/{id}/scale`: what the server applied, echoed back for
/// the UI and the audit trail. No agent is ever named.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScaleResponse {
    pub job_id: Uuid,
    /// Whether a local-widen nudge was fired this call.
    pub widened_local: bool,
    /// The burst policy now in effect for the job (`None` if none / cleared).
    pub burst: Option<JobBurstPolicy>,
}

/// Re-run / extend an existing job (v2.7.0 Phase 1). Every field overrides the
/// corresponding part of the PARENT job's persisted config; omitted fields are
/// inherited. No field selects where the clone runs — the server re-derives
/// eligibility from the re-runner's own groups via `compute_eligibility`, exactly
/// as a fresh submit. A re-run IS a submit: it is gated `SubmitJobs` and counts
/// against the owner's fair-share / group submit quota.
///
/// Changing any input of a full-custom parent without sending a new `custom_raw`
/// makes the clone a structured job with the parent's other inputs and flags.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, Default)]
pub struct RerunRequest {
    /// New attack mode (`-a`). Enables mode escalation (e.g. 3 → 1/6/7).
    #[serde(default)]
    pub attack_mode: Option<i16>,
    /// New mask (brute `-a 3`, or the mask side of a hybrid). Replaces the parent.
    #[serde(default)]
    pub mask: Option<String>,
    /// New arg-composition mode; usually inherited.
    #[serde(default)]
    pub arg_mode: Option<ArgMode>,
    /// New raw custom command (full/semi-custom).
    #[serde(default)]
    pub custom_raw: Option<String>,
    /// First wordlist UUID (an already-ingested file). Replaces the parent's, or
    /// supplies one when the parent was a mask-only job, so a re-run can switch
    /// from a mask to a wordlist, combinator or hybrid attack.
    #[serde(default)]
    pub wordlist_file_id: Option<Uuid>,
    /// Second wordlist UUID for combinator / hybrid (reused ingested file).
    #[serde(default)]
    pub wordlist_file_id2: Option<Uuid>,
    /// Replacement rule files, in the order they are applied (already-ingested
    /// rule files). Omitted = keep the parent's; an empty list = run without
    /// rules. Only for a wordlist attack (`-a 0`). Cannot be combined
    /// with `custom_raw`.
    #[serde(default)]
    pub rule_file_ids: Option<Vec<Uuid>>,
    /// Replacement tuning flags; when present, replaces the parent's `extra_args`.
    #[serde(default)]
    pub extra_args: Option<Vec<String>>,
    /// Anti-redundancy helper: extend a uniform parent mask to this length,
    /// prefilling a length-only mask (or an increment-from plan). Mutually
    /// informative with `mask`; if both are set, `mask` wins and no transform runs.
    #[serde(default)]
    pub extend_to_len: Option<usize>,
    /// `false` (default) ⇒ length-only mask (no --increment); `true` ⇒ emit
    /// `--increment --increment-min <parent_len+1> --increment-max <new_len>`.
    #[serde(default)]
    pub extend_increment: bool,
    /// Optional new name; defaults to "<parent name> (re-run)".
    #[serde(default)]
    pub name: Option<String>,
    /// When true, compute + return the preview (mask, K, provenance, warnings)
    /// WITHOUT creating a job. 200 instead of 201.
    #[serde(default)]
    pub preview: bool,
    /// Audit note.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response for `POST /jobs/{id}/rerun`. `job` is the created clone (null on a
/// `preview` request). The preview fields are always populated so the UI can show
/// the derived mask, the new keyspace, the provenance line and any warnings.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RerunResponse {
    /// The newly-created clone; `None` when `preview = true`.
    pub job: Option<JobView>,
    /// The mask the clone will run (after override / anti-redundancy transform).
    pub effective_mask: Option<String>,
    /// The rule files the clone will run, in order. For a clone that stays
    /// full-custom these are the parent's; its command is resolved on submit.
    #[serde(default)]
    pub effective_rule_file_ids: Vec<Uuid>,
    /// Preview keyspace of the region this re-run covers, as a decimal string
    /// (u128; may be very large). `None` ⇒ indeterminate (custom charset /
    /// overflow) — the authoritative K is hashcat's `--keyspace` probe at dispatch.
    pub new_keyspace_preview: Option<String>,
    /// "derived from job <id>; that job searched keyspace 95^6 = …".
    pub provenance: Option<String>,
    /// Non-blocking warnings (e.g. the `-O` candidate-length cap).
    pub warnings: Vec<String>,
}

/// One ancestor in a job's lineage (GET /jobs/{id}/lineage), newest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineageEntry {
    pub id: Uuid,
    pub name: String,
    pub attack_mode: i16,
    /// Compact key-config summary (mask / resource presence), for the UI.
    pub config_summary: String,
    /// The mask, exactly as submitted. (`config_summary` can't be split on spaces to
    /// get it back: a mask may contain them.)
    #[serde(default)]
    pub mask: Option<String>,
    /// The rule files this job runs, in order (empty for none).
    #[serde(default)]
    pub rule_file_ids: Vec<Uuid>,
    /// Preview keyspace this ancestor searched, decimal string; `None` if unknown.
    pub searched_keyspace: Option<String>,
    /// `parent_job_id` of THIS entry (the next, older ancestor), or null at root.
    pub parent_job_id: Option<Uuid>,
    /// `rerun` | `extend` | null (the original submit).
    pub lineage_kind: Option<String>,
}

/// Lineage chain for a job: itself first, then each ancestor via parent_job_id.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineageView {
    pub job_id: Uuid,
    pub ancestry: Vec<LineageEntry>,
    /// Jobs re-run or extended directly from this one (its children), oldest
    /// first. Only direct children: follow a child's own lineage for the next
    /// generation.
    #[serde(default)]
    pub children: Vec<LineageEntry>,
}

/// One likely cause of a job failure (GET /jobs/{id}/diagnosis).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DiagnosisEntry {
    /// Stable id of the cause, e.g. `hash_format`, `out_of_memory`, `unknown`.
    pub code: String,
    pub title: String,
    /// What this usually means.
    pub cause: String,
    /// Things to try, most likely first.
    pub fixes: Vec<String>,
}

/// A chunk of the job that failed at least once.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChunkFailure {
    pub task_id: Uuid,
    pub keyspace_offset: i64,
    pub keyspace_len: i64,
    #[schema(value_type = String)]
    pub state: TaskState,
    /// Failed attempts of this chunk.
    pub failures: i32,
    /// Agent that reported the last failure (or "this server"), when known.
    pub agent: Option<String>,
    /// The last failure: hashcat's exit code and output, or the agent's reason.
    pub error: String,
    pub updated_at: DateTime<Utc>,
}

/// Why a job failed, and what to try (GET /jobs/{id}/diagnosis). Hash material
/// in hashcat's output is redacted before it is stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobDiagnosis {
    pub job_id: Uuid,
    pub name: String,
    #[schema(value_type = String)]
    pub state: JobState,
    /// True when the job was cleared from the queue: only its job-level error is
    /// kept, not per-chunk detail.
    pub archived: bool,
    /// The job's recorded error, if any.
    pub error: Option<String>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Chunks that failed at least once, most recent first.
    pub chunks: Vec<ChunkFailure>,
    /// Likely causes, most specific first. Empty when nothing failed.
    pub diagnoses: Vec<DiagnosisEntry>,
}

/// Per-group fair-share weight + quotas (PR3). Omit a group to use defaults
/// (weight 100, no floor, no ceiling, no submit cap).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GroupQuotaEntry {
    pub group_sid: String,
    /// Relative share of contested capacity (higher ⇒ more concurrent chunks).
    pub weight: i32,
    /// Guaranteed concurrent chunks.
    pub floor_slots: i32,
    /// Burst ceiling on concurrent chunks (null = uncapped).
    pub ceil_slots: Option<i32>,
    /// Max queued+running jobs for the group (null = unlimited).
    pub max_submit_jobs: Option<i32>,
    pub group_cn: Option<String>,
}

/// RFC 7807 problem+json error body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    pub status: u16,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceView {
    pub name: String,
    pub kind: String,
    pub temp: i32,
    pub util: i32,
    pub mem_used: i64,
    pub mem_total: i64,
    pub pstate: String,
    pub power_w: i32,
    pub fan: i32,
    /// Core/graphics clock in MHz.
    pub clock_mhz: i32,
    /// Memory clock in MHz.
    pub mem_clock_mhz: i32,
    pub hashrate: i64,
}

/// What an API key may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    /// Everything its owner's roles allow.
    #[default]
    Full,
    /// `GET /status/jobs` and nothing else. Never returns passwords or hashes.
    Status,
    /// `GET /results/feed` and nothing else.
    Results,
    /// `POST /intake/hashes` and `POST /intake/files`, and nothing else.
    Submit,
}

/// Request to mint a new API key.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyCreate {
    /// Human-readable label to recognise the key later.
    pub name: String,
    /// Days until the key expires. Omit for the default (365); `0` means the key
    /// never expires and must be revoked to disable.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    #[serde(default)]
    pub scope: KeyScope,
    /// Whether a limited key sees hashlists marked sensitive. Left out: yes for
    /// `results` (a pipeline needs every password), no for `status` (an assistant may
    /// use an outside AI model). Has no meaning for the other scopes.
    #[serde(default)]
    pub include_sensitive: Option<bool>,
}

/// A key as listed to its owner — never includes the secret.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyView {
    pub id: Uuid,
    pub name: String,
    /// Non-secret display prefix, e.g. `fj_1a2b3c4d`.
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    #[serde(default)]
    pub scope: KeyScope,
    #[serde(default)]
    pub include_sensitive: bool,
}

/// Response to key creation — the only time the full secret is returned.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyCreated {
    pub id: Uuid,
    pub name: String,
    pub prefix: String,
    /// The full secret (`fj_…`). Shown once; store it now, it cannot be recovered.
    pub key: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// A job's status for people and programs that ask from outside flamejob, such as a
/// chat assistant (`GET /status/jobs`). Counts only: no passwords, hashes, commands
/// or file names.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobStatusView {
    pub id: Uuid,
    pub name: String,
    pub owner: String,
    #[schema(value_type = String)]
    pub state: JobState,
    /// Share of the whole search that is done, 0 to 1.
    pub progress: f64,
    pub est_completion: Option<DateTime<Utc>>,
    /// Passwords found in the job's hashlist, by this or any other job.
    pub found: i32,
    /// Hashes in the hashlist.
    pub total: i32,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    /// For a failed job, the likely cause in a few words.
    pub failure: Option<String>,
    /// The above as one or two plain sentences, ready to repeat to a person.
    pub summary: String,
}

/// How to read `FoundPassword::password`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasswordEncoding {
    /// The password itself.
    Text,
    /// The password's bytes in hexadecimal: it is not plain UTF-8 text, or hashcat
    /// reported it as `$HEX[...]`.
    Hex,
    /// Stored, but this server's key can't decrypt it. `password` is null.
    Unreadable,
}

/// One found password in `GET /results/feed`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FoundPassword {
    /// Stable and unique: use it to drop repeats.
    pub id: i64,
    pub hashlist_id: Uuid,
    pub hashlist_name: String,
    /// hashcat's `-m` number.
    pub hash_type: i32,
    pub sensitive: bool,
    pub hash: String,
    pub salt: Option<String>,
    pub password: Option<String>,
    pub encoding: PasswordEncoding,
    pub found_at: DateTime<Utc>,
}

/// What `POST /intake/hashes` did.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IntakeResult {
    /// The new hashlist. The same id is on its passwords in `GET /results/feed`.
    pub hashlist_id: Uuid,
    pub hashlist_name: String,
    pub hash_type: i32,
    /// Hashes stored.
    pub total: i32,
    /// Of those, passwords flamejob already knew.
    pub found: i32,
    /// The job that was started, when the request had a `command`.
    pub job_id: Option<Uuid>,
    /// True when this Idempotency-Key was seen before: this is what the first request
    /// made, and nothing was added.
    pub repeated: bool,
}

/// What `POST /intake/files` did.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IntakeFile {
    pub file: FileView,
    /// True when the same file, by name and content, was already here.
    pub repeated: bool,
}

/// A page of `GET /results/feed`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ResultsPage {
    pub items: Vec<FoundPassword>,
    /// Send this as `cursor` next time. Null only when nothing has ever been
    /// returned: ask again without a cursor.
    pub next_cursor: Option<String>,
    /// More is ready now, so ask again without waiting.
    pub has_more: bool,
}

/// One historical telemetry sample for a device, from `metric_samples`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceSample {
    pub ts: DateTime<Utc>,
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

/// Server-sent event payloads streamed from `GET /events`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type")]
pub enum Event {
    JobUpdated {
        job_id: Uuid,
        #[schema(value_type = String)]
        state: JobState,
    },
    TaskUpdated {
        job_id: Uuid,
        task_id: Uuid,
        progress: f64,
        speed: i64,
        eta: Option<DateTime<Utc>>,
    },
    HashCracked {
        hashlist_id: Uuid,
        hash: String,
    },
}

impl Event {
    pub fn kind(&self) -> &'static str {
        match self {
            Event::JobUpdated { .. } => "JobUpdated",
            Event::TaskUpdated { .. } => "TaskUpdated",
            Event::HashCracked { .. } => "HashCracked",
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    // NOTE: `version` here is a placeholder; the server overrides it at serve
    // time with the live crate version (see flamejob-server openapi::document),
    // so the document served at /openapi.json always matches the release.
    info(
        title = "flamejob",
        version = "1.6.0",
        description = "Distributed hashcat queue API"
    ),
    components(schemas(
        LoginRequest,
        LoginResponse,
        MeResponse,
        ArgMode,
        FanoutMode,
        JobBurstPolicy,
        JobConfig,
        JobCreate,
        ArgValidateRequest,
        ArgDiagnostic,
        ArgValidateResponse,
        ResolvedResource,
        DerivedConfig,
        JobView,
        JobHistoryView,
        TaskView,
        HashlistCreate,
        HashlistView,
        HashlistSensitiveUpdate,
        CrackedHash,
        FileView,
        UserCreate,
        ApiKeyCreate,
        ApiKeyView,
        ApiKeyCreated,
        ClearedJobs,
        SiteSettingsView,
        SiteSettingsUpdate,
        DirectoryConfigView,
        DirectoryConfigUpdate,
        DirectoryTestRequest,
        DirectoryTestResult,
        DirectoryTestStep,
        DirectoryTestLoginRequest,
        DirectoryTestLoginResult,
        DirectoryRoleMapEntry,
        PoolView,
        PoolCreate,
        PoolMemberUpdate,
        DirectoryGrantEntry,
        GroupQuotaEntry,
        PriorityOverrideRequest,
        PreemptRequest,
        ScaleRequest,
        ScaleResponse,
        RerunRequest,
        RerunResponse,
        LineageEntry,
        LineageView,
        DiagnosisEntry,
        ChunkFailure,
        JobDiagnosis,
        Problem,
        Event,
        DeviceView,
        DeviceSample,
        agent::AgentClaimCreate,
        agent::AgentClaim,
        agent::EnrollRequest,
        agent::EnrollResponse,
        agent::AgentInfo
    ))
)]
pub struct ApiDoc;
