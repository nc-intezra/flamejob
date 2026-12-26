//! Phase 3 distributed-agent plane: enrollment (CA-signed client certs), the
//! WebSocket task protocol (`WS /agent/stream`), the in-memory agent hub that
//! tracks connected workers and dispatches chunk tasks, and a `RemoteRunner`
//! that implements the flamejob-core `Runner` trait so the existing scheduler
//! can ship chunks to agents instead of running them locally.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use flamejob_api::agent::{
    AgentClaim, AgentClaimCreate, AgentInfo, AgentMetric, AgentMsg, AgentTask, EnrollRequest,
    EnrollResponse, ServerMsg,
};
use flamejob_api::DeviceView;
use flamejob_core::{
    Capability, Result as CoreResult, RunHandle, Runner, RunnerTask, StatusSink, StatusUpdate,
    TaskState,
};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::pki;
use crate::state::AppState;

// ======================= agent hub =======================

/// Tracks connected agents and routes chunk tasks + status back to the
/// scheduler's per-chunk status channel.
#[derive(Default)]
pub struct AgentHub {
    inner: Mutex<HubInner>,
    /// Signalled whenever a free-eligible-slot event occurs (agent enroll, a
    /// `Ready` with free slots, a task finish, a disconnect). The scheduler's run
    /// loop waits on this to drive an event-driven dispatch pass (build plan
    /// §1.3) instead of one chunk per wall-clock tick; a periodic backstop sleep
    /// still covers a lost notification or a crash-recovered state.
    pub dispatch: tokio::sync::Notify,
}

#[derive(Default)]
struct HubInner {
    conns: HashMap<Uuid, Conn>,
    /// task_id -> status channel the scheduler is consuming for that chunk.
    sinks: HashMap<Uuid, StatusSink>,
    /// task_id -> agent currently running it.
    assigned: HashMap<Uuid, Uuid>,
    /// Chunk tasks waiting for a free agent slot.
    queue: VecDeque<QueuedTask>,
    /// Outstanding keyspace probes.
    ks_waiters: HashMap<Uuid, oneshot::Sender<Result<Keyspace, String>>>,
    /// Connected agents currently in an error condition (last frame was an
    /// `Error`); cleared when they re-report `Ready` or reconnect.
    errored: HashSet<Uuid>,
}

/// An agent's answer to a keyspace probe.
#[derive(Debug, Clone, Copy)]
struct Keyspace {
    value: u64,
    /// Measured with the job's flags and rules (agents after 2.7.3).
    with_flags: bool,
}

/// The keyspace to use for a job, or why the agent's answer cannot be used. An
/// older agent measures without the job's flags; trusting it would end the job
/// with keyspace unsearched and no error.
fn usable_keyspace(ks: Keyspace, extra_args: &[String]) -> Result<u64, String> {
    if ks.with_flags || extra_args.is_empty() {
        Ok(ks.value)
    } else {
        Err(KEYSPACE_AGENT_TOO_OLD.into())
    }
}

/// A chunk waiting in the queue, with the optional agent it's pinned to.
#[derive(Clone)]
struct QueuedTask {
    task: AgentTask,
    /// When set, this chunk may only be assigned to this agent.
    pinned_agent_id: Option<Uuid>,
    /// Pool eligibility (v2.0): when `Some`, only agents in this set may run this
    /// chunk. `None` = unrestricted. Intersected with `pinned_agent_id`.
    allowed_agents: Option<Vec<Uuid>>,
}

/// Whether an agent is eligible for a queued task under its pin + pool rules.
fn agent_eligible(
    agent_id: Uuid,
    pinned_agent_id: Option<Uuid>,
    allowed_agents: Option<&Vec<Uuid>>,
) -> bool {
    if let Some(pin) = pinned_agent_id {
        if pin != agent_id {
            return false;
        }
    }
    match allowed_agents {
        Some(set) => set.contains(&agent_id),
        None => true,
    }
}

struct Conn {
    name: String,
    /// The hashcat release the agent verified at startup.
    hashcat: String,
    tx: mpsc::Sender<ServerMsg>,
    /// Free slots right now.
    slots: u32,
    /// Highest slot count this agent has ever advertised — lets us tell a
    /// multi-slot agent that is fully loaded ("busy") from a single-slot agent
    /// that is simply working.
    max_slots: u32,
}

/// Live, in-memory view of a connected agent, for the status taxonomy.
pub struct AgentLive {
    pub hashcat: String,
    pub busy: bool,
    pub errored: bool,
}

impl AgentHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    async fn register(
        &self,
        agent_id: Uuid,
        name: String,
        hashcat: String,
        tx: mpsc::Sender<ServerMsg>,
    ) {
        let mut g = self.inner.lock().await;
        g.errored.remove(&agent_id);
        g.conns.insert(
            agent_id,
            Conn {
                name,
                hashcat,
                tx,
                slots: 0,
                max_slots: 0,
            },
        );
        drop(g);
        self.dispatch.notify_one(); // a newly-enrolled agent may widen a job
    }

    /// Mark an agent gone; fail its in-flight tasks so the scheduler retries.
    async fn disconnect(&self, agent_id: Uuid) {
        let mut g = self.inner.lock().await;
        let name = g.conns.remove(&agent_id).map(|c| c.name);
        g.errored.remove(&agent_id);
        let orphaned: Vec<Uuid> = g
            .assigned
            .iter()
            .filter(|(_, a)| **a == agent_id)
            .map(|(t, _)| *t)
            .collect();
        for task_id in orphaned {
            g.assigned.remove(&task_id);
            if let Some(sink) = g.sinks.remove(&task_id) {
                let _ = sink.try_send(StatusUpdate {
                    task_id,
                    progress: 0.0,
                    speed: 0,
                    recovered: 0,
                    eta: None,
                    state: TaskState::Failed,
                    device_speeds: Vec::new(),
                    error: Some(format!(
                        "agent {} disconnected while running this chunk",
                        name.as_deref().unwrap_or("(unknown)")
                    )),
                });
            }
        }
        drop(g);
        // A disconnect frees the fleet's capacity assumptions and may require
        // re-dispatching the orphaned chunks elsewhere.
        self.dispatch.notify_one();
    }

    /// Update an agent's free slots and dispatch any queued work.
    async fn set_ready(&self, agent_id: Uuid, slots: u32) {
        let mut g = self.inner.lock().await;
        g.errored.remove(&agent_id); // a fresh Ready clears a prior error
        if let Some(c) = g.conns.get_mut(&agent_id) {
            c.slots = slots;
            c.max_slots = c.max_slots.max(slots);
        }
        Self::drain(&mut g);
        drop(g);
        self.dispatch.notify_one(); // free slots → fan-out / steady-state draw
    }

    /// Flag a connected agent as errored (it reported an `Error` frame).
    async fn mark_error(&self, agent_id: Uuid) {
        self.inner.lock().await.errored.insert(agent_id);
    }

    /// Live status of every currently-connected agent, for `list_agents`.
    pub async fn live(&self) -> HashMap<Uuid, AgentLive> {
        let g = self.inner.lock().await;
        g.conns
            .iter()
            .map(|(id, c)| {
                (
                    *id,
                    AgentLive {
                        hashcat: c.hashcat.clone(),
                        busy: c.max_slots > 1 && c.slots == 0,
                        errored: g.errored.contains(id),
                    },
                )
            })
            .collect()
    }

    /// Queue (and if possible immediately assign) a chunk task.
    async fn dispatch(
        &self,
        task: AgentTask,
        pinned_agent_id: Option<Uuid>,
        allowed_agents: Option<Vec<Uuid>>,
        sink: StatusSink,
    ) {
        let mut g = self.inner.lock().await;
        g.sinks.insert(task.task_id, sink);
        g.queue.push_back(QueuedTask {
            task,
            pinned_agent_id,
            allowed_agents,
        });
        Self::drain(&mut g);
    }

    /// Assign queued tasks to free agent slots. A pinned task is only placed on
    /// its own agent; if that agent has no free slot the task stays queued (and
    /// we move on to the next queued task) rather than blocking the whole queue.
    fn drain(g: &mut HubInner) {
        let mut i = 0;
        while i < g.queue.len() {
            // Pick an eligible free agent honoring both the pin and the pool
            // allow-set. A pinned agent must also be in the allow-set (if any).
            let pinned_agent_id = g.queue[i].pinned_agent_id;
            let allowed = g.queue[i].allowed_agents.clone();
            let agent_id = g
                .conns
                .iter()
                .find(|(&a, c)| c.slots > 0 && agent_eligible(a, pinned_agent_id, allowed.as_ref()))
                .map(|(&a, _)| a);
            let Some(agent_id) = agent_id else {
                i += 1; // nothing free for this task right now; leave it queued
                continue;
            };
            let qt = g.queue.remove(i).expect("index in bounds");
            if let Some(c) = g.conns.get_mut(&agent_id) {
                c.slots = c.slots.saturating_sub(1);
                if c.tx
                    .try_send(ServerMsg::Assign {
                        task: qt.task.clone(),
                    })
                    .is_ok()
                {
                    g.assigned.insert(qt.task.task_id, agent_id);
                } else {
                    // Send failed: restore the slot and re-queue in place.
                    c.slots += 1;
                    g.queue.insert(i, qt);
                    i += 1;
                }
            }
            // On success we removed element i, so i now indexes the next task.
        }
    }

    /// task_id -> name of the agent currently running it, for display.
    pub async fn assignments(&self) -> HashMap<Uuid, String> {
        let g = self.inner.lock().await;
        g.assigned
            .iter()
            .filter_map(|(task_id, agent_id)| {
                g.conns.get(agent_id).map(|c| (*task_id, c.name.clone()))
            })
            .collect()
    }

    /// Clone the status sink for a task so the caller can forward an update
    /// without holding the hub lock across the await.
    async fn sink_for(&self, task_id: Uuid) -> Option<StatusSink> {
        self.inner.lock().await.sinks.get(&task_id).cloned()
    }

    /// Finish a task: drop its sink (ends the scheduler's consume loop) and
    /// free the agent slot, then dispatch anything queued.
    async fn finish_task(&self, task_id: Uuid) {
        let mut g = self.inner.lock().await;
        g.sinks.remove(&task_id);
        if let Some(agent_id) = g.assigned.remove(&task_id) {
            if let Some(c) = g.conns.get_mut(&agent_id) {
                c.slots += 1;
            }
        }
        Self::drain(&mut g);
        drop(g);
        self.dispatch.notify_one(); // a finished chunk frees a slot (steady state)
    }

    async fn cancel_task(&self, task_id: Uuid) {
        let g = self.inner.lock().await;
        if let Some(agent_id) = g.assigned.get(&task_id) {
            if let Some(c) = g.conns.get(agent_id) {
                let _ = c.tx.try_send(ServerMsg::Cancel { task_id });
            }
        }
    }

    /// Connected agents on exactly this hashcat release.
    pub async fn agents_on_release(&self, release: &str) -> Vec<Uuid> {
        let g = self.inner.lock().await;
        g.conns
            .iter()
            .filter(|(_, c)| c.hashcat == release)
            .map(|(id, _)| *id)
            .collect()
    }

    /// The newest hashcat release among the connected agents in `eligible` (all of
    /// them when `None`, or when none in the set is connected), with every connected
    /// agent that runs it.
    pub async fn newest_release(&self, eligible: Option<&[Uuid]>) -> Option<(String, Vec<Uuid>)> {
        let release = {
            let g = self.inner.lock().await;
            let newest = |only: Option<&[Uuid]>| {
                g.conns
                    .iter()
                    .filter(|(id, _)| only.is_none_or(|o| o.contains(id)))
                    .map(|(_, c)| c.hashcat.clone())
                    .max_by_key(|v| flamejob_core::hashcat::parse_hashcat_version(v))
            };
            newest(eligible).or_else(|| newest(None))?
        };
        let ids = self.agents_on_release(&release).await;
        Some((release, ids))
    }

    /// Ask a ready agent (one of `allowed`, if given) to compute a keyspace. None if
    /// no such agent is free.
    async fn keyspace_probe(
        &self,
        task: AgentTask,
        allowed: Option<&Vec<Uuid>>,
    ) -> Option<oneshot::Receiver<Result<Keyspace, String>>> {
        let mut g = self.inner.lock().await;
        let (&agent_id, _) = g
            .conns
            .iter()
            .find(|(&a, c)| c.slots > 0 && agent_eligible(a, None, allowed))?;
        let tx = g.conns.get(&agent_id)?.tx.clone();
        let req_id = Uuid::new_v4();
        let (otx, orx) = oneshot::channel();
        if tx
            .try_send(ServerMsg::ComputeKeyspace { req_id, task })
            .is_err()
        {
            return None;
        }
        g.ks_waiters.insert(req_id, otx);
        Some(orx)
    }

    /// `error` is the agent's reason when its probe failed (newer agents);
    /// older agents report a bare 0, which the scheduler treats as unknown.
    async fn fulfill_keyspace(
        &self,
        req_id: Uuid,
        value: u64,
        with_flags: bool,
        error: Option<String>,
    ) {
        if let Some(tx) = self.inner.lock().await.ks_waiters.remove(&req_id) {
            let _ = tx.send(match error {
                Some(e) => Err(e),
                None => Ok(Keyspace { value, with_flags }),
            });
        }
    }

    pub async fn connected_count(&self) -> usize {
        self.inner.lock().await.conns.len()
    }

    /// Free GPU slots per currently-connected agent. The cloud autoscaler
    /// intersects this with pool membership to size a pool's live free capacity.
    pub async fn free_slots_by_agent(&self) -> HashMap<Uuid, u32> {
        let g = self.inner.lock().await;
        g.conns.iter().map(|(id, c)| (*id, c.slots)).collect()
    }

    /// Distinct agents that currently have at least one assigned (running) chunk.
    /// Used by the cloud scaler to prefer terminating a provably-idle correlated
    /// burst instance over a busy one (v2.7.0 Phase 3).
    pub async fn running_task_agents(&self) -> Vec<Uuid> {
        let g = self.inner.lock().await;
        let mut agents: Vec<Uuid> = g.assigned.values().copied().collect();
        agents.sort();
        agents.dedup();
        agents
    }

    /// Total concurrent chunk capacity of the fleet right now: free slots plus
    /// slots already busy with assigned tasks. The scheduler uses this to decide
    /// how many of a job's chunks to keep in flight, so one job fans out across
    /// every agent. Returns 0 when no agent is connected.
    pub async fn capacity(&self) -> usize {
        let g = self.inner.lock().await;
        let free: u32 = g.conns.values().map(|c| c.slots).sum();
        free as usize + g.assigned.len()
    }
}

// ======================= remote runner =======================

pub struct RemoteRunner {
    hub: Arc<AgentHub>,
    keyspace_timeout: Duration,
}

impl RemoteRunner {
    pub fn new(hub: Arc<AgentHub>) -> Self {
        Self {
            hub,
            keyspace_timeout: Duration::from_secs(20),
        }
    }

    /// Build the wire task from a scheduler RunnerTask, inlining the hash lines
    /// (the server can read its own data_dir; the agent cannot).
    async fn to_agent_task(&self, task: &RunnerTask) -> AgentTask {
        let hashes = match tokio::fs::read_to_string(&task.hash_file).await {
            Ok(body) => body
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
            Err(_) => Vec::new(),
        };
        // Wordlists travel by file id (the path's basename) and the agent fetches
        // them; the mask and settings travel inline.
        let i = &task.inputs;
        let mut wordlist = None;
        if let Some(p) = &i.wordlist {
            wordlist = file_id_of_path(p).await;
        }
        let mut wordlist2 = None;
        if let Some(p) = &i.wordlist2 {
            wordlist2 = file_id_of_path(p).await;
        }
        let mut rules = Vec::new();
        for r in &task.rules {
            if let Some(id) = file_id_of_path(r).await {
                rules.push(id);
            }
        }
        AgentTask {
            task_id: task.task_id,
            hash_type: task.hash_type,
            attack_mode: task.attack_mode,
            hashes,
            mask: i.mask.clone(),
            wordlist,
            wordlist2,
            feed_args: i.feed_args.clone(),
            rules,
            keyspace_offset: task.keyspace_offset,
            keyspace_len: task.keyspace_len,
            extra_args: task.extra_args.clone(),
        }
    }
}

/// `Runner::keyspace` error: no connected agent had a free slot to size the job.
pub const KEYSPACE_NO_AGENT_FREE: &str = "no agent is free to size the job";
/// `Runner::keyspace` error: an agent took the probe but did not answer in time.
pub const KEYSPACE_NO_ANSWER: &str = "the agent did not return a keyspace in time";
/// `Runner::keyspace` error: the agent sizes jobs without their custom arguments.
pub const KEYSPACE_AGENT_TOO_OLD: &str =
    "this agent is too old to size a job that has custom arguments; upgrade fj-agent on every agent";

#[async_trait]
impl Runner for RemoteRunner {
    async fn keyspace(&self, task: &RunnerTask) -> CoreResult<u64> {
        let at = self.to_agent_task(task).await;
        // An unknown keyspace must never be reported as 0: under the reservoir
        // model a keyspace of 0 means "nothing to search", and the job would be
        // finalized as exhausted without running. Say why it is unknown instead,
        // so the scheduler can wait (no agent free) or retry and then fail
        // honestly (no answer).
        // A PCFG attack loads its grammar before it can count: seconds, not milliseconds.
        let wait = self.keyspace_timeout * if task.attack_mode == 4 { 3 } else { 1 };
        match self
            .hub
            .keyspace_probe(at, task.allowed_agents.as_ref())
            .await
        {
            Some(rx) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(Ok(ks))) => {
                    usable_keyspace(ks, &task.extra_args).map_err(flamejob_core::Error::Runner)
                }
                // The agent answered with a reason (hashcat's own message).
                Ok(Ok(Err(e))) => Err(flamejob_core::Error::Runner(format!(
                    "the agent's keyspace probe failed: {}",
                    flamejob_core::redact_error(&e)
                ))),
                _ => Err(flamejob_core::Error::Runner(KEYSPACE_NO_ANSWER.into())),
            },
            None => Err(flamejob_core::Error::Runner(KEYSPACE_NO_AGENT_FREE.into())),
        }
    }

    async fn start(&self, task: &RunnerTask, tx: StatusSink) -> CoreResult<RunHandle> {
        let at = self.to_agent_task(task).await;
        let task_id = task.task_id;
        self.hub
            .dispatch(at, task.pinned_agent_id, task.allowed_agents.clone(), tx)
            .await;
        match (task.pinned_agent_id, task.allowed_agents.as_ref()) {
            (Some(agent), _) => tracing::info!(%task_id, %agent, "chunk dispatched (pinned agent)"),
            (None, Some(set)) => {
                tracing::info!(%task_id, pools_agents = set.len(), "chunk dispatched (pool-restricted)")
            }
            (None, None) => tracing::info!(%task_id, "chunk dispatched to agent pool"),
        }
        Ok(RunHandle { task_id })
    }

    async fn pause(&self, handle: &RunHandle) -> CoreResult<()> {
        self.cancel(handle).await
    }

    async fn resume(&self, _handle: &RunHandle) -> CoreResult<()> {
        Ok(())
    }

    async fn cancel(&self, handle: &RunHandle) -> CoreResult<()> {
        self.hub.cancel_task(handle.task_id).await;
        Ok(())
    }

    async fn capacity(&self) -> usize {
        self.hub.capacity().await
    }
}

// ======================= HTTP: enrollment & admin =======================

/// POST /agent/enroll — unauthenticated; gated by a one-time claim token.
#[utoipa::path(
    post, path = "/agent/enroll", tag = "agents", request_body = EnrollRequest,
    responses(
        (status = 200, body = EnrollResponse, description = "CA-signed client cert"),
        (status = 401, description = "Invalid or used claim token")
    )
)]
pub async fn enroll(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, AppError> {
    // Consume the claim token (must exist and be unused).
    let claim: Option<(String,)> =
        sqlx::query_as("SELECT name FROM agent_claims WHERE token = $1 AND used_at IS NULL")
            .bind(&req.claim_token)
            .fetch_optional(&state.db)
            .await?;
    if claim.is_none() {
        return Err(AppError::Unauthorized("invalid or used claim token".into()));
    }

    let (cert_pem, fingerprint) = state
        .pki
        .sign_csr(&req.csr_pem)
        .map_err(|e| AppError::BadRequest(format!("csr: {e}")))?;

    let agent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (name, fingerprint, status) VALUES ($1, $2, 'enrolled') RETURNING id",
    )
    .bind(&req.name)
    .bind(&fingerprint)
    .fetch_one(&state.db)
    .await?;
    sqlx::query("UPDATE agent_claims SET used_at = now() WHERE token = $1")
        .bind(&req.claim_token)
        .execute(&state.db)
        .await?;
    tracing::info!(%agent_id, name = %req.name, "agent enrolled");
    Ok(Json(EnrollResponse {
        agent_id,
        cert_pem,
        ca_pem: state.pki.ca_pem().to_string(),
    }))
}

/// POST /admin/agent-claims — mint a one-time enrollment token.
#[utoipa::path(
    post, path = "/admin/agent-claims", tag = "agents", security(("bearer" = [])),
    request_body = AgentClaimCreate,
    responses((status = 201, body = AgentClaim), (status = 403, description = "Missing ManageAgents"))
)]
pub async fn create_claim(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<AgentClaimCreate>,
) -> Result<(StatusCode, Json<AgentClaim>), AppError> {
    auth.require(Capability::ManageAgents)?;
    let token: String = {
        let mut rng = rand::thread_rng();
        (0..32)
            .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
            .collect()
    };
    sqlx::query("INSERT INTO agent_claims (token, name, created_by) VALUES ($1, $2, $3)")
        .bind(&token)
        .bind(&body.name)
        .bind(auth.id)
        .execute(&state.db)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(AgentClaim {
            claim_token: token,
            name: body.name,
        }),
    ))
}

/// GET /agents — list enrolled agents.
#[utoipa::path(
    get, path = "/agents", tag = "agents", security(("bearer" = [])),
    responses((status = 200, body = Vec<AgentInfo>, description = "Enrolled agents and status"))
)]
#[allow(clippy::type_complexity)]
pub async fn list_agents(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<AgentInfo>>, AppError> {
    // Admins manage agents but don't hold ViewStats; let either role list them
    // (needed to populate the job-pinning menu).
    auth.require_any(&[Capability::ViewStats, Capability::ManageAgents])?;
    let rows: Vec<(
        Uuid,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, name, status, enrolled_at, last_seen, os FROM agents ORDER BY enrolled_at",
    )
    .fetch_all(&state.db)
    .await?;
    // Translate the stored record + live hub view into the status taxonomy the
    // clients render: online (connected), away (not connected), error (reported
    // an error, or revoked), busy (a multi-slot agent that is fully loaded).
    let live = state.agents.live().await;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, db_status, enrolled_at, last_seen, os)| {
                let status = if db_status == "revoked" {
                    "error"
                } else if let Some(l) = live.get(&id) {
                    if l.errored {
                        "error"
                    } else if l.busy {
                        "busy"
                    } else {
                        "online"
                    }
                } else {
                    "away"
                };
                let hashcat_version = live.get(&id).map(|l| l.hashcat.clone());
                AgentInfo {
                    id,
                    name,
                    status: status.to_string(),
                    enrolled_at,
                    last_seen,
                    os,
                    hashcat_version,
                }
            })
            .collect(),
    ))
}

/// GET /agent/files/:id — stream an uploaded wordlist/rule file to an agent.
/// Authenticated the same way as the WS: the agent presents its issued client
/// certificate in `x-agent-cert`, matched by fingerprint to an enrolled agent.
pub async fn download_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<Uuid>,
) -> Result<Response, AppError> {
    // The cert PEM is hex-encoded in the header (PEM newlines aren't valid in a
    // header value).
    let cert_hex = headers
        .get("x-agent-cert")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("missing agent certificate".into()))?;
    let cert_pem = hex::decode(cert_hex)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| AppError::Unauthorized("bad certificate encoding".into()))?;
    let fingerprint = pki::fingerprint_of_pem(&cert_pem)
        .map_err(|_| AppError::Unauthorized("bad certificate".into()))?;
    let enrolled: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM agents WHERE fingerprint = $1 AND status <> 'revoked'")
            .bind(&fingerprint)
            .fetch_optional(&state.db)
            .await?;
    if enrolled.is_none() {
        return Err(AppError::Unauthorized("certificate not enrolled".into()));
    }
    let path: Option<String> = sqlx::query_scalar("SELECT path FROM files WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let Some(path) = path else {
        return Err(AppError::NotFound("file not found".into()));
    };
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| AppError::NotFound(format!("file unavailable: {e}")))?;
    Ok(Response::new(Body::from_stream(ReaderStream::new(file))))
}

/// Resolve an uploaded-file path (`{data_dir}/files/{id}`) to its file id, if
/// the basename is a UUID and the file exists on disk. Returns None for a mask
/// string or any non-file path.
async fn file_id_of_path(p: &str) -> Option<Uuid> {
    let id = std::path::Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| Uuid::parse_str(s).ok())?;
    match tokio::fs::metadata(p).await {
        Ok(m) if m.is_file() => Some(id),
        _ => None,
    }
}

// ======================= WebSocket task stream =======================

/// WS /agent/stream — agents connect, authenticate with their issued cert, and
/// exchange the task protocol.
pub async fn agent_stream(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_agent(socket, state))
}

async fn handle_agent(socket: WebSocket, state: AppState) {
    let (mut sink, mut stream) = socket.split();

    // First frame must be Hello with the issued client cert.
    let hello = match stream.next().await {
        Some(Ok(Message::Text(t))) => serde_json::from_str::<AgentMsg>(&t).ok(),
        _ => None,
    };
    let Some(AgentMsg::Hello {
        name,
        cert_pem,
        os,
        instance_token,
        hashcat_version,
    }) = hello
    else {
        let _ = sink
            .send(Message::Text(reject("expected hello frame")))
            .await;
        return;
    };

    let Ok(fingerprint) = pki::fingerprint_of_pem(&cert_pem) else {
        let _ = sink.send(Message::Text(reject("bad certificate"))).await;
        return;
    };
    let agent_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM agents WHERE fingerprint = $1 AND status <> 'revoked'")
            .bind(&fingerprint)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some(agent_id) = agent_id else {
        let _ = sink
            .send(Message::Text(reject("certificate not enrolled")))
            .await;
        return;
    };

    // Every agent must run a hashcat that can do every attack. The agent checks its
    // own install at startup; this catches one that is too old to check or report.
    let checked = match hashcat_version.as_deref() {
        Some(v) => flamejob_core::check_hashcat_version(v).map(|_| v.to_string()),
        None => Err(format!(
            "this fj-agent is too old: upgrade it, and install hashcat {} or newer",
            flamejob_core::min_hashcat_str()
        )),
    };
    let hashcat_version = match checked {
        Ok(v) => v,
        Err(reason) => {
            tracing::warn!(%agent_id, %name, %reason, "agent refused");
            let _ = sink.send(Message::Text(reject(&reason))).await;
            return;
        }
    };

    // Writer task: hub -> socket.
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(64);
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let txt = serde_json::to_string(&msg).unwrap_or_default();
            if sink.send(Message::Text(txt)).await.is_err() {
                break;
            }
        }
    });

    let _ = tx.send(ServerMsg::Welcome { agent_id }).await;
    state
        .agents
        .register(agent_id, name.clone(), hashcat_version, tx.clone())
        .await;
    // Record the agent's OS alongside the online transition. NULLIF keeps the
    // stored value when a (pre-OS-reporting) agent sends a blank os.
    let _ = sqlx::query(
        "UPDATE agents SET status = 'online', last_seen = now(), \
         os = COALESCE(NULLIF($2, ''), os) WHERE id = $1",
    )
    .bind(agent_id)
    .bind(&os)
    .execute(&state.db)
    .await;
    // Instance↔agent correlation (v2.7.0 Phase 3): a cloud-burst instance echoes
    // its single-use launch token, so we can tie this now-enrolled agent to its
    // durable cloud_instances row. A later termination then targets a provably-
    // idle, correlated instance rather than the oldest guess. Matches on the token
    // only (never trusts it to grant access — the cert already authenticated).
    if let Some(token) = instance_token.as_deref().filter(|t| !t.is_empty()) {
        let _ = sqlx::query(
            "UPDATE cloud_instances SET agent_id = $1, state = 'running' \
             WHERE launch_token = $2",
        )
        .bind(agent_id)
        .bind(token)
        .execute(&state.db)
        .await;
    }
    tracing::info!(%agent_id, %name, %os, "agent connected");

    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Text(t) => {
                if let Ok(m) = serde_json::from_str::<AgentMsg>(&t) {
                    handle_agent_msg(&state, agent_id, &name, m).await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    state.agents.disconnect(agent_id).await;
    let _ = sqlx::query("UPDATE agents SET status = 'offline' WHERE id = $1")
        .bind(agent_id)
        .execute(&state.db)
        .await;
    writer.abort();
    tracing::info!(%agent_id, "agent disconnected");
}

async fn handle_agent_msg(state: &AppState, agent_id: Uuid, agent_name: &str, msg: AgentMsg) {
    match msg {
        AgentMsg::Ready { slots } => state.agents.set_ready(agent_id, slots).await,
        AgentMsg::Keyspace {
            req_id,
            value,
            error,
            with_flags,
        } => {
            state
                .agents
                .fulfill_keyspace(req_id, value, with_flags, error)
                .await
        }
        AgentMsg::Progress {
            task_id,
            progress,
            speed,
            recovered,
            state: st,
            eta,
        } => {
            if let Some(sink) = state.agents.sink_for(task_id).await {
                let _ = sink
                    .send(StatusUpdate {
                        task_id,
                        progress,
                        speed,
                        recovered,
                        eta,
                        state: parse_task_state(&st),
                        device_speeds: Vec::new(),
                        error: None,
                    })
                    .await;
            }
        }
        AgentMsg::Cracked { task_id, items } => {
            import_cracked(state, task_id, &items).await;
        }
        AgentMsg::Metrics { samples } => {
            let devices = samples
                .into_iter()
                .map(|m| to_device_view(agent_name, m))
                .collect::<Vec<_>>();
            // Tag the devices with this agent so they cascade-delete with it.
            crate::telemetry::record(state, &devices, Some(agent_id)).await;
        }
        AgentMsg::TaskDone {
            task_id,
            state: st,
            error,
        } => {
            let ts = parse_task_state(&st);
            let error = error.map(|e| flamejob_core::redact_error(&e));
            if error.is_some() {
                record_error_agent(state, task_id, agent_name).await;
            }
            if let Some(sink) = state.agents.sink_for(task_id).await {
                let _ = sink
                    .send(StatusUpdate {
                        task_id,
                        progress: if ts == TaskState::Done { 1.0 } else { 0.0 },
                        speed: 0,
                        recovered: 0,
                        eta: None,
                        state: ts,
                        device_speeds: Vec::new(),
                        error,
                    })
                    .await;
            }
            state.agents.finish_task(task_id).await;
        }
        AgentMsg::Error { task_id, message } => {
            tracing::warn!(%agent_id, ?task_id, %message, "agent reported error");
            state.agents.mark_error(agent_id).await;
            if let Some(task_id) = task_id {
                record_error_agent(state, task_id, agent_name).await;
                if let Some(sink) = state.agents.sink_for(task_id).await {
                    let _ = sink
                        .send(StatusUpdate {
                            task_id,
                            progress: 0.0,
                            speed: 0,
                            recovered: 0,
                            eta: None,
                            state: TaskState::Failed,
                            device_speeds: Vec::new(),
                            error: Some(flamejob_core::redact_error(&message)),
                        })
                        .await;
                }
                state.agents.finish_task(task_id).await;
            }
        }
        AgentMsg::Hello { .. } => {}
    }
}

/// Note which agent reported a chunk's failure (the scheduler stores the
/// reason itself, from the status update). Best-effort.
async fn record_error_agent(state: &AppState, task_id: Uuid, agent_name: &str) {
    let _ = sqlx::query("UPDATE tasks SET last_error_agent = $2 WHERE id = $1")
        .bind(task_id)
        .bind(agent_name)
        .execute(&state.db)
        .await;
}

async fn import_cracked(
    state: &AppState,
    task_id: Uuid,
    items: &[flamejob_api::agent::CrackedItem],
) {
    let hashlist_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT j.hashlist_id FROM jobs j JOIN tasks t ON t.job_id = j.id WHERE t.id = $1",
    )
    .bind(task_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some(hashlist_id) = hashlist_id else {
        return;
    };
    for item in items {
        let ct = state.cipher.encrypt(item.plain.as_bytes());
        let _ = sqlx::query(
            "UPDATE hashes SET plain = $1, cracked_at = now() \
             WHERE hashlist_id = $2 AND hash = $3 AND plain IS NULL",
        )
        .bind(ct)
        .bind(hashlist_id)
        .bind(&item.hash)
        .execute(&state.db)
        .await;
    }
    let _ = sqlx::query(
        "UPDATE hashlists SET cracked = \
         (SELECT count(*) FROM hashes WHERE hashlist_id = $1 AND plain IS NOT NULL) WHERE id = $1",
    )
    .bind(hashlist_id)
    .execute(&state.db)
    .await;
}

fn to_device_view(agent_name: &str, m: AgentMetric) -> DeviceView {
    DeviceView {
        name: format!("{agent_name}/{}", m.name),
        kind: m.kind,
        temp: m.temp,
        util: m.util,
        mem_used: m.mem_used,
        mem_total: m.mem_total,
        pstate: m.pstate,
        power_w: m.power_w,
        fan: m.fan,
        clock_mhz: m.clock_mhz,
        mem_clock_mhz: m.mem_clock_mhz,
        hashrate: m.hashrate,
    }
}

fn parse_task_state(s: &str) -> TaskState {
    match s {
        "done" => TaskState::Done,
        "failed" => TaskState::Failed,
        "paused" => TaskState::Paused,
        "pending" => TaskState::Pending,
        _ => TaskState::Running,
    }
}

fn reject(reason: &str) -> String {
    serde_json::to_string(&ServerMsg::Rejected {
        reason: reason.to_string(),
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_state_parsing() {
        assert_eq!(parse_task_state("done"), TaskState::Done);
        assert_eq!(parse_task_state("failed"), TaskState::Failed);
        assert_eq!(parse_task_state("running"), TaskState::Running);
        assert_eq!(parse_task_state("anything"), TaskState::Running);
    }

    #[tokio::test]
    async fn hub_queues_without_agents() {
        let hub = AgentHub::new();
        assert_eq!(hub.connected_count().await, 0);
        // No agents: a keyspace probe returns None rather than blocking.
        let task = AgentTask {
            task_id: Uuid::new_v4(),
            hash_type: 0,
            attack_mode: 3,
            hashes: vec![],
            mask: Some("?d?d".into()),
            wordlist: None,
            wordlist2: None,
            feed_args: vec![],
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec![],
        };
        assert!(hub.keyspace_probe(task, None).await.is_none());
    }

    #[test]
    fn an_old_agents_keyspace_is_refused_only_for_jobs_with_flags() {
        let old = Keyspace {
            value: 100,
            with_flags: false,
        };
        let new = Keyspace {
            value: 100,
            with_flags: true,
        };
        let flags = vec!["-O".to_string()];
        assert_eq!(usable_keyspace(old, &[]), Ok(100));
        assert_eq!(usable_keyspace(new, &[]), Ok(100));
        assert_eq!(usable_keyspace(new, &flags), Ok(100));
        assert_eq!(
            usable_keyspace(old, &flags),
            Err(KEYSPACE_AGENT_TOO_OLD.to_string())
        );
        // An agent up to 2.7.3 sends no `with_flags`: it must read as false.
        let id = Uuid::new_v4();
        let msg: AgentMsg = serde_json::from_value(serde_json::json!({
            "type": "keyspace", "req_id": id, "value": 100
        }))
        .unwrap();
        assert!(matches!(
            msg,
            AgentMsg::Keyspace {
                with_flags: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn capacity_tracks_fleet_slots() {
        let hub = AgentHub::new();
        let agent = Uuid::new_v4();
        let (tx, _rx) = mpsc::channel(8);
        hub.register(agent, "gpu-1".into(), "v8.1.0".into(), tx)
            .await;
        // Connected but no slots advertised yet.
        assert_eq!(hub.capacity().await, 0);
        hub.set_ready(agent, 3).await;
        assert_eq!(hub.capacity().await, 3);

        // Dispatching a chunk moves one slot free -> assigned; total holds at 3.
        let (stx, _srx) = mpsc::channel(8);
        let task = AgentTask {
            task_id: Uuid::new_v4(),
            hash_type: 0,
            attack_mode: 3,
            hashes: vec![],
            mask: Some("?d?d?d?d".into()),
            wordlist: None,
            wordlist2: None,
            feed_args: vec![],
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec![],
        };
        hub.dispatch(task, None, None, stx).await;
        assert_eq!(hub.capacity().await, 3);
    }

    fn mk_task() -> AgentTask {
        AgentTask {
            task_id: Uuid::new_v4(),
            hash_type: 0,
            attack_mode: 3,
            hashes: vec![],
            mask: Some("?d?d".into()),
            wordlist: None,
            wordlist2: None,
            feed_args: vec![],
            rules: vec![],
            keyspace_offset: 0,
            keyspace_len: 0,
            extra_args: vec![],
        }
    }

    #[tokio::test]
    async fn pinned_task_only_runs_on_its_agent() {
        let hub = AgentHub::new();
        let (a1, a2) = (Uuid::new_v4(), Uuid::new_v4());
        // a1 has a free slot now; a2 is connected but has no free slot yet.
        let (tx1, mut rx1) = mpsc::channel(8);
        let (tx2, mut rx2) = mpsc::channel(8);
        hub.register(a1, "gpu-1".into(), "v8.1.0".into(), tx1).await;
        hub.register(a2, "gpu-2".into(), "v8.1.0".into(), tx2).await;
        hub.set_ready(a1, 1).await;

        // Dispatch a task pinned to a2 (which is full). It must NOT run on a1.
        let pinned = mk_task();
        let pinned_id = pinned.task_id;
        let (s, _r) = mpsc::channel(8);
        hub.dispatch(pinned, Some(a2), None, s).await;
        assert!(
            rx1.try_recv().is_err(),
            "pinned task must not be assigned to the wrong agent"
        );
        assert!(!hub.assignments().await.values().any(|n| n == "gpu-1"));

        // a2 frees a slot -> the pinned task is placed on a2.
        hub.set_ready(a2, 1).await;
        match rx2.try_recv() {
            Ok(ServerMsg::Assign { task }) => assert_eq!(task.task_id, pinned_id),
            other => panic!("expected pinned task assigned to a2, got {other:?}"),
        }
        assert_eq!(
            hub.assignments().await.get(&pinned_id),
            Some(&"gpu-2".into())
        );
    }

    #[tokio::test]
    async fn agent_live_status_online_busy_error() {
        let hub = AgentHub::new();
        let a = Uuid::new_v4();
        let (tx, _rx) = mpsc::channel(8);
        hub.register(a, "gpu-1".into(), "v8.1.0".into(), tx).await;
        hub.set_ready(a, 2).await; // multi-slot agent, 2 free
        let l = hub.live().await;
        assert!(
            !l[&a].busy && !l[&a].errored,
            "idle multi-slot agent is online"
        );

        // Load both slots -> fully loaded multi-slot agent reads as busy.
        for _ in 0..2 {
            let (s, _r) = mpsc::channel(8);
            hub.dispatch(mk_task(), None, None, s).await;
        }
        assert!(
            hub.live().await[&a].busy,
            "fully loaded multi-slot agent is busy"
        );

        hub.mark_error(a).await;
        assert!(hub.live().await[&a].errored, "error frame flags the agent");
        hub.set_ready(a, 1).await; // a fresh Ready clears the error
        assert!(!hub.live().await[&a].errored, "Ready clears the error");
    }

    #[tokio::test]
    async fn pool_restricted_task_only_runs_on_allowed_agent() {
        let hub = AgentHub::new();
        let (a1, a2) = (Uuid::new_v4(), Uuid::new_v4());
        let (tx1, mut rx1) = mpsc::channel(8);
        let (tx2, mut rx2) = mpsc::channel(8);
        hub.register(a1, "gpu-1".into(), "v8.1.0".into(), tx1).await;
        hub.register(a2, "gpu-2".into(), "v8.1.0".into(), tx2).await;
        // Both have a free slot, but the task's pool allows only a2.
        hub.set_ready(a1, 1).await;
        hub.set_ready(a2, 1).await;

        let task = mk_task();
        let task_id = task.task_id;
        let (s, _r) = mpsc::channel(8);
        hub.dispatch(task, None, Some(vec![a2]), s).await;

        assert!(
            rx1.try_recv().is_err(),
            "pool-restricted task must not land on a non-allowed agent"
        );
        match rx2.try_recv() {
            Ok(ServerMsg::Assign { task }) => assert_eq!(task.task_id, task_id),
            other => panic!("expected task on the allowed agent a2, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn release_ordered_jobs_are_sized_and_kept_on_one_release() {
        let hub = AgentHub::new();
        let ids: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
        let mut rxs = Vec::new();
        for (id, v) in ids.iter().zip(["v8.1.0", "v8.10.0", "v8.1.0"]) {
            let (tx, rx) = mpsc::channel(8);
            hub.register(*id, "a".into(), v.into(), tx).await;
            hub.set_ready(*id, 1).await;
            rxs.push(rx);
        }
        // Newest is by number, not by text (8.10 > 8.1).
        let (v, on) = hub.newest_release(None).await.unwrap();
        assert_eq!((v.as_str(), on), ("v8.10.0", vec![ids[1]]));
        // Only the agents that may run the job decide the release...
        let (v, mut on) = hub.newest_release(Some(&[ids[0]])).await.unwrap();
        on.sort();
        let mut want = vec![ids[0], ids[2]];
        want.sort();
        assert_eq!((v.as_str(), on), ("v8.1.0", want));
        // ...unless none of them is connected, so sizing never blocks the queue.
        let away = Uuid::new_v4();
        assert!(hub.newest_release(Some(&[away])).await.is_some());
        // The probe goes to an allowed agent only.
        hub.keyspace_probe(mk_task(), Some(&vec![ids[1]]))
            .await
            .unwrap();
        assert!(rxs[0].try_recv().is_err() && rxs[2].try_recv().is_err());
        assert!(rxs[1].try_recv().is_ok());
    }
}
