//! The provider-agnostic cloud autoscaler loop. One background task owns a
//! runtime per configured cloud pool; each tick it snapshots demand (pending
//! chunks the pool is eligible for, minus the pool's live free GPU slots),
//! asks the pure planner (`crate::cloud::plan`) how many instances to add or
//! remove, and acts through the pool's `CloudDriver`. Launched instances boot
//! the agent image and dial back in over the normal WebSocket path, so once
//! connected they are ordinary flamejob agents.
//!
//! Clock-bound anti-thrash guards live here (the planner is clock-free): a
//! per-pool **cooldown** between scaling actions, and a per-instance **minimum
//! lifetime** before it may be terminated (so we don't pay a spin-up only to
//! kill it). Every scale action is written to `audit_events` (system actor),
//! because a loop that spends money deserves the same accountability as the
//! `ManageScheduling` override lever.
//!
//! First-cut assumptions (documented follow-ups, not hidden): one provider
//! account (one API key) backs one cloud pool, so the driver's `list()` is that
//! pool's owned fleet; termination targets the oldest terminable instance
//! rather than a provably-idle one (precise instance↔agent correlation is a
//! later refinement — keyspace handoff already makes an unlucky eviction cheap).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use flamejob_api::CloudPoolStatusView;
use uuid::Uuid;

use super::driver::{CloudDriver, CloudInstanceSpec};
use super::nebius::NebiusDriver;
use super::plan::{plan_with_burst, PoolDemand};
use super::runpod::RunPodDriver;
use crate::config::CloudPoolCfg;
use crate::state::AppState;

/// Safety cap on instances launched or terminated in a single tick, so a huge
/// demand spike (or a misconfig) ramps over several ticks instead of at once.
const MAX_STEP_PER_TICK: i64 = 10;

/// Per-pool live runtime: its driver, config, and the instances it owns
/// (id → first-seen time, for the minimum-lifetime guard), the last time it took
/// a scaling action (for cooldown), and the last action it took (for the
/// dashboard status snapshot): (kind, count, unix-epoch-seconds).
struct PoolRuntime {
    cfg: CloudPoolCfg,
    driver: Arc<dyn CloudDriver>,
    owned: HashMap<String, Instant>,
    last_action: Option<Instant>,
    last_event: Option<(String, i64, i64)>,
}

pub fn spawn(state: AppState) {
    let cloud = state.cfg.cloud.clone();
    if !cloud.enabled || cloud.pools.is_empty() {
        return;
    }
    let mut runtimes: Vec<PoolRuntime> = Vec::new();
    for cfg in cloud.pools {
        match build_driver(&cfg) {
            Ok(driver) => {
                tracing::info!(pool = %cfg.name, provider = %cfg.provider, agent_pool = %cfg.agent_pool, "cloud autoscaler pool enabled");
                runtimes.push(PoolRuntime {
                    cfg,
                    driver,
                    owned: HashMap::new(),
                    last_action: None,
                    last_event: None,
                });
            }
            Err(e) => {
                tracing::warn!(pool = %cfg.name, error = %e, "cloud autoscaler pool disabled (driver init failed)");
            }
        }
    }
    if runtimes.is_empty() {
        return;
    }
    let poll = Duration::from_secs(cloud.poll_secs.max(5));
    tokio::spawn(async move {
        loop {
            for rt in runtimes.iter_mut() {
                if let Err(e) = tick_pool(&state, rt).await {
                    tracing::warn!(pool = %rt.cfg.name, error = %e, "cloud autoscaler tick failed");
                }
            }
            tokio::time::sleep(poll).await;
        }
    });
}

/// Construct the driver for a pool from its provider id and API-key env var.
fn build_driver(cfg: &CloudPoolCfg) -> anyhow::Result<Arc<dyn CloudDriver>> {
    let api_key = std::env::var(&cfg.api_key_env).map_err(|_| {
        anyhow::anyhow!(
            "API key env var {} is not set for cloud pool {}",
            cfg.api_key_env,
            cfg.name
        )
    })?;
    match cfg.provider.as_str() {
        "runpod" => Ok(Arc::new(RunPodDriver::new(api_key))),
        "nebius" => Ok(Arc::new(NebiusDriver::new(api_key, &cfg.options)?)),
        other => {
            anyhow::bail!("unsupported cloud provider '{other}' (supported: runpod, nebius)")
        }
    }
}

async fn tick_pool(state: &AppState, rt: &mut PoolRuntime) -> anyhow::Result<()> {
    // 1) Reconcile owned set against the provider's live list (drop stopped /
    //    vanished; adopt live ones, keeping first-seen time for the lifetime
    //    guard).
    let live = rt.driver.list().await?;
    let now = Instant::now();
    let live_ids: Vec<String> = live
        .iter()
        .filter(|i| i.is_live())
        .map(|i| i.id.clone())
        .collect();
    rt.owned.retain(|id, _| live_ids.contains(id));
    for id in &live_ids {
        rt.owned.entry(id.clone()).or_insert(now);
    }
    // Keep the durable table truthful: mark any of this pool's non-stopped rows
    // the provider no longer lists as 'stopped' (so a restart doesn't leave
    // phantom "running" rows, and spend attribution stays correct).
    reconcile_instances(state, &rt.cfg.name, &live_ids).await;

    // Instances the provider reports as actually running (vs provisioning),
    // among those we own — for the status snapshot.
    let running = live
        .iter()
        .filter(|i| {
            i.state == super::driver::InstanceState::Running && rt.owned.contains_key(&i.id)
        })
        .count() as i64;

    // 2) Resolve the flamejob agent pool this cloud pool feeds. If it doesn't
    //    exist yet, there's nothing to scale against — an operator must create
    //    the pool (and grant it) first. Still publish a snapshot so the
    //    dashboard shows the pool (owned instances, no demand yet).
    let Some(pool_id) = agent_pool_id(state, &rt.cfg.agent_pool).await else {
        tracing::debug!(pool = %rt.cfg.name, agent_pool = %rt.cfg.agent_pool, "agent pool not found yet; skipping");
        write_status(state, rt, running, 0, 0).await;
        return Ok(());
    };

    // 3) Demand snapshot in GPU-slot units, converted to instance units.
    let g = rt.cfg.gpus_per_instance.max(1) as i64;
    let pending_slots = pending_chunks_for_pool(state, pool_id).await;
    let free_slots = free_slots_in_pool(state, pool_id).await;
    let demand = PoolDemand {
        pending: (pending_slots + g - 1) / g,
        free: free_slots / g,
        owned: rt.owned.len() as i64,
        min: rt.cfg.min.max(0),
        max: rt.cfg.max.max(0),
    };
    // Fold in any job-scoped burst demand the scheduler published for this pool
    // (v2.7.0 Phase 3). The demand is already in instance units, guarded, and
    // clamped per job (double-count, per-job max_instances, per-job spend cap,
    // sensitive-hashlist gate, SHIELD_FRAC). `plan_with_burst` keeps the per-pool
    // `[min, max]` ceiling via the same `plan_scaling` clamp.
    let burst_extra = state
        .burst_demand
        .read()
        .await
        .get(&pool_id)
        .copied()
        .unwrap_or(0);
    let plan = plan_with_burst(&demand, burst_extra);

    // 4) Cooldown guard. A no-op or a cooled-down tick still publishes the
    //    current snapshot before returning.
    let cooling = rt
        .last_action
        .is_some_and(|last| now.duration_since(last) < Duration::from_secs(rt.cfg.cooldown_secs));
    if plan.is_noop() || cooling {
        write_status(state, rt, running, demand.pending, demand.free).await;
        return Ok(());
    }

    if plan.launch > 0 {
        let n = plan.launch.min(MAX_STEP_PER_TICK);
        let burst_driven = burst_extra > 0;
        let mut launched = 0i64;
        for _ in 0..n {
            // One single-use correlation token per launch: handed to the booting
            // agent as FJ_INSTANCE_TOKEN and stored on the durable row, so the
            // agent's Hello echo ties it to its cloud_instances record.
            let token = Uuid::new_v4().to_string();
            let spec = self_spec(&rt.cfg, &token)?;
            match rt.driver.launch(&spec).await {
                Ok(inst) => {
                    rt.owned.insert(inst.id.clone(), Instant::now());
                    record_launch(state, &rt.cfg, &inst.id, &token, burst_driven).await;
                    launched += 1;
                }
                Err(e) => {
                    tracing::warn!(pool = %rt.cfg.name, error = %e, "cloud launch failed");
                    break; // capacity/quota/auth — stop this tick, retry next
                }
            }
        }
        if launched > 0 {
            rt.last_action = Some(Instant::now());
            rt.last_event = Some(("scale_up".into(), launched, Utc::now().timestamp()));
            audit_scale(state, &rt.cfg, "cloud.scale_up", launched, &demand).await;
            tracing::info!(pool = %rt.cfg.name, provider = rt.driver.provider(), launched, "cloud scaled up");
        }
    } else if plan.terminate > 0 {
        // Only terminate instances past their minimum lifetime. Prefer a
        // provably-idle, correlated instance (v2.7.0 Phase 3): the Hello-echo
        // correlation lets us terminate an instance whose agent currently holds
        // no work over one we'd be guessing about. Within each class, oldest
        // first. Keyspace handoff (#48) still makes an unlucky eviction cheap.
        let min_life = Duration::from_secs(rt.cfg.min_lifetime_secs);
        let idle_ids = idle_correlated_instances(state, &rt.cfg.name).await;
        let mut terminable: Vec<(String, Instant, bool)> = rt
            .owned
            .iter()
            .filter(|(_, seen)| now.duration_since(**seen) >= min_life)
            .map(|(id, seen)| (id.clone(), *seen, idle_ids.contains(id)))
            .collect();
        // Idle-correlated first (true sorts after false, so negate), then oldest.
        terminable.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.cmp(&b.1)));
        let n = plan
            .terminate
            .min(MAX_STEP_PER_TICK)
            .min(terminable.len() as i64);
        let mut terminated = 0i64;
        for (id, _, _) in terminable.into_iter().take(n as usize) {
            match rt.driver.terminate(&id).await {
                Ok(()) => {
                    rt.owned.remove(&id);
                    mark_instance_stopped(state, &id).await;
                    terminated += 1;
                }
                Err(e) => {
                    tracing::warn!(pool = %rt.cfg.name, %id, error = %e, "cloud terminate failed")
                }
            }
        }
        if terminated > 0 {
            rt.last_action = Some(Instant::now());
            rt.last_event = Some(("scale_down".into(), terminated, Utc::now().timestamp()));
            audit_scale(state, &rt.cfg, "cloud.scale_down", terminated, &demand).await;
            tracing::info!(pool = %rt.cfg.name, provider = rt.driver.provider(), terminated, "cloud scaled down");
        }
    }
    // Publish the post-action snapshot (owned count reflects this tick's changes).
    write_status(state, rt, running, demand.pending, demand.free).await;
    Ok(())
}

/// Upsert this pool's current status into the shared snapshot the dashboard's
/// `GET /cloud/status` reads. Keyed by pool name.
async fn write_status(state: &AppState, rt: &PoolRuntime, running: i64, pending: i64, free: i64) {
    let (last_action, last_action_count, last_action_at) = match &rt.last_event {
        Some((kind, count, at)) => (Some(kind.clone()), Some(*count), Some(*at)),
        None => (None, None, None),
    };
    let view = CloudPoolStatusView {
        name: rt.cfg.name.clone(),
        provider: rt.cfg.provider.clone(),
        agent_pool: rt.cfg.agent_pool.clone(),
        min: rt.cfg.min.max(0),
        max: rt.cfg.max.max(0),
        owned: rt.owned.len() as i64,
        running,
        pending,
        free,
        last_action,
        last_action_count,
        last_action_at,
    };
    let mut snap = state.cloud_status.write().await;
    if let Some(slot) = snap.iter_mut().find(|p| p.name == view.name) {
        *slot = view;
    } else {
        snap.push(view);
    }
}

/// Build the launch spec for a pool, reading the per-launch enrollment token
/// from its configured env var (empty if unset — the booting agent then relies
/// on a baked-in credential). `instance_token` is the single-use correlation
/// token the booting agent echoes back in its Hello (FJ_INSTANCE_TOKEN).
fn self_spec(cfg: &CloudPoolCfg, instance_token: &str) -> anyhow::Result<CloudInstanceSpec> {
    let token = if cfg.enroll_token_env.is_empty() {
        String::new()
    } else {
        std::env::var(&cfg.enroll_token_env).unwrap_or_default()
    };
    let mut env = vec![("FJ_POOL".to_string(), cfg.agent_pool.clone())];
    if !cfg.server_endpoint.is_empty() {
        env.push(("FJ_SERVER".to_string(), cfg.server_endpoint.clone()));
    }
    if !token.is_empty() {
        env.push(("FJ_ENROLL_TOKEN".to_string(), token));
    }
    if !instance_token.is_empty() {
        env.push(("FJ_INSTANCE_TOKEN".to_string(), instance_token.to_string()));
    }
    Ok(CloudInstanceSpec {
        gpu: cfg.gpu.clone(),
        count: cfg.gpus_per_instance.max(1),
        image: cfg.image.clone(),
        name_prefix: format!("fj-{}", cfg.name),
        env,
        interruptible: cfg.interruptible,
    })
}

/// The flamejob agent-pool id for a pool name, if it exists.
async fn agent_pool_id(state: &AppState, name: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT id FROM agent_pools WHERE name = $1")
        .bind(name)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
}

/// Pending chunks (one GPU slot each) for running jobs this pool is eligible to
/// run: pool-restricted jobs naming this pool, plus unrestricted jobs (which
/// may run on any agent, cloud included). Jobs on a sensitive hashlist are not
/// counted: they never run on cloud agents, so they must not grow the pool.
async fn pending_chunks_for_pool(state: &AppState, pool_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM tasks t JOIN jobs j ON j.id = t.job_id \
         JOIN hashlists h ON h.id = j.hashlist_id \
         WHERE t.state = 'pending' AND j.state = 'running' AND NOT h.sensitive \
           AND (j.eligible_pool_ids = '{}' OR $1 = ANY(j.eligible_pool_ids))",
    )
    .bind(pool_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0)
}

/// Free GPU slots right now across connected agents that are members of this
/// pool (live hub slots ∩ pool membership).
async fn free_slots_in_pool(state: &AppState, pool_id: Uuid) -> i64 {
    let members: Vec<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM agent_pool_members WHERE pool_id = $1")
            .bind(pool_id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    if members.is_empty() {
        return 0;
    }
    let free = state.agents.free_slots_by_agent().await;
    members
        .iter()
        .filter_map(|a| free.get(a))
        .map(|s| *s as i64)
        .sum()
}

/// Record a launched instance into the durable `cloud_instances` table (v2.7.0
/// Phase 3). Survives a restart so no paid instance is ever leaked, carries the
/// single-use correlation token for the Hello echo, stamps the minimum-lifetime
/// floor, and attributes the launch (burst-driven vs steady-state autoscaler).
async fn record_launch(
    state: &AppState,
    cfg: &CloudPoolCfg,
    instance_id: &str,
    launch_token: &str,
    burst_driven: bool,
) {
    let actor = if burst_driven { "burst" } else { "system" };
    let _ = sqlx::query(
        "INSERT INTO cloud_instances \
           (instance_id, provider, pool_id, launch_token, launched_at, \
            min_lifetime_until, state, triggering_actor) \
         VALUES ($1, $2, $3, $4, now(), now() + make_interval(secs => $5), 'pending', $6) \
         ON CONFLICT (instance_id) DO NOTHING",
    )
    .bind(instance_id)
    .bind(&cfg.provider)
    .bind(&cfg.name)
    .bind(launch_token)
    .bind(cfg.min_lifetime_secs as f64)
    .bind(actor)
    .execute(&state.db)
    .await;
}

/// Mark a terminated instance's durable row stopped.
async fn mark_instance_stopped(state: &AppState, instance_id: &str) {
    let _ = sqlx::query("UPDATE cloud_instances SET state = 'stopped' WHERE instance_id = $1")
        .bind(instance_id)
        .execute(&state.db)
        .await;
}

/// Mark any of a pool's non-stopped rows the provider no longer lists as stopped.
async fn reconcile_instances(state: &AppState, pool_name: &str, live_ids: &[String]) {
    let _ = sqlx::query(
        "UPDATE cloud_instances SET state = 'stopped' \
         WHERE pool_id = $1 AND state <> 'stopped' AND NOT (instance_id = ANY($2))",
    )
    .bind(pool_name)
    .bind(live_ids)
    .execute(&state.db)
    .await;
}

/// Instance ids in this pool whose correlated agent currently holds no running
/// work (provably idle) — the preferred termination targets. An instance that
/// never connected (agent_id NULL) is treated as idle too (it is doing nothing).
async fn idle_correlated_instances(state: &AppState, pool_name: &str) -> Vec<String> {
    let rows: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT instance_id, agent_id FROM cloud_instances \
         WHERE pool_id = $1 AND state <> 'stopped'",
    )
    .bind(pool_name)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    // Agents with at least one running task right now (via the live hub map) are
    // busy; everything else counts as idle.
    let busy: std::collections::HashSet<Uuid> = state
        .agents
        .running_task_agents()
        .await
        .into_iter()
        .collect();
    rows.into_iter()
        .filter(|(_, agent)| agent.map(|a| !busy.contains(&a)).unwrap_or(true))
        .map(|(id, _)| id)
        .collect()
}

async fn audit_scale(
    state: &AppState,
    cfg: &CloudPoolCfg,
    action: &str,
    count: i64,
    demand: &PoolDemand,
) {
    let _ = sqlx::query(
        "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
         VALUES (NULL, $1, 'cloud_pool', $2, 'ok', $3)",
    )
    .bind(action)
    .bind(&cfg.name)
    .bind(serde_json::json!({
        "provider": cfg.provider,
        "agent_pool": cfg.agent_pool,
        "count": count,
        "pending": demand.pending,
        "free": demand.free,
        "owned": demand.owned,
        "min": demand.min,
        "max": demand.max,
    }))
    .execute(&state.db)
    .await;
}
