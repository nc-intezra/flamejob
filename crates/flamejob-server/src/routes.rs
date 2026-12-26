use crate::rerun_prefill::{self, AvailableResources, ExtendStyle, RerunOverrides};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::Html;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use flamejob_api::*;
use flamejob_core::{Capability, JobState, TaskState};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use uuid::Uuid;

/// Maximum size of a single file upload accepted by `POST /files`, enforced as
/// the route's `DefaultBodyLimit` (overriding axum's 2 MB default). The handler
/// streams the body to disk, so this bounds the request, not memory. Surfaced to
/// the dashboard (via the injected config) so the ingest pane can gauge each
/// file against the per-request ceiling before uploading.
pub const MAX_FILE_UPLOAD_BYTES: usize = 8 * 1024 * 1024 * 1024; // 8 GiB

/// Compact binary-unit byte formatting (GiB/MiB/KiB) for human-facing messages,
/// matching the dashboard's `fmtBytesBin`.
fn human_bytes(n: i64) -> String {
    const GIB: i64 = 1024 * 1024 * 1024;
    const MIB: i64 = 1024 * 1024;
    const KIB: i64 = 1024;
    if n >= GIB {
        format!("{:.1} GiB", n as f64 / GIB as f64)
    } else if n >= MIB {
        format!("{:.1} MiB", n as f64 / MIB as f64)
    } else if n >= KIB {
        format!("{:.1} KiB", n as f64 / KIB as f64)
    } else {
        format!("{n} B")
    }
}

use crate::auth::{self, AuthUser};
use crate::error::AppError;
use crate::state::AppState;

/// The API on its own listener, with CORS for a dashboard on another origin.
pub fn router(state: AppState) -> Router {
    let cors = cors_layer(&state);
    api_router(state.clone())
        .merge(
            Router::new()
                .route("/metrics", get(metrics))
                .route("/openapi.json", get(openapi))
                .route("/agent/enroll", post(crate::agent::enroll))
                .route("/agent/stream", get(crate::agent::agent_stream))
                .route("/agent/files/:id", get(crate::agent::download_file))
                .with_state(state),
        )
        .layer(cors)
}

/// The API as browsers and API clients use it, without CORS: also mounted under
/// `/api` on the web listener, where the page that calls it is on the same origin.
/// `/metrics` (no sign-in) and the agent endpoints stay on the API listener only, so
/// a firewall rule for that port still covers them.
pub fn api_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/docs", get(api_docs))
        .route("/docs/rapidoc.js", get(rapidoc_js))
        .route("/devices", get(list_devices))
        .route("/devices/:name/history", get(device_history))
        .route("/agents", get(crate::agent::list_agents))
        .route("/agents/:id", delete(delete_agent))
        .route("/admin/agent-claims", post(crate::agent::create_claim))
        .route(
            "/admin/site-settings",
            get(crate::settings::get_site_settings).put(crate::settings::put_site_settings),
        )
        .route(
            "/admin/directory/config",
            get(crate::directory::routes::get_directory_config)
                .put(crate::directory::routes::put_directory_config),
        )
        .route(
            "/admin/directory/test",
            post(crate::directory::routes::test_directory),
        )
        .route(
            "/admin/directory/test-login",
            post(crate::directory::routes::test_login_directory),
        )
        .route(
            "/admin/directory/enable",
            post(crate::directory::routes::enable_directory),
        )
        .route(
            "/admin/directory/disable",
            post(crate::directory::routes::disable_directory),
        )
        .route(
            "/admin/directory/role-map",
            get(crate::directory::routes::list_role_map)
                .post(crate::directory::routes::add_role_map)
                .delete(crate::directory::routes::delete_role_map),
        )
        .route(
            "/admin/directory/grants",
            get(crate::directory::routes::list_grants)
                .post(crate::directory::routes::add_grant)
                .delete(crate::directory::routes::remove_grant),
        )
        .route(
            "/admin/directory/quotas",
            get(crate::directory::routes::list_quotas)
                .put(crate::directory::routes::put_quota)
                .delete(crate::directory::routes::delete_quota),
        )
        .route(
            "/admin/pools",
            get(crate::pools::list_pools).post(crate::pools::create_pool),
        )
        .route("/admin/pools/:id", delete(crate::pools::delete_pool))
        .route(
            "/admin/pools/:id/members",
            post(crate::pools::add_pool_member),
        )
        .route(
            "/admin/pools/:id/members/:agent_id",
            delete(crate::pools::remove_pool_member),
        )
        .route("/auth/login", post(login))
        .route("/auth/me", get(me))
        .route("/auth/api-keys", get(list_api_keys).post(create_api_key))
        .route("/auth/api-keys/:id", delete(revoke_api_key))
        .route("/jobs", get(list_jobs).post(create_job))
        .route("/jobs/args/validate", post(validate_args))
        .route("/jobs/clear", post(clear_finished_jobs))
        .route("/jobs/history", get(list_job_history))
        .route("/jobs/:id", get(get_job).patch(patch_job))
        .route("/jobs/:id/rerun", post(rerun_job))
        .route("/jobs/:id/lineage", get(job_lineage))
        .route("/jobs/:id/diagnosis", get(job_diagnosis))
        .route("/jobs/:id/tasks", get(list_job_tasks))
        .route("/jobs/:id/pause", post(pause_job))
        .route("/jobs/:id/resume", post(resume_job))
        .route("/jobs/:id/cancel", post(cancel_job))
        .route("/jobs/:id/pin", post(pin_job).delete(unpin_job))
        .route(
            "/jobs/:id/priority",
            post(crate::preempt::set_priority_override),
        )
        .route("/jobs/:id/preempt", post(crate::preempt::preempt_job))
        .route("/jobs/:id/scale", post(crate::preempt::scale_job))
        .route("/hash-types", get(list_hash_types))
        .route("/hash-types/detect", post(detect_hash_type))
        .route("/hashlists", get(list_hashlists).post(create_hashlist))
        .route("/hashlists/:id/cracked", get(list_cracked))
        .route("/hashlists/:id/sensitive", put(set_hashlist_sensitive))
        .route("/hashlists/:id/hashes", post(import_hashes))
        .route(
            "/files",
            // Wordlists are large; lift axum's 2 MB default body cap for uploads
            // (the handler streams the body to disk, so this isn't held in memory).
            get(list_files)
                .post(upload_file)
                .layer(DefaultBodyLimit::max(MAX_FILE_UPLOAD_BYTES)),
        )
        .route("/files/usage", get(storage_usage))
        .route("/cloud/status", get(cloud_status))
        .route("/files/:id", delete(delete_file))
        .route("/events", get(events))
        .route("/status/jobs", get(crate::integrations::job_status))
        .route("/results/feed", get(crate::integrations::results_feed))
        .route("/intake/hashes", post(crate::intake::hashes))
        .route("/intake/files", post(crate::intake::files))
        .route("/admin/users", post(create_user))
        .with_state(state)
}

/// CORS for the API so the browser-served dashboard (a different origin, e.g.
/// `:9443`) can call it. Bearer-token auth still gates every protected route;
/// with no configured origins we allow any (no credentials/cookies are used).
fn cors_layer(state: &AppState) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);
    let origins = &state.cfg.web.allowed_origins;
    if origins.is_empty() {
        base.allow_origin(Any)
    } else {
        let list: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| o.parse::<HeaderValue>().ok())
            .collect();
        base.allow_origin(AllowOrigin::list(list))
    }
}

/// Interactive, browseable API reference (RapiDoc) bound to `/openapi.json`.
async fn api_docs() -> Html<&'static str> {
    Html(include_str!("web/docs.html"))
}

/// RapiDoc 9.3.4 (MIT), vendored so `/docs` works on networks with no route to
/// a public CDN. Pinned by file name; see `web/vendor/` for its license notices.
const RAPIDOC_JS: &str = include_str!("web/vendor/rapidoc-9.3.4.min.js");

/// Serve the vendored RapiDoc bundle that `web/docs.html` loads as a module.
/// The content is fixed per release, so browsers may cache it for a day.
async fn rapidoc_js() -> impl axum::response::IntoResponse {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/javascript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        RAPIDOC_JS,
    )
}

// ---- meta ----

async fn healthz() -> &'static str {
    "ok"
}

async fn metrics(State(state): State<AppState>) -> String {
    state.metrics.render()
}

async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(crate::openapi::document())
}

// ---- auth ----

#[utoipa::path(
    post, path = "/auth/login", tag = "auth", request_body = LoginRequest,
    responses(
        (status = 200, description = "Issued JWT and roles", body = LoginResponse),
        (status = 401, description = "Invalid credentials")
    )
)]
async fn login(
    State(state): State<AppState>,
    Json(body): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    // Provider chain. Local/break-glass FIRST: a local account with a password
    // always works, independent of directory availability — so a misconfigured
    // or unreachable directory can never lock the local superadmin out.
    let local: Option<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE username = $1 AND NOT disabled")
            .bind(&body.username)
            .fetch_optional(&state.db)
            .await?;
    if let Some((id, Some(hash))) = &local {
        if auth::verify_password(&body.password, hash) {
            let roles = load_roles(&state, *id).await?;
            let (token, expires_at) = auth::issue_token(&state, *id, &body.username, &roles)?;
            return Ok(Json(LoginResponse {
                token,
                expires_at,
                roles,
            }));
        }
    }
    // Directory provider (AD/LDAP), when enabled. Returns Ok(None) if disabled;
    // Err (401/403) on a directory auth failure or default-deny.
    if let Some((id, username, roles)) =
        crate::directory::routes::try_directory_login(&state, &body.username, &body.password)
            .await?
    {
        let (token, expires_at) = auth::issue_token(&state, id, &username, &roles)?;
        return Ok(Json(LoginResponse {
            token,
            expires_at,
            roles,
        }));
    }
    Err(AppError::Unauthorized("invalid credentials".into()))
}

#[utoipa::path(
    get, path = "/auth/me", tag = "auth", security(("bearer" = [])),
    responses((status = 200, body = MeResponse), (status = 401, description = "Unauthenticated"))
)]
async fn me(auth: AuthUser) -> Json<MeResponse> {
    Json(MeResponse {
        id: auth.id,
        username: auth.username,
        capabilities: flamejob_core::capabilities_of(&auth.roles),
        roles: auth.roles,
    })
}

// ---- API keys (per-user, revocable) ----

/// Mint a fresh secret: `fj_` + 160 random bits (hex). Returns the full secret,
/// a non-secret display prefix, and the SHA-256 hash to store.
fn generate_api_key() -> (String, String, String) {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    let secret = format!("fj_{}", hex::encode(bytes));
    let prefix = secret[..10].to_string(); // "fj_" + first 7 hex chars
    let hash = auth::api_key_hash(&secret);
    (secret, prefix, hash)
}

#[utoipa::path(
    post, path = "/auth/api-keys", tag = "auth", security(("bearer" = [])),
    request_body = ApiKeyCreate,
    responses(
        (status = 200, description = "Key created — secret shown once", body = ApiKeyCreated),
        (status = 401, description = "Unauthenticated")
    )
)]
async fn create_api_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ApiKeyCreate>,
) -> Result<Json<ApiKeyCreated>, AppError> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("key name is required".into()));
    }
    // Default to a 1-year lifetime; `0` (or negative) means it never expires.
    let days = body.expires_in_days.unwrap_or(365);
    let expires_at = (days > 0).then(|| Utc::now() + chrono::Duration::days(days));
    let (secret, prefix, hash) = generate_api_key();
    // A key can't do more than its owner, so one that could never work is a mistake.
    match body.scope {
        KeyScope::Results => auth.require(Capability::ViewPlaintext)?,
        KeyScope::Submit => auth.require(Capability::Ingest)?,
        KeyScope::Full | KeyScope::Status => {}
    }
    let scope = auth::scope_name(body.scope);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_keys (user_id, name, prefix, key_hash, expires_at, scope, include_sensitive) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(auth.id)
    .bind(name)
    .bind(&prefix)
    .bind(&hash)
    .bind(expires_at)
    .bind(scope)
    .bind(match body.scope {
        KeyScope::Results => body.include_sensitive.unwrap_or(true),
        KeyScope::Status => body.include_sensitive.unwrap_or(false),
        KeyScope::Full | KeyScope::Submit => false,
    })
    .fetch_one(&state.db)
    .await?;
    Ok(Json(ApiKeyCreated {
        id,
        name: name.to_string(),
        prefix,
        key: secret,
        expires_at,
    }))
}

#[utoipa::path(
    get, path = "/auth/api-keys", tag = "auth", security(("bearer" = [])),
    responses(
        (status = 200, description = "The caller's keys (secrets never returned)", body = [ApiKeyView]),
        (status = 401, description = "Unauthenticated")
    )
)]
async fn list_api_keys(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<ApiKeyView>>, AppError> {
    type Row = (
        Uuid,
        String,
        String,
        chrono::DateTime<Utc>,
        Option<chrono::DateTime<Utc>>,
        Option<chrono::DateTime<Utc>>,
        bool,
        String,
        bool,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, name, prefix, created_at, expires_at, last_used_at, revoked, \
                scope, include_sensitive \
         FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC",
    )
    .bind(auth.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ApiKeyView {
                id: r.0,
                name: r.1,
                prefix: r.2,
                created_at: r.3,
                expires_at: r.4,
                last_used_at: r.5,
                revoked: r.6,
                scope: auth::parse_scope(&r.7).unwrap_or_default(),
                include_sensitive: r.8,
            })
            .collect(),
    ))
}

#[utoipa::path(
    delete, path = "/auth/api-keys/{id}", tag = "auth", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "API key id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "Not found or already revoked")
    )
)]
async fn revoke_api_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let res = sqlx::query(
        "UPDATE api_keys SET revoked = true WHERE id = $1 AND user_id = $2 AND NOT revoked",
    )
    .bind(id)
    .bind(auth.id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("api key not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn load_roles(state: &AppState, user_id: Uuid) -> Result<Vec<flamejob_core::Role>, AppError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT role::text FROM user_roles WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    Ok(rows.iter().filter_map(|(r,)| parse_role(r)).collect())
}

// ---- jobs ----

#[utoipa::path(
    get, path = "/jobs", tag = "jobs", security(("bearer" = [])),
    responses((status = 200, body = Vec<JobView>, description = "All jobs, queue order"))
)]
async fn list_jobs(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<JobView>>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let rows: Vec<JobAgg> = sqlx::query_as(&format!(
        "{JOB_SELECT} ORDER BY COALESCE(j.priority_override, j.priority), j.created_at"
    ))
    .fetch_all(&state.db)
    .await?;
    let running = running_agents_by_job(&state).await;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                let mut v = job_view(r);
                if let Some(names) = running.get(&v.id) {
                    v.running_agents = names.clone();
                }
                v
            })
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/jobs", tag = "jobs", security(("bearer" = [])), request_body = JobCreate,
    responses((status = 201, body = JobView), (status = 403, description = "Missing SubmitJobs"))
)]
async fn create_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<JobCreate>,
) -> Result<(StatusCode, Json<JobView>), AppError> {
    auth.require(Capability::SubmitJobs)?;
    // A fresh submit is a re-run with no parent / lineage. The authoritative
    // trust boundary, eligibility derivation, submit quota and INSERT all live in
    // `submit_job_core`, shared verbatim with `POST /jobs/{id}/rerun`.
    submit_job_core(
        &state,
        &auth,
        body.name,
        body.hashlist_id,
        body.attack_mode,
        body.config,
        body.priority,
        None, // not a re-run: no parent / lineage
    )
    .await
}

/// The authoritative submit core, shared by `POST /jobs` and
/// `POST /jobs/{id}/rerun`.
///
/// Resolves the job's argument config authoritatively on the server. The
/// free-form hashcat channel is appended verbatim to the hashcat argv on the
/// runner (flamejob-runner::build_args); unchecked, a SubmitJobs client could
/// override flamejob-managed flags or point hashcat at arbitrary agent files
/// (security-audit finding FJ-004), so this runs on EVERY submission — UI, raw
/// API or re-run — as the authoritative trust boundary.
///
/// In full-custom mode the typed command (`custom_raw`) is the source of truth:
/// it is parsed here, its resource NAMES resolved to ingested file ids, and `-m`
/// checked against the selected hashlist — the client-sent structured fields and
/// `attack_mode` are ignored. In structured / semi-custom mode the structured
/// fields stand and `extra_args` is allowlist-validated.
///
/// Then re-derives pool eligibility from the submitter's groups (never a client
/// field), enforces the group submit quota (429), inserts the job (optionally
/// with lineage columns, migration 0014), publishes, and returns the JobView.
/// The caller has ALREADY checked `SubmitJobs`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit_job_core(
    state: &AppState,
    auth: &AuthUser,
    name: String,
    hashlist_id: Uuid,
    attack_mode: i16,
    config: JobConfig,
    priority: Option<i32>,
    lineage: Option<(Uuid, &str)>, // (parent_job_id, lineage_kind)
) -> Result<(StatusCode, Json<JobView>), AppError> {
    let (effective_attack_mode, config_json) = match config.arg_mode {
        ArgMode::FullCustom => {
            let raw = config
                .custom_raw
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest("full-custom mode requires a command in custom_raw".into())
                })?;
            let tokens = crate::hcargs::tokenize(&raw);
            let parsed = crate::hcargs::parse_full(&tokens);
            if !parsed.ok {
                return Err(AppError::BadRequest(parsed.error_summary()));
            }
            let attack_mode = parsed
                .attack_mode
                .ok_or_else(|| AppError::BadRequest("missing attack mode".into()))?;
            if let Some(ht) = parsed.hash_type {
                let hlt: Option<i32> =
                    sqlx::query_scalar("SELECT hash_type FROM hashlists WHERE id = $1")
                        .bind(hashlist_id)
                        .fetch_optional(&state.db)
                        .await?;
                match hlt {
                    None => return Err(AppError::BadRequest("hashlist not found".into())),
                    Some(hlt) if hlt != ht => {
                        return Err(AppError::BadRequest(format!(
                            "-m {ht} doesn't match the selected hashlist's hash type ({hlt})"
                        )))
                    }
                    _ => {}
                }
            }
            let wordlist_file_id = match &parsed.wordlist {
                Some(r) => Some(resolve_one(&state.db, r, "wordlist").await?),
                None => None,
            };
            let wordlist_file_id2 = match &parsed.wordlist2 {
                Some(r) => Some(resolve_one(&state.db, r, "wordlist").await?),
                None => None,
            };
            let mut rule_file_ids = Vec::new();
            for r in &parsed.rules {
                rule_file_ids.push(resolve_one(&state.db, r, "rule").await?);
            }
            let cfg = JobConfig {
                wordlist_file_id,
                wordlist_file_id2,
                rule_file_ids,
                mask: parsed.mask,
                extra_args: parsed.extra_args,
                custom_raw: Some(raw),
                arg_mode: ArgMode::FullCustom,
                // Fan-out is scheduling policy, not part of the typed command —
                // carry the submitted/inherited value through the full-custom
                // rebuild (default Spread).
                fanout: config.fanout,
                // Burst is runtime scaling policy, likewise not in the typed
                // command; carry the submitted value through (default None).
                burst: config.burst,
            };
            let json =
                serde_json::to_value(&cfg).map_err(|e| AppError::BadRequest(e.to_string()))?;
            (attack_mode, json)
        }
        _ => {
            // The structured form names its inputs directly, so check the attack
            // has what it needs here rather than failing later in the scheduler.
            rerun_prefill::check_attack_inputs(
                attack_mode,
                AvailableResources {
                    has_wordlist1: config.wordlist_file_id.is_some(),
                    has_wordlist2: config.wordlist_file_id2.is_some(),
                    has_mask: config
                        .mask
                        .as_deref()
                        .map(|m| !m.trim().is_empty())
                        .unwrap_or(false),
                },
                !config.rule_file_ids.is_empty(),
            )
            .map_err(AppError::BadRequest)?;
            let report =
                crate::hcargs::validate(&config.extra_args, &crate::hcargs::Ctx { attack_mode });
            if !report.ok {
                return Err(AppError::BadRequest(report.error_summary()));
            }
            let json =
                serde_json::to_value(&config).map_err(|e| AppError::BadRequest(e.to_string()))?;
            (attack_mode, json)
        }
    };
    let id = Uuid::new_v4();
    let priority = priority.unwrap_or(100);
    // Server-derived pool eligibility (v2.0): from the owner's verified cached
    // group SIDs, never a client field. Rejects a directory user with no granted
    // pool once pools exist; unrestricted for local users / no-pools deployments.
    // (The same call, so a re-run inherits the SAME 403 no-authorized-agents path.)
    let (owner_group_sid, eligible_pool_ids) =
        crate::pools::compute_eligibility(state, auth.id).await?;
    // Per-group submit backpressure (PR3): cap a group's queued+running jobs. A
    // re-run counts against the owner's quota exactly like a fresh submit.
    if let Some(g) = &owner_group_sid {
        let max: Option<Option<i32>> =
            sqlx::query_scalar("SELECT max_submit_jobs FROM group_quota WHERE group_sid = $1")
                .bind(g)
                .fetch_optional(&state.db)
                .await?;
        if let Some(Some(m)) = max {
            let active: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM jobs WHERE owner_group_sid = $1 \
                 AND state IN ('queued','assigned','running')",
            )
            .bind(g)
            .fetch_one(&state.db)
            .await?;
            if active >= m as i64 {
                return Err(AppError::TooManyRequests(format!(
                    "your group's submit limit is reached ({m} queued/running jobs) — wait for one to finish"
                )));
            }
        }
    }
    // INSERT — with lineage columns when this is a re-run (migration 0014).
    let (parent_id, lineage_kind) = match lineage {
        Some((p, k)) => (Some(p), Some(k.to_string())),
        None => (None, None),
    };
    sqlx::query(
        "INSERT INTO jobs (id, name, owner_user_id, hashlist_id, attack_mode, config, priority, \
                           owner_group_sid, eligible_pool_ids, parent_job_id, lineage_kind) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(id)
    .bind(&name)
    .bind(auth.id)
    .bind(hashlist_id)
    .bind(effective_attack_mode)
    .bind(config_json)
    .bind(priority)
    .bind(&owner_group_sid)
    .bind(&eligible_pool_ids)
    .bind(parent_id)
    .bind(&lineage_kind)
    .execute(&state.db)
    .await?;
    let (total, hash_type): (i32, Option<i32>) =
        sqlx::query_as("SELECT total, hash_type FROM hashlists WHERE id = $1")
            .bind(hashlist_id)
            .fetch_optional(&state.db)
            .await?
            .unwrap_or((0, None));
    state.publish(Event::JobUpdated {
        job_id: id,
        state: JobState::Queued,
    });
    // Wake the scheduler so fan-out at t=0 fires promptly instead of waiting for
    // the next backstop tick (v2.7.0 Phase 2).
    state.agents.dispatch.notify_one();
    let view = JobView {
        id,
        name,
        hashlist_id,
        hash_type,
        hash_type_name: type_name(hash_type),
        state: JobState::Queued,
        priority,
        priority_override: None,
        preempt_state: None,
        created_at: Utc::now(),
        est_completion: None,
        progress: 0.0,
        speed: 0,
        cracked: 0,
        total,
        pinned_agent_id: None,
        pinned_agent: None,
        running_agents: Vec::new(),
        parent_job_id: parent_id,
        owner: Some(auth.username.clone()),
        started_at: None,
        finished_at: None,
    };
    Ok((StatusCode::CREATED, Json(view)))
}

/// Default custom-charset cardinalities for the preview when the job defined none
/// (so a mask using `?1..?4` without a definition reports an indeterminate K).
const NO_CUSTOM_CARDS: [u64; 4] = [0, 0, 0, 0];

#[utoipa::path(
    post, path = "/jobs/{id}/rerun", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Parent job id")),
    request_body = RerunRequest,
    responses(
        (status = 201, body = RerunResponse, description = "Clone created"),
        (status = 200, body = RerunResponse, description = "Preview only (no job created)"),
        (status = 400, description = "Bad override (e.g. mode escalation missing a resource)"),
        (status = 403, description = "Missing SubmitJobs, or no authorized agent pools"),
        (status = 404, description = "Parent job not found"),
        (status = 429, description = "Group submit quota reached")
    )
)]
async fn rerun_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(parent_id): Path<Uuid>,
    Json(body): Json<RerunRequest>,
) -> Result<(StatusCode, Json<RerunResponse>), AppError> {
    // A re-run IS a submit.
    auth.require(Capability::SubmitJobs)?;

    // --- Load the parent job's persisted config + attack_mode + hashlist/name ----
    let row: Option<(serde_json::Value, i16, Uuid, String, i32)> = sqlx::query_as(
        "SELECT j.config, j.attack_mode, j.hashlist_id, j.name, h.hash_type \
         FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1",
    )
    .bind(parent_id)
    .fetch_optional(&state.db)
    .await?;
    let (parent_cfg_json, parent_attack_mode, hashlist_id, parent_name, hash_type) =
        row.ok_or_else(|| AppError::NotFound("parent job not found".into()))?;
    let parent_cfg: JobConfig = serde_json::from_value(parent_cfg_json)
        .map_err(|e| AppError::Internal(format!("corrupt parent config: {e}")))?;

    // --- Merge overrides (pure) --------------------------------------------------
    let ov = RerunOverrides {
        attack_mode: body.attack_mode,
        mask: body.mask.clone(),
        arg_mode: body.arg_mode,
        custom_raw: body.custom_raw.clone(),
        wordlist_file_id: body.wordlist_file_id,
        wordlist_file_id2: body.wordlist_file_id2,
        rule_file_ids: body.rule_file_ids.clone(),
        extra_args: body.extra_args.clone(),
        extend: body.extend_to_len.is_some(),
    };
    // A wordlist named in the body must be an ingested wordlist file.
    for wid in [body.wordlist_file_id, body.wordlist_file_id2]
        .into_iter()
        .flatten()
    {
        let kind: Option<String> = sqlx::query_scalar("SELECT kind::text FROM files WHERE id = $1")
            .bind(wid)
            .fetch_optional(&state.db)
            .await?;
        match kind.as_deref() {
            Some("wordlist") => {}
            Some(k) => {
                return Err(AppError::BadRequest(format!(
                    "file {wid} is a {k}, not a wordlist"
                )))
            }
            None => return Err(AppError::BadRequest(format!("wordlist {wid} not found"))),
        }
    }
    let (mut cfg, attack_mode) = rerun_prefill::merge_config(&parent_cfg, parent_attack_mode, &ov);
    if let Some(rules) = &body.rule_file_ids {
        if body.custom_raw.is_some() || body.arg_mode == Some(ArgMode::FullCustom) {
            return Err(AppError::BadRequest(
                "rule_file_ids can't be combined with a full command — put the rules in custom_raw with -r".into(),
            ));
        }
        // Refuse here so a preview says so too, rather than dropping them below.
        if !rules.is_empty() && attack_mode != 0 {
            return Err(AppError::BadRequest(format!(
                "rule files can only be used with a wordlist attack (-a 0), not -a {attack_mode}"
            )));
        }
    }
    // Changing the attack drops the parent's inputs the new attack does not
    // use, so the clone's stored config says what it actually runs (rules only
    // apply to -a 0; a mask means nothing to a pure wordlist attack; and so on).
    // Full-custom carries its inputs in the typed command, so it is left alone.
    if attack_mode != parent_attack_mode && cfg.arg_mode != ArgMode::FullCustom {
        let (uses_w1, uses_w2, uses_mask) = match attack_mode {
            0 => (true, false, false),
            1 => (true, true, false),
            3 => (false, false, true),
            6 | 7 => (true, false, true),
            _ => (true, true, true),
        };
        if !uses_w1 {
            cfg.wordlist_file_id = None;
        }
        if !uses_w2 {
            cfg.wordlist_file_id2 = None;
        }
        if !uses_mask {
            cfg.mask = None;
        }
        if attack_mode != 0 {
            cfg.rule_file_ids.clear();
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    // Likewise the inherited flags the new attack can't take (--increment and
    // custom charsets need a mask attack, -j/-k a combinator), which the submit
    // would refuse. Flags sent in this request are left for it to judge.
    if attack_mode != parent_attack_mode
        && cfg.arg_mode != ArgMode::FullCustom
        && body.extra_args.is_none()
    {
        let (kept, dropped) = crate::hcargs::split_inapplicable(&cfg.extra_args, attack_mode);
        if !dropped.is_empty() {
            let needs_charset = cfg.mask.as_deref().is_some_and(|m| {
                rerun_prefill::parse_mask(m)
                    .iter()
                    .any(|t| matches!(t, rerun_prefill::MaskToken::Custom(_)))
            });
            if needs_charset {
                return Err(AppError::BadRequest(format!(
                    "the mask uses a custom charset (?1 to ?4), which only works with a mask attack (-a 3), not -a {attack_mode}; enter a mask without one"
                )));
            }
            warnings.push(format!(
                "flags that don't apply to -a {attack_mode} are left out: {}",
                dropped.join(" ")
            ));
            cfg.extra_args = kept;
        }
    }
    // Rule files: one named in the body must be an ingested rule file. An
    // inherited one may have been deleted since the parent ran; the scheduler
    // skips a missing rule file, so say so instead of running it differently in
    // silence. (A full-custom command names its own files, checked on submit.)
    if !cfg.rule_file_ids.is_empty() && cfg.arg_mode != ArgMode::FullCustom {
        let kinds: std::collections::HashMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, kind::text FROM files WHERE id = ANY($1)",
        )
        .bind(&cfg.rule_file_ids)
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .collect();
        for rid in &cfg.rule_file_ids {
            match kinds.get(rid).map(String::as_str) {
                Some("rule") => {}
                Some(k) if body.rule_file_ids.is_some() => {
                    return Err(AppError::BadRequest(format!(
                        "file {rid} is a {k}, not a rule file"
                    )))
                }
                None if body.rule_file_ids.is_some() => {
                    return Err(AppError::BadRequest(format!("rule file {rid} not found")))
                }
                None => warnings.push(format!(
                    "this job's rule file {rid} has been deleted; the new job would run without it"
                )),
                Some(_) => {}
            }
        }
    }
    let mut provenance: Option<String> = None;
    let mut new_keyspace_preview: Option<String> = None;

    // --- Anti-redundancy transform (pure); only when extend_to_len is set and the
    //     caller did NOT give an explicit mask override, and we are NOT full-custom
    //     (full-custom carries the mask inside custom_raw, which the operator edits).
    if let Some(new_len) = body.extend_to_len {
        if body.mask.is_none() && cfg.arg_mode != ArgMode::FullCustom {
            let parent_mask = parent_cfg
                .mask
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("parent job has no mask to extend".into()))?;
            let style = if body.extend_increment {
                ExtendStyle::IncrementFrom
            } else {
                ExtendStyle::LengthOnly
            };
            let prev = rerun_prefill::plan_length_extension(
                parent_mask,
                new_len,
                style,
                &NO_CUSTOM_CARDS,
                &format!("#{parent_id}"),
            )
            .map_err(AppError::BadRequest)?;
            // Apply the plan to the clone's config. The parent's own increment
            // flags would search the shorter lengths again, so they go first.
            cfg.extra_args = crate::hcargs::without_increment(&cfg.extra_args);
            match &prev.plan {
                rerun_prefill::AntiRedundancyPlan::LengthOnlyMask { mask, extra_args }
                | rerun_prefill::AntiRedundancyPlan::IncrementFrom {
                    mask, extra_args, ..
                } => {
                    cfg.mask = Some(mask.clone());
                    cfg.extra_args.extend(extra_args.iter().cloned());
                }
            }
            provenance = Some(prev.provenance);
            new_keyspace_preview = prev.new_keyspace.map(|k| k.to_string());
        }
    }
    // If no transform ran but we can preview the (possibly overridden) mask's K:
    if new_keyspace_preview.is_none() {
        if let Some(m) = &cfg.mask {
            new_keyspace_preview =
                rerun_prefill::mask_keyspace(m, &NO_CUSTOM_CARDS).map(|k| k.to_string());
        }
    }

    // --- Mode-escalation arity precondition (pure) → 400 ------------------------
    if body.attack_mode.is_some() && attack_mode != parent_attack_mode {
        let avail = AvailableResources {
            has_wordlist1: cfg.wordlist_file_id.is_some(),
            has_wordlist2: cfg.wordlist_file_id2.is_some(),
            has_mask: cfg.mask.as_deref().map(|m| !m.is_empty()).unwrap_or(false),
        };
        if cfg.arg_mode != ArgMode::FullCustom {
            rerun_prefill::check_attack_inputs(attack_mode, avail, !cfg.rule_file_ids.is_empty())
                .map_err(AppError::BadRequest)?;
        }
        // Re-order positionals for the new mode (single source of truth), so the
        // ordering stays single-sourced with the runner/control plane.
        let _ = flamejob_core::order_positionals(
            attack_mode,
            cfg.wordlist_file_id.map(|id| id.to_string()),
            cfg.wordlist_file_id2.map(|id| id.to_string()),
            cfg.mask.clone(),
        );
    }

    // --- `-O` candidate-length cap warning (pure; never blocks) -----------------
    let optimized = cfg
        .extra_args
        .iter()
        .any(|a| a == "-O" || a == "--optimized-kernel-enable");
    if let Some(w) = rerun_prefill::optimized_cap_warning(
        attack_mode,
        cfg.mask.as_deref(),
        optimized,
        Some(hash_type),
    ) {
        warnings.push(w);
    }

    let effective_mask = cfg.mask.clone();
    let effective_rule_file_ids = cfg.rule_file_ids.clone();

    // --- Preview short-circuit (no job created) ---------------------------------
    if body.preview {
        return Ok((
            StatusCode::OK,
            Json(RerunResponse {
                job: None,
                effective_mask,
                effective_rule_file_ids,
                new_keyspace_preview,
                provenance,
                warnings,
            }),
        ));
    }

    // --- Create via the shared submit core (429/403/quota/trust-boundary reused) -
    let name = body
        .name
        .clone()
        .unwrap_or_else(|| format!("{parent_name} (re-run)"));
    let lineage_kind = if body.extend_to_len.is_some() {
        "extend"
    } else {
        "rerun"
    };
    let (_code, Json(job)) = submit_job_core(
        &state,
        &auth,
        name,
        hashlist_id,
        attack_mode,
        cfg,
        None, // default priority
        Some((parent_id, lineage_kind)),
    )
    .await?;

    // Audit the privileged mutation (who / what / parent → child / reason).
    let _ = sqlx::query(
        "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
         VALUES ($1, 'job.rerun', 'job', $2, 'ok', $3)",
    )
    .bind(auth.id)
    .bind(job.id.to_string())
    .bind(serde_json::json!({
        "parent_job_id": parent_id.to_string(),
        "lineage_kind": lineage_kind,
        "reason": body.reason.as_deref().unwrap_or(""),
    }))
    .execute(&state.db)
    .await;

    Ok((
        StatusCode::CREATED,
        Json(RerunResponse {
            job: Some(job),
            effective_mask,
            effective_rule_file_ids,
            new_keyspace_preview,
            provenance,
            warnings,
        }),
    ))
}

#[utoipa::path(
    get, path = "/jobs/{id}/lineage", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses(
        (status = 200, body = LineageView),
        (status = 403, description = "Missing ViewJobs"),
        (status = 404, description = "Job not found")
    )
)]
async fn job_lineage(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<LineageView>, AppError> {
    auth.require(Capability::ViewJobs)?;

    // Confirm the job exists (404 otherwise).
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    exists.ok_or_else(|| AppError::NotFound("job not found".into()))?;

    // Walk the parent chain with a recursive CTE (bounded; FK keeps it acyclic).
    // Each row carries the fields we summarise; ordering is handled by the pure
    // `order_ancestry` helper so the walk logic is unit-tested without Postgres.
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        String,
        i16,
        serde_json::Value,
        Option<Uuid>,
        Option<String>,
        i32,
    )> = sqlx::query_as(
        "WITH RECURSIVE chain AS ( \
               SELECT j.id, j.name, j.attack_mode, j.config, j.parent_job_id, j.lineage_kind, \
                      h.hash_type \
                 FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1 \
               UNION ALL \
               SELECT j.id, j.name, j.attack_mode, j.config, j.parent_job_id, j.lineage_kind, \
                      h.hash_type \
                 FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id \
                 JOIN chain c ON j.id = c.parent_job_id \
             ) SELECT id, name, attack_mode, config, parent_job_id, lineage_kind, hash_type \
               FROM chain",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;

    // Index rows and derive the ordered ancestry (pure).
    use std::collections::HashMap;
    let mut by_id: HashMap<Uuid, _> = HashMap::new();
    let mut parent_of: HashMap<Uuid, Option<Uuid>> = HashMap::new();
    for r in rows {
        parent_of.insert(r.0, r.4);
        by_id.insert(r.0, r);
    }
    let order = rerun_prefill::order_ancestry(id, &parent_of);

    let ancestry = order
        .into_iter()
        .filter_map(|aid| by_id.get(&aid))
        .map(|(aid, name, am, cfg_json, parent, kind, _ht)| {
            let cfg: JobConfig =
                serde_json::from_value(cfg_json.clone()).unwrap_or_else(|_| JobConfig {
                    wordlist_file_id: None,
                    wordlist_file_id2: None,
                    rule_file_ids: vec![],
                    mask: None,
                    extra_args: vec![],
                    custom_raw: None,
                    arg_mode: ArgMode::Structured,
                    fanout: FanoutMode::Spread,
                    burst: None,
                });
            let searched = cfg
                .mask
                .as_deref()
                .and_then(|m| rerun_prefill::mask_keyspace(m, &NO_CUSTOM_CARDS))
                .map(|k| k.to_string());
            let config_summary = summarize_config(&cfg, *am);
            LineageEntry {
                id: *aid,
                name: name.clone(),
                attack_mode: *am,
                config_summary,
                mask: cfg.mask,
                rule_file_ids: cfg.rule_file_ids,
                searched_keyspace: searched,
                parent_job_id: *parent,
                lineage_kind: kind.clone(),
            }
        })
        .collect();

    // Direct children: jobs re-run or extended from this one, oldest first.
    #[allow(clippy::type_complexity)]
    let child_rows: Vec<(
        Uuid,
        String,
        i16,
        serde_json::Value,
        Option<Uuid>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, name, attack_mode, config, parent_job_id, lineage_kind \
               FROM jobs WHERE parent_job_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let children = child_rows
        .into_iter()
        .map(|(cid, name, am, cfg_json, parent, kind)| {
            let cfg: Option<JobConfig> = serde_json::from_value(cfg_json).ok();
            let searched_keyspace = cfg
                .as_ref()
                .and_then(|c| c.mask.as_deref())
                .and_then(|m| rerun_prefill::mask_keyspace(m, &NO_CUSTOM_CARDS))
                .map(|k| k.to_string());
            let config_summary = match &cfg {
                Some(c) => summarize_config(c, am),
                None => format!("-a {am}"),
            };
            LineageEntry {
                id: cid,
                name,
                attack_mode: am,
                config_summary,
                mask: cfg.as_ref().and_then(|c| c.mask.clone()),
                rule_file_ids: cfg.map(|c| c.rule_file_ids).unwrap_or_default(),
                searched_keyspace,
                parent_job_id: parent,
                lineage_kind: kind,
            }
        })
        .collect();

    Ok(Json(LineageView {
        job_id: id,
        ancestry,
        children,
    }))
}

/// A one-line key-config summary for the lineage view.
fn summarize_config(cfg: &JobConfig, attack_mode: i16) -> String {
    let mut parts = vec![format!("-a {attack_mode}")];
    if let Some(m) = &cfg.mask {
        parts.push(format!("mask={m}"));
    }
    if cfg.wordlist_file_id.is_some() {
        parts.push("wordlist".into());
    }
    if cfg.wordlist_file_id2.is_some() {
        parts.push("wordlist2".into());
    }
    if !cfg.rule_file_ids.is_empty() {
        parts.push(format!("{} rule(s)", cfg.rule_file_ids.len()));
    }
    if !cfg.extra_args.is_empty() {
        parts.push(format!("+{} tuning flag(s)", cfg.extra_args.len()));
    }
    parts.join(" ")
}

/// Outcome of resolving a typed resource reference to an ingested file.
enum ResolveOutcome {
    Resolved(Uuid),
    Ambiguous,
    NotFound,
    WrongKind,
}

/// Resolve a full-custom resource reference (a name, or an `@kind:<id>`
/// reference) to an ingested file id of the expected `kind` ("wordlist" /
/// "rule"). Names are not unique, so a name matching several files is
/// `Ambiguous` — the caller must disambiguate with `@kind:<id>`.
async fn resolve_resource(
    db: &flamejob_db::Db,
    rref: &crate::hcargs::ResourceRef,
    kind: &str,
) -> Result<ResolveOutcome, AppError> {
    if let Some(id) = rref.explicit_id {
        let k: Option<String> = sqlx::query_scalar("SELECT kind::text FROM files WHERE id = $1")
            .bind(id)
            .fetch_optional(db)
            .await?;
        return Ok(match k {
            None => ResolveOutcome::NotFound,
            Some(k) if k == kind => ResolveOutcome::Resolved(id),
            Some(_) => ResolveOutcome::WrongKind,
        });
    }
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM files WHERE name = $1 AND kind::text = $2")
            .bind(&rref.raw)
            .bind(kind)
            .fetch_all(db)
            .await?;
    Ok(match ids.len() {
        0 => ResolveOutcome::NotFound,
        1 => ResolveOutcome::Resolved(ids[0]),
        _ => ResolveOutcome::Ambiguous,
    })
}

/// Resolve a reference to a single file id, turning anything but a clean hit
/// into a `400` with actionable guidance. Used at submit time.
pub(crate) async fn resolve_one(
    db: &flamejob_db::Db,
    rref: &crate::hcargs::ResourceRef,
    kind: &str,
) -> Result<Uuid, AppError> {
    match resolve_resource(db, rref, kind).await? {
        ResolveOutcome::Resolved(id) => Ok(id),
        ResolveOutcome::NotFound => Err(AppError::BadRequest(format!(
            "no ingested {kind} named `{}` — upload it first, or reference it as @{kind}:<id>",
            rref.raw
        ))),
        ResolveOutcome::Ambiguous => Err(AppError::BadRequest(format!(
            "`{}` matches more than one ingested {kind} — disambiguate with @{kind}:<id>",
            rref.raw
        ))),
        ResolveOutcome::WrongKind => Err(AppError::BadRequest(format!(
            "`{}` is not a {kind}",
            rref.raw
        ))),
    }
}

/// Resolve a reference for the live endpoint, reporting the outcome as a status
/// string instead of failing — so the UI can show each derived resource.
async fn resolve_status(
    db: &flamejob_db::Db,
    rref: &crate::hcargs::ResourceRef,
    kind: &str,
) -> Result<ResolvedResource, AppError> {
    let (file_id, status) = match resolve_resource(db, rref, kind).await? {
        ResolveOutcome::Resolved(id) => (Some(id), "resolved"),
        ResolveOutcome::Ambiguous => (None, "ambiguous"),
        ResolveOutcome::NotFound => (None, "not_found"),
        ResolveOutcome::WrongKind => (None, "wrong_kind"),
    };
    Ok(ResolvedResource {
        raw: rref.raw.clone(),
        file_id,
        status: status.to_string(),
    })
}

/// POST /jobs/args/validate — live-validate a custom hashcat argument string
/// (the "custom cracking method" field), returning per-token diagnostics and a
/// preview of the effective command. Semi-custom mode validates the added
/// tuning flags; full-custom mode parses the whole command, resolves its
/// resources against the caller's ingested files, and returns the derived
/// config for the UI's read-only dropdowns. Side-effect free; the authoritative
/// check runs again in `create_job`. Gated on `SubmitJobs`.
#[utoipa::path(
    post, path = "/jobs/args/validate", tag = "jobs", security(("bearer" = [])),
    request_body = ArgValidateRequest,
    responses(
        (status = 200, body = ArgValidateResponse, description = "Validation verdict (no side effects)"),
        (status = 403, description = "Missing SubmitJobs")
    )
)]
async fn validate_args(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ArgValidateRequest>,
) -> Result<Json<ArgValidateResponse>, AppError> {
    auth.require(Capability::SubmitJobs)?;
    let tokens = crate::hcargs::tokenize(&body.raw);

    if let ArgMode::FullCustom = body.mode {
        let parsed = crate::hcargs::parse_full(&tokens);
        let mut ok = parsed.ok;
        let mut errors: Vec<ArgDiagnostic> = parsed
            .errors
            .iter()
            .map(|d| ArgDiagnostic {
                index: d.index,
                token: d.token.clone(),
                reason: d.reason.clone(),
            })
            .collect();

        // -m vs the selected hashlist (only checkable when a hashlist is given).
        if let (Some(ht), Some(hid)) = (parsed.hash_type, body.hashlist_id) {
            let hlt: Option<i32> =
                sqlx::query_scalar("SELECT hash_type FROM hashlists WHERE id = $1")
                    .bind(hid)
                    .fetch_optional(&state.db)
                    .await?;
            if let Some(hlt) = hlt {
                if hlt != ht {
                    ok = false;
                    errors.push(ArgDiagnostic {
                        index: 0,
                        token: format!("-m {ht}"),
                        reason: format!("doesn't match the selected hashlist's hash type ({hlt})"),
                    });
                }
            }
        }

        // Resolve resources for the derived dropdowns; unresolved ⇒ not ok.
        let wordlist = match &parsed.wordlist {
            Some(r) => Some(resolve_status(&state.db, r, "wordlist").await?),
            None => None,
        };
        let wordlist2 = match &parsed.wordlist2 {
            Some(r) => Some(resolve_status(&state.db, r, "wordlist").await?),
            None => None,
        };
        let mut rules = Vec::new();
        for r in &parsed.rules {
            rules.push(resolve_status(&state.db, r, "rule").await?);
        }
        for res in wordlist.iter().chain(wordlist2.iter()).chain(rules.iter()) {
            if res.status != "resolved" {
                ok = false;
                errors.push(ArgDiagnostic {
                    index: 0,
                    token: res.raw.clone(),
                    reason: format!(
                        "{} — reference an ingested file by name, or as @kind:<id>",
                        res.status.replace('_', " ")
                    ),
                });
            }
        }

        let am = parsed.attack_mode.unwrap_or(0);
        let mut effective_preview: Vec<String> = vec![
            "hashcat".into(),
            "-m".into(),
            parsed
                .hash_type
                .map(|h| h.to_string())
                .unwrap_or_else(|| "<from hashlist>".into()),
            "-a".into(),
            am.to_string(),
        ];
        // Order the positionals exactly as the runner will (same helper).
        let (p1, p2) = flamejob_core::order_positionals(
            am,
            parsed.wordlist.as_ref().map(|r| r.raw.clone()),
            parsed.wordlist2.as_ref().map(|r| r.raw.clone()),
            parsed.mask.clone(),
        );
        if let Some(x) = p1 {
            effective_preview.push(x);
        }
        if let Some(x) = p2 {
            effective_preview.push(x);
        }
        for r in &parsed.rules {
            effective_preview.push("-r".into());
            effective_preview.push(r.raw.clone());
        }
        effective_preview.push("--session=<id>".into());
        effective_preview.push("--outfile=<managed>".into());
        effective_preview.push("--quiet".into());
        effective_preview.extend(parsed.extra_args.clone());

        let derived = DerivedConfig {
            attack_mode: am,
            hash_type: parsed.hash_type,
            wordlist,
            wordlist2,
            rules,
            mask: parsed.mask.clone(),
        };

        return Ok(Json(ArgValidateResponse {
            ok,
            normalized: parsed.extra_args,
            effective_preview,
            errors,
            derived: Some(derived),
        }));
    }

    // Semi-custom (and structured): validate the added tuning flags only.
    let report = crate::hcargs::validate(
        &tokens,
        &crate::hcargs::Ctx {
            attack_mode: body.attack_mode,
        },
    );
    let effective_preview = crate::hcargs::effective_preview(body.attack_mode, &report.normalized);
    Ok(Json(ArgValidateResponse {
        ok: report.ok,
        normalized: report.normalized,
        effective_preview,
        errors: report
            .errors
            .into_iter()
            .map(|d| ArgDiagnostic {
                index: d.index,
                token: d.token,
                reason: d.reason,
            })
            .collect(),
        derived: None,
    }))
}

/// POST /jobs/clear — remove all finished jobs (and, by cascade, their tasks)
/// from the queue. Cracked hashes and hashlists are untouched. Before deleting,
/// each finished job is recorded in `job_history` so it stays visible in the
/// dashboard's "Completed" tab and its cracked plaintext remains reachable via
/// the preserved `hashlist_id`. Requires `SubmitJobs` (superadmin and operator).
#[utoipa::path(
    post, path = "/jobs/clear", tag = "jobs", security(("bearer" = [])),
    responses(
        (status = 200, body = ClearedJobs, description = "Finished jobs removed"),
        (status = 403, description = "Missing SubmitJobs")
    )
)]
async fn clear_finished_jobs(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<ClearedJobs>, AppError> {
    auth.require(Capability::SubmitJobs)?;
    // Archive finished jobs into the durable history BEFORE deleting them, so the
    // "Completed" tab can still find them and re-open their cracked hashes. Done
    // in a transaction with the delete so a job is never lost without a matching
    // history row. Re-clearing a previously archived id refreshes its snapshot.
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO job_history \
           (id, name, hashlist_id, owner_user_id, attack_mode, state, created_at, finished_at, error) \
         SELECT id, name, hashlist_id, owner_user_id, attack_mode, state, created_at, finished_at, error \
         FROM jobs WHERE state IN ('completed','exhausted','cancelled','error') \
         ON CONFLICT (id) DO UPDATE SET \
           state = EXCLUDED.state, finished_at = EXCLUDED.finished_at, error = EXCLUDED.error, \
           archived_at = now()",
    )
    .execute(&mut *tx)
    .await?;
    let cleared = sqlx::query(
        "DELETE FROM jobs WHERE state IN ('completed','exhausted','cancelled','error')",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected() as i64;
    tx.commit().await?;
    tracing::info!(user = %auth.username, cleared, "cleared finished jobs (archived to history)");
    Ok(Json(ClearedJobs { cleared }))
}

/// GET /jobs/history — finished jobs for the dashboard's "Completed" tab.
///
/// Returns the union of (a) jobs still in the live queue in a terminal state and
/// (b) jobs that were cleared and now live only in `job_history`. Cracked/total
/// counts are read live from the hashlist in both cases, so a completed job's
/// cracked evidence stays accurate and reachable (via `hashlist_id`) even after
/// the live job row is gone. Requires `ViewJobs`; seeing the plaintext itself
/// still requires `ViewPlaintext` on `/hashlists/{id}/cracked`.
#[utoipa::path(
    get, path = "/jobs/history", tag = "jobs", security(("bearer" = [])),
    responses(
        (status = 200, body = Vec<JobHistoryView>, description = "Finished jobs, newest first"),
        (status = 403, description = "Missing ViewJobs")
    )
)]
async fn list_job_history(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<flamejob_api::JobHistoryView>>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let rows: Vec<JobHistAgg> = sqlx::query_as(
        "SELECT j.id, j.name, j.hashlist_id, j.state::text, h.cracked, h.total, \
                j.created_at, j.finished_at, false AS archived, h.hash_type, \
                (SELECT username FROM users WHERE id = j.owner_user_id) AS owner \
           FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id \
          WHERE j.state IN ('completed','exhausted','cancelled','error') \
         UNION ALL \
         SELECT a.id, a.name, a.hashlist_id, a.state::text, h.cracked, h.total, \
                a.created_at, a.finished_at, true AS archived, h.hash_type, \
                (SELECT username FROM users WHERE id = a.owner_user_id) \
           FROM job_history a JOIN hashlists h ON h.id = a.hashlist_id \
          WHERE a.id NOT IN (SELECT id FROM jobs) \
          ORDER BY finished_at DESC NULLS LAST, created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;
    let out = rows
        .into_iter()
        .map(|r| flamejob_api::JobHistoryView {
            id: r.0,
            name: r.1,
            hashlist_id: r.2,
            hash_type: Some(r.9),
            hash_type_name: type_name(Some(r.9)),
            state: parse_job_state(&r.3),
            cracked: r.4,
            total: r.5,
            created_at: r.6,
            finished_at: r.7,
            archived: r.8,
            owner: r.10,
        })
        .collect();
    Ok(Json(out))
}

type JobHistAgg = (
    Uuid,
    String,
    Uuid,
    String,
    i32,
    i32,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    bool,
    i32,
    Option<String>,
);

#[utoipa::path(
    get, path = "/jobs/{id}", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 200, body = JobView), (status = 404, description = "Not found"))
)]
async fn get_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<JobView>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let row: Option<JobAgg> = sqlx::query_as(&format!("{JOB_SELECT} WHERE j.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let row = row.ok_or_else(|| AppError::NotFound("job not found".into()))?;
    let mut v = job_view(row);
    if let Some(names) = running_agents_by_job(&state).await.get(&v.id) {
        v.running_agents = names.clone();
    }
    Ok(Json(v))
}

/// GET /jobs/{id}/diagnosis — why a job failed and what to try.
///
/// Reads the job's error and the last failure of each chunk that failed (the
/// runner keeps hashcat's exit code and last output lines, hash material
/// redacted), and runs them through `flamejob_core::diagnose`. Works for jobs in
/// the live queue and for cleared (archived) jobs; an archived job keeps only
/// its job-level error. Requires `ViewJobs`.
#[utoipa::path(
    get, path = "/jobs/{id}/diagnosis", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses(
        (status = 200, body = flamejob_api::JobDiagnosis),
        (status = 403, description = "Missing ViewJobs"),
        (status = 404, description = "Not found")
    )
)]
async fn job_diagnosis(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<flamejob_api::JobDiagnosis>, AppError> {
    auth.require(Capability::ViewJobs)?;
    type Head = (
        String,
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
    );
    let head: Option<Head> = sqlx::query_as(
        "SELECT name, state::text, error, finished_at, false FROM jobs WHERE id = $1 \
         UNION ALL \
         SELECT name, state::text, error, finished_at, true FROM job_history \
          WHERE id = $1 AND id NOT IN (SELECT id FROM jobs) \
         LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let (name, st, error, finished_at, archived) =
        head.ok_or_else(|| AppError::NotFound("job not found".into()))?;

    type Row = (
        Uuid,
        i64,
        i64,
        String,
        i32,
        Option<String>,
        String,
        chrono::DateTime<chrono::Utc>,
    );
    let rows: Vec<Row> = if archived {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT id, keyspace_offset, keyspace_len, state::text, failures, last_error_agent, \
                    last_error, updated_at \
               FROM tasks WHERE job_id = $1 AND last_error IS NOT NULL \
              ORDER BY updated_at DESC LIMIT 50",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await?
    };
    let chunks: Vec<flamejob_api::ChunkFailure> = rows
        .into_iter()
        .map(|r| flamejob_api::ChunkFailure {
            task_id: r.0,
            keyspace_offset: r.1,
            keyspace_len: r.2,
            state: parse_task_state(&r.3),
            failures: r.4,
            agent: r.5,
            error: r.6,
            updated_at: r.7,
        })
        .collect();

    // Diagnose the job error together with every distinct chunk error.
    let mut texts: Vec<&str> = Vec::new();
    if let Some(e) = error.as_deref() {
        texts.push(e);
    }
    for c in &chunks {
        if !texts.contains(&c.error.as_str()) {
            texts.push(&c.error);
        }
    }
    // A job archived before v2.7.3 is in `error` with no stored text at all:
    // give it the same "cause not recorded" fallback as the bare legacy error.
    if texts.is_empty() && st == "error" {
        texts.push("chunk failed after retries");
    }
    let diagnoses = if texts.is_empty() {
        Vec::new()
    } else {
        flamejob_core::diagnose(&texts.join("\n"))
            .into_iter()
            .map(|d| flamejob_api::DiagnosisEntry {
                code: d.code,
                title: d.title,
                cause: d.cause,
                fixes: d.fixes,
            })
            .collect()
    };
    Ok(Json(flamejob_api::JobDiagnosis {
        job_id: id,
        name,
        state: parse_job_state(&st),
        archived,
        error,
        finished_at,
        chunks,
        diagnoses,
    }))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct PatchJob {
    /// New priority (lower runs first). Live jobs only.
    #[serde(default)]
    pub priority: Option<i32>,
    /// New name: 1 to 200 characters on one line, trimmed. Allowed in any state,
    /// including while the job runs and after it was cleared to the history.
    #[serde(default)]
    pub name: Option<String>,
}

/// Longest job name a rename accepts, in characters.
const MAX_JOB_NAME_CHARS: usize = 200;

/// Trim and check a new job name (pure). `Err` says what is wrong with it.
fn clean_job_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("the job name can't be empty".into());
    }
    if name.chars().count() > MAX_JOB_NAME_CHARS {
        return Err(format!(
            "the job name is too long (at most {MAX_JOB_NAME_CHARS} characters)"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("the job name can't contain line breaks or control characters".into());
    }
    Ok(name.to_string())
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct PinRequest {
    /// Agent id to pin this job to; the job's chunks will only run on this agent.
    pub agent_id: Uuid,
}

#[utoipa::path(
    patch, path = "/jobs/{id}", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")), request_body = PatchJob,
    responses(
        (status = 204, description = "Job updated"),
        (status = 400, description = "Nothing to change, or an invalid name"),
        (status = 403, description = "Missing SubmitJobs"),
        (status = 404, description = "Job to rename not found")
    )
)]
async fn patch_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<PatchJob>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::SubmitJobs)?;
    let name = body
        .name
        .as_deref()
        .map(clean_job_name)
        .transpose()
        .map_err(AppError::BadRequest)?;
    if name.is_none() && body.priority.is_none() {
        return Err(AppError::BadRequest(
            "nothing to change: send a name, a priority, or both".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    // The name is a label only (chunks and results are keyed by id), so it is
    // safe to change while the job is running.
    let live: Option<(String, String)> = sqlx::query_as(
        "WITH old AS (SELECT id, name FROM jobs WHERE id = $1 FOR UPDATE) \
         UPDATE jobs j SET name = COALESCE($2, j.name), priority = COALESCE($3, j.priority) \
           FROM old WHERE j.id = old.id RETURNING old.name, j.state::text",
    )
    .bind(id)
    .bind(&name)
    .bind(body.priority)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = name else {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    };
    let (old_name, live_state) = match live {
        Some((old, st)) => (old, Some(st)),
        None => {
            // Cleared from the queue: the job lives on in the history only.
            let old: Option<String> = sqlx::query_scalar(
                "WITH old AS (SELECT id, name FROM job_history WHERE id = $1 FOR UPDATE) \
                 UPDATE job_history a SET name = $2 FROM old WHERE a.id = old.id \
                 RETURNING old.name",
            )
            .bind(id)
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await?;
            let old = old.ok_or_else(|| AppError::NotFound("job not found".into()))?;
            if body.priority.is_some() {
                return Err(AppError::BadRequest(
                    "this job was cleared from the queue, so it has no priority to change".into(),
                ));
            }
            (old, None)
        }
    };
    if old_name != name {
        sqlx::query(
            "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
             VALUES ($1, 'job.rename', 'job', $2, 'ok', $3)",
        )
        .bind(auth.id)
        .bind(id.to_string())
        .bind(serde_json::json!({ "old": old_name, "new": name }))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    if let Some(st) = live_state {
        state.publish(Event::JobUpdated {
            job_id: id,
            state: parse_job_state(&st),
        });
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/jobs/{id}/pause", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 202, description = "Pause requested"))
)]
async fn pause_job(s: State<AppState>, a: AuthUser, p: Path<Uuid>) -> Result<StatusCode, AppError> {
    set_job_state(s, a, p, JobState::Paused).await
}
#[utoipa::path(
    post, path = "/jobs/{id}/resume", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 202, description = "Resume requested (re-queues)"))
)]
async fn resume_job(
    s: State<AppState>,
    a: AuthUser,
    p: Path<Uuid>,
) -> Result<StatusCode, AppError> {
    set_job_state(s, a, p, JobState::Queued).await
}
#[utoipa::path(
    post, path = "/jobs/{id}/cancel", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 202, description = "Cancel requested"))
)]
async fn cancel_job(
    s: State<AppState>,
    a: AuthUser,
    p: Path<Uuid>,
) -> Result<StatusCode, AppError> {
    set_job_state(s, a, p, JobState::Cancelled).await
}

async fn set_job_state(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    to: JobState,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::SubmitJobs)?;
    let to_str = serde_json::to_value(to)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "queued".into());
    // Leaving the running state: drop the stale ETA so a paused/cancelled/
    // re-queued job doesn't keep showing a now-past completion estimate. Drop a
    // pending "requeued" preemption too: it no longer applies, and a job paused by
    // hand with the marker still set would be started again by the scheduler.
    sqlx::query(
        "UPDATE jobs SET state = $1::job_state, est_completion = NULL, \
         preempt_state = NULL, resume_after = NULL WHERE id = $2",
    )
    .bind(to_str)
    .bind(id)
    .execute(&state.db)
    .await?;
    state.publish(Event::JobUpdated {
        job_id: id,
        state: to,
    });
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(
    post, path = "/jobs/{id}/pin", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    request_body = PinRequest,
    responses(
        (status = 202, description = "Job pinned to the agent"),
        (status = 404, description = "Job or agent not found")
    )
)]
async fn pin_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<PinRequest>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::ManageAgents)?;
    // Validate the agent exists so we never pin to a dangling id.
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM agents WHERE id = $1")
        .bind(req.agent_id)
        .fetch_optional(&state.db)
        .await?;
    exists.ok_or_else(|| AppError::NotFound("agent not found".into()))?;
    let updated = sqlx::query("UPDATE jobs SET pinned_agent_id = $1 WHERE id = $2")
        .bind(req.agent_id)
        .bind(id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound("job not found".into()));
    }
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(
    delete, path = "/jobs/{id}/pin", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 202, description = "Job unpinned (runs on any agent)"))
)]
async fn unpin_job(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::ManageAgents)?;
    sqlx::query("UPDATE jobs SET pinned_agent_id = NULL WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(
    delete, path = "/agents/{id}", tag = "agents", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Agent id")),
    responses(
        (status = 204, description = "Agent deleted"),
        (status = 404, description = "Agent not found"),
        (status = 409, description = "Agent is currently online; take it offline first")
    )
)]
pub async fn delete_agent(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::ManageAgents)?;
    // Only a disconnected agent may be deleted: a live agent would simply
    // re-enroll on its next frame, and cutting its row mid-session is a footgun.
    // Retire/replace the agent (stop its process) first, then delete the entry.
    if state.agents.live().await.contains_key(&id) {
        return Err(AppError::Conflict(
            "agent is online; take it offline before deleting".into(),
        ));
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT name, fingerprint FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some((name, fingerprint)) = row else {
        return Err(AppError::NotFound("agent not found".into()));
    };
    // Foreign keys clean up the rest: agent_pool_members and the agent's
    // current_devices rows (migration 0013) ON DELETE CASCADE — so its GPUs also
    // leave the fleet/device view — and jobs.pinned_agent_id ON DELETE SET NULL
    // (a pinned job simply loses its pin).
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM agents WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // Devices last reported before migration 0013 carry no agent_id, so the
    // cascade misses them and an old agent's GPUs would stay in the fleet view.
    // Match those on their "{agent}/{device}" name, unless an agent that is still
    // enrolled could own them (names are not unique).
    sqlx::query(
        "DELETE FROM current_devices d WHERE d.agent_id IS NULL \
         AND starts_with(d.name, $1 || '/') \
         AND NOT EXISTS (SELECT 1 FROM agents a WHERE starts_with(d.name, a.name || '/'))",
    )
    .bind(&name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // Privileged mutation → audit it.
    let _ = sqlx::query(
        "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
         VALUES ($1, 'agent.delete', 'agent', $2, 'ok', $3)",
    )
    .bind(auth.id)
    .bind(id.to_string())
    .bind(serde_json::json!({ "name": name, "fingerprint": fingerprint }))
    .execute(&state.db)
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---- hashlists ----

fn hash_type_view(mode: i32, name: &str) -> HashTypeView {
    HashTypeView {
        mode,
        name: name.to_string(),
        common: flamejob_core::hash_detect::COMMON_HASH_TYPES.contains(&mode),
    }
}

#[utoipa::path(
    get, path = "/hash-types", tag = "hashlists", security(("bearer" = [])),
    responses((status = 200, body = Vec<HashTypeView>, description = "Common types first, then by number"))
)]
async fn list_hash_types(_auth: AuthUser) -> Json<Vec<HashTypeView>> {
    let common = flamejob_core::hash_detect::COMMON_HASH_TYPES;
    let mut all: Vec<HashTypeView> = flamejob_core::hash_types()
        .iter()
        .map(|(mode, name)| hash_type_view(*mode, name))
        .collect();
    all.sort_by_key(|t| {
        let rank = common.iter().position(|m| *m == t.mode);
        (rank.unwrap_or(usize::MAX), t.mode)
    });
    Json(all)
}

/// Identify sample hash lines. Reads only the request: nothing is stored or
/// logged, and no agent is asked.
#[utoipa::path(
    post, path = "/hash-types/detect", tag = "hashlists", security(("bearer" = [])),
    request_body = HashDetectRequest,
    responses((status = 200, body = HashDetectResponse), (status = 403, description = "Missing Ingest"))
)]
async fn detect_hash_type(
    auth: AuthUser,
    Json(body): Json<HashDetectRequest>,
) -> Result<Json<HashDetectResponse>, AppError> {
    auth.require(Capability::Ingest)?;
    let found = flamejob_core::hash_detect::detect(body.lines.iter().map(String::as_str));
    Ok(Json(HashDetectResponse {
        candidates: found
            .candidates
            .iter()
            .map(|m| hash_type_view(*m, flamejob_core::hash_type_name(*m).unwrap_or_default()))
            .collect(),
        suggested: found.suggested,
        mixed_at: found.mixed_at,
    }))
}

#[utoipa::path(
    get, path = "/hashlists", tag = "hashlists", security(("bearer" = [])),
    responses((status = 200, body = Vec<HashlistView>))
)]
async fn list_hashlists(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<HashlistView>>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let rows: Vec<(Uuid, String, i32, i32, i32, bool)> = sqlx::query_as(
        "SELECT id, name, hash_type, total, cracked, sensitive FROM hashlists ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, name, hash_type, total, cracked, sensitive)| HashlistView {
                    id,
                    name,
                    hash_type,
                    total,
                    cracked,
                    sensitive,
                },
            )
            .collect(),
    ))
}

#[utoipa::path(
    post, path = "/hashlists", tag = "hashlists", security(("bearer" = [])),
    request_body = HashlistCreate, responses((status = 201, body = HashlistView))
)]
async fn create_hashlist(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<HashlistCreate>,
) -> Result<(StatusCode, Json<HashlistView>), AppError> {
    auth.require(Capability::Ingest)?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO hashlists (id, name, hash_type, created_by, sensitive) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(&body.name)
    .bind(body.hash_type)
    .bind(auth.id)
    .bind(body.sensitive)
    .execute(&state.db)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(HashlistView {
            id,
            name: body.name,
            hash_type: body.hash_type,
            total: 0,
            cracked: 0,
            sensitive: body.sensitive,
        }),
    ))
}

/// Mark a hashlist sensitive, or clear the mark. Allowed for anyone who can
/// ingest (superadmin, admin, operator; not viewer), at any time, including
/// while a job on the hashlist is running. Takes effect for scheduling decisions
/// made after the change: chunks already running on a cloud agent finish, but no
/// further chunk of the hashlist's jobs is sent to one. Audited with old → new.
#[utoipa::path(
    put, path = "/hashlists/{id}/sensitive", tag = "hashlists", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Hashlist id")),
    request_body = HashlistSensitiveUpdate,
    responses(
        (status = 200, body = HashlistView),
        (status = 403, description = "Missing Ingest"),
        (status = 404, description = "Hashlist not found")
    )
)]
async fn set_hashlist_sensitive(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<HashlistSensitiveUpdate>,
) -> Result<Json<HashlistView>, AppError> {
    auth.require(Capability::Ingest)?;
    // Read the old value and write the new one in one statement, so the audit
    // row records the real transition even under concurrent updates.
    let row: Option<(String, i32, i32, i32, bool)> = sqlx::query_as(
        "UPDATE hashlists h SET sensitive = $2 FROM hashlists old \
          WHERE h.id = $1 AND old.id = h.id \
          RETURNING h.name, h.hash_type, h.total, h.cracked, old.sensitive",
    )
    .bind(id)
    .bind(body.sensitive)
    .fetch_optional(&state.db)
    .await?;
    let (name, hash_type, total, cracked, was) =
        row.ok_or_else(|| AppError::NotFound("hashlist not found".into()))?;
    let _ = sqlx::query(
        "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
         VALUES ($1, 'hashlist.sensitive', 'hashlist', $2, 'ok', $3)",
    )
    .bind(auth.id)
    .bind(id.to_string())
    .bind(serde_json::json!({ "old": was, "new": body.sensitive }))
    .execute(&state.db)
    .await;
    Ok(Json(HashlistView {
        id,
        name,
        hash_type,
        total,
        cracked,
        sensitive: body.sensitive,
    }))
}

// ---- admin ----

#[utoipa::path(
    post, path = "/admin/users", tag = "auth", security(("bearer" = [])),
    request_body = UserCreate,
    responses((status = 201, description = "User created"), (status = 403, description = "Missing ManageUsers, or granting superadmin without being a superadmin"))
)]
async fn create_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<UserCreate>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::ManageUsers)?;
    // Privilege ceiling: ManageUsers must not let a caller hand out more
    // authority than they hold. Only a superadmin may grant superadmin. Checked
    // before anything is written, and the refused attempt is audited.
    if let Some(denied) = body
        .roles
        .iter()
        .copied()
        .find(|r| !flamejob_core::can_grant_role(&auth.roles, *r))
    {
        let _ = sqlx::query(
            "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
             VALUES ($1, 'user.create', 'user', $2, 'denied', $3)",
        )
        .bind(auth.id)
        .bind(&body.username)
        .bind(serde_json::json!({
            "reason": "role grant above caller's authority",
            "role": format!("{denied:?}").to_lowercase(),
        }))
        .execute(&state.db)
        .await;
        return Err(AppError::Forbidden(
            "only a superadmin can grant the superadmin role".into(),
        ));
    }
    let id = Uuid::new_v4();
    let hash = auth::hash_password(&body.password)?;
    sqlx::query(
        "INSERT INTO users (id, username, source, password_hash) VALUES ($1, $2, 'local', $3)",
    )
    .bind(id)
    .bind(&body.username)
    .bind(&hash)
    .execute(&state.db)
    .await?;
    for role in &body.roles {
        let role_str = serde_json::to_value(role)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        sqlx::query("INSERT INTO user_roles (user_id, role) VALUES ($1, $2::role)")
            .bind(id)
            .bind(role_str)
            .execute(&state.db)
            .await?;
    }
    Ok(StatusCode::CREATED)
}

#[utoipa::path(
    get, path = "/hashlists/{id}/cracked", tag = "hashlists", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Hashlist id")),
    responses((status = 200, body = Vec<CrackedHash>), (status = 403, description = "Missing ViewPlaintext"))
)]
async fn list_cracked(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<CrackedHash>>, AppError> {
    auth.require(Capability::ViewPlaintext)?;
    let rows: Vec<(String, Option<String>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT hash, salt, plain FROM hashes WHERE hashlist_id = $1 AND plain IS NOT NULL",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let out = rows
        .into_iter()
        .map(|(hash, salt, plain)| {
            let plain = plain
                .and_then(|b| state.cipher.decrypt(&b))
                .and_then(|v| String::from_utf8(v).ok())
                .unwrap_or_default();
            CrackedHash { hash, salt, plain }
        })
        .collect();
    Ok(Json(out))
}

#[allow(clippy::type_complexity)]
#[utoipa::path(
    get, path = "/devices", tag = "telemetry", security(("bearer" = [])),
    responses((status = 200, body = Vec<DeviceView>, description = "Current device snapshot"))
)]
async fn list_devices(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<flamejob_api::DeviceView>>, AppError> {
    auth.require(Capability::ViewStats)?;
    // The current_devices snapshot is fed by both the local collector and the
    // remote-agent telemetry ingest, so it shows every device in one place.
    let rows: Vec<(
        String,
        String,
        Option<i32>,
        Option<i32>,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        Option<i64>,
    )> = sqlx::query_as(
        "SELECT name, kind, temp, util, mem_used, mem_total, pstate, power_w, fan, \
         clock_mhz, mem_clock_mhz, hashrate FROM current_devices ORDER BY kind DESC, name",
    )
    .fetch_all(&state.db)
    .await?;
    if rows.is_empty() {
        // No sample persisted yet (fresh start): fall back to the in-memory snapshot.
        return Ok(Json(state.devices.read().await.clone()));
    }
    let out = rows
        .into_iter()
        .map(|r| flamejob_api::DeviceView {
            name: r.0,
            kind: r.1,
            temp: r.2.unwrap_or(0),
            util: r.3.unwrap_or(0),
            mem_used: r.4.unwrap_or(0),
            mem_total: r.5.unwrap_or(0),
            pstate: r.6.unwrap_or_default(),
            power_w: r.7.unwrap_or(0),
            fan: r.8.unwrap_or(0),
            clock_mhz: r.9.unwrap_or(0),
            mem_clock_mhz: r.10.unwrap_or(0),
            hashrate: r.11.unwrap_or(0),
        })
        .collect();
    Ok(Json(out))
}

#[allow(clippy::type_complexity)]
#[utoipa::path(
    get, path = "/devices/{name}/history", tag = "telemetry", security(("bearer" = [])),
    params(("name" = String, Path, description = "Device name")),
    responses((status = 200, body = Vec<DeviceSample>, description = "Recent samples, newest first"))
)]
async fn device_history(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
) -> Result<Json<Vec<DeviceSample>>, AppError> {
    auth.require(Capability::ViewStats)?;
    let limit = state.cfg.telemetry.history_limit.clamp(1, 10_000);
    let rows: Vec<(
        chrono::DateTime<chrono::Utc>,
        Option<i32>,
        Option<i32>,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        Option<i64>,
    )> = sqlx::query_as(
        "SELECT ts, temp, util, mem_used, mem_total, pstate, power_w, fan, clock_mhz, mem_clock_mhz, hashrate \
         FROM metric_samples WHERE name = $1 ORDER BY ts DESC LIMIT $2",
    )
    .bind(&name)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let out = rows
        .into_iter()
        .map(|r| DeviceSample {
            ts: r.0,
            temp: r.1.unwrap_or(0),
            util: r.2.unwrap_or(0),
            mem_used: r.3.unwrap_or(0),
            mem_total: r.4.unwrap_or(0),
            pstate: r.5.unwrap_or_default(),
            power_w: r.6.unwrap_or(0),
            fan: r.7.unwrap_or(0),
            clock_mhz: r.8.unwrap_or(0),
            mem_clock_mhz: r.9.unwrap_or(0),
            hashrate: r.10.unwrap_or(0),
        })
        .collect();
    Ok(Json(out))
}

/// Maximum hash-import body, matching the wordlist upload cap (§7). The body is
/// streamed line-by-line (never buffered whole), so a large hashlist imports
/// without holding gigabytes in memory.
const MAX_HASH_UPLOAD: usize = 8 * 1024 * 1024 * 1024; // 8 GiB
/// Rows per INSERT (Postgres caps bind params at 65535; 2 per row).
const HASH_INSERT_BATCH: usize = 1000;

/// Store a streamed body as hashes, one per line. `start` is what was already read
/// of it. Only the current partial line and one batch are held in memory.
pub(crate) async fn copy_hashes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    start: Vec<u8>,
    rest: &mut axum::body::BodyDataStream,
) -> Result<(), AppError> {
    let mut total = start.len();
    let mut pending = start;
    let mut batch: Vec<String> = Vec::with_capacity(HASH_INSERT_BATCH);
    loop {
        let mut line_start = 0;
        for i in 0..pending.len() {
            if pending[i] == b'\n' {
                let line = String::from_utf8_lossy(&pending[line_start..i]);
                let line = line.trim();
                if !line.is_empty() {
                    batch.push(line.to_string());
                }
                line_start = i + 1;
            }
        }
        pending.drain(..line_start); // keep only the trailing partial line
        while batch.len() >= HASH_INSERT_BATCH {
            let mut chunk_rows: Vec<String> = batch.drain(..HASH_INSERT_BATCH).collect();
            insert_hash_batch(tx, id, &mut chunk_rows).await?;
        }
        let Some(chunk) = rest.next().await else {
            break;
        };
        let chunk = chunk.map_err(|e| AppError::BadRequest(e.to_string()))?;
        total += chunk.len();
        if total > MAX_HASH_UPLOAD {
            return Err(AppError::BadRequest(
                "hash upload exceeds 8 GiB limit".into(),
            ));
        }
        pending.extend_from_slice(&chunk);
    }
    // Final line without a trailing newline.
    let tail = String::from_utf8_lossy(&pending);
    let tail = tail.trim();
    if !tail.is_empty() {
        batch.push(tail.to_string());
    }
    insert_hash_batch(tx, id, &mut batch).await?;
    Ok(())
}

async fn insert_hash_batch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    batch: &mut Vec<String>,
) -> Result<(), sqlx::Error> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut qb = sqlx::QueryBuilder::new("INSERT INTO hashes (hashlist_id, hash) ");
    qb.push_values(batch.iter(), |mut b, hash| {
        b.push_bind(id).push_bind(hash);
    });
    qb.build().execute(&mut **tx).await?;
    batch.clear();
    Ok(())
}

#[utoipa::path(
    post, path = "/hashlists/{id}/hashes", tag = "hashlists", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Hashlist id")),
    request_body(content = String, content_type = "text/plain", description = "One hash per line (up to 8 GiB)"),
    responses((status = 200, body = HashlistView))
)]
async fn import_hashes(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    body: Body,
) -> Result<Json<HashlistView>, AppError> {
    auth.require(Capability::Ingest)?;
    let hash_type: Option<i32> =
        sqlx::query_scalar("SELECT hash_type FROM hashlists WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let hash_type = hash_type.ok_or_else(|| AppError::NotFound("hashlist not found".into()))?;

    let mut tx = state.db.begin().await?;
    copy_hashes(&mut tx, id, Vec::new(), &mut body.into_data_stream()).await?;
    tx.commit().await?;
    crate::found::reuse_known(&state, id).await?;
    let (total, cracked): (i64, i64) =
        sqlx::query_as("SELECT count(*), count(plain) FROM hashes WHERE hashlist_id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await?;
    sqlx::query("UPDATE hashlists SET total = $1, cracked = $2 WHERE id = $3")
        .bind(total as i32)
        .bind(cracked as i32)
        .bind(id)
        .execute(&state.db)
        .await?;
    let (name, sensitive): (String, bool) =
        sqlx::query_as("SELECT name, sensitive FROM hashlists WHERE id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await?;
    Ok(Json(HashlistView {
        id,
        name,
        hash_type,
        total: total as i32,
        cracked: cracked as i32,
        sensitive,
    }))
}

#[utoipa::path(
    get, path = "/files", tag = "files", security(("bearer" = [])),
    responses((status = 200, body = Vec<FileView>))
)]
async fn list_files(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<FileView>>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let rows: Vec<(Uuid, String, String, i64, String)> = sqlx::query_as(
        "SELECT id, name, kind::text, size_bytes, sha256 FROM files ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, kind, size_bytes, sha256)| FileView {
                id,
                name,
                kind,
                size_bytes,
                sha256,
            })
            .collect(),
    ))
}

/// Disk capacity + free space for the volume that holds `path`, by matching the
/// deepest mount point that is a prefix of the directory. Returns `(total,
/// available)` in bytes, or `None` if no mount matched (e.g. an unusual layout).
fn volume_usage_for(path: &std::path::Path) -> Option<(u64, u64)> {
    use sysinfo::Disks;
    // Canonicalize the nearest existing ancestor so the prefix match works even
    // before the uploads dir has been created.
    let mut probe = path.to_path_buf();
    let canon = loop {
        if let Ok(c) = std::fs::canonicalize(&probe) {
            break c;
        }
        match probe.parent() {
            Some(p) => probe = p.to_path_buf(),
            None => break std::path::PathBuf::from("/"),
        }
    };
    let disks = Disks::new_with_refreshed_list();
    let mut best: Option<(usize, u64, u64)> = None;
    for d in disks.list() {
        let mp = d.mount_point();
        if canon.starts_with(mp) {
            let len = mp.as_os_str().len();
            if best.is_none_or(|(bl, _, _)| len > bl) {
                best = Some((len, d.total_space(), d.available_space()));
            }
        }
    }
    best.map(|(_, total, avail)| (total, avail))
}

#[utoipa::path(
    get, path = "/cloud/status", tag = "cloud", security(("bearer" = [])),
    responses((status = 200, body = CloudStatusView, description = "Cloud burst autoscaler status: per-pool owned instances, demand, and last scale action"))
)]
pub async fn cloud_status(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<CloudStatusView>, AppError> {
    auth.require(Capability::ManageCloud)?;
    let pools = state.cloud_status.read().await.clone();
    Ok(Json(CloudStatusView {
        enabled: state.cfg.cloud.enabled,
        poll_secs: state.cfg.cloud.poll_secs,
        pools,
    }))
}

#[utoipa::path(
    get, path = "/files/usage", tag = "files", security(("bearer" = [])),
    responses((status = 200, body = StorageUsageView, description = "Total uploaded-file storage vs quota and disk"))
)]
async fn storage_usage(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<StorageUsageView>, AppError> {
    auth.require(Capability::Ingest)?;
    let (files_bytes, file_count): (i64, i64) =
        sqlx::query_as("SELECT COALESCE(SUM(size_bytes), 0)::bigint, COUNT(*)::bigint FROM files")
            .fetch_one(&state.db)
            .await?;
    let uploads = PathBuf::from(&state.cfg.hashcat.data_dir).join("files");
    let path_str = uploads.display().to_string();
    // Disk sampling is a blocking syscall sweep; keep it off the async executor.
    let (disk_total, disk_available) =
        tokio::task::spawn_blocking(move || volume_usage_for(&uploads))
            .await
            .ok()
            .flatten()
            .unwrap_or((0, 0));
    Ok(Json(StorageUsageView {
        files_bytes,
        file_count,
        quota_bytes: state.cfg.hashcat.files_quota_bytes as i64,
        disk_total_bytes: disk_total as i64,
        disk_available_bytes: disk_available as i64,
        path: path_str,
    }))
}

#[utoipa::path(
    post, path = "/files", tag = "files", security(("bearer" = [])),
    request_body(content_type = "multipart/form-data", description = "Fields: file (binary), kind (wordlist|rule|mask|other)"),
    responses((status = 201, body = FileView))
)]
async fn upload_file(
    State(state): State<AppState>,
    auth: AuthUser,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<FileView>), AppError> {
    use tokio::io::AsyncWriteExt;
    auth.require(Capability::Ingest)?;

    let id = Uuid::new_v4();
    let dir = PathBuf::from(&state.cfg.hashcat.data_dir).join("files");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let path = dir.join(id.to_string());

    let mut name: Option<String> = None;
    let mut kind = "other".to_string();
    let mut hasher = Sha256::new();
    let mut size_bytes: i64 = 0;
    let mut wrote_file = false;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(e.to_string()))?
    {
        let field_name = field.name().map(|s| s.to_string());
        match field_name.as_deref() {
            Some("kind") => {
                kind = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
            }
            Some("file") => {
                name = field.file_name().map(|s| s.to_string());
                // Stream the body straight to disk, hashing as we go, so even a
                // multi-gigabyte wordlist never has to sit in memory at once.
                let mut out = tokio::fs::File::create(&path)
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?
                {
                    out.write_all(&chunk)
                        .await
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    hasher.update(&chunk);
                    size_bytes += chunk.len() as i64;
                }
                out.flush()
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                wrote_file = true;
            }
            _ => {}
        }
    }
    if !matches!(kind.as_str(), "wordlist" | "rule" | "mask" | "other") {
        kind = "other".to_string();
    }
    let name = match name {
        Some(n) if wrote_file => n,
        _ => {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(AppError::BadRequest("missing file field".into()));
        }
    };
    let sha256 = hex::encode(hasher.finalize());
    let view = keep_file(&state, auth.id, id, &path, name, kind, size_bytes, sha256).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Register a file that has been written to `path`, or remove it if the storage
/// quota (0 = unlimited) has no room. Checked after streaming because the size isn't
/// known up front.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn keep_file(
    state: &AppState,
    user: Uuid,
    id: Uuid,
    path: &std::path::Path,
    name: String,
    kind: String,
    size_bytes: i64,
    sha256: String,
) -> Result<FileView, AppError> {
    let quota = state.cfg.hashcat.files_quota_bytes as i64;
    if quota > 0 {
        let used: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes), 0)::bigint FROM files")
                .fetch_one(&state.db)
                .await?;
        if used + size_bytes > quota {
            let _ = tokio::fs::remove_file(path).await;
            return Err(AppError::InsufficientStorage(format!(
                "storage quota exceeded: {} in use + {} would exceed the {} limit",
                human_bytes(used),
                human_bytes(size_bytes),
                human_bytes(quota),
            )));
        }
    }
    sqlx::query(
        "INSERT INTO files (id, name, kind, path, size_bytes, sha256, uploaded_by) \
         VALUES ($1, $2, $3::file_kind, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(&name)
    .bind(&kind)
    .bind(path.display().to_string())
    .bind(size_bytes)
    .bind(&sha256)
    .bind(user)
    .execute(&state.db)
    .await?;
    Ok(FileView {
        id,
        name,
        kind,
        size_bytes,
        sha256,
    })
}

#[utoipa::path(
    delete, path = "/files/{id}", tag = "files", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "File id")),
    responses((status = 204, description = "Deleted"))
)]
async fn delete_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    auth.require(Capability::Ingest)?;
    let path: Option<String> = sqlx::query_scalar("SELECT path FROM files WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    sqlx::query("DELETE FROM files WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    if let Some(p) = path {
        let _ = tokio::fs::remove_file(p).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get, path = "/events", tag = "meta", security(("bearer" = [])),
    responses((status = 200, description = "Server-sent event stream of Event payloads", body = Event))
)]
async fn events(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<
    Sse<impl tokio_stream::Stream<Item = Result<SseEvent, std::convert::Infallible>>>,
    AppError,
> {
    auth.require(Capability::ViewJobs)?;
    let rx = state.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| {
        let ev = msg.ok()?;
        SseEvent::default()
            .event(ev.kind())
            .json_data(&ev)
            .ok()
            .map(Ok)
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

// ---- helpers ----

fn parse_role(s: &str) -> Option<flamejob_core::Role> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

pub(crate) fn parse_job_state(s: &str) -> JobState {
    serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or(JobState::Queued)
}

/// hashcat's name for a job's hash type, for the API views.
fn type_name(hash_type: Option<i32>) -> Option<String> {
    hash_type
        .and_then(flamejob_core::hash_type_name)
        .map(str::to_string)
}

/// The share of a job's WHOLE search that is done (`j` is the `jobs` row). Dividing
/// by the chunks alone would show 100% whenever machines finish what they were
/// handed, because chunks are created on demand. A completed job found everything,
/// so nothing is left.
macro_rules! progress_sql {
    () => {
        "CASE WHEN j.state='completed' THEN 1 ELSE COALESCE((SELECT LEAST(1, \
        SUM(CASE WHEN t.state='done' THEN GREATEST(t.keyspace_len,1)::float8 \
        ELSE t.progress*GREATEST(t.keyspace_len,1)::float8 END) \
        / GREATEST(SUM(GREATEST(t.keyspace_len,1)), j.total_keyspace, 1)) \
        FROM tasks t WHERE t.job_id=j.id),0) END::float8"
    };
}
pub(crate) const PROGRESS_SQL: &str = progress_sql!();

const JOB_SELECT: &str = concat!("SELECT j.id, j.name, j.hashlist_id, j.state::text AS state, j.priority, j.created_at, \
    j.est_completion, \
    ", progress_sql!(), " AS progress, \
    COALESCE((SELECT SUM(speed) FROM tasks t WHERE t.job_id=j.id AND t.state='running'),0)::int8 AS speed, \
    h.cracked, h.total, j.pinned_agent_id, ap.name AS pinned_agent, j.priority_override, \
    j.preempt_state, j.parent_job_id, h.hash_type, u.username AS owner, j.started_at, j.finished_at \
    FROM jobs j LEFT JOIN users u ON u.id=j.owner_user_id JOIN hashlists h ON h.id=j.hashlist_id \
    LEFT JOIN agents ap ON ap.id=j.pinned_agent_id");

/// One `JOB_SELECT` row (matched by column name).
#[derive(sqlx::FromRow)]
struct JobAgg {
    id: Uuid,
    name: String,
    hashlist_id: Uuid,
    state: String,
    priority: i32,
    created_at: chrono::DateTime<chrono::Utc>,
    est_completion: Option<chrono::DateTime<chrono::Utc>>,
    progress: f64,
    speed: i64,
    cracked: i32,
    total: i32,
    pinned_agent_id: Option<Uuid>,
    pinned_agent: Option<String>,
    priority_override: Option<i32>,
    preempt_state: Option<String>,
    parent_job_id: Option<Uuid>,
    owner: Option<String>,
    started_at: Option<chrono::DateTime<chrono::Utc>>,
    finished_at: Option<chrono::DateTime<chrono::Utc>>,
    hash_type: i32,
}

fn job_view(r: JobAgg) -> JobView {
    JobView {
        id: r.id,
        name: r.name,
        hashlist_id: r.hashlist_id,
        hash_type: Some(r.hash_type),
        hash_type_name: type_name(Some(r.hash_type)),
        state: parse_job_state(&r.state),
        priority: r.priority,
        priority_override: r.priority_override,
        preempt_state: r.preempt_state,
        created_at: r.created_at,
        est_completion: r.est_completion,
        progress: r.progress,
        speed: r.speed,
        cracked: r.cracked,
        total: r.total,
        pinned_agent_id: r.pinned_agent_id,
        pinned_agent: r.pinned_agent,
        // Filled in by the handler from the live agent hub (see running_agents).
        running_agents: Vec::new(),
        parent_job_id: r.parent_job_id,
        owner: r.owner,
        started_at: r.started_at,
        finished_at: r.finished_at,
    }
}

/// Resolve, per job, the names of the agent(s) (or the local host) currently
/// running its chunks. Agent tasks are looked up in the live hub; when the
/// local runner is in use, running chunks are attributed to the configured
/// local host name. Returns job_id -> distinct agent names (in first-seen order).
async fn running_agents_by_job(state: &AppState) -> std::collections::HashMap<Uuid, Vec<String>> {
    use std::collections::HashMap;
    let assignments = state.agents.assignments().await; // task_id -> agent name
    let local_mode = state.cfg.scheduler.runner != "remote";
    let local_name = state.cfg.scheduler.local_agent_name.clone();
    let running: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT job_id, id FROM tasks WHERE state = 'running'")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    let mut out: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (job_id, task_id) in running {
        let name = assignments
            .get(&task_id)
            .cloned()
            .or_else(|| local_mode.then(|| local_name.clone()));
        if let Some(name) = name {
            let v = out.entry(job_id).or_default();
            if !v.contains(&name) {
                v.push(name);
            }
        }
    }
    out
}

fn parse_task_state(s: &str) -> TaskState {
    serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or(TaskState::Pending)
}

#[utoipa::path(
    get, path = "/jobs/{id}/tasks", tag = "jobs", security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Job id")),
    responses((status = 200, body = Vec<TaskView>, description = "Chunk tasks, keyspace order"))
)]
async fn list_job_tasks(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<TaskView>>, AppError> {
    auth.require(Capability::ViewJobs)?;
    let rows: Vec<(Uuid, Uuid, String, f64, i64, i64, i64)> = sqlx::query_as(
        "SELECT id, job_id, state::text, progress, speed, keyspace_offset, keyspace_len \
         FROM tasks WHERE job_id = $1 ORDER BY keyspace_offset",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, job_id, st, progress, speed, off, len)| TaskView {
                id,
                job_id,
                state: parse_task_state(&st),
                progress,
                speed,
                keyspace_offset: off,
                keyspace_len: len,
                eta: None,
            })
            .collect(),
    ))
}

#[cfg(test)]
mod job_name_tests {
    use super::{clean_job_name, MAX_JOB_NAME_CHARS};

    #[test]
    fn trims_and_accepts_ordinary_names() {
        assert_eq!(
            clean_job_name("  corp NTLM – q4 ").unwrap(),
            "corp NTLM – q4"
        );
        // The limit counts characters, not bytes.
        assert!(clean_job_name(&"é".repeat(MAX_JOB_NAME_CHARS)).is_ok());
    }

    #[test]
    fn refuses_empty_too_long_and_multi_line_names() {
        assert!(clean_job_name("   ").is_err());
        assert!(clean_job_name(&"a".repeat(MAX_JOB_NAME_CHARS + 1)).is_err());
        assert!(clean_job_name("one\ntwo").is_err());
    }
}

#[cfg(test)]
mod docs_page_tests {
    /// `/docs` must work on an air-gapped network: no script, stylesheet or
    /// font may be fetched from another origin.
    #[test]
    fn docs_page_loads_nothing_from_the_internet() {
        let html = include_str!("web/docs.html");
        for needle in [
            "src=\"http",
            "href=\"http",
            "src='http",
            "href='http",
            "//unpkg",
            "//cdn",
        ] {
            assert!(
                !html.contains(needle),
                "docs.html references an external URL ({needle})"
            );
        }
        assert!(html.contains("src=\"./docs/rapidoc.js\""));
    }

    #[test]
    fn vendored_rapidoc_is_present() {
        assert!(
            super::RAPIDOC_JS.len() > 100_000,
            "vendored RapiDoc bundle looks truncated"
        );
        assert!(super::RAPIDOC_JS.contains("rapi-doc"));
    }
}
