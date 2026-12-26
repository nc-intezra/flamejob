//! Endpoints for other systems, each showing only what its job needs and usable
//! with an API key that can do nothing else (`KeyScope`):
//!
//! - `GET /status/jobs`: "how far along is my job?", for a chat assistant or bot.
//! - `GET /results/feed`: found passwords in the order they were found, for a data
//!   pipeline such as Apache NiFi that polls and remembers where it got to.
use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, Duration, TimeZone, Utc};
use flamejob_api::{FoundPassword, JobStatusView, KeyScope, PasswordEncoding, ResultsPage};
use flamejob_core::{Capability, JobState};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::Access;
use crate::error::AppError;
use crate::routes::{parse_job_state, PROGRESS_SQL};
use crate::state::AppState;

// ---- job status ----

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatusQuery {
    /// Only this user's jobs. `me` is whoever the key or sign-in belongs to.
    pub owner: Option<String>,
    /// Only jobs whose name contains this, in any letter case.
    pub name: Option<String>,
    /// `true`: only jobs that have not ended. Default: ended ones too.
    pub unfinished: Option<bool>,
    /// At most this many, 1 to 100 (default 20).
    pub limit: Option<i64>,
    /// Include jobs on hashlists marked sensitive. Default: only if the key may.
    pub include_sensitive: Option<bool>,
}

/// GET /status/jobs: unfinished jobs first, then the most recent ones.
#[utoipa::path(
    get, path = "/status/jobs", tag = "integrations", security(("bearer" = [])), params(StatusQuery),
    responses(
        (status = 200, body = [JobStatusView]),
        (status = 403, description = "Missing ViewJobs, or a key made for something else")
    )
)]
pub async fn job_status(
    State(state): State<AppState>,
    access: Access,
    Query(q): Query<StatusQuery>,
) -> Result<Json<Vec<JobStatusView>>, AppError> {
    access.require(KeyScope::Status, Capability::ViewJobs)?;
    let sensitive = access.sensitive(q.include_sensitive)?;
    let owner = match q.owner.as_deref().map(str::trim) {
        Some("me") => Some(access.user.username.clone()),
        Some("") | None => None,
        Some(name) => Some(name.to_string()),
    };
    type Row = (
        Uuid,
        String,
        String,
        String,
        f64,
        Option<DateTime<Utc>>,
        i32,
        i32,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT a.id, a.name, COALESCE(u.username, ''), a.state, a.progress, a.est_completion, h.cracked, h.total, \
                a.created_at, a.started_at, a.finished_at, a.error \
           FROM (SELECT j.id, j.name, j.owner_user_id, j.hashlist_id, j.state::text AS state, \
                        {PROGRESS_SQL} AS progress, j.est_completion, j.created_at, j.started_at, \
                        j.finished_at, j.error \
                   FROM jobs j \
                 UNION ALL \
                 SELECT id, name, owner_user_id, hashlist_id, state::text, \
                        CASE WHEN state IN ('completed','exhausted') THEN 1 ELSE 0 END::float8, NULL, created_at, \
                        NULL, finished_at, error \
                   FROM job_history WHERE id NOT IN (SELECT id FROM jobs)) a \
           JOIN hashlists h ON h.id = a.hashlist_id \
           LEFT JOIN users u ON u.id = a.owner_user_id \
          WHERE ($1::text IS NULL OR lower(u.username) = lower($1)) \
            AND ($2::text IS NULL OR position(lower($2) IN lower(a.name)) > 0) \
            AND (NOT $3 OR a.state IN ('queued','assigned','running','paused')) \
            AND ($4 OR NOT h.sensitive) \
          ORDER BY (a.state IN ('queued','assigned','running','paused')) DESC, \
                   COALESCE(a.finished_at, a.created_at) DESC \
          LIMIT $5"
    ))
    .bind(owner)
    .bind(q.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(q.unfinished.unwrap_or(false))
    .bind(sensitive)
    .bind(q.limit.unwrap_or(20).clamp(1, 100))
    .fetch_all(&state.db)
    .await?;
    let now = Utc::now();
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                let mut v = JobStatusView {
                    id: r.0,
                    name: r.1,
                    owner: r.2,
                    state: parse_job_state(&r.3),
                    progress: r.4,
                    est_completion: r.5,
                    found: r.6,
                    total: r.7,
                    created_at: r.8,
                    started_at: r.9,
                    finished_at: r.10,
                    failure: None,
                    summary: String::new(),
                };
                if v.state == JobState::Error {
                    // The title only: the full text can quote commands and file names.
                    v.failure = flamejob_core::diagnose(
                        r.11.as_deref().unwrap_or("chunk failed after retries"),
                    )
                    .first()
                    .map(|d| d.title.clone());
                }
                v.summary = summarize(&v, now);
                v
            })
            .collect(),
    ))
}

/// The status in words, so whoever repeats it does no arithmetic.
fn summarize(v: &JobStatusView, now: DateTime<Utc>) -> String {
    let found = format!("{} of {} passwords found", v.found, v.total);
    let name = &v.name;
    match v.state {
        JobState::Queued => format!("{name} is waiting for a free machine."),
        JobState::Assigned => format!("{name} is starting."),
        JobState::Running => {
            // Never "100%" while it is still running, nor "0%" once it has begun.
            let pct = match (v.progress * 100.0).floor().min(99.0) {
                p if p < 1.0 => "less than 1%".to_string(),
                p => format!("{p}%"),
            };
            let left = v
                .est_completion
                .filter(|eta| *eta > now)
                .map(|eta| format!(", about {} left", span(eta - now)))
                .unwrap_or_default();
            format!("{name} is running: {pct} searched{left}. {found} so far.")
        }
        JobState::Paused => format!("{name} is paused. {found} so far."),
        JobState::Completed => format!("{name} finished: {found}."),
        JobState::Exhausted => format!("{name} finished its whole search: {found}."),
        JobState::Cancelled => format!("{name} was cancelled. {found}."),
        JobState::Error => match &v.failure {
            Some(f) => format!("{name} failed: {f}."),
            None => format!("{name} failed."),
        },
    }
}

fn span(d: Duration) -> String {
    let plural = |n: i64, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    let mins = (d.num_seconds() + 59) / 60;
    match mins {
        ..=59 => plural(mins.max(1), "minute"),
        60..=2879 => plural((mins + 30) / 60, "hour"),
        _ => plural((mins + 720) / 1440, "day"),
    }
}

// ---- results feed ----

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FeedQuery {
    /// `next_cursor` from the last page. Leave out to start from the beginning.
    pub cursor: Option<String>,
    /// At most this many, 1 to 10000 (default 1000).
    pub limit: Option<i64>,
    /// Only this hashlist.
    pub hashlist_id: Option<Uuid>,
    /// Include hashlists marked sensitive. Default: only if the key may.
    pub include_sensitive: Option<bool>,
}

/// GET /results/feed: every found password once, oldest first.
///
/// Save `next_cursor` after storing a page and send it next time. A password appears
/// a few seconds after it is found: rows wait until no unfinished transaction could
/// still add an earlier one, so moving the cursor forward never skips any. After a
/// failure, ask again with the old cursor and drop repeats by `id`.
///
/// A hashlist left out because it is sensitive is not caught up on if the mark is
/// removed later; read it once from the start with `hashlist_id`.
#[utoipa::path(
    get, path = "/results/feed", tag = "integrations", security(("bearer" = [])), params(FeedQuery),
    responses(
        (status = 200, body = ResultsPage),
        (status = 400, description = "Not a cursor from this feed"),
        (status = 403, description = "Missing ViewPlaintext, or a key made for something else")
    )
)]
pub async fn results_feed(
    State(state): State<AppState>,
    access: Access,
    Query(q): Query<FeedQuery>,
) -> Result<Json<ResultsPage>, AppError> {
    access.require(KeyScope::Results, Capability::ViewPlaintext)?;
    let sensitive = access.sensitive(q.include_sensitive)?;
    let cursor = q.cursor.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let (after, after_id) = match cursor {
        Some(c) => parse_cursor(c)
            .ok_or_else(|| AppError::BadRequest("cursor is not from this feed".into()))?,
        None => (DateTime::UNIX_EPOCH, 0),
    };
    let limit = q.limit.unwrap_or(1000).clamp(1, 10_000);

    // `cracked_at` is the time its transaction began, so one that is still open can
    // commit a row dated earlier than rows already visible. Read this BEFORE the
    // rows: a transaction that ends in between is then still held back.
    let settled: DateTime<Utc> = sqlx::query_scalar(
        "SELECT LEAST(now() - interval '2 seconds', min(xact_start)) FROM pg_stat_activity \
          WHERE datname = current_database() AND backend_type = 'client backend' \
            AND pid <> pg_backend_pid()",
    )
    .fetch_one(&state.db)
    .await?;
    type Row = (
        i64,
        Uuid,
        String,
        i32,
        bool,
        String,
        Option<String>,
        Vec<u8>,
        DateTime<Utc>,
    );
    let mut rows: Vec<Row> = sqlx::query_as(
        "SELECT x.id, x.hashlist_id, l.name, l.hash_type, l.sensitive, x.hash, x.salt, x.plain, x.cracked_at \
           FROM hashes x JOIN hashlists l ON l.id = x.hashlist_id \
          WHERE x.plain IS NOT NULL AND (x.cracked_at, x.id) > ($1, $2) AND x.cracked_at < $3 \
            AND ($4::uuid IS NULL OR x.hashlist_id = $4) AND ($5 OR NOT l.sensitive) \
          ORDER BY x.cracked_at, x.id LIMIT $6",
    )
    .bind(after)
    .bind(after_id)
    .bind(settled)
    .bind(q.hashlist_id)
    .bind(sensitive)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next_cursor = rows
        .last()
        .map(|r| format_cursor(r.8, r.0))
        .or_else(|| cursor.map(str::to_string));
    if !rows.is_empty() {
        // Reading passwords is recorded, or it does not happen.
        sqlx::query(
            "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
             VALUES ($1, 'results.export', 'api_key', $2, 'ok', $3)",
        )
        .bind(access.user.id)
        .bind(access.key_id.map(|k| k.to_string()))
        .bind(serde_json::json!({
            "count": rows.len(), "next_cursor": next_cursor,
            "hashlist_id": q.hashlist_id, "include_sensitive": sensitive,
        }))
        .execute(&state.db)
        .await?;
    }
    let items = rows
        .into_iter()
        .map(|r| {
            let (password, encoding) = readable(state.cipher.decrypt(&r.7));
            FoundPassword {
                id: r.0,
                hashlist_id: r.1,
                hashlist_name: r.2,
                hash_type: r.3,
                sensitive: r.4,
                hash: r.5,
                salt: r.6,
                password,
                encoding,
                found_at: r.8,
            }
        })
        .collect();
    Ok(Json(ResultsPage {
        items,
        next_cursor,
        has_more,
    }))
}

/// hashcat writes passwords that would break its output as `$HEX[...]`; unwrap that
/// so a consumer has one thing to decode.
fn readable(plain: Option<Vec<u8>>) -> (Option<String>, PasswordEncoding) {
    let Some(bytes) = plain else {
        return (None, PasswordEncoding::Unreadable);
    };
    match String::from_utf8(bytes) {
        Ok(text) => {
            let inner = text
                .strip_prefix("$HEX[")
                .and_then(|t| t.strip_suffix(']'))
                .filter(|h| h.len() % 2 == 0 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            match inner {
                Some(h) => (Some(h.to_ascii_lowercase()), PasswordEncoding::Hex),
                None => (Some(text), PasswordEncoding::Text),
            }
        }
        Err(e) => (Some(hex::encode(e.as_bytes())), PasswordEncoding::Hex),
    }
}

fn format_cursor(at: DateTime<Utc>, id: i64) -> String {
    format!("{}-{id}", at.timestamp_micros())
}

fn parse_cursor(s: &str) -> Option<(DateTime<Utc>, i64)> {
    let (at, id) = s.split_once('-')?;
    let at = Utc.timestamp_micros(at.parse().ok()?).single()?;
    Some((at, id.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(state: JobState, progress: f64) -> JobStatusView {
        let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        JobStatusView {
            id: Uuid::nil(),
            name: "Finance".into(),
            owner: "nick".into(),
            state,
            progress,
            est_completion: Some(now + Duration::minutes(134)),
            found: 2,
            total: 38,
            created_at: now,
            started_at: None,
            finished_at: None,
            failure: None,
            summary: String::new(),
        }
    }

    #[test]
    fn status_in_words() {
        let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let say = |s, p| summarize(&job(s, p), now);
        assert_eq!(
            say(JobState::Running, 0.629),
            "Finance is running: 62% searched, about 2 hours left. 2 of 38 passwords found so far."
        );
        assert!(say(JobState::Running, 0.0001).contains("less than 1% searched"));
        assert!(say(JobState::Running, 0.9999).contains("99% searched"));
        assert_eq!(
            say(JobState::Exhausted, 1.0),
            "Finance finished its whole search: 2 of 38 passwords found."
        );
        let mut late = job(JobState::Running, 0.5);
        late.est_completion = Some(now - Duration::minutes(1));
        assert!(!summarize(&late, now).contains("left"));
    }

    #[test]
    fn cursor_round_trips_and_rejects_other_text() {
        let at = Utc.timestamp_micros(1_800_000_000_123_456).unwrap();
        assert_eq!(parse_cursor(&format_cursor(at, 42)), Some((at, 42)));
        for bad in ["", "42", "x-1", "1-x", "99999999999999999999-1"] {
            assert_eq!(parse_cursor(bad), None, "{bad}");
        }
    }

    #[test]
    fn passwords_say_how_to_read_them() {
        let text = |s: &str| readable(Some(s.as_bytes().to_vec()));
        assert_eq!(
            text("pa ss "),
            (Some("pa ss ".into()), PasswordEncoding::Text)
        );
        assert_eq!(text(""), (Some(String::new()), PasswordEncoding::Text));
        assert_eq!(
            text("$HEX[C3A9]"),
            (Some("c3a9".into()), PasswordEncoding::Hex)
        );
        assert_eq!(
            text("$HEX[xyz]"),
            (Some("$HEX[xyz]".into()), PasswordEncoding::Text)
        );
        assert_eq!(
            readable(Some(vec![0xff, 0x00])),
            (Some("ff00".into()), PasswordEncoding::Hex)
        );
        assert_eq!(readable(None), (None, PasswordEncoding::Unreadable));
    }
}
