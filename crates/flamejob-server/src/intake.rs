//! Taking in work from other systems, such as Apache NiFi: one request per item, the
//! body as it is, safe to repeat, and usable with an API key that can do nothing else
//! (`KeyScope::Submit`).
//!
//! - `POST /intake/hashes`: a new hashlist and, with `command`, a job on it.
//! - `POST /intake/files`: a wordlist or rule file for jobs to use.
use std::path::PathBuf;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use flamejob_api::{ArgMode, FanoutMode, FileView, IntakeFile, IntakeResult, JobConfig, KeyScope};
use flamejob_core::Capability;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use uuid::Uuid;

use crate::auth::Access;
use crate::error::AppError;
use crate::routes::{copy_hashes, keep_file, resolve_one, submit_job_core, MAX_FILE_UPLOAD_BYTES};
use crate::state::AppState;

/// Lines looked at to work out the hash type, and how much is read to get them.
const SAMPLE_LINES: usize = 50;
const SAMPLE_BYTES: usize = 1 << 20;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HashesQuery {
    /// What to call the hashlist, and the job unless `job_name` is given.
    pub name: String,
    /// hashcat's `-m` number. Left out: the command's `-m`, or else worked out from
    /// the hashes, and refused if that is not clear.
    pub hash_type: Option<i32>,
    /// Mark the hashlist sensitive, so it never goes to cloud machines.
    #[serde(default)]
    pub sensitive: bool,
    /// Start a job with this hashcat command, for example
    /// `-a 0 rockyou.txt -r best64.rule`. Name uploaded files by their file name and
    /// leave out the hash file. Left out: the hashes are only stored.
    pub command: Option<String>,
    pub job_name: Option<String>,
    /// Lower runs first (default 100).
    pub priority: Option<i32>,
}

/// POST /intake/hashes: the body is the hashes, one per line.
///
/// Send an `Idempotency-Key` header (in NiFi, `${uuid}`) and the request can be
/// repeated until it is answered: the same key gives the same hashlist and job. If the
/// job was refused, for example with 429, the hashes are kept and a repeat only starts
/// the job.
#[utoipa::path(
    post, path = "/intake/hashes", tag = "integrations", security(("bearer" = [])),
    params(HashesQuery, ("Idempotency-Key" = Option<String>, Header, description = "Up to 200 characters, kept 30 days")),
    request_body(content = String, content_type = "text/plain", description = "One hash per line"),
    responses(
        (status = 201, body = IntakeResult),
        (status = 200, body = IntakeResult, description = "Seen before: what the first request made"),
        (status = 400, description = "Nothing was stored: no hashes, an unclear hash type, or a command that can't run"),
        (status = 403, description = "Missing Ingest or SubmitJobs, or a key made for something else"),
        (status = 409, description = "The same key is being handled right now: repeat in a moment"),
        (status = 429, description = "The owner's job limit is reached. The hashes are stored; repeat to start the job")
    )
)]
pub async fn hashes(
    State(state): State<AppState>,
    access: Access,
    headers: HeaderMap,
    Query(q): Query<HashesQuery>,
    body: Body,
) -> Result<(StatusCode, Json<IntakeResult>), AppError> {
    access.require(KeyScope::Submit, Capability::Ingest)?;
    let user = &access.user;
    let name = clean_name(&q.name, "name")?;
    let command = q
        .command
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    let key = idempotency_key(&headers)?;

    // Check the command before storing anything, so a mistake leaves nothing behind.
    let mut hash_type = q.hash_type;
    if let Some(cmd) = command {
        user.require(Capability::SubmitJobs)?;
        let parsed = crate::hcargs::parse_full(&crate::hcargs::tokenize(cmd));
        if !parsed.ok {
            return Err(AppError::BadRequest(parsed.error_summary()));
        }
        for list in [&parsed.wordlist, &parsed.wordlist2].into_iter().flatten() {
            resolve_one(&state.db, list, "wordlist").await?;
        }
        for rule in &parsed.rules {
            resolve_one(&state.db, rule, "rule").await?;
        }
        match (hash_type, parsed.hash_type) {
            (Some(q), Some(c)) if q != c => {
                return Err(AppError::BadRequest(format!(
                    "hash_type is {q} but the command says -m {c}"
                )))
            }
            (None, c) => hash_type = c,
            _ => {}
        }
    }

    let mut stream = body.into_data_stream();
    let first = match &key {
        Some(k) => receipt(&state, user.id, k).await?,
        None => None,
    };
    let (list, repeated) = match first {
        Some(list) => (list, true),
        None => {
            let mut start = Vec::new();
            while start.len() < SAMPLE_BYTES && lines_in(&start) < SAMPLE_LINES {
                match stream.next().await {
                    Some(c) => start
                        .extend_from_slice(&c.map_err(|e| AppError::BadRequest(e.to_string()))?),
                    None => break,
                }
            }
            let hash_type = match hash_type {
                Some(t) => t,
                None => detect(&start)?,
            };
            let id = Uuid::new_v4();
            let mut tx = state.db.begin().await?;
            sqlx::query(
                "INSERT INTO hashlists (id, name, hash_type, created_by, sensitive) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(id)
            .bind(&name)
            .bind(hash_type)
            .bind(user.id)
            .bind(q.sensitive)
            .execute(&mut *tx)
            .await?;
            // With the same key at the same moment, the second request waits here
            // until the first has finished, and then finds its receipt.
            let mine = match &key {
                None => true,
                Some(k) => {
                    sqlx::query(
                        "INSERT INTO intake_receipts (user_id, key, hashlist_id) \
                         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    )
                    .bind(user.id)
                    .bind(k)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                        == 1
                }
            };
            if mine {
                copy_hashes(&mut tx, id, start, &mut stream).await?;
                let total: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM hashes WHERE hashlist_id = $1")
                        .bind(id)
                        .fetch_one(&mut *tx)
                        .await?;
                if total == 0 {
                    return Err(AppError::BadRequest("the body has no hashes".into()));
                }
                sqlx::query("UPDATE hashlists SET total = $1 WHERE id = $2")
                    .bind(total as i32)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "DELETE FROM intake_receipts WHERE created_at < now() - interval '30 days'",
                )
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                crate::found::reuse_known(&state, id).await?;
                (
                    Receipt {
                        list: id,
                        job: None,
                        interrupted: false,
                    },
                    false,
                )
            } else {
                tx.rollback().await?;
                let k = key.as_deref().unwrap_or_default();
                let r = receipt(&state, user.id, k).await?.ok_or_else(busy)?;
                (r, true)
            }
        }
    };
    if repeated {
        // Read what is left, or the sender sees a broken connection and not the answer.
        while let Some(Ok(_)) = stream.next().await {}
    }

    let interrupted = list.interrupted;
    let mut job = list.job;
    if let (None, Some(cmd)) = (job, command) {
        if let Some(k) = &key {
            let claimed = sqlx::query(
                "UPDATE intake_receipts SET job_claimed_at = now() \
                  WHERE user_id = $1 AND key = $2 AND job_id IS NULL \
                    AND (job_claimed_at IS NULL OR job_claimed_at < now() - interval '1 minute')",
            )
            .bind(user.id)
            .bind(k)
            .execute(&state.db)
            .await?
            .rows_affected();
            if claimed == 0 {
                return match receipt(&state, user.id, k).await?.and_then(|r| r.job) {
                    Some(id) => answer(&state, list.list, Some(id), true).await,
                    None => Err(busy()),
                };
            }
        }
        let job_name = match &q.job_name {
            Some(n) => clean_name(n, "job_name")?,
            None => name,
        };
        let config = JobConfig {
            wordlist_file_id: None,
            wordlist_file_id2: None,
            rule_file_ids: Vec::new(),
            mask: None,
            extra_args: Vec::new(),
            custom_raw: Some(cmd.to_string()),
            arg_mode: ArgMode::FullCustom,
            fanout: FanoutMode::Spread,
            burst: None,
        };
        // In a task of its own: a sender that hangs up now must not leave a job that
        // its receipt doesn't know, or the repeat would start a second one.
        let (st, owner, k, hl, priority) =
            (state.clone(), user.clone(), key, list.list, q.priority);
        let started = tokio::spawn(async move {
            let made = match interrupted {
                true => existing_job(&st, hl).await?,
                false => None,
            };
            let made = match made {
                Some(id) => Ok(id),
                None => submit_job_core(&st, &owner, job_name, hl, 0, config, priority, None)
                    .await
                    .map(|(_, v)| v.id),
            };
            if let Some(k) = &k {
                // Refused: give the claim back, so the next repeat can try.
                sqlx::query(
                    "UPDATE intake_receipts SET job_id = $3, job_claimed_at = NULL \
                      WHERE user_id = $1 AND key = $2",
                )
                .bind(owner.id)
                .bind(k)
                .bind(made.as_ref().ok())
                .execute(&st.db)
                .await?;
            }
            made
        });
        job = Some(
            started
                .await
                .map_err(|e| AppError::Internal(e.to_string()))??,
        );
    }
    if !repeated {
        audit(
            &state,
            &access,
            "intake.hashes",
            &list.list.to_string(),
            serde_json::json!({ "job": job }),
        )
        .await;
    }
    answer(&state, list.list, job, repeated).await
}

struct Receipt {
    list: Uuid,
    job: Option<Uuid>,
    /// A request began starting the job and never said how it went.
    interrupted: bool,
}

/// The job on an intake's hashlist, for when the server stopped between starting it
/// and noting it.
async fn existing_job(state: &AppState, list: Uuid) -> Result<Option<Uuid>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM jobs WHERE hashlist_id = $1 \
         UNION ALL SELECT id FROM job_history WHERE hashlist_id = $1 LIMIT 1",
    )
    .bind(list)
    .fetch_optional(&state.db)
    .await?)
}

async fn receipt(state: &AppState, user: Uuid, key: &str) -> Result<Option<Receipt>, AppError> {
    let row: Option<(Uuid, Option<Uuid>, bool)> = sqlx::query_as(
        "SELECT hashlist_id, job_id, job_claimed_at IS NOT NULL FROM intake_receipts WHERE user_id = $1 AND key = $2",
    )
    .bind(user)
    .bind(key)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|(list, job, interrupted)| Receipt {
        list,
        job,
        interrupted,
    }))
}

fn busy() -> AppError {
    AppError::Conflict("this Idempotency-Key is being handled right now: repeat in a moment".into())
}

async fn answer(
    state: &AppState,
    list: Uuid,
    job_id: Option<Uuid>,
    repeated: bool,
) -> Result<(StatusCode, Json<IntakeResult>), AppError> {
    let (hashlist_name, hash_type, total, found): (String, i32, i32, i32) =
        sqlx::query_as("SELECT name, hash_type, total, cracked FROM hashlists WHERE id = $1")
            .bind(list)
            .fetch_one(&state.db)
            .await?;
    let code = if repeated {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((
        code,
        Json(IntakeResult {
            hashlist_id: list,
            hashlist_name,
            hash_type,
            total,
            found,
            job_id,
            repeated,
        }),
    ))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FileQuery {
    /// The file name commands refer to.
    pub name: String,
    /// `wordlist` or `rule`.
    pub kind: String,
}

/// POST /intake/files: the body is the file. Sending the same file again changes
/// nothing. A different file under a name that is taken is refused, because commands
/// find files by name.
#[utoipa::path(
    post, path = "/intake/files", tag = "integrations", security(("bearer" = [])), params(FileQuery),
    request_body(content = String, content_type = "application/octet-stream"),
    responses(
        (status = 201, body = IntakeFile),
        (status = 200, body = IntakeFile, description = "The same file was already here"),
        (status = 400, description = "Empty, or an unknown kind"),
        (status = 403, description = "Missing Ingest, or a key made for something else"),
        (status = 409, description = "A different file has this name"),
        (status = 507, description = "No room in the storage quota")
    )
)]
pub async fn files(
    State(state): State<AppState>,
    access: Access,
    Query(q): Query<FileQuery>,
    body: Body,
) -> Result<(StatusCode, Json<IntakeFile>), AppError> {
    access.require(KeyScope::Submit, Capability::Ingest)?;
    let name = clean_name(&q.name, "name")?;
    if !matches!(q.kind.as_str(), "wordlist" | "rule") {
        return Err(AppError::BadRequest("kind must be wordlist or rule".into()));
    }
    let id = Uuid::new_v4();
    let dir = PathBuf::from(&state.cfg.hashcat.data_dir).join("files");
    tokio::fs::create_dir_all(&dir).await.map_err(internal)?;
    let path = dir.join(id.to_string());
    let written = write_body(&path, body).await;
    let (size, sha256) = match written {
        Ok(w) => w,
        Err(e) => {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(e);
        }
    };
    let there: Option<(Uuid, i64, String)> = sqlx::query_as(
        "SELECT id, size_bytes, sha256 FROM files WHERE name = $1 AND kind = $2::file_kind \
          ORDER BY (sha256 = $3) DESC LIMIT 1",
    )
    .bind(&name)
    .bind(&q.kind)
    .bind(&sha256)
    .fetch_optional(&state.db)
    .await?;
    if let Some((old, size_bytes, old_sha)) = there {
        let _ = tokio::fs::remove_file(&path).await;
        if old_sha != sha256 {
            return Err(AppError::Conflict(format!(
                "a different {} is called {name}: use another name, or delete that one first",
                q.kind
            )));
        }
        let file = FileView {
            id: old,
            name,
            kind: q.kind,
            size_bytes,
            sha256,
        };
        return Ok((
            StatusCode::OK,
            Json(IntakeFile {
                file,
                repeated: true,
            }),
        ));
    }
    let file = keep_file(
        &state,
        access.user.id,
        id,
        &path,
        name,
        q.kind,
        size,
        sha256,
    )
    .await?;
    audit(
        &state,
        &access,
        "intake.file",
        &file.id.to_string(),
        serde_json::json!({ "name": file.name }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(IntakeFile {
            file,
            repeated: false,
        }),
    ))
}

async fn write_body(path: &std::path::Path, body: Body) -> Result<(i64, String), AppError> {
    let mut out = tokio::fs::File::create(path).await.map_err(internal)?;
    let mut stream = body.into_data_stream();
    let mut hasher = Sha256::new();
    let mut size = 0usize;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError::BadRequest(e.to_string()))?;
        size += chunk.len();
        if size > MAX_FILE_UPLOAD_BYTES {
            return Err(AppError::BadRequest(
                "the file exceeds the 8 GiB limit".into(),
            ));
        }
        hasher.update(&chunk);
        out.write_all(&chunk).await.map_err(internal)?;
    }
    out.flush().await.map_err(internal)?;
    if size == 0 {
        return Err(AppError::BadRequest("the body is empty".into()));
    }
    Ok((size as i64, hex::encode(hasher.finalize())))
}

fn internal(e: std::io::Error) -> AppError {
    AppError::Internal(e.to_string())
}

fn clean_name(name: &str, what: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "{what} must be 1 to 200 characters, on one line"
        )));
    }
    Ok(name.to_string())
}

fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let Some(v) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    match v.to_str().map(str::trim) {
        Ok(k) if !k.is_empty() && k.len() <= 200 => Ok(Some(k.to_string())),
        _ => Err(AppError::BadRequest(
            "Idempotency-Key must be 1 to 200 plain characters".into(),
        )),
    }
}

fn lines_in(b: &[u8]) -> usize {
    b.iter().filter(|c| **c == b'\n').count()
}

/// The hash type, if the first lines leave no doubt.
fn detect(start: &[u8]) -> Result<i32, AppError> {
    let text = String::from_utf8_lossy(start);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(SAMPLE_LINES)
        .collect();
    if lines.is_empty() {
        return Err(AppError::BadRequest("the body has no hashes".into()));
    }
    let found = flamejob_core::hash_detect::detect(lines.iter().copied());
    if let Some(n) = found.mixed_at {
        return Err(AppError::BadRequest(format!(
            "line {n} is not the same type as the lines before it: send one type at a time"
        )));
    }
    found.suggested.ok_or_else(|| {
        let some: Vec<String> = found
            .candidates
            .iter()
            .take(5)
            .map(|m| flamejob_core::hash_type_label(*m))
            .collect();
        AppError::BadRequest(if some.is_empty() {
            "these lines are no known hash type: send hash_type".into()
        } else {
            format!(
                "the hash type is not clear, it could be {}: send hash_type",
                some.join(", ")
            )
        })
    })
}

async fn audit(
    state: &AppState,
    access: &Access,
    action: &str,
    target: &str,
    mut detail: serde_json::Value,
) {
    detail["api_key"] = serde_json::json!(access.key_id);
    let _ = sqlx::query(
        "INSERT INTO audit_events (actor_user_id, action, target_type, target_id, outcome, detail) \
         VALUES ($1, $2, 'intake', $3, 'ok', $4)",
    )
    .bind(access.user.id)
    .bind(action)
    .bind(target)
    .bind(detail)
    .execute(&state.db)
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_type_is_taken_only_when_clear() {
        assert!(detect(b"\n \n").is_err());
        assert!(
            detect(b"8846f7eaee8fb117ad06bdd830b7586c\n").is_err(),
            "MD5 or NTLM"
        );
        assert!(detect(b"not a hash at all\n").is_err());
        assert_eq!(
            detect(b"$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6\n").unwrap(),
            3200
        );
    }

    #[test]
    fn names_and_keys() {
        assert_eq!(clean_name(" a b ", "name").unwrap(), "a b");
        for bad in ["", "  ", "a\nb"] {
            assert!(clean_name(bad, "name").is_err());
        }
        let mut h = HeaderMap::new();
        assert_eq!(idempotency_key(&h).unwrap(), None);
        h.insert("idempotency-key", "abc".parse().unwrap());
        assert_eq!(idempotency_key(&h).unwrap().as_deref(), Some("abc"));
        h.insert("idempotency-key", "x".repeat(201).parse().unwrap());
        assert!(idempotency_key(&h).is_err());
    }
}
