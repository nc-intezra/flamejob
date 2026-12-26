use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use chrono::{Duration, Utc};
use flamejob_api::KeyScope;
use flamejob_core::{roles_have, Capability, Role};
use jsonwebtoken::{decode, encode, Algorithm, Header, Validation};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::AppError;
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub username: String,
    pub roles: Vec<Role>,
    pub exp: i64,
    pub iat: i64,
}

pub fn issue_token(
    state: &AppState,
    id: Uuid,
    username: &str,
    roles: &[Role],
) -> Result<(String, chrono::DateTime<Utc>), AppError> {
    let now = Utc::now();
    let exp = now + Duration::hours(state.cfg.auth.token_ttl_hours.max(1));
    let claims = Claims {
        sub: id,
        username: username.to_string(),
        roles: roles.to_vec(),
        exp: exp.timestamp(),
        iat: now.timestamp(),
    };
    let token = encode(&Header::new(Algorithm::HS256), &claims, &state.encode_key)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok((token, exp))
}

pub fn hash_password(pw: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Internal(e.to_string()))
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .and_then(|parsed| Argon2::default().verify_password(pw.as_bytes(), &parsed))
        .is_ok()
}

/// The caller of an ordinary route: signed in, or using a `full` API key. Limited
/// keys are refused here, so a route is closed to them unless it asks for
/// [`Access`] instead.
#[derive(Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub username: String,
    pub roles: Vec<Role>,
}

impl AuthUser {
    pub fn require(&self, cap: Capability) -> Result<(), AppError> {
        if roles_have(&self.roles, cap) {
            Ok(())
        } else {
            Err(AppError::Forbidden(format!("missing capability {cap:?}")))
        }
    }

    /// Allow the request if the user holds ANY of the given capabilities.
    pub fn require_any(&self, caps: &[Capability]) -> Result<(), AppError> {
        if caps.iter().any(|&c| roles_have(&self.roles, c)) {
            Ok(())
        } else {
            Err(AppError::Forbidden(format!(
                "missing any of capabilities {caps:?}"
            )))
        }
    }
}

/// The caller of a route that limited keys may use.
pub struct Access {
    pub user: AuthUser,
    pub scope: KeyScope,
    /// The API key used, if any (for the audit log).
    pub key_id: Option<Uuid>,
    key_sees_sensitive: bool,
}

impl Access {
    /// Allow a key limited to `scope`, or anyone with full access; either way the
    /// person behind it must hold the capability today.
    pub fn require(&self, scope: KeyScope, cap: Capability) -> Result<(), AppError> {
        if self.scope != KeyScope::Full && self.scope != scope {
            return Err(wrong_scope(self.scope));
        }
        self.user.require(cap)
    }

    /// Whether to include hashlists marked sensitive. Left out unless the key was
    /// made to see them; someone with full access has to ask.
    pub fn sensitive(&self, asked: Option<bool>) -> Result<bool, AppError> {
        let allowed = self.scope == KeyScope::Full || self.key_sees_sensitive;
        match asked {
            Some(true) if !allowed => Err(AppError::Forbidden(
                "this key may not see hashlists marked sensitive".into(),
            )),
            Some(asked) => Ok(asked),
            None => Ok(self.key_sees_sensitive),
        }
    }
}

pub fn scope_name(scope: KeyScope) -> &'static str {
    match scope {
        KeyScope::Full => "full",
        KeyScope::Status => "status",
        KeyScope::Results => "results",
        KeyScope::Submit => "submit",
    }
}

/// `None` for a scope this version doesn't know: the key is then refused.
pub fn parse_scope(s: &str) -> Option<KeyScope> {
    match s {
        "full" => Some(KeyScope::Full),
        "status" => Some(KeyScope::Status),
        "results" => Some(KeyScope::Results),
        "submit" => Some(KeyScope::Submit),
        _ => None,
    }
}

fn wrong_scope(scope: KeyScope) -> AppError {
    AppError::Forbidden(match scope {
        KeyScope::Status => "this API key only reads job status (GET /status/jobs)".into(),
        KeyScope::Results => "this API key only reads found passwords (GET /results/feed)".into(),
        KeyScope::Submit => "this API key only sends in hashes and files (POST /intake/...)".into(),
        KeyScope::Full => "not allowed with this API key".into(),
    })
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let access = Access::from_request_parts(parts, state).await?;
        if access.scope != KeyScope::Full {
            return Err(wrong_scope(access.scope));
        }
        Ok(access.user)
    }
}

#[axum::async_trait]
impl FromRequestParts<AppState> for Access {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized("missing bearer token".into()))?;
        let token = header
            .strip_prefix("Bearer ")
            .ok_or_else(|| AppError::Unauthorized("malformed authorization header".into()))?;
        // Personal API keys are prefixed `fj_`; everything else is a login JWT.
        if token.starts_with("fj_") {
            return authenticate_api_key(state, token).await;
        }
        let data = decode::<Claims>(token, &state.decode_key, &Validation::new(Algorithm::HS256))
            .map_err(|e| AppError::Unauthorized(e.to_string()))?;
        let c = data.claims;
        Ok(Access {
            user: AuthUser {
                id: c.sub,
                username: c.username,
                roles: c.roles,
            },
            scope: KeyScope::Full,
            key_id: None,
            key_sees_sensitive: false,
        })
    }
}

/// Hex SHA-256 of an API key's full secret — what we store and look up by.
pub fn api_key_hash(key: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    hex::encode(h.finalize())
}

/// Resolve an `fj_…` API key to its user, enforcing revocation/expiry, and stamp
/// its last-used time. Roles are loaded live, so role changes take effect at once.
async fn authenticate_api_key(state: &AppState, token: &str) -> Result<Access, AppError> {
    let hash = api_key_hash(token);
    let row: Option<(Uuid, String, Uuid, String, bool)> = sqlx::query_as(
        "SELECT u.id, u.username, k.id, k.scope, k.include_sensitive FROM api_keys k JOIN users u ON u.id = k.user_id \
         WHERE k.key_hash = $1 AND NOT k.revoked AND NOT u.disabled \
           AND (k.expires_at IS NULL OR k.expires_at > now())",
    )
    .bind(&hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;
    let (id, username, key_id, scope, key_sees_sensitive) =
        row.ok_or_else(|| AppError::Unauthorized("invalid API key".into()))?;
    let scope =
        parse_scope(&scope).ok_or_else(|| AppError::Unauthorized("invalid API key".into()))?;
    // Best-effort usage stamp; a failure here must not block the request.
    let _ = sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE key_hash = $1")
        .bind(&hash)
        .execute(&state.db)
        .await;
    let roles = load_roles_for(state, id).await;
    Ok(Access {
        user: AuthUser {
            id,
            username,
            roles,
        },
        scope,
        key_id: Some(key_id),
        key_sees_sensitive,
    })
}

async fn load_roles_for(state: &AppState, user_id: Uuid) -> Vec<Role> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT role::text FROM user_roles WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    rows.iter()
        .filter_map(|(r,)| serde_json::from_value(serde_json::Value::String(r.clone())).ok())
        .collect()
}
