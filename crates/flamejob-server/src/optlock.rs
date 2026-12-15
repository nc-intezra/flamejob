//! Optimistic locking for the single-row settings (`site_settings`,
//! `directory_config`).
//!
//! Each row carries a `version` that counts the changes admins make to it: it
//! goes up by one in the same statement that sets `updated_at`/`updated_by`. A
//! client sends back the version it loaded; the change is applied only while
//! the row is still at that version, otherwise the request is refused with 409
//! and the caller is told who changed it in between. Nothing is locked while a form is
//! open, so an abandoned edit never blocks anyone.
//!
//! A handler uses it in three steps:
//!
//! 1. [`load`] the row's [`RowMeta`] before reading anything else from the row;
//! 2. [`ensure_current`] the version the client sent against it;
//! 3. write with `... WHERE id = 1 AND version = $n`, binding the version from
//!    step 1, and turn "no row updated" into [`conflict`].
//!
//! Step 3 uses the version the handler read, not the one the client sent, so a
//! save is atomic against the state it was validated on even for a client that
//! sends no version at all.

use chrono::{DateTime, SecondsFormat, Utc};

use crate::error::AppError;
use flamejob_db::Db;

/// A settings row guarded by a `version` column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settings {
    Site,
    Directory,
}

impl Settings {
    /// What the row is called in a message to a person.
    fn label(self) -> &'static str {
        match self {
            Settings::Site => "sitewide settings",
            Settings::Directory => "directory settings",
        }
    }

    fn meta_sql(self) -> &'static str {
        match self {
            Settings::Site => {
                "SELECT s.version, s.updated_at, u.username FROM site_settings s \
                 LEFT JOIN users u ON u.id = s.updated_by WHERE s.id = 1"
            }
            Settings::Directory => {
                "SELECT s.version, s.updated_at, u.username FROM directory_config s \
                 LEFT JOIN users u ON u.id = s.updated_by WHERE s.id = 1"
            }
        }
    }
}

/// Version of a settings row and who changed it last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowMeta {
    pub version: i64,
    pub updated_at: Option<DateTime<Utc>>,
    /// Username of whoever saved last; `None` for a row never saved by a user.
    pub updated_by: Option<String>,
}

/// Read the current version of a settings row and who last saved it.
pub async fn load(db: &Db, which: Settings) -> Result<RowMeta, AppError> {
    let (version, updated_at, updated_by): (i64, Option<DateTime<Utc>>, Option<String>) =
        sqlx::query_as(which.meta_sql()).fetch_one(db).await?;
    Ok(RowMeta {
        version,
        updated_at,
        updated_by,
    })
}

/// Refuse a save made from a stale copy: `sent` is the version the client
/// loaded, `None` when the client sent none (it is then not checked).
pub fn ensure_current(
    which: Settings,
    sent: Option<i64>,
    current: &RowMeta,
) -> Result<(), AppError> {
    match sent {
        Some(v) if v != current.version => {
            Err(AppError::Conflict(stale_message(which, Some(v), current)))
        }
        _ => Ok(()),
    }
}

/// The 409 for a guarded write that updated no row: someone saved between the
/// handler's read and its write. Re-reads the row to name them.
pub async fn conflict(db: &Db, which: Settings, sent: Option<i64>) -> AppError {
    match load(db, which).await {
        Ok(current) => AppError::Conflict(stale_message(which, sent, &current)),
        Err(e) => e,
    }
}

fn stale_message(which: Settings, sent: Option<i64>, current: &RowMeta) -> String {
    let by = current.updated_by.as_deref().unwrap_or("another user");
    let at = current
        .updated_at
        .map(|t| format!(" at {}", t.to_rfc3339_opts(SecondsFormat::Secs, true)))
        .unwrap_or_default();
    let versions = match sent {
        Some(v) => format!("you have version {v}, current is {}", current.version),
        None => format!("current is version {}", current.version),
    };
    format!(
        "the {} were changed by {by}{at} after you loaded them ({versions}); \
         nothing was changed — reload and try again",
        which.label()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn meta(version: i64, by: Option<&str>) -> RowMeta {
        RowMeta {
            version,
            updated_at: Some(Utc.with_ymd_and_hms(2026, 12, 15, 3, 9, 40).unwrap()),
            updated_by: by.map(Into::into),
        }
    }

    #[test]
    fn matching_version_is_accepted() {
        assert!(ensure_current(Settings::Site, Some(4), &meta(4, Some("alice"))).is_ok());
    }

    // A client that predates versions sends none; it is not refused up front
    // (the guarded write still protects the save itself).
    #[test]
    fn absent_version_is_not_checked() {
        assert!(ensure_current(Settings::Directory, None, &meta(9, Some("alice"))).is_ok());
    }

    #[test]
    fn older_version_is_refused_and_names_who_saved() {
        let err = ensure_current(Settings::Directory, Some(3), &meta(4, Some("alice")))
            .expect_err("stale save must be refused");
        let AppError::Conflict(msg) = err else {
            panic!("expected a 409 Conflict, got {err:?}");
        };
        assert!(msg.contains("directory settings"), "{msg}");
        assert!(msg.contains("changed by alice"), "{msg}");
        assert!(msg.contains("2026-12-15T03:09:40Z"), "{msg}");
        assert!(msg.contains("you have version 3, current is 4"), "{msg}");
        assert!(msg.contains("nothing was changed"), "{msg}");
    }

    // A version from the future is as wrong as one from the past: the client is
    // not looking at this row's current content.
    #[test]
    fn newer_version_is_refused_too() {
        assert!(ensure_current(Settings::Site, Some(5), &meta(4, Some("alice"))).is_err());
    }

    #[test]
    fn message_copes_with_an_unknown_saver_and_no_sent_version() {
        let current = RowMeta {
            version: 2,
            updated_at: None,
            updated_by: None,
        };
        let msg = stale_message(Settings::Site, None, &current);
        assert!(
            msg.contains("sitewide settings were changed by another user after"),
            "{msg}"
        );
        assert!(msg.contains("(current is version 2)"), "{msg}");
    }
}
