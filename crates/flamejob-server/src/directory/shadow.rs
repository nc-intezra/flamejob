//! Which `users` row a verified directory login may use.
//!
//! A directory login is matched to its shadow row by the account's objectSid,
//! never by the typed login name alone. A login name that already belongs to a
//! local account, or to a different directory account, is refused: before this
//! rule, `ON CONFLICT (username) DO UPDATE` let an AD account whose name, UPN or
//! mail matched a local username take that row over — flipping it to
//! `source='directory'`, re-enabling it and replacing its roles (including the
//! break-glass superadmin's), while its local password kept working.
//!
//! Kept pure (no SQL) so it is unit-tested without Postgres.

use uuid::Uuid;

/// The parts of a `users` row the decision needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingUser {
    pub id: Uuid,
    pub source: String,
    pub external_sid: Option<String>,
    pub disabled: bool,
}

/// What to do with a verified directory login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowDecision {
    /// Use this existing directory row (matched by SID).
    Use(Uuid),
    /// No row for this SID and the login name is free: create one.
    Create,
    /// Refuse the login; the reason goes to the audit log.
    Refuse(&'static str),
}

pub const REFUSE_DISABLED: &str = "flamejob account is disabled";
pub const REFUSE_LOCAL_NAME: &str = "login name belongs to a local account";
pub const REFUSE_OTHER_SID: &str = "login name is linked to a different directory account";
pub const REFUSE_SID_ON_LOCAL: &str = "directory SID is attached to a non-directory account";

/// Decide from the row (if any) holding this SID and the row (if any) holding
/// this login name. `sid` is the verified objectSid of the directory user, or
/// `None` when the directory returned none (non-AD servers, unreadable SID).
pub fn decide(
    sid: Option<&str>,
    by_sid: Option<&ExistingUser>,
    by_name: Option<&ExistingUser>,
) -> ShadowDecision {
    if let Some(u) = by_sid.filter(|_| sid.is_some()) {
        if u.source != "directory" {
            return ShadowDecision::Refuse(REFUSE_SID_ON_LOCAL);
        }
        if u.disabled {
            return ShadowDecision::Refuse(REFUSE_DISABLED);
        }
        // The same directory account may sign in under another of its names
        // (sAMAccountName, UPN, mail, other case): it keeps its first row.
        return ShadowDecision::Use(u.id);
    }
    let Some(u) = by_name else {
        return ShadowDecision::Create;
    };
    if u.source != "directory" {
        return ShadowDecision::Refuse(REFUSE_LOCAL_NAME);
    }
    // A directory row may be reused by name only when it carries no SID, or
    // this login's SID. A row bound to a different SID belongs to someone else.
    let same_owner = match (u.external_sid.as_deref(), sid) {
        (None, _) => true,
        (Some(row_sid), Some(login_sid)) => row_sid == login_sid,
        (Some(_), None) => false,
    };
    if !same_owner {
        return ShadowDecision::Refuse(REFUSE_OTHER_SID);
    }
    if u.disabled {
        return ShadowDecision::Refuse(REFUSE_DISABLED);
    }
    ShadowDecision::Use(u.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1105";

    fn row(source: &str, sid: Option<&str>, disabled: bool) -> ExistingUser {
        ExistingUser {
            id: Uuid::new_v4(),
            source: source.into(),
            external_sid: sid.map(Into::into),
            disabled,
        }
    }

    #[test]
    fn new_name_creates_a_row() {
        assert_eq!(decide(Some(SID), None, None), ShadowDecision::Create);
    }

    #[test]
    fn local_account_with_the_same_name_is_never_taken_over() {
        let local = row("local", None, false);
        assert_eq!(
            decide(Some(SID), None, Some(&local)),
            ShadowDecision::Refuse(REFUSE_LOCAL_NAME)
        );
        // Disabled local accounts are not revived by a directory login either.
        let disabled = row("local", None, true);
        assert_eq!(
            decide(Some(SID), None, Some(&disabled)),
            ShadowDecision::Refuse(REFUSE_LOCAL_NAME)
        );
    }

    #[test]
    fn name_held_by_another_directory_account_is_refused() {
        let other = row("directory", Some("S-1-5-21-1-2-3-9999"), false);
        assert_eq!(
            decide(Some(SID), None, Some(&other)),
            ShadowDecision::Refuse(REFUSE_OTHER_SID)
        );
    }

    #[test]
    fn same_sid_reuses_its_row_under_any_login_name() {
        let mine = row("directory", Some(SID), false);
        // e.g. first login as "alice", now as "alice@corp.example" or "Alice".
        assert_eq!(
            decide(Some(SID), Some(&mine), None),
            ShadowDecision::Use(mine.id)
        );
        let someone_else = row("local", None, false);
        assert_eq!(
            decide(Some(SID), Some(&mine), Some(&someone_else)),
            ShadowDecision::Use(mine.id)
        );
    }

    #[test]
    fn disabled_directory_row_stays_disabled() {
        let mine = row("directory", Some(SID), true);
        assert_eq!(
            decide(Some(SID), Some(&mine), None),
            ShadowDecision::Refuse(REFUSE_DISABLED)
        );
    }

    #[test]
    fn login_without_a_sid_only_reuses_a_sidless_directory_row() {
        let legacy = row("directory", None, false);
        assert_eq!(
            decide(None, None, Some(&legacy)),
            ShadowDecision::Use(legacy.id)
        );
        let bound = row("directory", Some(SID), false);
        assert_eq!(
            decide(None, None, Some(&bound)),
            ShadowDecision::Refuse(REFUSE_OTHER_SID)
        );
        let local = row("local", None, false);
        assert_eq!(
            decide(None, None, Some(&local)),
            ShadowDecision::Refuse(REFUSE_LOCAL_NAME)
        );
        assert_eq!(decide(None, None, None), ShadowDecision::Create);
    }

    #[test]
    fn sid_on_a_local_row_is_refused() {
        let odd = row("local", Some(SID), false);
        assert_eq!(
            decide(Some(SID), Some(&odd), None),
            ShadowDecision::Refuse(REFUSE_SID_ON_LOCAL)
        );
    }
}
