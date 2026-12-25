use serde::{Deserialize, Serialize};

/// Directory-mapped roles. In Phase 1 these come from the local `user_roles`
/// table; in Phase 5 they are mapped from AD/LDAP group membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Superadmin,
    Admin,
    Operator,
    Viewer,
}

/// Fine-grained capabilities. Routes require a capability, not a role, so the
/// mapping can change without touching handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ManageUsers,
    SubmitJobs,
    Ingest,
    ViewPlaintext,
    ViewStats,
    ViewJobs,
    ManageDirectory,
    /// View (read-only) the directory/AD-LDAP connection config and run
    /// connection/login tests. Granted to admin + superadmin; the dangerous
    /// mutations (save, enable/disable, edit the SID->role map) stay on
    /// `ManageDirectory` (superadmin only), since a wrong directory config is an
    /// org-wide-auth event.
    ViewDirectoryConfig,
    ManageAgents,
    /// Change sitewide settings, including the TLS certificate/key and the
    /// HTTPS-on-443 toggle. High-privilege: whoever holds it controls the site's
    /// transport security. Granted to superadmin and admin.
    ManageSettings,
    /// Override a job's queue priority and preempt (evict/requeue/cancel) a
    /// running job — the "management decree" lever. Deliberately able to act
    /// against fair-share, so every use is audited. Granted to superadmin + admin.
    ManageScheduling,
    /// View the cloud GPU burst autoscaler's live status (per-pool owned
    /// instances, demand, last scale action). Read-only today; the future
    /// cloud-pool mutations (enable/disable, edit caps) will share this
    /// capability. Granted to superadmin + admin, since the autoscaler spends
    /// money and manages fleet infrastructure.
    ManageCloud,
}

impl Role {
    pub fn capabilities(self) -> &'static [Capability] {
        use Capability::*;
        match self {
            Role::Superadmin => &[
                ManageUsers,
                SubmitJobs,
                Ingest,
                ViewPlaintext,
                ViewStats,
                ViewJobs,
                ManageDirectory,
                ViewDirectoryConfig,
                ManageAgents,
                ManageSettings,
                ManageScheduling,
                ManageCloud,
            ],
            // Admin manages users and agents; ViewJobs lets an admin see the
            // job queue they pin to agents (you can't pin what you can't see).
            // Ingest lets an admin bulk-add wordlists/rules from the dashboard
            // (the attack corpus is part of operating the fleet); admins still
            // cannot submit jobs. ViewDirectoryConfig lets an admin view and
            // test the directory config, but not save/enable it (that stays
            // superadmin).
            Role::Admin => &[
                ManageUsers,
                ManageAgents,
                ViewJobs,
                ManageSettings,
                Ingest,
                ViewDirectoryConfig,
                ManageScheduling,
                ManageCloud,
            ],
            Role::Operator => &[SubmitJobs, Ingest, ViewPlaintext, ViewStats, ViewJobs],
            Role::Viewer => &[ViewStats, ViewJobs],
        }
    }

    pub fn has(self, cap: Capability) -> bool {
        self.capabilities().contains(&cap)
    }
}

/// True if any of the roles grants the capability.
pub fn roles_have(roles: &[Role], cap: Capability) -> bool {
    roles.iter().any(|r| r.has(cap))
}

/// Everything the roles grant together, each capability once.
pub fn capabilities_of(roles: &[Role]) -> Vec<Capability> {
    let mut out = Vec::new();
    for cap in roles.iter().flat_map(|r| r.capabilities()) {
        if !out.contains(cap) {
            out.push(*cap);
        }
    }
    out
}

/// Whether a caller holding the `granter` roles may assign `target` to a user.
///
/// `ManageUsers` alone lets a caller create accounts, but it must not let them
/// hand out more authority than they hold: only a superadmin may grant the
/// superadmin role. Every other role stays grantable by anyone who can manage
/// users. Checked server-side in `create_user`; the dashboard mirrors it only to
/// hide the option.
pub fn can_grant_role(granter: &[Role], target: Role) -> bool {
    match target {
        Role::Superadmin => granter.contains(&Role::Superadmin),
        Role::Admin | Role::Operator | Role::Viewer => true,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Queued,
    Assigned,
    Running,
    Paused,
    Completed,
    Exhausted,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskState {
    Pending,
    Running,
    Paused,
    Done,
    Failed,
}

impl JobState {
    /// The legal job transitions (see the state machine in the Phase 1 spec).
    pub fn can_transition(self, to: JobState) -> bool {
        use JobState::*;
        matches!(
            (self, to),
            (Queued, Assigned)
                | (Queued, Cancelled)
                | (Assigned, Running)
                | (Assigned, Queued)
                | (Assigned, Cancelled)
                | (Running, Paused)
                | (Running, Completed)
                | (Running, Exhausted)
                | (Running, Error)
                | (Running, Cancelled)
                | (Paused, Running)
                | (Paused, Cancelled)
        )
    }

    pub fn is_terminal(self) -> bool {
        use JobState::*;
        matches!(self, Completed | Exhausted | Cancelled | Error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_superadmin_grants_superadmin() {
        // An admin can manage users but cannot mint a superadmin.
        assert!(Role::Admin.has(Capability::ManageUsers));
        assert!(!can_grant_role(&[Role::Admin], Role::Superadmin));
        assert!(!can_grant_role(
            &[Role::Admin, Role::Operator],
            Role::Superadmin
        ));
        assert!(!can_grant_role(&[], Role::Superadmin));
        // A superadmin can, alone or alongside other roles.
        assert!(can_grant_role(&[Role::Superadmin], Role::Superadmin));
        assert!(can_grant_role(
            &[Role::Viewer, Role::Superadmin],
            Role::Superadmin
        ));
        // Every other role is unaffected.
        for target in [Role::Admin, Role::Operator, Role::Viewer] {
            assert!(can_grant_role(&[Role::Admin], target));
            assert!(can_grant_role(&[Role::Superadmin], target));
        }
    }

    #[test]
    fn capabilities_are_the_union_of_the_roles() {
        let both = capabilities_of(&[Role::Admin, Role::Operator]);
        assert!(both.contains(&Capability::SubmitJobs));
        assert!(both.contains(&Capability::ManageAgents));
        assert_eq!(
            both.iter().filter(|c| **c == Capability::Ingest).count(),
            1,
            "a capability two roles share is listed once"
        );
        assert!(capabilities_of(&[]).is_empty());
    }

    #[test]
    fn rbac_matches_spec() {
        assert!(Role::Operator.has(Capability::SubmitJobs));
        assert!(!Role::Admin.has(Capability::SubmitJobs));
        assert!(Role::Admin.has(Capability::ManageUsers));
        assert!(Role::Admin.has(Capability::ViewJobs)); // admins see the queue to pin jobs
        assert!(!Role::Admin.has(Capability::SubmitJobs)); // but still cannot submit
        assert!(!Role::Viewer.has(Capability::SubmitJobs));
        assert!(Role::Viewer.has(Capability::ViewJobs));
        assert!(Role::Superadmin.has(Capability::ManageDirectory));
        // ViewDirectoryConfig: admin + superadmin may view/test the directory
        // config; write/enable stays on ManageDirectory (superadmin only).
        assert!(Role::Superadmin.has(Capability::ViewDirectoryConfig));
        assert!(Role::Admin.has(Capability::ViewDirectoryConfig));
        assert!(!Role::Admin.has(Capability::ManageDirectory));
        assert!(!Role::Operator.has(Capability::ViewDirectoryConfig));
        // ManageCloud: superadmin + admin manage the burst autoscaler; operators
        // and viewers never see cloud status.
        assert!(Role::Superadmin.has(Capability::ManageCloud));
        assert!(Role::Admin.has(Capability::ManageCloud));
        assert!(!Role::Operator.has(Capability::ManageCloud));
        assert!(!Role::Viewer.has(Capability::ManageCloud));
        // ManageScheduling (priority override + preemption): superadmin + admin.
        assert!(Role::Superadmin.has(Capability::ManageScheduling));
        assert!(Role::Admin.has(Capability::ManageScheduling));
        assert!(!Role::Operator.has(Capability::ManageScheduling));
        assert!(!Role::Viewer.has(Capability::ManageScheduling));
        assert!(Role::Superadmin.has(Capability::ManageAgents));
        assert!(Role::Admin.has(Capability::ManageAgents));
        assert!(!Role::Operator.has(Capability::ManageAgents));
        // Sitewide settings (TLS cert/key, HTTPS toggle): superadmin + admin only.
        assert!(Role::Superadmin.has(Capability::ManageSettings));
        assert!(Role::Admin.has(Capability::ManageSettings));
        assert!(!Role::Operator.has(Capability::ManageSettings));
        assert!(!Role::Viewer.has(Capability::ManageSettings));
        // Ingest (bulk-add wordlists/rules): superadmin, operator, and — as of the
        // dashboard bulk-ingest area — admin; never viewer.
        assert!(Role::Superadmin.has(Capability::Ingest));
        assert!(Role::Operator.has(Capability::Ingest));
        assert!(Role::Admin.has(Capability::Ingest));
        assert!(!Role::Viewer.has(Capability::Ingest));
    }

    #[test]
    fn job_transitions() {
        assert!(JobState::Queued.can_transition(JobState::Assigned));
        assert!(JobState::Running.can_transition(JobState::Completed));
        assert!(!JobState::Completed.can_transition(JobState::Running));
        assert!(JobState::Completed.is_terminal());
    }
}
