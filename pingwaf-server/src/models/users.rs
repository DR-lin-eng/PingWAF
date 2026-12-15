//! Entities for dashboard users and the API keys used by agents.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Role of a dashboard user: `admin` may mutate everything, `viewer` is
/// read-only.
pub mod auth_source {
    pub const LOCAL: &str = "local";
    pub const OIDC: &str = "oidc";
    pub const ALL: [&str; 2] = [LOCAL, OIDC];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }
}

pub mod role {
    pub const ADMIN: &str = "admin";
    /// Read-only auditor: may inspect every resource but never mutate.
    pub const AUDITOR: &str = "auditor";
    pub const VIEWER: &str = "viewer";
    /// Hidden service principal that owns machine credentials (the all-in-one
    /// bootstrap key and agent-enrollment keys). It cannot sign in to the
    /// console and is never assignable through the user/OIDC APIs.
    pub const SYSTEM: &str = "system";

    /// Console roles: the only roles a person can hold or an OIDC mapping can
    /// assign.
    pub fn is_valid(role: &str) -> bool {
        matches!(role, ADMIN | AUDITOR | VIEWER)
    }

    /// Roles an API key owner may carry. `system` is accepted here only so
    /// machine credentials can authenticate; console login keeps using
    /// [`is_valid`].
    pub fn is_principal(role: &str) -> bool {
        is_valid(role) || role == SYSTEM
    }
}

/// `users` — dashboard credentials.
pub mod users {
    use super::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "users")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(unique)]
        pub email: String,
        pub password_hash: String,
        /// `local` for password/passkey accounts, `oidc` for users created by
        /// console OIDC auto-provisioning.
        pub auth_source: String,
        /// Exactly one local administrator may be the emergency account that
        /// bypasses an OIDC-only login policy.
        pub break_glass: bool,
        pub name: Option<String>,
        pub role: String,
        /// Disabled accounts are refused at login and on every token check.
        pub disabled: bool,
        /// First-login flag: the console forces a password change.
        pub must_change_password: bool,
        /// Bumped on credential-sensitive changes (password change, role
        /// change, disable). Tokens embed the version they were minted
        /// with; a mismatch invalidates them immediately.
        pub token_version: i64,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `api_keys` — hashed agent credentials.
///
/// `key_hash` is a bcrypt digest and must never leave the process, so it is
/// skipped by serde even though the rest of the row is serialisable.
pub mod api_keys {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "api_keys")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub user_id: Uuid,
        pub name: String,
        #[serde(skip)]
        pub key_hash: String,
        pub key_prefix: String,
        pub permissions: Vec<String>,
        pub expires_at: Option<DateTimeUtc>,
        pub last_used_at: Option<DateTimeUtc>,
        pub created_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Permission strings stored in `api_keys.permissions`.
pub mod permission {
    /// Register agents and ship logs/metrics.
    pub const AGENT: &str = "agent";
    /// Read sites, rules and logs.
    pub const READ: &str = "read";
    /// Create and update sites, rules and settings.
    pub const WRITE: &str = "write";

    pub fn is_valid(permission: &str) -> bool {
        matches!(permission, AGENT | READ | WRITE)
    }
}

#[cfg(test)]
mod tests {
    use super::role;

    #[test]
    fn system_role_is_a_principal_but_not_a_console_role() {
        assert!(role::is_valid(role::ADMIN));
        assert!(role::is_valid(role::AUDITOR));
        assert!(role::is_valid(role::VIEWER));
        assert!(!role::is_valid(role::SYSTEM));

        assert!(role::is_principal(role::ADMIN));
        assert!(role::is_principal(role::AUDITOR));
        assert!(role::is_principal(role::VIEWER));
        assert!(role::is_principal(role::SYSTEM));
        assert!(!role::is_principal("unknown"));
    }
}
