//! A workspace's API keys as its members manage them from the console
//! (docs/DESIGN.md "API keys in the console"): listing, creating a key for
//! oneself and revoking one. The command line (`relink create-key`,
//! `rotate-key`, `revoke-key`) stays the operator's way, and acts for any
//! owner in any workspace; these act for one signed-in person in one
//! workspace, under row-level security.
//!
//! Who sees and revokes what follows the members page:
//!
//! - everyone sees and revokes their own keys;
//! - admins and owners see every key in the workspace, and revoke the keys
//!   of the people their role manages ([`Role::manages`]: owners
//!   everyone, admins editors and viewers) and of people who have left.
//!
//! A new key always belongs to the person creating it, in the workspace
//! the page is about, with scopes their role grants. Each change is one
//! tenant transaction that re-reads the acting person's role, so someone
//! demoted or removed a moment ago cannot act with the role cached at
//! sign-in, and appends `key.create` or `key.revoke` to the workspace's
//! audit chain with the session as the actor. The secret is never stored:
//! only its hash, as for keys made on the command line.

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::audit::{self, Action, Change};
use crate::auth::{MAX_KEY_LIFETIME, Role, Scopes};
use crate::store::{DbError, KeyInfo};
use crate::tenant::Tenant;

/// Most keys a list returns, newest first.
pub const KEY_LIST_LIMIT: i64 = 1000;

/// The longest key name the store accepts.
pub const MAX_KEY_NAME: usize = 100;

/// An active (unrevoked, unexpired) key as a list shows it; never its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySummary {
    pub id: i64,
    pub owner: String,
    pub name: String,
    pub scopes: Scopes,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// The key this one was rotated to; it stops working at `expires_at`.
    pub rotated_to: Option<i64>,
    /// The owner's role in the workspace now; `None` once they have left,
    /// which leaves the key unable to authenticate.
    pub owner_role: Option<Role>,
}

/// A key to create for the acting person.
#[derive(Clone, Debug)]
pub struct NewKey<'a> {
    pub name: &'a str,
    pub scopes: Scopes,
    /// Time to live from creation, at most [`MAX_KEY_LIFETIME`]; `None`
    /// never expires.
    pub lifetime: Option<Duration>,
    /// The hash of the secret, which only the caller ever sees.
    pub hash: [u8; 32],
}

/// What revoking did: the key's hash, so the caller can drop it from this
/// instance's key cache at once, and its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedKey {
    pub id: i64,
    pub owner: String,
    pub hash: [u8; 32],
}

/// Why a key change was refused.
#[derive(Debug)]
pub enum KeyChangeError {
    /// The acting person is no longer a member here.
    NotMember,
    /// The name is longer than [`MAX_KEY_NAME`] or has control characters.
    BadName,
    /// No scopes, or more than the acting person's role grants.
    ScopesExceedRole {
        role: Role,
        scopes: Scopes,
    },
    /// A lifetime of zero or past [`MAX_KEY_LIFETIME`].
    BadLifetime,
    /// No active key in this workspace has that ID.
    NotFound,
    /// The key belongs to someone the acting person's role does not
    /// manage.
    Denied {
        acting: Role,
        owner: Role,
    },
    Db(DbError),
}

impl From<DbError> for KeyChangeError {
    fn from(e: DbError) -> Self {
        KeyChangeError::Db(e)
    }
}

impl From<sqlx::Error> for KeyChangeError {
    fn from(e: sqlx::Error) -> Self {
        KeyChangeError::Db(DbError::from(e))
    }
}

impl fmt::Display for KeyChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyChangeError::NotMember => {
                f.write_str("you are no longer a member of this workspace")
            }
            KeyChangeError::BadName => write!(
                f,
                "name: at most {MAX_KEY_NAME} characters, with no control characters"
            ),
            KeyChangeError::ScopesExceedRole { role, scopes } if scopes.is_empty() => {
                write!(
                    f,
                    "scopes: choose at least one of {}",
                    role.grants().names().join(", ")
                )
            }
            KeyChangeError::ScopesExceedRole { role, scopes } => write!(
                f,
                "the {role} role grants only {}, not {scopes}",
                role.grants().names().join(", ")
            ),
            KeyChangeError::BadLifetime => write!(
                f,
                "expires after: from 1 day to {} days, or never",
                MAX_KEY_LIFETIME.as_secs() / 86_400
            ),
            KeyChangeError::NotFound => f.write_str("this workspace has no such active key"),
            KeyChangeError::Denied { acting, owner } => match acting {
                Role::Viewer | Role::Editor => write!(
                    f,
                    "the {acting} role can revoke only its own keys; ask a workspace admin"
                ),
                _ => write!(
                    f,
                    "the {acting} role cannot revoke an {owner}'s key; ask a workspace owner"
                ),
            },
            KeyChangeError::Db(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KeyChangeError {}

/// Whether `acting` may see every key in the workspace, not only their
/// own: admins and owners.
pub fn sees_all_keys(acting: Role) -> bool {
    acting.manages(Role::Viewer)
}

/// Ok if `acting` (member name `me`) may revoke a key of `owner`, whose
/// role is `owner_role` (`None` once they have left).
pub fn may_revoke(
    acting: Role,
    me: &str,
    owner: &str,
    owner_role: Option<Role>,
) -> Result<(), KeyChangeError> {
    if me == owner {
        return Ok(());
    }
    match owner_role {
        Some(r) if acting.manages(r) => Ok(()),
        None if sees_all_keys(acting) => Ok(()),
        other => Err(KeyChangeError::Denied {
            acting,
            owner: other.unwrap_or(Role::Viewer),
        }),
    }
}

/// Checks a new key's name, scopes and lifetime against `role`.
pub fn check_new_key(role: Role, key: &NewKey<'_>) -> Result<(), KeyChangeError> {
    if key.name.chars().count() > MAX_KEY_NAME || key.name.chars().any(char::is_control) {
        return Err(KeyChangeError::BadName);
    }
    if key.scopes.is_empty() || !key.scopes.is_subset(role.grants()) {
        return Err(KeyChangeError::ScopesExceedRole {
            role,
            scopes: key.scopes,
        });
    }
    if key
        .lifetime
        .is_some_and(|d| d.is_zero() || d > MAX_KEY_LIFETIME)
    {
        return Err(KeyChangeError::BadLifetime);
    }
    Ok(())
}

fn role_column(row: &PgRow, col: &str) -> Result<Option<Role>, sqlx::Error> {
    let role: Option<String> = row.try_get(col)?;
    role.map(|r| {
        Role::parse(&r).ok_or_else(|| sqlx::Error::Decode(format!("unknown role {r:?}").into()))
    })
    .transpose()
}

fn scopes_column(row: &PgRow) -> Result<Scopes, sqlx::Error> {
    let names: Vec<String> = row.try_get("scopes")?;
    Scopes::from_names(&names).map_err(|e| sqlx::Error::Decode(e.into()))
}

impl Tenant<'_> {
    fn acting_member(&self) -> Result<String, DbError> {
        self.actor()
            .member
            .clone()
            .ok_or_else(|| DbError::Other("a key change needs a member".into()))
    }

    /// The workspace's active keys, newest first, at most
    /// [`KEY_LIST_LIMIT`]: every key for admins and owners, else only the
    /// acting person's own. `acting` is the role the caller authenticated
    /// with; it only narrows what is listed.
    pub async fn api_keys(&self, acting: Role) -> Result<Vec<KeySummary>, DbError> {
        let me = self.acting_member()?;
        let all = sees_all_keys(acting);
        let rows = self
            .db()
            .timed(async {
                let mut tx = self.begin_read().await?;
                let rows = sqlx::query(
                    "SELECT k.id, k.owner, k.name, k.scopes, k.created_at, k.expires_at, \
                            k.rotated_to, m.role \
                       FROM api_keys k \
                       LEFT JOIN workspace_members m ON m.member = k.owner \
                      WHERE k.revoked_at IS NULL \
                        AND (k.expires_at IS NULL OR k.expires_at > now()) \
                        AND ($1 OR k.owner = $2) \
                      ORDER BY k.id DESC LIMIT $3",
                )
                .bind(all)
                .bind(&me)
                .bind(KEY_LIST_LIMIT)
                .fetch_all(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(rows)
            })
            .await?;
        rows.iter()
            .map(|r| {
                Ok(KeySummary {
                    id: r.try_get("id")?,
                    owner: r.try_get("owner")?,
                    name: r.try_get("name")?,
                    scopes: scopes_column(r)?,
                    created_at: r.try_get("created_at")?,
                    expires_at: r.try_get("expires_at")?,
                    rotated_to: r.try_get("rotated_to")?,
                    owner_role: role_column(r, "role")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(DbError::from)
    }

    /// Creates a key for the acting person in this workspace, with scopes
    /// their role, read in the transaction, grants.
    pub async fn create_own_api_key(&self, key: &NewKey<'_>) -> Result<KeySummary, KeyChangeError> {
        let me = self.acting_member()?;
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                let role: Option<String> = sqlx::query_scalar(
                    "SELECT role FROM workspace_members WHERE member = $1 FOR SHARE",
                )
                .bind(&me)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(role) = role.as_deref().and_then(Role::parse) else {
                    return Ok(Err(KeyChangeError::NotMember));
                };
                if let Err(e) = check_new_key(role, key) {
                    return Ok(Err(e));
                }
                let row = sqlx::query(
                    "INSERT INTO api_keys (owner, name, key_hash, workspace_id, scopes, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, \
                             CASE WHEN $6::float8 IS NULL THEN NULL \
                                  ELSE now() + make_interval(secs => $6::float8) END) \
                     RETURNING id, created_at, expires_at",
                )
                .bind(&me)
                .bind(key.name)
                .bind(&key.hash[..])
                .bind(self.workspace_id())
                .bind(key.scopes.names())
                .bind(key.lifetime.map(|d| d.as_secs_f64()))
                .fetch_one(&mut *tx)
                .await?;
                let info = KeyInfo {
                    id: row.try_get("id")?,
                    owner: me.clone(),
                    workspace_id: self.workspace_id(),
                    role,
                    scopes: key.scopes,
                    expires_at: row.try_get("expires_at")?,
                };
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action: Action::KeyCreate,
                    target: format!("key:{}", info.id),
                    before: None,
                    after: Some(audit::key_info_state(&info, key.name)),
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                Ok(Ok(KeySummary {
                    id: info.id,
                    owner: info.owner,
                    name: key.name.to_owned(),
                    scopes: info.scopes,
                    created_at: row.try_get("created_at")?,
                    expires_at: info.expires_at,
                    rotated_to: None,
                    owner_role: Some(role),
                }))
            })
            .await?
    }

    /// Revokes an active key in this workspace, if it is the acting
    /// person's own or its owner's role is one theirs manages.
    pub async fn revoke_workspace_api_key(&self, id: i64) -> Result<RevokedKey, KeyChangeError> {
        let me = self.acting_member()?;
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                let Some(key) = sqlx::query(
                    "SELECT k.owner, k.name, k.key_hash, k.scopes, k.expires_at, m.role \
                       FROM api_keys k \
                       LEFT JOIN workspace_members m ON m.member = k.owner \
                      WHERE k.id = $1 AND k.revoked_at IS NULL \
                        AND (k.expires_at IS NULL OR k.expires_at > now()) \
                        FOR UPDATE OF k",
                )
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                else {
                    return Ok(Err(KeyChangeError::NotFound));
                };
                let owner: String = key.try_get("owner")?;
                let acting: Option<String> = sqlx::query_scalar(
                    "SELECT role FROM workspace_members WHERE member = $1 FOR SHARE",
                )
                .bind(&me)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(acting) = acting.as_deref().and_then(Role::parse) else {
                    return Ok(Err(KeyChangeError::NotMember));
                };
                if let Err(e) = may_revoke(acting, &me, &owner, role_column(&key, "role")?) {
                    // Someone who cannot see the key learns nothing about it.
                    return Ok(Err(if sees_all_keys(acting) {
                        e
                    } else {
                        KeyChangeError::NotFound
                    }));
                }
                let revoked_at: DateTime<Utc> = sqlx::query_scalar(
                    "UPDATE api_keys SET revoked_at = now() WHERE id = $1 RETURNING revoked_at",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                let name: String = key.try_get("name")?;
                let before = audit::key_state(
                    id,
                    &owner,
                    &name,
                    scopes_column(&key)?,
                    key.try_get("expires_at")?,
                );
                let mut after = before.clone();
                after["revoked_at"] = serde_json::to_value(revoked_at).unwrap_or_default();
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action: Action::KeyRevoke,
                    target: format!("key:{id}"),
                    before: Some(before),
                    after: Some(after),
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                let stored: Vec<u8> = key.try_get("key_hash")?;
                let hash = <[u8; 32]>::try_from(stored.as_slice())
                    .map_err(|_| sqlx::Error::Decode("key_hash is not 32 bytes".into()))?;
                Ok(Ok(RevokedKey { id, owner, hash }))
            })
            .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Scope;

    #[test]
    fn who_may_revoke_whose_keys() {
        use Role::*;
        for acting in Role::ALL {
            assert!(may_revoke(acting, "me", "me", Some(acting)).is_ok());
            assert!(may_revoke(acting, "me", "me", None).is_ok());
        }
        for owner in Role::ALL {
            assert!(may_revoke(Owner, "o", "x", Some(owner)).is_ok());
        }
        assert!(may_revoke(Admin, "a", "x", Some(Editor)).is_ok());
        assert!(may_revoke(Admin, "a", "x", Some(Viewer)).is_ok());
        assert!(may_revoke(Admin, "a", "x", None).is_ok());
        assert!(may_revoke(Owner, "o", "x", None).is_ok());
        for owner in [Admin, Owner] {
            assert!(matches!(
                may_revoke(Admin, "a", "x", Some(owner)),
                Err(KeyChangeError::Denied { acting: Admin, .. })
            ));
        }
        for acting in [Editor, Viewer] {
            assert!(may_revoke(acting, "e", "x", Some(Viewer)).is_err());
            assert!(may_revoke(acting, "e", "x", None).is_err());
        }
        assert!(sees_all_keys(Owner) && sees_all_keys(Admin));
        assert!(!sees_all_keys(Editor) && !sees_all_keys(Viewer));
    }

    fn key(name: &str, scopes: Scopes, lifetime: Option<Duration>) -> NewKey<'_> {
        NewKey {
            name,
            scopes,
            lifetime,
            hash: [0; 32],
        }
    }

    #[test]
    fn new_keys_are_checked_against_the_role() {
        let read = Scopes::from(Scope::LinksRead) | Scope::StatsRead;
        let day = Some(Duration::from_secs(86_400));
        assert!(check_new_key(Role::Viewer, &key("ci", read, day)).is_ok());
        assert!(check_new_key(Role::Editor, &key("", Scopes::ALL, None)).is_ok());
        assert!(check_new_key(Role::Owner, &key("x", Scopes::ALL, Some(MAX_KEY_LIFETIME))).is_ok());
        let e = check_new_key(Role::Viewer, &key("ci", Scopes::ALL, None)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the viewer role grants only links:read, stats:read, not \
             links:read,links:write,stats:read,conversions:write"
        );
        let e = check_new_key(Role::Editor, &key("ci", Scopes::NONE, None)).unwrap_err();
        assert!(
            e.to_string().starts_with("scopes: choose at least one"),
            "{e}"
        );
        let long = "n".repeat(MAX_KEY_NAME + 1);
        for name in [long.as_str(), "a\nb", "tab\t"] {
            assert!(matches!(
                check_new_key(Role::Owner, &key(name, Scopes::ALL, None)),
                Err(KeyChangeError::BadName)
            ));
        }
        assert!(check_new_key(Role::Owner, &key(&"é".repeat(MAX_KEY_NAME), read, None)).is_ok());
        for bad in [Duration::ZERO, MAX_KEY_LIFETIME + Duration::from_secs(1)] {
            let e = check_new_key(Role::Owner, &key("x", read, Some(bad))).unwrap_err();
            assert_eq!(
                e.to_string(),
                "expires after: from 1 day to 3650 days, or never"
            );
        }
    }

    #[test]
    fn refusals_read_well() {
        let denied = |acting, owner| KeyChangeError::Denied { acting, owner }.to_string();
        assert_eq!(
            denied(Role::Editor, Role::Viewer),
            "the editor role can revoke only its own keys; ask a workspace admin"
        );
        assert_eq!(
            denied(Role::Admin, Role::Owner),
            "the admin role cannot revoke an owner's key; ask a workspace owner"
        );
        assert_eq!(
            KeyChangeError::NotFound.to_string(),
            "this workspace has no such active key"
        );
        assert!(KeyChangeError::NotMember.to_string().contains("no longer"));
        assert!(KeyChangeError::BadName.to_string().contains("100"));
    }
}
