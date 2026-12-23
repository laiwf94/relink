//! Members of a workspace: who belongs, with which role, and the two
//! changes made to a membership after it exists, a new role and removal
//! (docs/DESIGN.md "Members"). People join through invitations
//! (src/invite.rs).
//!
//! Who may change whom follows [`Role::manages`]: owners manage everyone,
//! admins editors and viewers, and the role given must be one the acting
//! person manages too, so an admin can neither make nor unmake an admin.
//! Anyone may leave a workspace themselves. Two memberships cannot change:
//! a workspace's last owner, so every workspace keeps someone who can
//! manage it, and the owner of a personal workspace in it, since that is
//! where their sign-ins and sign-outs are recorded.
//!
//! Each change is one tenant transaction that locks the workspace row,
//! re-reads the acting person's role and the target's membership, and
//! appends `member.role` or `member.remove` to the workspace's audit chain.
//! Reading the acting role in the transaction, rather than trusting the
//! one cached at authentication, means someone demoted a moment ago cannot
//! use the old role; the lock means two owners demoting each other at once
//! cannot leave the workspace with none.
//!
//! A member's API keys act with their role, read at authentication, so a
//! new role narrows or widens every key they hold, and removal disables
//! them, within the key cache's 30 s. Nothing about the keys is rewritten.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::audit::{self, Action, Change};
use crate::auth::Role;
use crate::store::DbError;
use crate::tenant::Tenant;

/// Most members a list returns. A workspace with more shows the first
/// this many by name; the rest are managed from the command line.
pub const MEMBER_LIST_LIMIT: i64 = 1000;

/// One member of a workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Member {
    pub member: String,
    pub role: Role,
    /// When they joined.
    pub created_at: DateTime<Utc>,
}

/// A membership as the audit log shows it.
pub fn member_state(member: &str, role: Role) -> Value {
    json!({ "member": member, "role": role.as_str() })
}

/// Why a membership change was refused.
#[derive(Debug)]
pub enum MemberError {
    /// The workspace has no such member.
    NotFound,
    /// The acting person's role does not manage the member's present role
    /// or the one they would be given.
    Denied {
        acting: Role,
        other: Role,
    },
    /// The member is the workspace's only owner.
    LastOwner,
    /// The member owns this personal workspace.
    PersonalOwner,
    Db(DbError),
}

impl From<DbError> for MemberError {
    fn from(e: DbError) -> Self {
        MemberError::Db(e)
    }
}

impl From<sqlx::Error> for MemberError {
    fn from(e: sqlx::Error) -> Self {
        MemberError::Db(DbError::from(e))
    }
}

impl fmt::Display for MemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemberError::NotFound => f.write_str("this workspace has no such member"),
            MemberError::Denied { acting, other } => match acting {
                Role::Viewer | Role::Editor => write!(
                    f,
                    "the {acting} role cannot manage members; ask a workspace admin"
                ),
                _ => write!(
                    f,
                    "the {acting} role cannot manage an {other}; ask a workspace owner"
                ),
            },
            MemberError::LastOwner => {
                f.write_str("this is the workspace's only owner; make someone else an owner first")
            }
            MemberError::PersonalOwner => f.write_str(
                "this is the person's own workspace, which always keeps them as its owner",
            ),
            MemberError::Db(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for MemberError {}

/// What a change did: the membership before and, unless it was removed,
/// after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberChange {
    pub member: String,
    pub before: Role,
    pub after: Option<Role>,
}

/// Ok if `acting` (whose member name is `me`) may give `target`, now
/// `current`, the role `next` (or remove them, when `next` is `None`).
/// Leaving needs no role; everything else needs `acting` to manage both
/// the present role and the new one.
pub fn may_change(
    acting: Role,
    me: &str,
    target: &str,
    current: Role,
    next: Option<Role>,
) -> Result<(), MemberError> {
    if next.is_none() && me == target {
        return Ok(());
    }
    for other in std::iter::once(current).chain(next) {
        if !acting.manages(other) {
            return Err(MemberError::Denied { acting, other });
        }
    }
    Ok(())
}

impl Tenant<'_> {
    /// This workspace's members by name, at most [`MEMBER_LIST_LIMIT`].
    pub async fn members(&self) -> Result<Vec<Member>, DbError> {
        let rows = self
            .db()
            .timed(async {
                let mut tx = self.begin_read().await?;
                let rows = sqlx::query(
                    "SELECT member, role, created_at FROM workspace_members \
                     ORDER BY member LIMIT $1",
                )
                .bind(MEMBER_LIST_LIMIT)
                .fetch_all(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(rows)
            })
            .await?;
        rows.iter()
            .map(|r| {
                let role: String = r.try_get("role")?;
                Ok(Member {
                    member: r.try_get("member")?,
                    role: Role::parse(&role).ok_or_else(|| {
                        sqlx::Error::Decode(format!("unknown role {role:?}").into())
                    })?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(DbError::from)
    }

    /// Gives `member` the role `role`, on behalf of the acting person.
    /// Giving someone the role they have changes and records nothing.
    pub async fn set_member_role(
        &self,
        member: &str,
        role: Role,
    ) -> Result<MemberChange, MemberError> {
        self.change_member(member, Some(role)).await
    }

    /// Removes `member` from the workspace, on behalf of the acting person
    /// (who may be `member`, leaving).
    pub async fn remove_member(&self, member: &str) -> Result<MemberChange, MemberError> {
        self.change_member(member, None).await
    }

    async fn change_member(
        &self,
        member: &str,
        next: Option<Role>,
    ) -> Result<MemberChange, MemberError> {
        let me = self
            .actor()
            .member
            .clone()
            .ok_or_else(|| DbError::Other("a membership change needs a member".into()))?;
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                // One change at a time per workspace, so the owner count
                // read below is still true at commit.
                let personal: Option<String> =
                    sqlx::query_scalar("SELECT personal_owner FROM workspaces FOR NO KEY UPDATE")
                        .fetch_optional(&mut *tx)
                        .await?
                        .flatten();
                let roles: Vec<(String, String)> = sqlx::query_as(
                    "SELECT member, role FROM workspace_members \
                      WHERE member = $1 OR member = $2 FOR UPDATE",
                )
                .bind(&me)
                .bind(member)
                .fetch_all(&mut *tx)
                .await?;
                let role_of = |m: &str| {
                    roles
                        .iter()
                        .find(|(name, _)| name == m)
                        .and_then(|(_, r)| Role::parse(r))
                };
                let Some(current) = role_of(member) else {
                    return Ok(Err(MemberError::NotFound));
                };
                // Removed a moment ago: nothing left to act with.
                let Some(acting) = role_of(&me) else {
                    return Ok(Err(MemberError::Denied {
                        acting: Role::Viewer,
                        other: current,
                    }));
                };
                if let Err(e) = may_change(acting, &me, member, current, next) {
                    return Ok(Err(e));
                }
                if next == Some(current) {
                    tx.commit().await?;
                    return Ok(Ok(MemberChange {
                        member: member.to_owned(),
                        before: current,
                        after: next,
                    }));
                }
                if personal.as_deref() == Some(member) {
                    return Ok(Err(MemberError::PersonalOwner));
                }
                if current == Role::Owner {
                    let owners: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM workspace_members WHERE role = 'owner'",
                    )
                    .fetch_one(&mut *tx)
                    .await?;
                    if owners <= 1 {
                        return Ok(Err(MemberError::LastOwner));
                    }
                }
                let action = match next {
                    Some(role) => {
                        sqlx::query("UPDATE workspace_members SET role = $2 WHERE member = $1")
                            .bind(member)
                            .bind(role.as_str())
                            .execute(&mut *tx)
                            .await?;
                        Action::MemberRole
                    }
                    None => {
                        sqlx::query("DELETE FROM workspace_members WHERE member = $1")
                            .bind(member)
                            .execute(&mut *tx)
                            .await?;
                        Action::MemberRemove
                    }
                };
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action,
                    target: format!("member:{member}"),
                    before: Some(member_state(member, current)),
                    after: next.map(|r| member_state(member, r)),
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                Ok(Ok(MemberChange {
                    member: member.to_owned(),
                    before: current,
                    after: next,
                }))
            })
            .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_change_whom() {
        use Role::*;
        // Owners change anyone to anything.
        for current in Role::ALL {
            for next in Role::ALL {
                assert!(may_change(Owner, "o", "x", current, Some(next)).is_ok());
            }
            assert!(may_change(Owner, "o", "x", current, None).is_ok());
        }
        // Admins move people between editor and viewer, and remove them.
        assert!(may_change(Admin, "a", "x", Editor, Some(Viewer)).is_ok());
        assert!(may_change(Admin, "a", "x", Viewer, None).is_ok());
        for (current, next) in [(Editor, Admin), (Viewer, Owner), (Admin, Viewer)] {
            let e = may_change(Admin, "a", "x", current, Some(next)).unwrap_err();
            assert!(
                matches!(e, MemberError::Denied { acting: Admin, .. }),
                "{e}"
            );
        }
        assert!(may_change(Admin, "a", "x", Owner, None).is_err());
        assert!(may_change(Admin, "a", "a", Admin, Some(Editor)).is_err());
        // Editors and viewers change nobody, but anyone may leave.
        assert!(may_change(Editor, "e", "x", Viewer, Some(Editor)).is_err());
        assert!(may_change(Viewer, "v", "x", Viewer, None).is_err());
        for role in Role::ALL {
            assert!(may_change(role, "me", "me", role, None).is_ok());
        }
    }

    #[test]
    fn refusals_read_well() {
        let denied = |acting, other| MemberError::Denied { acting, other }.to_string();
        assert_eq!(
            denied(Role::Editor, Role::Viewer),
            "the editor role cannot manage members; ask a workspace admin"
        );
        assert_eq!(
            denied(Role::Admin, Role::Owner),
            "the admin role cannot manage an owner; ask a workspace owner"
        );
        assert!(MemberError::LastOwner.to_string().contains("only owner"));
        assert!(
            MemberError::PersonalOwner
                .to_string()
                .contains("own workspace")
        );
        assert_eq!(
            MemberError::NotFound.to_string(),
            "this workspace has no such member"
        );
        assert_eq!(
            member_state("ada", Role::Editor),
            json!({"member": "ada", "role": "editor"})
        );
    }
}
