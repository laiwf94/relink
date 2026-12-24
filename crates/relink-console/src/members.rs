//! The members page: who belongs to the workspace and with which role,
//! changing a role, removing someone or leaving, inviting people and
//! revoking invitations; and the page where the person invited accepts.
//!
//! The page shows each person only the controls their role could use
//! ([`manages`]), but the origin decides: it re-reads the acting person's
//! role when the change is made, keeps every workspace's last owner, and
//! refuses what the role does not allow with the message shown above the
//! page.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use serde::Deserialize;

use crate::{
    BASE, Backend, BackendError, Chrome, Console, Session, WORKSPACE_COOKIE, Workspace, cookie,
    page, see_other, signed_in,
};

/// The roles, least to most.
pub const ROLES: [&str; 4] = ["viewer", "editor", "admin", "owner"];

/// Invitations last this many days unless the inviter says otherwise.
pub const DEFAULT_INVITE_DAYS: u32 = 7;
/// The longest an invitation may last, as the origin allows.
pub const MAX_INVITE_DAYS: u32 = 30;

/// One member of a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub member: String,
    pub role: String,
    /// When they joined, RFC 3339 in UTC.
    pub joined_at: String,
}

/// An invitation as the members page lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub id: i64,
    /// The email address or member name invited.
    pub invitee: String,
    pub role: String,
    /// `pending`, `accepted`, `revoked` or `expired`.
    pub status: String,
    pub invited_by: String,
    /// RFC 3339 in UTC.
    pub expires_at: String,
}

impl Invitation {
    pub fn pending(&self) -> bool {
        self.status == "pending"
    }

    pub fn expires_day(&self) -> &str {
        self.expires_at.get(..10).unwrap_or(&self.expires_at)
    }
}

impl Member {
    pub fn joined_day(&self) -> &str {
        self.joined_at.get(..10).unwrap_or(&self.joined_at)
    }
}

/// Who a new invitation is for, from the form's one field: an email
/// address if it has an `@`, else a member name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invitee {
    Email(String),
    Member(String),
}

/// A new invitation, as the form gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInvitation {
    pub invitee: Invitee,
    pub role: String,
    /// 1 to [`MAX_INVITE_DAYS`].
    pub expires_in_days: u32,
}

/// What creating an invitation gave: the invitation, and the link for
/// the person invited, which is shown only this once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedInvitation {
    pub invitation: Invitation,
    pub url: String,
}

/// An invitation as the person invited sees it before accepting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitePreview {
    pub workspace_name: String,
    pub role: String,
    pub invited_by: String,
    /// RFC 3339 in UTC.
    pub expires_at: String,
}

/// What accepting gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    pub workspace_id: i64,
    pub workspace_name: String,
    pub role: String,
}

fn rank(role: &str) -> Option<usize> {
    ROLES.iter().position(|r| *r == role)
}

/// Whether someone whose role is `acting` may invite, change the role of
/// or remove someone whose role is `other`: owners everyone, admins
/// editors and viewers, nobody else anyone. The origin's rule; here it
/// only decides which controls a page shows.
pub fn manages(acting: &str, other: &str) -> bool {
    match (acting, rank(other)) {
        ("owner", Some(_)) => true,
        ("admin", Some(r)) => r < 2,
        _ => false,
    }
}

/// The roles someone whose role is `acting` may give.
pub fn grantable(acting: &str) -> Vec<&'static str> {
    ROLES.into_iter().filter(|r| manages(acting, r)).collect()
}

/// Reads the invitation form, or says what is wrong with it.
pub fn parse_invitation(invitee: &str, role: &str, days: &str) -> Result<NewInvitation, String> {
    let invitee = invitee.trim();
    let invitee = if invitee.is_empty() {
        return Err("Invite: enter an email address or a member name".into());
    } else if invitee.contains('@') {
        Invitee::Email(invitee.to_owned())
    } else {
        Invitee::Member(invitee.to_owned())
    };
    let role = role.trim();
    if rank(role).is_none() {
        return Err("Role: choose one of viewer, editor, admin and owner".into());
    }
    let days = days.trim();
    let expires_in_days = if days.is_empty() {
        DEFAULT_INVITE_DAYS
    } else {
        days.parse::<u32>()
            .ok()
            .filter(|d| (1..=MAX_INVITE_DAYS).contains(d))
            .ok_or_else(|| {
                format!("Expires after: a whole number of days from 1 to {MAX_INVITE_DAYS}")
            })?
    };
    Ok(NewInvitation {
        invitee,
        role: role.to_owned(),
        expires_in_days,
    })
}

// ---- Pages --------------------------------------------------------------

/// What the invitation form holds, as sent or blank.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct InviteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    invitee: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    days: String,
}

impl InviteForm {
    fn blank() -> InviteForm {
        InviteForm {
            role: "editor".into(),
            days: DEFAULT_INVITE_DAYS.to_string(),
            ..InviteForm::default()
        }
    }
}

#[derive(Template)]
#[template(path = "members.html")]
struct MembersPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    me: String,
    /// The page's workspace is the person's own, which they cannot leave.
    personal: bool,
    /// The person's role there.
    role: String,
    members: Vec<Member>,
    /// `None` when the role cannot see invitations.
    invitations: Option<Vec<Invitation>>,
    grantable: Vec<&'static str>,
    f: InviteForm,
    max_days: u32,
    created: Option<CreatedInvitation>,
    notice: Option<&'static str>,
    error: Option<String>,
}

impl MembersPage<'_> {
    fn manages(&self, other: &str) -> bool {
        manages(&self.role, other)
    }
}

#[derive(Template)]
#[template(path = "invite.html")]
struct InvitePage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    token: String,
    preview: Option<InvitePreview>,
    error: Option<String>,
}

impl InvitePage<'_> {
    fn expires_day(&self) -> &str {
        self.preview
            .as_ref()
            .map_or("", |p| p.expires_at.get(..10).unwrap_or(&p.expires_at))
    }
}

/// What a page outcome says above the list, by its `done` parameter.
fn notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "role" => Some("Role changed."),
        "removed" => Some("Member removed."),
        "revoked" => Some("Invitation revoked."),
        _ => None,
    }
}

#[derive(Deserialize)]
pub(crate) struct DoneParams {
    pub(crate) done: Option<String>,
}

/// The members page for `ws`, with what a form left behind.
async fn members_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    status: StatusCode,
    outcome: Outcome,
) -> Response {
    let members = match c.backend.members(parts, &s.caller, ws.id).await {
        Ok(m) => m,
        Err(e) => return s.failed(e),
    };
    let invitations = if manages(&ws.role, "viewer") {
        match c.backend.invitations(parts, &s.caller, ws.id).await {
            Ok(i) => Some(i),
            Err(e) => return s.failed(e),
        }
    } else {
        None
    };
    page(
        status,
        &MembersPage {
            chrome: Some(s.chrome("members")),
            title: "Members",
            csrf: s.person.csrf_token.clone(),
            me: s.person.member.clone(),
            personal: ws.personal,
            role: ws.role.clone(),
            members,
            invitations,
            grantable: grantable(&ws.role),
            f: outcome.form.unwrap_or_else(InviteForm::blank),
            max_days: MAX_INVITE_DAYS,
            created: outcome.created,
            notice: outcome.notice,
            error: outcome.error,
        },
    )
}

#[derive(Default)]
struct Outcome {
    form: Option<InviteForm>,
    created: Option<CreatedInvitation>,
    notice: Option<&'static str>,
    error: Option<String>,
}

/// `GET /console/members`.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<DoneParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let outcome = Outcome {
        notice: notice(p.done.as_deref()),
        ..Outcome::default()
    };
    members_page(&c, &parts, &s, &ws, StatusCode::OK, outcome).await
}

/// Where a change went: on to `to`, or back to the members page with the
/// origin's refusal.
async fn after<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    result: Result<(), BackendError>,
    to: &str,
) -> Response {
    match result {
        Ok(()) => see_other(to, HeaderMap::new()),
        Err(BackendError::Rejected { status, message }) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let outcome = Outcome {
                error: Some(message),
                ..Outcome::default()
            };
            members_page(c, parts, s, ws, status, outcome).await
        }
        Err(e) => s.failed(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct MemberForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    member: String,
    #[serde(default)]
    role: String,
}

/// `POST /console/members/role`: gives a member another role.
pub(crate) async fn set_role<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<MemberForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let result = if rank(f.role.trim()).is_none() {
        Err(BackendError::Rejected {
            status: 400,
            message: "Role: choose one of viewer, editor, admin and owner".into(),
        })
    } else {
        c.backend
            .set_member_role(&parts, &s.caller, ws.id, f.member.trim(), f.role.trim())
            .await
    };
    after(&c, &parts, &s, &ws, result, "/console/members?done=role").await
}

/// `POST /console/members/remove`: removes a member, or, for the person's
/// own name, leaves the workspace and goes back to the overview.
pub(crate) async fn remove<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<MemberForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let member = f.member.trim();
    let result = c
        .backend
        .remove_member(&parts, &s.caller, ws.id, member)
        .await;
    if result.is_ok() && member == s.person.member {
        // The workspace cookie no longer names one of theirs; every page
        // would ignore it, but it is cleaner gone.
        let mut headers = HeaderMap::new();
        headers.insert(
            header::SET_COOKIE,
            crate::clear_cookie(WORKSPACE_COOKIE, BASE, c.cfg.secure_cookies),
        );
        return see_other("/console/", headers);
    }
    after(&c, &parts, &s, &ws, result, "/console/members?done=removed").await
}

/// `POST /console/invitations`: invites someone and shows the link, once.
pub(crate) async fn invite<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<InviteForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let result = match parse_invitation(&f.invitee, &f.role, &f.days) {
        Ok(new) => c.backend.invite(&parts, &s.caller, ws.id, &new).await,
        Err(message) => Err(BackendError::Rejected {
            status: 400,
            message,
        }),
    };
    let (status, outcome) = match result {
        Ok(created) => (
            StatusCode::CREATED,
            Outcome {
                created: Some(created),
                ..Outcome::default()
            },
        ),
        Err(BackendError::Rejected { status, message }) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            Outcome {
                form: Some(f),
                error: Some(message),
                ..Outcome::default()
            },
        ),
        Err(e) => return s.failed(e),
    };
    members_page(&c, &parts, &s, &ws, status, outcome).await
}

#[derive(Deserialize)]
pub(crate) struct RevokeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    id: String,
}

/// `POST /console/invitations/revoke`: revokes a pending invitation.
pub(crate) async fn revoke<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<RevokeForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let result = match f.id.trim().parse::<i64>() {
        Ok(id) if id > 0 => {
            c.backend
                .revoke_invitation(&parts, &s.caller, ws.id, id)
                .await
        }
        _ => Err(BackendError::Rejected {
            status: 404,
            message: "no such invitation".into(),
        }),
    };
    after(&c, &parts, &s, &ws, result, "/console/members?done=revoked").await
}

fn invite_page<C>(
    s: &Session<C>,
    status: StatusCode,
    token: String,
    preview: Option<InvitePreview>,
    error: Option<String>,
) -> Response {
    page(
        status,
        &InvitePage {
            chrome: Some(s.chrome("members")),
            title: "Invitation",
            csrf: s.person.csrf_token.clone(),
            token,
            preview,
            error,
        },
    )
}

/// `GET /console/invites/{token}`: what accepting would do, for the
/// person invited, signed in.
pub(crate) async fn preview<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(token): Path<String>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    match c.backend.invitation(&parts, &s.caller, &token).await {
        Ok(p) => invite_page(&s, StatusCode::OK, token, Some(p), None),
        Err(BackendError::Rejected { status, message }) => invite_page(
            &s,
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            token,
            None,
            Some(message),
        ),
        Err(e) => s.failed(e),
    }
}

/// `POST /console/invites/{token}`: accepts, and shows the workspace
/// joined.
pub(crate) async fn accept<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(token): Path<String>,
    Form(f): Form<crate::CsrfForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    match c.backend.accept_invitation(&parts, &s.caller, &token).await {
        Ok(joined) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::SET_COOKIE,
                cookie(
                    WORKSPACE_COOKIE,
                    &joined.workspace_id.to_string(),
                    BASE,
                    None,
                    c.cfg.secure_cookies,
                ),
            );
            see_other("/console/", headers)
        }
        Err(BackendError::Rejected { status, message }) => invite_page(
            &s,
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            token,
            None,
            Some(message),
        ),
        Err(e) => s.failed(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_manages_whom() {
        for other in ROLES {
            assert!(manages("owner", other));
            assert!(!manages("editor", other));
            assert!(!manages("viewer", other));
        }
        assert!(manages("admin", "viewer") && manages("admin", "editor"));
        assert!(!manages("admin", "admin") && !manages("admin", "owner"));
        assert!(!manages("owner", "root") && !manages("root", "viewer"));
        assert_eq!(grantable("owner"), ROLES.to_vec());
        assert_eq!(grantable("admin"), vec!["viewer", "editor"]);
        assert!(grantable("editor").is_empty());
    }

    #[test]
    fn invitation_forms() {
        assert_eq!(
            parse_invitation(" Carol@Example.com ", "editor", ""),
            Ok(NewInvitation {
                invitee: Invitee::Email("Carol@Example.com".into()),
                role: "editor".into(),
                expires_in_days: DEFAULT_INVITE_DAYS,
            })
        );
        assert_eq!(
            parse_invitation("carol", " viewer ", "30"),
            Ok(NewInvitation {
                invitee: Invitee::Member("carol".into()),
                role: "viewer".into(),
                expires_in_days: 30,
            })
        );
        assert!(
            parse_invitation("  ", "editor", "7")
                .unwrap_err()
                .contains("Invite")
        );
        assert!(
            parse_invitation("c", "boss", "7")
                .unwrap_err()
                .contains("Role")
        );
        for days in ["0", "31", "1.5", "-1", "x"] {
            assert!(
                parse_invitation("c", "editor", days)
                    .unwrap_err()
                    .contains("Expires after"),
                "{days}"
            );
        }
    }

    #[test]
    fn notices_and_days() {
        assert_eq!(notice(Some("role")), Some("Role changed."));
        assert_eq!(notice(Some("removed")), Some("Member removed."));
        assert_eq!(notice(Some("revoked")), Some("Invitation revoked."));
        assert_eq!(notice(Some("<b>")), None);
        assert_eq!(notice(None), None);
        let m = Member {
            member: "a".into(),
            role: "owner".into(),
            joined_at: "2026-12-01T10:00:00Z".into(),
        };
        assert_eq!(m.joined_day(), "2026-12-01");
        let i = Invitation {
            id: 1,
            invitee: "a".into(),
            role: "viewer".into(),
            status: "pending".into(),
            invited_by: "b".into(),
            expires_at: "x".into(),
        };
        assert!(i.pending());
        assert_eq!(i.expires_day(), "x");
    }
}
