//! The web console's [`Backend`]: `relink-console` renders the pages, and
//! this module answers its questions from the session cache and Postgres.
//! The console is mounted at [`relink_console::BASE`] on the public
//! listener (docs/DESIGN.md, "The console").

use std::sync::Arc;

use axum::Router;
use axum::http::request::Parts;
use chrono::{DateTime, SecondsFormat, Utc};
use relink_console::{
    ApiKey, Attempt, AuditEntry, AuditPage, AuditQuery, Certificate, CreatedInvitation, CreatedKey,
    CustomDomain, Delivery, DeliveryDetail, DeliveryPage, DeviceAnswer, DeviceRequest, Download,
    ExportInput, Invitation, InvitePreview, Invitee, Job, JobPage, JobRowError, Joined, Member,
    NewInvitation, NewKey, Webhook, WebhookInput, WebhookSecret,
};
use relink_console::{
    Backend, BackendError, ConsoleConfig, Destination, Expiry, Link, LinkInput, LinkKey, LinkPage,
    LinkQuery, NewLinkInput, Person, Point, Rule, Share, Stats, StatsQuery, Workspace, link_param,
};

use crate::analytics::{self, Dimension};
use crate::api::{
    self, ApiError, CreateLink, DEFAULT_PAGE, LinkView, ListQuery, PatchLink, decode_cursor,
    domain_param, encode_cursor,
};
use crate::audit;
use crate::auth::{self, Role, Scope, Scopes};
use crate::device;
use crate::domains::{self, DomainView};
use crate::invite::{self, CreateInvitation, InviteError};
use crate::jobs::{self, Format, JobView};
use crate::keys::{self, KeyChangeError, KeySummary};
use crate::members::MemberError;
use crate::model;
use crate::server::App;
use crate::session::{SessionRow, auth_error, authenticate_session, hash_session};
use crate::store::{DbError, StoredLink};
use crate::tenant;
use crate::util::hex_encode;
use crate::webhooks::{self, CreateWebhook, DeliveryQuery, UpdateWebhook};

/// The origin, as the console sees it.
pub struct ConsoleBackend(pub Arc<App>);

/// The console's routes, to nest under [`relink_console::BASE`].
pub fn router(app: Arc<App>) -> Router {
    let cfg = ConsoleConfig {
        secure_cookies: app.cfg.cookie_secure,
        sign_in_enabled: app.oidc.is_some(),
    };
    relink_console::router(Arc::new(ConsoleBackend(app)), cfg)
}

/// An API error as the console reports it: sign-in and rate limits as
/// the console's own pages, "not found" as such, the store's failures as
/// unavailable, and every other refusal with the API's status and message,
/// which the console shows next to the form.
fn from_api(e: &ApiError) -> BackendError {
    match e.status.as_u16() {
        401 => BackendError::Unauthenticated,
        429 => BackendError::Busy {
            retry_after_s: e.retry_after.unwrap_or(1),
        },
        404 if e.message == ApiError::not_found().message => BackendError::NotFound,
        status @ 400..=499 => BackendError::Rejected {
            status,
            message: e.message.clone(),
        },
        _ => BackendError::Unavailable,
    }
}

fn from_db(e: DbError) -> BackendError {
    tracing::warn!(error = %e, "console: store unavailable");
    BackendError::Unavailable
}

/// A store error from a query the API also runs, mapped as the API maps it.
fn from_store(e: DbError) -> BackendError {
    from_api(&ApiError::from(e))
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A link as the console shows it, from what the API would return.
fn console_link(l: &StoredLink, base_url: &str) -> Link {
    let v = LinkView::new(l, base_url);
    Link {
        code: v.code,
        domain: v.domain,
        short_url: v.short_url,
        destinations: v
            .destinations
            .into_iter()
            .map(|d| Destination {
                url: d.url,
                weight: d.weight,
            })
            .collect(),
        redirect_type: v.redirect_type,
        enabled: v.enabled,
        health_check: v.health_check,
        expires_at: v.expires_at.map(rfc3339),
        max_clicks: v.max_clicks,
        fallback_url: v.fallback_url,
        conversion_window_days: v.conversion_window_days,
        tags: v.tags,
        folder: v.folder,
        rules: v.rules,
        protected: v.protection.is_some(),
        has_app: v.app.is_some(),
        taken_down: v.takedown.is_some(),
        version: v.version,
        created_at: rfc3339(v.created_at),
    }
}

/// An expiry the console sends, read as the API reads `expires_at`.
fn expiry(at: &str) -> Result<DateTime<Utc>, BackendError> {
    DateTime::parse_from_rfc3339(at)
        .map(|t| t.to_utc())
        .map_err(|_| BackendError::Rejected {
            status: 400,
            message: "Expires at: that date and time does not exist".into(),
        })
}

fn destinations(input: &LinkInput) -> Vec<model::Destination> {
    input
        .destinations
        .iter()
        .map(|d| model::Destination {
            url: d.url.clone(),
            weight: d.weight,
        })
        .collect()
}

/// `POST /v1/links`'s body for a new link from the console.
fn create_request(new: &NewLinkInput) -> Result<CreateLink, BackendError> {
    let l = &new.link;
    Ok(CreateLink {
        destinations: Some(destinations(l)),
        alias: new.alias.clone(),
        redirect_type: Some(l.redirect_type),
        expires_at: match &l.expires_at {
            Expiry::At(at) => Some(expiry(at)?),
            Expiry::Keep | Expiry::Never => None,
        },
        max_clicks: l.max_clicks,
        fallback_url: l.fallback_url.clone(),
        enabled: Some(l.enabled),
        health_check: Some(l.health_check),
        conversion_window_days: l.conversion_window_days,
        tags: Some(l.tags.clone()),
        folder: l.folder.clone(),
        domain: new.domain.clone(),
        ..CreateLink::default()
    })
}

/// `PATCH /v1/links/{code}`'s body for the console's settings form: every
/// field the form has, and nothing it does not (rules, apps, protection).
fn patch_request(l: &LinkInput) -> Result<PatchLink, BackendError> {
    Ok(PatchLink {
        destinations: Some(destinations(l)),
        redirect_type: Some(l.redirect_type),
        expires_at: match &l.expires_at {
            Expiry::Keep => None,
            Expiry::Never => Some(None),
            Expiry::At(at) => Some(Some(expiry(at)?)),
        },
        max_clicks: Some(l.max_clicks),
        fallback_url: Some(l.fallback_url.clone()),
        enabled: Some(l.enabled),
        health_check: Some(l.health_check),
        conversion_window_days: Some(l.conversion_window_days),
        tags: Some(Some(l.tags.clone())),
        folder: Some(l.folder.clone()),
        ..PatchLink::default()
    })
}

impl ConsoleBackend {
    /// `session` acting in workspace `id` with its role there, allowed
    /// `scope`, exactly as an API request with the session cookie and
    /// `Relink-Workspace: id` would be. Its reads then follow its own
    /// writes on read replicas, as the API's do.
    async fn workspace(
        &self,
        req: &Parts,
        session: &SessionRow,
        id: i64,
        scope: Scope,
    ) -> Result<tenant::Workspace, BackendError> {
        let ws = self.member_of(req, session, id).await?;
        if let Err(denied) = ws.principal.require(scope) {
            self.0.metrics.permission_denied.inc();
            return Err(BackendError::Rejected {
                status: 403,
                message: denied.to_string(),
            });
        }
        Ok(ws)
    }

    /// `session` acting in workspace `id` with whatever role it has there,
    /// for pages about the workspace itself (members, invitations) that
    /// every role may open and whose changes check the role themselves.
    async fn member_of(
        &self,
        req: &Parts,
        session: &SessionRow,
        id: i64,
    ) -> Result<tenant::Workspace, BackendError> {
        let app = &self.0;
        let principal = app
            .auth
            .session_principal(session, Some(id))
            .await
            .map_err(|e| from_api(&auth_error(e)))?;
        let Some(principal) = principal else {
            app.metrics.permission_denied.inc();
            return Err(BackendError::Rejected {
                status: 403,
                message: format!("You are not a member of workspace {id}."),
            });
        };
        api::note_caller(req, app, &principal);
        Ok(tenant::Workspace {
            id: principal.workspace_id,
            principal,
        })
    }

    /// Who may see a workspace's invitations: admins and owners, as for
    /// `GET /v1/invitations`.
    fn invitation_manager(&self, ws: &tenant::Workspace) -> Result<(), BackendError> {
        let acting = ws.principal.role;
        if acting.manages(Role::Viewer) {
            return Ok(());
        }
        Err(from_api(&invite::api_error(
            &self.0,
            InviteError::Denied {
                acting,
                invited: Role::Viewer,
            },
        )))
    }
}

/// A membership change's refusal, with the status the API uses for the
/// same kinds of refusal.
fn from_member(app: &App, e: MemberError) -> BackendError {
    let status = match e {
        MemberError::Db(e) => return from_store(e),
        MemberError::NotFound => 404,
        MemberError::Denied { .. } => {
            app.metrics.permission_denied.inc();
            403
        }
        MemberError::LastOwner | MemberError::PersonalOwner => 409,
    };
    BackendError::Rejected {
        status,
        message: e.to_string(),
    }
}

/// A key change's refusal, with the status the API uses for the same
/// kinds of refusal.
fn from_key_change(app: &App, e: KeyChangeError) -> BackendError {
    let status = match e {
        KeyChangeError::Db(e) => return from_store(e),
        KeyChangeError::NotFound => 404,
        KeyChangeError::NotMember | KeyChangeError::Denied { .. } => {
            app.metrics.permission_denied.inc();
            403
        }
        KeyChangeError::BadName
        | KeyChangeError::BadLifetime
        | KeyChangeError::ScopesExceedRole { .. } => 400,
    };
    BackendError::Rejected {
        status,
        message: e.to_string(),
    }
}

fn console_key(k: &KeySummary) -> ApiKey {
    ApiKey {
        id: k.id,
        owner: k.owner.clone(),
        name: k.name.clone(),
        scopes: k.scopes.names().into_iter().map(str::to_owned).collect(),
        created_at: rfc3339(k.created_at),
        expires_at: k.expires_at.map(rfc3339),
        rotated_to: k.rotated_to,
        owner_role: k.owner_role.map(|r| r.as_str().to_owned()),
    }
}

/// The console's scope names as the origin's set; the console sends only
/// names it lists, so an unknown one is a refusal, not a panic.
fn key_scopes(names: &[String]) -> Result<Scopes, BackendError> {
    Scopes::from_names(names).map_err(|message| BackendError::Rejected {
        status: 400,
        message: format!("scopes: {message}"),
    })
}

/// An endpoint as the console shows it; never its secret.
fn console_webhook(w: &webhooks::Webhook) -> Webhook {
    Webhook {
        id: w.id,
        url: w.url.clone(),
        events: w.events.iter().map(|e| e.as_str().to_owned()).collect(),
        description: w.description.clone(),
        enabled: w.enabled,
        created_by: w.created_by.clone(),
        created_at: rfc3339(w.created_at),
        updated_at: rfc3339(w.updated_at),
    }
}

/// An endpoint with the secret it was just given.
fn with_secret(w: &webhooks::Webhook) -> WebhookSecret {
    WebhookSecret {
        webhook: console_webhook(w),
        secret: w.secret.clone(),
    }
}

fn console_delivery(d: &webhooks::Delivery) -> Delivery {
    Delivery {
        id: d.id,
        event_id: d.event_id.clone(),
        event: d.event.clone(),
        state: d.state.clone(),
        attempts: d.attempts,
        created_at: rfc3339(d.created_at),
        next_attempt_at: d.next_attempt_at.map(rfc3339),
        delivered_at: d.delivered_at.map(rfc3339),
        last_status: d.last_status,
        last_error: d.last_error.clone(),
    }
}

/// A domain as the console shows it, from what `GET /v1/domains` returns.
fn console_domain(d: &domains::Domain) -> CustomDomain {
    let v = DomainView::from(d);
    CustomDomain {
        hostname: v.hostname,
        verified_at: v.verified_at.map(rfc3339),
        record_name: v.verification.name,
        record_value: v.verification.value,
        checked_at: v.checked_at.map(rfc3339),
        check_error: v.check_error,
        certificate: v.certificate.map(|c| Certificate {
            status: c.status.to_owned(),
            not_after: c.not_after.map(rfc3339),
            renew_at: c.renew_at.map(rfc3339),
            error: c.error,
            next_attempt_at: c.next_attempt_at.map(rfc3339),
        }),
        root_url: v.settings.root_url,
        created_by: v.created_by,
        created_at: rfc3339(v.created_at),
    }
}

/// A job as the console shows it, from what the API would return.
fn console_job(j: &JobView) -> Job {
    Job {
        id: j.id,
        kind: j.kind.as_str().to_owned(),
        format: j.format.map(|f| f.as_str().to_owned()),
        state: j.state.clone(),
        total: j.total,
        processed: j.processed,
        succeeded: j.succeeded,
        failed: j.failed,
        error: j.error.clone(),
        created_by: j.created_by.clone(),
        created_at: rfc3339(j.created_at),
        started_at: j.started_at.map(rfc3339),
        finished_at: j.finished_at.map(rfc3339),
        errors: j
            .errors
            .iter()
            .flatten()
            .map(|e| JobRowError {
                row: e.row,
                code: e.code.clone(),
                message: e.message.clone(),
            })
            .collect(),
    }
}

fn job_format(name: &str) -> Result<Format, BackendError> {
    Format::parse(name).ok_or_else(|| BackendError::Rejected {
        status: 400,
        message: "Format: choose CSV or NDJSON".into(),
    })
}

fn console_invitation(i: &invite::Invitation) -> Invitation {
    Invitation {
        id: i.id,
        invitee: i
            .email
            .clone()
            .or_else(|| i.member.clone())
            .unwrap_or_default(),
        role: i.role.as_str().to_owned(),
        status: i.status.as_str().to_owned(),
        invited_by: i.invited_by.clone(),
        expires_at: rfc3339(i.expires_at),
    }
}

/// An invitation link's token, if it has the shape of one; anything else
/// is "not valid", as the API says.
fn invite_hash(token: &str) -> Result<[u8; 32], BackendError> {
    if invite::is_well_formed_invite(token) {
        Ok(invite::hash_invite(token))
    } else {
        Err(BackendError::Rejected {
            status: 404,
            message: "this invitation link is not valid".into(),
        })
    }
}

impl Backend for ConsoleBackend {
    type Caller = Arc<SessionRow>;

    async fn person(
        &self,
        req: &Parts,
        token: &str,
    ) -> Result<(Person, Arc<SessionRow>), BackendError> {
        let app = &self.0;
        // The session cache, its negative cache for unknown tokens, the
        // per-address limit on their lookups and the per-person rate limit,
        // exactly as for the API.
        let s = authenticate_session(app, req, token)
            .await
            .map_err(|e| from_api(&e))?;
        let memberships = app.db.memberships(&s.member).await.map_err(from_db)?;
        let personal = app
            .db
            .member_role(&s.member, None)
            .await
            .map_err(from_db)?
            .map(|(id, _)| id);
        let person = Person {
            user_id: s.user_id,
            member: s.member.clone(),
            email: s.email.clone(),
            display_name: s.display_name.clone(),
            csrf_token: s.csrf_token.clone(),
            workspaces: memberships
                .into_iter()
                .map(|m| Workspace {
                    personal: Some(m.id) == personal,
                    id: m.id,
                    name: m.name,
                    role: m.role.to_owned(),
                })
                .collect(),
        };
        Ok((person, s))
    }

    async fn sign_out(&self, _req: &Parts, token: &str) -> Result<(), BackendError> {
        let hash = hash_session(token);
        self.0.db.delete_session(&hash).await.map_err(from_db)?;
        self.0.auth.forget_session(&hash);
        Ok(())
    }

    async fn links(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        q: &LinkQuery,
    ) -> Result<LinkPage, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let filter = ListQuery {
            limit: None,
            cursor: None,
            tag: q.tag.clone(),
            folder: q.folder.clone(),
            q: q.q.clone(),
        }
        .filter()
        .map_err(|e| from_api(&e))?;
        let before = match q.cursor.as_deref() {
            None => None,
            Some(c) => Some(decode_cursor(c).ok_or_else(|| BackendError::Rejected {
                status: 400,
                message: "That page of the list does not exist; start again from the first.".into(),
            })?),
        };
        let page = DEFAULT_PAGE as usize;
        // One extra row tells whether another page exists.
        let mut links = ws
            .tenant(&self.0.db)
            .list_links(&filter, before, page as i64 + 1)
            .await
            .map_err(from_store)?;
        let next_cursor = if links.len() > page {
            links.truncate(page);
            links.last().map(|l| encode_cursor(l.id))
        } else {
            None
        };
        let base = &self.0.cfg.public_base_url;
        Ok(LinkPage {
            links: links.iter().map(|l| console_link(l, base)).collect(),
            next_cursor,
        })
    }

    async fn link(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        key: &LinkKey,
    ) -> Result<Link, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let domain = domain_param(key.domain.clone());
        let link = ws
            .tenant(&self.0.db)
            .link(&key.code, domain.as_deref())
            .await
            .map_err(from_store)?;
        Ok(console_link(&link, &self.0.cfg.public_base_url))
    }

    async fn domains(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<String>, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let domains = ws.tenant(&self.0.db).domains().await.map_err(from_store)?;
        Ok(domains
            .into_iter()
            .filter(|d| d.verified_at.is_some())
            .map(|d| d.hostname)
            .collect())
    }

    async fn create_link(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        new: &NewLinkInput,
    ) -> Result<Link, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let link = api::create(&self.0, &ws, create_request(new)?)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_link(&link, &self.0.cfg.public_base_url))
    }

    async fn update_link(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        key: &LinkKey,
        input: &LinkInput,
        version: i32,
    ) -> Result<Link, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let domain = domain_param(key.domain.clone());
        let link = api::update(
            &self.0,
            &ws,
            &key.code,
            domain.as_deref(),
            patch_request(input)?,
            Some(version),
        )
        .await
        .map_err(|e| from_api(&e))?;
        Ok(console_link(&link, &self.0.cfg.public_base_url))
    }

    async fn set_rules(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        key: &LinkKey,
        rules: &[Rule],
        version: i32,
    ) -> Result<Link, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let domain = domain_param(key.domain.clone());
        let patch = PatchLink {
            rules: Some(Some(rules.to_vec())),
            ..PatchLink::default()
        };
        let link = api::update(
            &self.0,
            &ws,
            &key.code,
            domain.as_deref(),
            patch,
            Some(version),
        )
        .await
        .map_err(|e| from_api(&e))?;
        Ok(console_link(&link, &self.0.cfg.public_base_url))
    }

    /// The API's analytics, five times: the totals and series, the same
    /// grouped by country, by device and by referrer (each with the
    /// compared period's totals per group), and the compared period's own
    /// series. Each is checked against the cost limit on its own. They
    /// run one after another, so a dashboard holds one connection at a
    /// time.
    async fn stats(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        q: &StatsQuery,
    ) -> Result<Stats, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::StatsRead)
            .await?;
        let app = &self.0;
        let base = analytics::parse(
            &stats_params(q),
            Utc::now(),
            app.cfg.click_hourly_retention_days,
        )
        .map_err(|m| from_api(&ApiError::invalid(m)))?;
        let run = |q: analytics::Query| async move {
            api::run_analytics(app, ws.id, &q)
                .await
                .map_err(|e| from_api(&e))
        };
        let main = run(base.clone()).await?;
        let mut by = Vec::with_capacity(3);
        for d in [Dimension::Country, Dimension::Device, Dimension::Referrer] {
            let grouped = analytics::Query {
                group_by: vec![d],
                ..base.clone()
            };
            by.push(shares(&run(grouped).await?, d));
        }
        let previous_series = match base.previous {
            None => None,
            Some((from, to)) => {
                let earlier = analytics::Query {
                    from,
                    to,
                    compare: None,
                    previous: None,
                    ..base.clone()
                };
                Some(
                    run(earlier)
                        .await?
                        .series
                        .iter()
                        .map(|p| p.clicks)
                        .collect(),
                )
            }
        };
        let [countries, devices, referrers]: [Vec<Share>; 3] =
            by.try_into().expect("three breakdowns");
        Ok(Stats {
            from: rfc3339(base.from),
            to: rfc3339(base.to),
            compared: base.previous.map(|(f, t)| (rfc3339(f), rfc3339(t))),
            clicks: main.total.clicks,
            visitors: main.total.visitors,
            previous_clicks: main.total.previous.as_ref().map(|c| c.clicks),
            previous_visitors: main.total.previous.as_ref().and_then(|c| c.visitors),
            series: main
                .series
                .iter()
                .map(|p| Point {
                    t: rfc3339(p.t),
                    clicks: p.clicks,
                })
                .collect(),
            previous_series,
            countries,
            devices,
            referrers,
        })
    }

    async fn members(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<Member>, BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        let members = ws.tenant(&self.0.db).members().await.map_err(from_store)?;
        Ok(members
            .into_iter()
            .map(|m| Member {
                member: m.member,
                role: m.role.as_str().to_owned(),
                joined_at: rfc3339(m.created_at),
            })
            .collect())
    }

    async fn set_member_role(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        member: &str,
        role: &str,
    ) -> Result<(), BackendError> {
        let role = Role::parse(role).ok_or_else(|| BackendError::Rejected {
            status: 400,
            message: format!("role must be one of owner, admin, editor and viewer, not {role:?}"),
        })?;
        let ws = self.member_of(req, caller, workspace).await?;
        let change = ws
            .tenant(&self.0.db)
            .set_member_role(member, role)
            .await
            .map_err(|e| from_member(&self.0, e))?;
        // Here at once; other instances within the role cache's 30 s.
        self.0.auth.forget_role(member, ws.id);
        tracing::info!(workspace = ws.id, before = %change.before, after = %role, "member role changed");
        Ok(())
    }

    async fn remove_member(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        member: &str,
    ) -> Result<(), BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        let change = ws
            .tenant(&self.0.db)
            .remove_member(member)
            .await
            .map_err(|e| from_member(&self.0, e))?;
        self.0.auth.forget_role(member, ws.id);
        tracing::info!(workspace = ws.id, role = %change.before, "member removed");
        Ok(())
    }

    async fn invitations(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<Invitation>, BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        self.invitation_manager(&ws)?;
        let list = ws
            .tenant(&self.0.db)
            .invitations()
            .await
            .map_err(from_store)?;
        Ok(list.iter().map(console_invitation).collect())
    }

    async fn invite(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        new: &NewInvitation,
    ) -> Result<CreatedInvitation, BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        self.invitation_manager(&ws)?;
        let (email, member) = match &new.invitee {
            Invitee::Email(e) => (Some(e.clone()), None),
            Invitee::Member(m) => (None, Some(m.clone())),
        };
        let checked = CreateInvitation {
            email,
            member,
            role: new.role.clone(),
            expires_in: Some(format!("{}d", new.expires_in_days)),
        }
        .validate()
        .map_err(|message| BackendError::Rejected {
            status: 400,
            message,
        })?;
        let token = invite::generate_invite_token();
        let invitation = ws
            .tenant(&self.0.db)
            .create_invitation(ws.principal.role, &checked, &invite::hash_invite(&token))
            .await
            .map_err(|e| from_api(&invite::api_error(&self.0, e)))?;
        tracing::info!(invitation = invitation.id, role = %invitation.role, "invitation created");
        Ok(CreatedInvitation {
            invitation: console_invitation(&invitation),
            url: format!(
                "{}{}{token}",
                self.0.cfg.public_base_url,
                invite::CONSOLE_INVITE_PATH
            ),
        })
    }

    async fn revoke_invitation(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<(), BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        ws.tenant(&self.0.db)
            .revoke_invitation(ws.principal.role, id)
            .await
            .map_err(|e| match e {
                InviteError::Accepted | InviteError::Revoked | InviteError::Expired => {
                    BackendError::Rejected {
                        status: 409,
                        message: format!("cannot revoke: {e}"),
                    }
                }
                e => from_api(&invite::api_error(&self.0, e)),
            })?;
        tracing::info!(invitation = id, "invitation revoked");
        Ok(())
    }

    async fn api_keys(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<ApiKey>, BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        let list = ws
            .tenant(&self.0.db)
            .api_keys(ws.principal.role)
            .await
            .map_err(from_store)?;
        Ok(list.iter().map(console_key).collect())
    }

    async fn create_api_key(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        new: &NewKey,
    ) -> Result<CreatedKey, BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        let secret = auth::generate_key();
        let key = keys::NewKey {
            name: &new.name,
            scopes: key_scopes(&new.scopes)?,
            lifetime: new
                .expires_in_days
                .map(|d| std::time::Duration::from_secs(u64::from(d) * 86_400)),
            hash: auth::hash_key(&secret),
        };
        let created = ws
            .tenant(&self.0.db)
            .create_own_api_key(&key)
            .await
            .map_err(|e| from_key_change(&self.0, e))?;
        tracing::info!(key = created.id, workspace = ws.id, scopes = %created.scopes, "API key created");
        Ok(CreatedKey {
            key: console_key(&created),
            secret,
        })
    }

    async fn revoke_api_key(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<(), BackendError> {
        let ws = self.member_of(req, caller, workspace).await?;
        let revoked = ws
            .tenant(&self.0.db)
            .revoke_workspace_api_key(id)
            .await
            .map_err(|e| from_key_change(&self.0, e))?;
        // Here at once; other instances within the key cache's 30 s.
        self.0.auth.forget_key(&revoked.hash);
        tracing::info!(key = id, workspace = ws.id, "API key revoked");
        Ok(())
    }

    async fn custom_domains(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<CustomDomain>, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let domains = ws.tenant(&self.0.db).domains().await.map_err(from_store)?;
        Ok(domains.iter().map(console_domain).collect())
    }

    async fn add_domain(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        hostname: &str,
    ) -> Result<CustomDomain, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let d = domains::add(&self.0, &ws, hostname)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_domain(&d))
    }

    async fn verify_domain(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        hostname: &str,
    ) -> Result<CustomDomain, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let d = domains::verify(&self.0, &ws, hostname)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_domain(&d))
    }

    async fn delete_domain(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        hostname: &str,
    ) -> Result<(), BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        domains::remove(&self.0, &ws, hostname)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(())
    }

    async fn webhooks(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
    ) -> Result<Vec<Webhook>, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let hooks = webhooks::list(&self.0, &ws)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(hooks.iter().map(console_webhook).collect())
    }

    async fn create_webhook(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        input: &WebhookInput,
    ) -> Result<WebhookSecret, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let body = CreateWebhook {
            url: input.url.clone(),
            events: input.events.clone(),
            description: Some(input.description.clone()),
            enabled: Some(input.enabled),
        };
        let hook = webhooks::create(&self.0, &ws, body)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(with_secret(&hook))
    }

    async fn webhook(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<Webhook, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let hook = webhooks::get(&self.0, &ws, id)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_webhook(&hook))
    }

    async fn update_webhook(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
        input: &WebhookInput,
    ) -> Result<Webhook, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let body = UpdateWebhook {
            url: Some(input.url.clone()),
            events: Some(input.events.clone()),
            description: Some(input.description.clone()),
            enabled: Some(input.enabled),
            rotate_secret: false,
        };
        let hook = webhooks::update(&self.0, &ws, id, body)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_webhook(&hook))
    }

    async fn rotate_webhook_secret(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<WebhookSecret, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let body = UpdateWebhook {
            rotate_secret: true,
            ..UpdateWebhook::default()
        };
        let hook = webhooks::update(&self.0, &ws, id, body)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(with_secret(&hook))
    }

    async fn delete_webhook(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<(), BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        webhooks::remove(&self.0, &ws, id)
            .await
            .map_err(|e| from_api(&e))
    }

    async fn webhook_deliveries(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
        state: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<DeliveryPage, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let q = DeliveryQuery {
            state: state.map(str::to_owned),
            limit: None,
            cursor: cursor.map(str::to_owned),
        };
        let (deliveries, next_cursor) = webhooks::deliveries(&self.0, &ws, id, q)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(DeliveryPage {
            deliveries: deliveries.iter().map(console_delivery).collect(),
            next_cursor,
        })
    }

    async fn webhook_delivery(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
        delivery: i64,
    ) -> Result<DeliveryDetail, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let (d, payload, attempts) = webhooks::delivery(&self.0, &ws, id, delivery)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(DeliveryDetail {
            delivery: console_delivery(&d),
            payload: serde_json::to_string_pretty(&payload).unwrap_or_default(),
            attempts: attempts
                .into_iter()
                .map(|a| Attempt {
                    attempt: a.attempt,
                    at: rfc3339(a.at),
                    status: a.status,
                    duration_ms: a.duration_ms,
                    error: a.error,
                    response: a.response,
                })
                .collect(),
        })
    }

    async fn retry_delivery(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
        delivery: i64,
    ) -> Result<Delivery, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let d = webhooks::retry(&self.0, &ws, id, delivery)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(console_delivery(&d))
    }

    async fn audit_log(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        q: &AuditQuery,
    ) -> Result<AuditPage, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let filter = [q.action.as_str(), q.actor.as_str(), q.target.as_str()];
        let page = audit::log_page(&self.0, &ws, filter, q.before, i64::from(q.limit))
            .await
            .map_err(|e| from_api(&e))?;
        Ok(AuditPage {
            entries: page
                .entries
                .into_iter()
                .map(|e| AuditEntry {
                    seq: e.seq,
                    at: rfc3339(e.at),
                    actor: e.actor,
                    via: e.via,
                    action: e.action,
                    target: e.target,
                    before: e.before,
                    after: e.after,
                    hash: hex_encode(&e.hash),
                })
                .collect(),
            next_before: page.next_before,
            head: page.head.map(|h| h.to_string()),
        })
    }

    async fn jobs(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        cursor: Option<&str>,
    ) -> Result<JobPage, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let (jobs, next_cursor) = jobs::list(&self.0, &ws, cursor, DEFAULT_PAGE)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(JobPage {
            jobs: jobs.iter().map(console_job).collect(),
            next_cursor,
        })
    }

    async fn job(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<Job, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let view = self
            .0
            .db
            .tenant(ws.id)
            .job(id)
            .await
            .map_err(|e| from_api(&jobs::job_not_found(id)(e)))?;
        Ok(console_job(&view))
    }

    async fn create_export(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        input: &ExportInput,
    ) -> Result<Job, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let format = job_format(&input.format)?;
        let domain = domain_param(input.domain.clone());
        let view = ws
            .tenant(&self.0.db)
            .create_export(format, domain.as_deref())
            .await
            .map_err(from_store)?;
        tracing::info!(job = view.id, rows = view.total, "console: export queued");
        Ok(console_job(&view))
    }

    async fn create_import(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        format: &str,
        file: axum::body::Body,
    ) -> Result<Job, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let format = job_format(format)?;
        let view = ws
            .tenant(&self.0.db)
            .create_import(format, file, self.0.cfg.jobs.max_upload)
            .await
            .map_err(|e| from_api(&e))?;
        tracing::info!(job = view.id, rows = view.total, "console: import queued");
        Ok(console_job(&view))
    }

    async fn cancel_job(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<Job, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksWrite)
            .await?;
        let view = ws
            .tenant(&self.0.db)
            .cancel_job(id)
            .await
            .map_err(|e| from_api(&jobs::job_not_found(id)(e)))?;
        tracing::info!(job = id, "console: job cancelled");
        Ok(console_job(&view))
    }

    async fn job_output(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        workspace: i64,
        id: i64,
    ) -> Result<Download, BackendError> {
        let ws = self
            .workspace(req, caller, workspace, Scope::LinksRead)
            .await?;
        let (format, body) = jobs::output(&self.0, &ws, id)
            .await
            .map_err(|e| from_api(&e))?;
        Ok(Download {
            filename: jobs::output_filename(id, format),
            content_type: format.content_type(),
            body,
        })
    }

    async fn invitation(
        &self,
        _req: &Parts,
        _caller: &Arc<SessionRow>,
        token: &str,
    ) -> Result<InvitePreview, BackendError> {
        let hash = invite_hash(token)?;
        let p = self
            .0
            .db
            .invitation_preview(&hash)
            .await
            .map_err(|e| from_api(&invite::api_error(&self.0, e)))?;
        Ok(InvitePreview {
            workspace_name: p.workspace_name,
            role: p.role.as_str().to_owned(),
            invited_by: p.invited_by,
            expires_at: rfc3339(p.expires_at),
        })
    }

    async fn accept_invitation(
        &self,
        _req: &Parts,
        caller: &Arc<SessionRow>,
        token: &str,
    ) -> Result<Joined, BackendError> {
        let hash = invite_hash(token)?;
        let joined = self
            .0
            .db
            .accept_invitation(&hash, caller.user_id)
            .await
            .map_err(|e| from_api(&invite::api_error(&self.0, e)))?;
        self.0.auth.forget_role(&caller.member, joined.workspace_id);
        tracing::info!(workspace = joined.workspace_id, role = %joined.role, "invitation accepted");
        Ok(Joined {
            workspace_id: joined.workspace_id,
            workspace_name: joined.workspace_name,
            role: joined.role.as_str().to_owned(),
        })
    }

    async fn device_request(
        &self,
        _req: &Parts,
        _caller: &Arc<SessionRow>,
        user_code: &str,
    ) -> Result<DeviceRequest, BackendError> {
        let code = device_code_typed(user_code)?;
        let r = self
            .0
            .db
            .pending_device_request(&code)
            .await
            .map_err(from_db)?
            .ok_or_else(|| no_device_request(&code))?;
        Ok(DeviceRequest {
            user_code: device::format_user_code(&r.user_code),
            client_name: r.client_name,
            scopes: r.scopes.names().into_iter().map(str::to_owned).collect(),
            expires_at: rfc3339(r.expires_at),
        })
    }

    async fn answer_device(
        &self,
        req: &Parts,
        caller: &Arc<SessionRow>,
        user_code: &str,
        answer: DeviceAnswer,
    ) -> Result<(), BackendError> {
        let code = device_code_typed(user_code)?;
        let db = &self.0.db;
        let answer = match answer {
            DeviceAnswer::Deny => device::Answer::Deny {
                user_id: caller.user_id,
            },
            DeviceAnswer::Approve { workspace } => {
                let ws = self.member_of(req, caller, workspace).await?;
                let pending = db
                    .pending_device_request(&code)
                    .await
                    .map_err(from_db)?
                    .ok_or_else(|| no_device_request(&code))?;
                let role = ws.principal.role;
                let scopes = device::approved_scopes(pending.scopes, role);
                if scopes.is_empty() {
                    self.0.metrics.permission_denied.inc();
                    return Err(BackendError::Rejected {
                        status: 403,
                        message: format!(
                            "The {role} role in this workspace grants none of the scopes asked \
                             for ({}); choose another workspace, or deny the request.",
                            pending.scopes.names().join(", ")
                        ),
                    });
                }
                device::Answer::Approve {
                    user_id: caller.user_id,
                    workspace_id: ws.id,
                    scopes,
                }
            }
        };
        if !db
            .answer_device_request(&code, answer)
            .await
            .map_err(from_db)?
        {
            return Err(no_device_request(&code));
        }
        tracing::info!(
            approved = matches!(answer, device::Answer::Approve { .. }),
            "device sign-in answered"
        );
        Ok(())
    }
}

/// A user code as typed, in its stored form, or the refusal of one that
/// cannot be a code.
fn device_code_typed(typed: &str) -> Result<String, BackendError> {
    device::normalize_user_code(typed).ok_or_else(|| BackendError::Rejected {
        status: 400,
        message: format!(
            "Code: {} letters such as BCDF-GHJK, as the program shows it.",
            device::USER_CODE_LEN
        ),
    })
}

fn no_device_request(code: &str) -> BackendError {
    BackendError::Rejected {
        status: 404,
        message: format!(
            "No sign-in request is waiting for the code {}: it has expired (after {} minutes), \
             been answered already, or was mistyped. Start again in the program.",
            device::format_user_code(code),
            device::REQUEST_TTL.as_secs() / 60
        ),
    }
}

/// The API's analytics query string for a dashboard.
fn stats_params(q: &StatsQuery) -> analytics::Params {
    analytics::Params {
        from: Some(q.from.to_string()),
        to: Some(q.to.to_string()),
        granularity: Some(q.granularity.as_str().to_owned()),
        link: q.link.as_ref().map(link_param),
        limit: Some(q.top),
        compare: q.compare.map(|c| c.as_str().to_owned()),
        include_bots: Some(q.include_bots.to_string()),
        ..analytics::Params::default()
    }
}

/// A breakdown's groups as the console shows them.
fn shares(r: &analytics::Report, by: Dimension) -> Vec<Share> {
    r.groups
        .iter()
        .map(|g| Share {
            key: g.key.get(&by).cloned().unwrap_or_default(),
            clicks: g.clicks,
            previous: g.previous.as_ref().map(|c| c.clicks),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_errors_map_to_console_errors() {
        assert_eq!(
            from_api(&ApiError::unauthenticated()),
            BackendError::Unauthenticated
        );
        assert_eq!(
            from_api(&ApiError::rate_limited(7)),
            BackendError::Busy { retry_after_s: 7 }
        );
        let mut no_hint = ApiError::rate_limited(1);
        no_hint.retry_after = None;
        assert_eq!(from_api(&no_hint), BackendError::Busy { retry_after_s: 1 });
        assert_eq!(
            from_api(&ApiError::unavailable()),
            BackendError::Unavailable
        );
        assert_eq!(from_api(&ApiError::internal()), BackendError::Unavailable);
    }

    #[test]
    fn refusals_keep_the_apis_status_and_message() {
        assert_eq!(from_api(&ApiError::not_found()), BackendError::NotFound);
        assert_eq!(from_store(DbError::NotFound), BackendError::NotFound);
        // A named thing that is missing is a refusal with its message.
        assert_eq!(
            from_api(&ApiError::not_found_msg("no such template")),
            BackendError::Rejected {
                status: 404,
                message: "no such template".into()
            }
        );
        assert_eq!(
            from_api(&ApiError::invalid("alias: too long")),
            BackendError::Rejected {
                status: 400,
                message: "alias: too long".into()
            }
        );
        assert_eq!(
            from_store(DbError::Conflict),
            BackendError::Rejected {
                status: 409,
                message: "this alias is already taken".into()
            }
        );
        assert_eq!(
            from_store(DbError::Precondition("changed".into())),
            BackendError::Rejected {
                status: 409,
                message: "changed".into()
            }
        );
        assert_eq!(
            from_store(DbError::Unavailable("down".into())),
            BackendError::Unavailable
        );
        assert_eq!(
            from_db(DbError::Other("x".into())),
            BackendError::Unavailable
        );
    }

    fn input(expires_at: Expiry) -> LinkInput {
        LinkInput {
            destinations: vec![Destination {
                url: "https://example.com/".into(),
                weight: 2,
            }],
            redirect_type: 308,
            expires_at,
            max_clicks: None,
            fallback_url: Some("https://example.com/gone".into()),
            enabled: false,
            health_check: true,
            conversion_window_days: Some(7),
            tags: vec!["a".into()],
            folder: None,
        }
    }

    #[test]
    fn dashboards_become_the_apis_query() {
        let q = StatsQuery {
            from: "2026-12-01".parse().unwrap(),
            to: "2026-12-07".parse().unwrap(),
            granularity: relink_console::Granularity::Week,
            compare: Some(relink_console::Compare::Year),
            link: Some(LinkKey {
                code: "a".into(),
                domain: Some("go.example.com".into()),
            }),
            include_bots: true,
            top: 10,
        };
        let p = stats_params(&q);
        assert_eq!(p.from.as_deref(), Some("2026-12-01"));
        assert_eq!(p.to.as_deref(), Some("2026-12-07"));
        assert_eq!(p.granularity.as_deref(), Some("week"));
        assert_eq!(p.link.as_deref(), Some("go.example.com/a"));
        assert_eq!(p.limit, Some(10));
        assert_eq!(p.compare.as_deref(), Some("year"));
        assert_eq!(p.include_bots.as_deref(), Some("true"));
        assert!(p.group_by.is_none() && p.country.is_none());
        let now = "2026-12-23T00:00:00Z".parse().unwrap();
        let parsed = analytics::parse(&p, now, 92).unwrap();
        assert_eq!(parsed.links.len(), 1);
        assert!(parsed.include_bots);
        let plain = stats_params(&StatsQuery {
            compare: None,
            link: None,
            include_bots: false,
            ..q
        });
        assert!(plain.compare.is_none() && plain.link.is_none());
        assert_eq!(plain.include_bots.as_deref(), Some("false"));
    }

    #[test]
    fn forms_become_the_apis_requests() {
        let new = NewLinkInput {
            alias: Some("x".into()),
            domain: Some("go.example.com".into()),
            link: input(Expiry::At("2027-01-31T12:00:00Z".into())),
        };
        let c = create_request(&new).unwrap();
        assert_eq!(c.alias.as_deref(), Some("x"));
        assert_eq!(c.domain.as_deref(), Some("go.example.com"));
        assert_eq!(c.destinations.as_ref().unwrap()[0].weight, 2);
        assert_eq!(c.redirect_type, Some(308));
        assert_eq!(
            c.expires_at.unwrap().to_rfc3339(),
            "2027-01-31T12:00:00+00:00"
        );
        assert_eq!(c.enabled, Some(false));
        assert_eq!(c.health_check, Some(true));
        assert_eq!(c.conversion_window_days, Some(7));
        assert!(c.url.is_none() && c.rules.is_none() && c.template.is_none());
        for keep in [Expiry::Keep, Expiry::Never] {
            let c = create_request(&NewLinkInput {
                link: input(keep),
                ..new.clone()
            })
            .unwrap();
            assert!(c.expires_at.is_none());
        }
        let bad = NewLinkInput {
            link: input(Expiry::At("2027-02-30T00:00:00Z".into())),
            ..new
        };
        assert!(matches!(
            create_request(&bad),
            Err(BackendError::Rejected { status: 400, .. })
        ));

        // The settings form sets every field it has, and only those.
        let p = patch_request(&input(Expiry::Keep)).unwrap();
        assert!(p.expires_at.is_none(), "kept");
        assert_eq!(p.max_clicks, Some(None));
        assert_eq!(p.folder, Some(None));
        assert_eq!(p.tags, Some(Some(vec!["a".to_owned()])));
        assert_eq!(p.conversion_window_days, Some(Some(7)));
        assert!(p.rules.is_none() && p.app.is_none() && p.protection.is_none());
        assert!(p.geo.is_none() && p.url.is_none());
        assert_eq!(
            patch_request(&input(Expiry::Never)).unwrap().expires_at,
            Some(None)
        );
        assert!(
            patch_request(&input(Expiry::At("2027-01-31T12:00:00Z".into())))
                .unwrap()
                .expires_at
                .unwrap()
                .is_some()
        );
        assert!(patch_request(&input(Expiry::At("soon".into()))).is_err());
    }
}
