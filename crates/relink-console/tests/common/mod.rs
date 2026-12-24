//! An in-memory [`Backend`] for the console's page tests: people by
//! session token, and links by workspace, checked the way the origin
//! checks them as far as the pages can tell (membership, the viewer role,
//! taken codes, versions, URLs).

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{Method, Request, StatusCode, header};
pub use relink_console::{ApiKey, CreatedKey, NewKey, may_revoke, role_scopes};
pub use relink_console::{
    Backend, BackendError, CONTENT_SECURITY_POLICY, ConsoleConfig, CreatedInvitation, Destination,
    Expiry, Invitation, InvitePreview, Invitee, Joined, Link, LinkInput, LinkKey, LinkPage,
    LinkQuery, Member, NewInvitation, NewLinkInput, Person, Point, Rule, Share, Stats, StatsQuery,
    Workspace, manages, router,
};
pub use relink_console::{Certificate, CustomDomain};
use tower::ServiceExt;

pub const TOKEN: &str = "rls_good";
pub const CSRF: &str = "c5rf-token";

#[derive(Default)]
pub struct Fake {
    pub people: Mutex<HashMap<String, Person>>,
    /// Answered instead of a person, when set.
    pub fail: Mutex<Option<BackendError>>,
    /// Answered by every link call, when set.
    pub fail_links: Mutex<Option<BackendError>>,
    pub signed_out: Mutex<Vec<String>>,
    /// The client address each call saw, from the request's headers.
    pub seen: Mutex<Vec<String>>,
    /// Links by workspace, oldest first.
    pub links: Mutex<HashMap<i64, Vec<Link>>>,
    /// Verified custom domains by workspace.
    pub domains: Mutex<HashMap<i64, Vec<String>>>,
    /// Every list query the pages made.
    pub queries: Mutex<Vec<LinkQuery>>,
    /// Every settings change the pages sent.
    pub updates: Mutex<Vec<LinkInput>>,
    /// Every dashboard query the pages made.
    pub stats_queries: Mutex<Vec<StatsQuery>>,
    /// Answered by the stats call instead of [`sample`], when set.
    pub stats: Mutex<Option<Stats>>,
    /// Answered by the stats call, when set.
    pub fail_stats: Mutex<Option<BackendError>>,
    /// Members by workspace, beyond the people signed in: name and role.
    pub members: Mutex<HashMap<i64, Vec<(String, String)>>>,
    /// Invitations by workspace, newest last.
    pub invitations: Mutex<HashMap<i64, Vec<Invitation>>>,
    /// Pending invitation links by token: workspace and invitation ID.
    pub tokens: Mutex<HashMap<String, (i64, i64)>>,
    /// Active keys by workspace, oldest first.
    pub keys: Mutex<HashMap<i64, Vec<ApiKey>>>,
    /// Custom domains by workspace, by hostname, verified or not. The
    /// verified ones are offered for new links, besides `domains`.
    pub custom: Mutex<HashMap<i64, Vec<CustomDomain>>>,
    /// The TXT records a domain check finds, by hostname.
    pub txt: Mutex<HashMap<String, String>>,
}

/// The workspace 11 that ada edits in, owned by lin with an admin and a
/// viewer besides.
pub fn team() -> Vec<(String, String)> {
    [
        ("ada", "editor"),
        ("bo", "admin"),
        ("lin", "owner"),
        ("<vi>", "viewer"),
    ]
    .iter()
    .map(|(m, r)| (m.to_string(), r.to_string()))
    .collect()
}

/// The page size of the fake's list.
pub const PAGE: usize = 3;

fn rejected(status: u16, message: &str) -> BackendError {
    BackendError::Rejected {
        status,
        message: message.into(),
    }
}

impl Fake {
    /// The role of the person behind `token` in `workspace`, or the
    /// refusal the origin gives a stranger.
    fn role(&self, token: &str, workspace: i64) -> Result<String, BackendError> {
        if let Some(e) = self.fail_links.lock().unwrap().clone() {
            return Err(e);
        }
        let people = self.people.lock().unwrap();
        let person = people.get(token).ok_or(BackendError::Unauthenticated)?;
        person
            .workspaces
            .iter()
            .find(|w| w.id == workspace)
            .map(|w| w.role.clone())
            .ok_or_else(|| rejected(403, "You are not a member of that workspace."))
    }

    /// The member name behind `token`.
    fn me(&self, token: &str) -> String {
        self.people.lock().unwrap()[token].member.clone()
    }

    /// Runs `f` on workspace's member list, with the caller's role there.
    fn with_members<T>(
        &self,
        token: &str,
        workspace: i64,
        f: impl FnOnce(&str, &mut Vec<(String, String)>) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let role = self.role(token, workspace)?;
        let mut all = self.members.lock().unwrap();
        f(&role, all.entry(workspace).or_default())
    }

    /// Managing domains is for admins and owners, as the origin says.
    fn domain_admin(&self, token: &str, workspace: i64) -> Result<(), BackendError> {
        let role = self.role(token, workspace)?;
        if manages(&role, "editor") {
            Ok(())
        } else {
            Err(rejected(
                403,
                &format!("managing domains needs the admin or owner role; this member is {role}"),
            ))
        }
    }

    fn writer(&self, token: &str, workspace: i64) -> Result<(), BackendError> {
        if self.role(token, workspace)? == "viewer" {
            return Err(rejected(403, "the viewer role does not grant links:write"));
        }
        Ok(())
    }

    fn check(input: &LinkInput) -> Result<(), BackendError> {
        for (i, d) in input.destinations.iter().enumerate() {
            if !d.url.starts_with("https://") {
                return Err(rejected(
                    400,
                    &format!("destinations[{i}].url: must be an https URL"),
                ));
            }
        }
        Ok(())
    }

    fn apply(link: &mut Link, input: &LinkInput) {
        link.destinations = input.destinations.clone();
        link.redirect_type = input.redirect_type;
        match &input.expires_at {
            Expiry::Keep => {}
            Expiry::Never => link.expires_at = None,
            Expiry::At(at) => link.expires_at = Some(at.clone()),
        }
        link.max_clicks = input.max_clicks;
        link.fallback_url = input.fallback_url.clone();
        link.enabled = input.enabled;
        link.health_check = input.health_check;
        link.conversion_window_days = input.conversion_window_days;
        link.tags = input.tags.clone();
        link.folder = input.folder.clone();
        link.version += 1;
    }

    /// Runs `f` on the link `key` names in `workspace` at `version`.
    fn edit(
        &self,
        workspace: i64,
        key: &LinkKey,
        version: i32,
        f: impl FnOnce(&mut Link),
    ) -> Result<Link, BackendError> {
        let mut all = self.links.lock().unwrap();
        let link = all
            .get_mut(&workspace)
            .and_then(|v| {
                v.iter_mut()
                    .find(|l| l.code == key.code && l.domain == key.domain)
            })
            .ok_or(BackendError::NotFound)?;
        if link.version != version {
            return Err(rejected(
                409,
                &format!(
                    "the link changed since you opened it (version {version}, now {})",
                    link.version
                ),
            ));
        }
        f(link);
        Ok(link.clone())
    }
}

/// A link as the fake stores it.
pub fn stored(code: &str, url: &str) -> Link {
    Link {
        code: code.into(),
        domain: None,
        short_url: format!("https://rl.example/{code}"),
        destinations: vec![Destination {
            url: url.into(),
            weight: 1,
        }],
        redirect_type: 302,
        enabled: true,
        health_check: false,
        expires_at: None,
        max_clicks: None,
        fallback_url: None,
        conversion_window_days: None,
        tags: Vec::new(),
        folder: None,
        rules: Vec::new(),
        protected: false,
        has_app: false,
        taken_down: false,
        version: 1,
        created_at: "2026-12-22T05:00:00Z".into(),
    }
}

impl Backend for Fake {
    /// The session token.
    type Caller = String;

    async fn person(&self, req: &Parts, token: &str) -> Result<(Person, String), BackendError> {
        if let Some(v) = req.headers.get("x-client") {
            self.seen
                .lock()
                .unwrap()
                .push(v.to_str().unwrap().to_owned());
        }
        if let Some(e) = self.fail.lock().unwrap().clone() {
            return Err(e);
        }
        self.people
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .map(|p| (p, token.to_owned()))
            .ok_or(BackendError::Unauthenticated)
    }

    async fn sign_out(&self, _req: &Parts, token: &str) -> Result<(), BackendError> {
        self.people.lock().unwrap().remove(token);
        self.signed_out.lock().unwrap().push(token.to_owned());
        Ok(())
    }

    async fn links(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        q: &LinkQuery,
    ) -> Result<LinkPage, BackendError> {
        self.role(caller, workspace)?;
        self.queries.lock().unwrap().push(q.clone());
        if q.q.as_deref().is_some_and(|s| s.len() > 200) {
            return Err(rejected(400, "q: at most 200 characters"));
        }
        let all = self.links.lock().unwrap();
        let mut matching: Vec<(usize, &Link)> = all
            .get(&workspace)
            .map(|v| v.iter().enumerate().rev().collect())
            .unwrap_or_default();
        if let Some(s) = &q.q {
            let s = s.to_lowercase();
            matching.retain(|(_, l)| {
                l.code.to_lowercase().contains(&s)
                    || l.destinations
                        .iter()
                        .any(|d| d.url.to_lowercase().contains(&s))
            });
        }
        if let Some(tags) = &q.tag {
            matching.retain(|(_, l)| {
                tags.split(',')
                    .all(|t| l.tags.iter().any(|x| x == t.trim()))
            });
        }
        if let Some(f) = &q.folder {
            matching.retain(|(_, l)| l.folder.as_deref() == Some(f.as_str()));
        }
        if let Some(c) = &q.cursor {
            let before: usize = c
                .parse()
                .map_err(|_| rejected(400, "cursor is not valid"))?;
            matching.retain(|(i, _)| *i < before);
        }
        let next_cursor = (matching.len() > PAGE).then(|| matching[PAGE - 1].0.to_string());
        Ok(LinkPage {
            links: matching
                .iter()
                .take(PAGE)
                .map(|(_, l)| (*l).clone())
                .collect(),
            next_cursor,
        })
    }

    async fn link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
    ) -> Result<Link, BackendError> {
        self.role(caller, workspace)?;
        self.links
            .lock()
            .unwrap()
            .get(&workspace)
            .and_then(|v| {
                v.iter()
                    .find(|l| l.code == key.code && l.domain == key.domain)
            })
            .cloned()
            .ok_or(BackendError::NotFound)
    }

    async fn domains(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<String>, BackendError> {
        self.role(caller, workspace)?;
        let mut hosts = self
            .domains
            .lock()
            .unwrap()
            .get(&workspace)
            .cloned()
            .unwrap_or_default();
        if let Some(custom) = self.custom.lock().unwrap().get(&workspace) {
            hosts.extend(
                custom
                    .iter()
                    .filter(|d| d.verified_at.is_some())
                    .map(|d| d.hostname.clone()),
            );
        }
        Ok(hosts)
    }

    async fn create_link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        new: &NewLinkInput,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        Self::check(&new.link)?;
        let mut all = self.links.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let code = new
            .alias
            .clone()
            .unwrap_or_else(|| format!("r{}", list.len() + 1));
        if list
            .iter()
            .any(|l| l.code == code && l.domain == new.domain)
        {
            return Err(rejected(409, "this alias is already taken"));
        }
        let mut link = stored(&code, "");
        if let Some(d) = &new.domain {
            link.domain = Some(d.clone());
            link.short_url = format!("https://{d}/{code}");
        }
        Self::apply(&mut link, &new.link);
        link.version = 1;
        list.push(link.clone());
        Ok(link)
    }

    async fn update_link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
        input: &LinkInput,
        version: i32,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        Self::check(input)?;
        self.updates.lock().unwrap().push(input.clone());
        self.edit(workspace, key, version, |l| Self::apply(l, input))
    }

    async fn set_rules(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
        rules: &[Rule],
        version: i32,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        if let Some(i) = rules.iter().position(|r| !r.url.starts_with("https://")) {
            return Err(rejected(
                400,
                &format!("rules[{i}].url: must be an https URL"),
            ));
        }
        self.edit(workspace, key, version, |l| {
            l.rules = rules.to_vec();
            l.version += 1;
        })
    }

    async fn stats(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        q: &StatsQuery,
    ) -> Result<Stats, BackendError> {
        self.role(caller, workspace)?;
        self.stats_queries.lock().unwrap().push(q.clone());
        if let Some(k) = &q.link {
            let known = self
                .links
                .lock()
                .unwrap()
                .get(&workspace)
                .is_some_and(|v| v.iter().any(|l| l.code == k.code && l.domain == k.domain));
            if !known {
                return Err(rejected(400, &format!("link: no link {}", k.code)));
            }
        }
        if let Some(e) = self.fail_stats.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(self
            .stats
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| sample(q)))
    }

    async fn members(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<Member>, BackendError> {
        self.with_members(caller, workspace, |_, list| {
            let mut v: Vec<Member> = list
                .iter()
                .map(|(m, r)| Member {
                    member: m.clone(),
                    role: r.clone(),
                    joined_at: "2026-12-01T09:00:00Z".into(),
                })
                .collect();
            v.sort_by(|a, b| a.member.cmp(&b.member));
            Ok(v)
        })
    }

    async fn set_member_role(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        member: &str,
        role: &str,
    ) -> Result<(), BackendError> {
        self.with_members(caller, workspace, |acting, list| {
            let entry = list
                .iter_mut()
                .find(|(m, _)| m == member)
                .ok_or_else(|| rejected(404, "this workspace has no such member"))?;
            if !manages(acting, &entry.1) || !manages(acting, role) {
                return Err(rejected(
                    403,
                    &format!("the {acting} role cannot manage members"),
                ));
            }
            entry.1 = role.to_owned();
            Ok(())
        })
    }

    async fn remove_member(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        member: &str,
    ) -> Result<(), BackendError> {
        let me = self.me(caller);
        self.with_members(caller, workspace, |acting, list| {
            let i = list
                .iter()
                .position(|(m, _)| m == member)
                .ok_or_else(|| rejected(404, "this workspace has no such member"))?;
            if member != me && !manages(acting, &list[i].1) {
                return Err(rejected(
                    403,
                    &format!("the {acting} role cannot manage members"),
                ));
            }
            if list[i].1 == "owner" && list.iter().filter(|(_, r)| r == "owner").count() == 1 {
                return Err(rejected(409, "this is the workspace's only owner"));
            }
            list.remove(i);
            Ok(())
        })?;
        if member == me {
            let mut people = self.people.lock().unwrap();
            people
                .get_mut(caller)
                .unwrap()
                .workspaces
                .retain(|w| w.id != workspace);
        }
        Ok(())
    }

    async fn invitations(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<Invitation>, BackendError> {
        let role = self.role(caller, workspace)?;
        if !manages(&role, "viewer") {
            return Err(rejected(403, "the role cannot manage invitations"));
        }
        let mut list = self
            .invitations
            .lock()
            .unwrap()
            .get(&workspace)
            .cloned()
            .unwrap_or_default();
        list.reverse();
        list.sort_by_key(|i| !i.pending());
        Ok(list)
    }

    async fn invite(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        new: &NewInvitation,
    ) -> Result<CreatedInvitation, BackendError> {
        let role = self.role(caller, workspace)?;
        if !manages(&role, &new.role) {
            return Err(rejected(
                403,
                &format!("the {role} role cannot invite an {}", new.role),
            ));
        }
        let invitee = match &new.invitee {
            Invitee::Email(e) if !e.contains('.') => {
                return Err(rejected(400, "email: not a valid address"));
            }
            Invitee::Email(e) => e.to_lowercase(),
            Invitee::Member(m) => m.clone(),
        };
        let mut all = self.invitations.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let invitation = Invitation {
            id: list.len() as i64 + 1,
            invitee,
            role: new.role.clone(),
            status: "pending".into(),
            invited_by: self.me(caller),
            expires_at: format!("2027-01-{:02}T00:00:00Z", new.expires_in_days.min(31)),
        };
        list.push(invitation.clone());
        let token = format!("rli_{workspace}_{}", invitation.id);
        self.tokens
            .lock()
            .unwrap()
            .insert(token.clone(), (workspace, invitation.id));
        Ok(CreatedInvitation {
            invitation,
            url: format!("https://rl.example/console/invites/{token}"),
        })
    }

    async fn revoke_invitation(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        id: i64,
    ) -> Result<(), BackendError> {
        let role = self.role(caller, workspace)?;
        let mut all = self.invitations.lock().unwrap();
        let i = all
            .get_mut(&workspace)
            .and_then(|v| v.iter_mut().find(|i| i.id == id))
            .ok_or_else(|| rejected(404, "no such invitation"))?;
        if !manages(&role, &i.role) {
            return Err(rejected(403, "the role cannot manage invitations"));
        }
        if !i.pending() {
            return Err(rejected(409, "cannot revoke: it is not pending"));
        }
        i.status = "revoked".into();
        Ok(())
    }

    async fn api_keys(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<ApiKey>, BackendError> {
        let role = self.role(caller, workspace)?;
        let me = self.me(caller);
        let mut list = self
            .keys
            .lock()
            .unwrap()
            .get(&workspace)
            .cloned()
            .unwrap_or_default();
        list.retain(|k| manages(&role, "viewer") || k.owner == me);
        list.reverse();
        Ok(list)
    }

    async fn create_api_key(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        new: &NewKey,
    ) -> Result<CreatedKey, BackendError> {
        let role = self.role(caller, workspace)?;
        let grants = role_scopes(&role);
        if let Some(s) = new.scopes.iter().find(|s| !grants.contains(&s.as_str())) {
            return Err(rejected(
                400,
                &format!("the {role} role grants only {}, not {s}", grants.join(", ")),
            ));
        }
        let mut all = self.keys.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let id = list.iter().map(|k| k.id).max().unwrap_or(100) + 1;
        let key = ApiKey {
            id,
            owner: self.me(caller),
            name: new.name.clone(),
            scopes: new.scopes.clone(),
            created_at: "2026-12-24T02:00:00Z".into(),
            expires_at: new
                .expires_in_days
                .map(|d| format!("2027-01-{:02}T02:00:00Z", d.min(31))),
            rotated_to: None,
            owner_role: Some(role),
        };
        list.push(key.clone());
        Ok(CreatedKey {
            key,
            secret: format!("rlk_{id:064}"),
        })
    }

    async fn revoke_api_key(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        id: i64,
    ) -> Result<(), BackendError> {
        let role = self.role(caller, workspace)?;
        let me = self.me(caller);
        let mut all = self.keys.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let i = list
            .iter()
            .position(|k| k.id == id && (k.owner == me || manages(&role, "viewer")))
            .ok_or_else(|| rejected(404, "this workspace has no such active key"))?;
        if !may_revoke(&role, &me, &list[i]) {
            return Err(rejected(
                403,
                &format!("the {role} role cannot revoke an owner's key"),
            ));
        }
        list.remove(i);
        Ok(())
    }

    async fn custom_domains(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<CustomDomain>, BackendError> {
        self.role(caller, workspace)?;
        Ok(self
            .custom
            .lock()
            .unwrap()
            .get(&workspace)
            .cloned()
            .unwrap_or_default())
    }

    async fn add_domain(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        hostname: &str,
    ) -> Result<CustomDomain, BackendError> {
        self.domain_admin(caller, workspace)?;
        let host = hostname.to_ascii_lowercase();
        if !host.contains('.') || host.contains(' ') {
            return Err(rejected(
                400,
                "hostname must be labels of letters, digits and hyphens",
            ));
        }
        let mut all = self.custom.lock().unwrap();
        let list = all.entry(workspace).or_default();
        if list.iter().any(|d| d.hostname == host) {
            return Err(rejected(
                409,
                &format!("this workspace already has the domain {host}"),
            ));
        }
        let d = custom_domain(&host, &self.me(caller));
        list.push(d.clone());
        list.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        Ok(d)
    }

    async fn verify_domain(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        hostname: &str,
    ) -> Result<CustomDomain, BackendError> {
        self.domain_admin(caller, workspace)?;
        let found = self.txt.lock().unwrap().get(hostname).cloned();
        let mut all = self.custom.lock().unwrap();
        let d = all
            .entry(workspace)
            .or_default()
            .iter_mut()
            .find(|d| d.hostname == hostname)
            .ok_or_else(|| rejected(404, &format!("no domain {hostname} in this workspace")))?;
        if d.verified_at.is_some() {
            return Ok(d.clone());
        }
        d.checked_at = Some("2026-12-24T03:00:00Z".into());
        if found.as_deref() == Some(d.record_value.as_str()) {
            d.verified_at = d.checked_at.clone();
            d.check_error = None;
            d.certificate = Some(Certificate {
                status: "pending".into(),
                not_after: None,
                renew_at: None,
                error: None,
                next_attempt_at: None,
            });
        } else {
            d.check_error = Some(match found {
                None => "no TXT record found".into(),
                Some(_) => {
                    "a relink-domain-verification= record was found, but with another token".into()
                }
            });
        }
        Ok(d.clone())
    }

    async fn delete_domain(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        hostname: &str,
    ) -> Result<(), BackendError> {
        self.domain_admin(caller, workspace)?;
        let in_use = self
            .links
            .lock()
            .unwrap()
            .get(&workspace)
            .is_some_and(|v| v.iter().any(|l| l.domain.as_deref() == Some(hostname)));
        if in_use {
            return Err(rejected(
                409,
                &format!("{hostname} still has links; delete them before the domain"),
            ));
        }
        let mut all = self.custom.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let i = list
            .iter()
            .position(|d| d.hostname == hostname)
            .ok_or_else(|| rejected(404, &format!("no domain {hostname} in this workspace")))?;
        list.remove(i);
        Ok(())
    }

    async fn invitation(
        &self,
        _req: &Parts,
        _caller: &String,
        token: &str,
    ) -> Result<InvitePreview, BackendError> {
        let (ws, id) = *self
            .tokens
            .lock()
            .unwrap()
            .get(token)
            .ok_or_else(|| rejected(404, "this invitation link is not valid"))?;
        let all = self.invitations.lock().unwrap();
        let i = all[&ws].iter().find(|i| i.id == id).unwrap();
        if !i.pending() {
            return Err(rejected(
                404,
                &format!("this invitation has been {}", i.status),
            ));
        }
        Ok(InvitePreview {
            workspace_name: format!("w{ws}"),
            role: i.role.clone(),
            invited_by: i.invited_by.clone(),
            expires_at: i.expires_at.clone(),
        })
    }

    async fn accept_invitation(
        &self,
        req: &Parts,
        caller: &String,
        token: &str,
    ) -> Result<Joined, BackendError> {
        let preview = self.invitation(req, caller, token).await?;
        let (ws, id) = self.tokens.lock().unwrap()[token];
        let me = self.me(caller);
        {
            let mut all = self.invitations.lock().unwrap();
            let i = all
                .get_mut(&ws)
                .unwrap()
                .iter_mut()
                .find(|i| i.id == id)
                .unwrap();
            if i.invitee != me {
                return Err(rejected(403, "this invitation is for another member"));
            }
            i.status = "accepted".into();
        }
        self.members
            .lock()
            .unwrap()
            .entry(ws)
            .or_default()
            .push((me, preview.role.clone()));
        self.people
            .lock()
            .unwrap()
            .get_mut(caller)
            .unwrap()
            .workspaces
            .push(Workspace {
                id: ws,
                name: preview.workspace_name.clone(),
                role: preview.role.clone(),
                personal: false,
            });
        Ok(Joined {
            workspace_id: ws,
            workspace_name: preview.workspace_name,
            role: preview.role,
        })
    }
}

/// A domain as the fake adds it: unverified, never checked.
pub fn custom_domain(host: &str, by: &str) -> CustomDomain {
    CustomDomain {
        hostname: host.into(),
        verified_at: None,
        record_name: format!("_relink-challenge.{host}"),
        record_value: format!("relink-domain-verification=tok-{host}"),
        checked_at: None,
        check_error: None,
        certificate: None,
        root_url: None,
        created_by: by.into(),
        created_at: "2026-12-23T09:00:00Z".into(),
    }
}

/// A key as the fake stores it.
pub fn key(id: i64, owner: &str, role: Option<&str>) -> ApiKey {
    ApiKey {
        id,
        owner: owner.into(),
        name: format!("key of {owner}"),
        scopes: vec!["links:read".into(), "stats:read".into()],
        created_at: "2026-12-20T08:00:00Z".into(),
        expires_at: None,
        rotated_to: None,
        owner_role: role.map(str::to_owned),
    }
}

/// What the fake answers without canned stats: a day per point, one more
/// click each day, and fixed breakdowns.
pub fn sample(q: &StatsQuery) -> Stats {
    let days = (q.to - q.from).num_days() + 1;
    let series: Vec<Point> = (0..days)
        .map(|i| Point {
            t: format!("{}T00:00:00Z", q.from + chrono::Duration::days(i)),
            clicks: i + 1,
        })
        .collect();
    let clicks = series.iter().map(|p| p.clicks).sum();
    let cmp = q.compare.is_some();
    let share = |key: &str, clicks: i64| Share {
        key: key.into(),
        clicks,
        previous: cmp.then_some(clicks / 2),
    };
    Stats {
        from: format!("{}T00:00:00Z", q.from),
        to: format!("{}T00:00:00Z", q.to + chrono::Duration::days(1)),
        compared: cmp.then(|| {
            (
                format!("{}T00:00:00Z", q.from - chrono::Duration::days(days)),
                format!("{}T00:00:00Z", q.from),
            )
        }),
        clicks,
        visitors: q.link.is_some().then_some(3),
        previous_clicks: cmp.then_some(clicks / 2),
        previous_visitors: (cmp && q.link.is_some()).then_some(2),
        previous_series: cmp.then(|| series.iter().map(|p| p.clicks / 2).collect()),
        series,
        countries: vec![share("US", clicks - 1), share("XX", 1)],
        devices: vec![share("desktop", clicks)],
        referrers: vec![share("(direct)", clicks - 1), share("<evil>.example", 1)],
    }
}

pub fn ada() -> Person {
    Person {
        user_id: 7,
        member: "ada".into(),
        email: Some("ada@example.com".into()),
        display_name: Some("Ada <Lovelace>".into()),
        csrf_token: CSRF.into(),
        workspaces: vec![
            Workspace {
                id: 10,
                name: "ada".into(),
                role: "owner".into(),
                personal: true,
            },
            Workspace {
                id: 11,
                name: "analytical-engines".into(),
                role: "editor".into(),
                personal: false,
            },
        ],
    }
}

pub fn console(secure: bool, sign_in: bool) -> (Arc<Fake>, Router) {
    let fake = Arc::new(Fake::default());
    fake.people.lock().unwrap().insert(TOKEN.into(), ada());
    let r = router(
        fake.clone(),
        ConsoleConfig {
            secure_cookies: secure,
            sign_in_enabled: sign_in,
        },
    );
    // Mounted the way the origin mounts it.
    (fake, Router::new().nest_service("/console", r))
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: String,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    pub fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }
}

pub async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> Reply {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-client", "192.0.2.1");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let req = match form {
        Some(f) => b
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(f.to_owned())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    Reply {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
        bytes: body.to_vec(),
    }
}

pub async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Reply {
    send(app, Method::GET, uri, cookie, None).await
}

pub async fn post(app: &Router, uri: &str, cookie: Option<&str>, form: &str) -> Reply {
    send(app, Method::POST, uri, cookie, Some(form)).await
}

pub fn session() -> String {
    format!("relink_session={TOKEN}")
}

pub fn assert_secure_page(r: &Reply) {
    assert_eq!(r.headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(
        r.headers[header::CONTENT_SECURITY_POLICY],
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(r.headers[header::REFERRER_POLICY], "same-origin");
    assert!(r.body.starts_with("<!doctype html>\n<html lang=\"en\">"));
    assert!(!r.body.contains("<script"), "pages run no script");
}
