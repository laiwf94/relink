//! Link templates and UTM rules (migration 0025, docs/DESIGN.md "Link
//! templates").
//!
//! A workspace admin writes a template once with `POST /v1/templates`: the
//! [`Parameter`]s a link made from it takes, value templates for the five
//! UTM parameters and for other query parameters (`"{campaign}-q4"`, with
//! `{name}` standing for a parameter's value), whether those replace a
//! parameter a destination already has, and defaults for a few link
//! fields. `POST /v1/links` and imports name the template and give the
//! parameters:
//!
//! ```json
//! {"url": "https://example.com/sale", "template": "newsletter",
//!  "params": {"campaign": "black-friday"}}
//! ```
//!
//! [`TemplateSpec::apply`] checks the parameters (every required one
//! given, no unknown one, each within its length and allowed values) and
//! rewrites the request: every destination, rule URL and the fallback URL
//! gets the rendered parameters, and the template's defaults fill fields
//! the request left out. The request is then validated like any other, so
//! a template can never produce a link the API would refuse. A value that
//! uses an optional parameter that was not given is left out entirely
//! rather than rendered half-empty.
//!
//! Links keep no reference to their template: what it added is in their
//! URLs, so changing or deleting a template never changes a link.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};

use crate::api::{ApiError, CreateLink, StrictJson, json};
use crate::audit::{self, Action, Change};
use crate::auth::Role;
use crate::server::App;
use crate::store::DbError;
use crate::tenant::{Allowed, LinksRead, LinksWrite, Tenant};

/// Most templates one workspace may have.
pub const MAX_TEMPLATES: i64 = 100;
/// Most parameters one template takes.
pub const MAX_PARAMETERS: usize = 16;
/// Most extra query parameters one template adds, besides UTM.
pub const MAX_QUERY: usize = 16;
/// Most allowed values one parameter lists.
pub const MAX_VALUES: usize = 64;
/// The longest a parameter's value may be allowed to be, in characters.
pub const MAX_VALUE_LENGTH: u16 = 256;
/// The default for a parameter's `max_length`.
pub const DEFAULT_VALUE_LENGTH: u16 = 100;
/// The longest a value template, or a value rendered from one, may be.
pub const MAX_RENDERED: usize = 512;
/// The longest description of a template, in characters.
pub const MAX_DESCRIPTION: usize = 200;

/// The UTM parameters, in the order they are added to a URL.
pub const UTM_KEYS: [&str; 5] = [
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
];

/// A value a link made from the template must or may give.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    /// `[a-z][a-z0-9_]{0,31}`, used as `{name}` in value templates.
    pub name: String,
    /// A required parameter must be given; an optional one may be left
    /// out, and then its `default` is used, or the values using it are.
    #[serde(default = "yes")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// When set, the only values accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default = "default_length")]
    pub max_length: u16,
}

fn yes() -> bool {
    true
}

fn default_length() -> u16 {
    DEFAULT_VALUE_LENGTH
}

/// Value templates for the UTM parameters; absent ones are not added.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Utm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub medium: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

impl Utm {
    /// (query key, value template) for each UTM parameter set, in
    /// [`UTM_KEYS`] order.
    fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        [
            &self.source,
            &self.medium,
            &self.campaign,
            &self.term,
            &self.content,
        ]
        .into_iter()
        .zip(UTM_KEYS)
        .filter_map(|(v, k)| v.as_deref().map(|v| (k, v)))
    }
}

/// Link fields a template fills in when the request leaves them out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_type: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversion_window_days: Option<u16>,
}

/// What a template does, as stored in `link_templates.spec`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateSpec {
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    #[serde(default)]
    pub utm: Utm,
    /// Other query parameters: key to value template.
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    /// Replace a parameter a URL already has (true, the default), or keep
    /// the URL's and skip the template's.
    #[serde(default = "yes")]
    pub overwrite: bool,
    /// Lower-case every parameter value before it is checked and used.
    #[serde(default)]
    pub lowercase: bool,
    #[serde(default)]
    pub defaults: Defaults,
}

impl Default for TemplateSpec {
    fn default() -> TemplateSpec {
        TemplateSpec {
            parameters: Vec::new(),
            utm: Utm::default(),
            query: BTreeMap::new(),
            overwrite: true,
            lowercase: false,
            defaults: Defaults::default(),
        }
    }
}

/// One piece of a value template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    Text(&'a str),
    Param(&'a str),
}

/// Splits a value template into text and `{name}` references. A brace
/// that does not enclose a parameter name is refused.
pub fn parse_value(template: &str) -> Result<Vec<Piece<'_>>, String> {
    if template.is_empty() {
        return Err("must not be empty".into());
    }
    if template.len() > MAX_RENDERED {
        return Err(format!("must be at most {MAX_RENDERED} bytes"));
    }
    if template.chars().any(char::is_control) {
        return Err("must not contain control characters".into());
    }
    let mut pieces = Vec::new();
    let mut rest = template;
    while !rest.is_empty() {
        match rest.find(['{', '}']) {
            None => {
                pieces.push(Piece::Text(rest));
                break;
            }
            Some(i) => {
                if i > 0 {
                    pieces.push(Piece::Text(&rest[..i]));
                }
                if rest.as_bytes()[i] == b'}' {
                    return Err("has a } without a {".into());
                }
                let after = &rest[i + 1..];
                let end = after
                    .find('}')
                    .ok_or_else(|| "has a { without a }".to_owned())?;
                let name = &after[..end];
                if !valid_param_name(name) {
                    return Err(format!(
                        "names {{{name}}}, which is not a parameter name ([a-z][a-z0-9_]{{0,31}})"
                    ));
                }
                pieces.push(Piece::Param(name));
                rest = &after[end + 1..];
            }
        }
    }
    Ok(pieces)
}

/// `[a-z][a-z0-9_]{0,31}`.
pub fn valid_param_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// `[a-z0-9][a-z0-9_-]{0,62}`.
pub fn valid_template_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// A query key a template may add: `[A-Za-z0-9_.~-]{1,64}`, not a UTM key
/// (those are set with `utm`) and not `rl_cid` (conversion tracking's).
fn check_query_key(key: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.~-".contains(&c));
    if !ok {
        return Err("keys must be 1 to 64 of A-Z, a-z, 0-9, _ . ~ -".into());
    }
    if key.to_ascii_lowercase().starts_with("utm_") {
        return Err("UTM parameters are set with utm, not query".into());
    }
    if key == relink_core::conversion::PARAM {
        return Err(format!(
            "{} is the click id of conversion tracking",
            relink_core::conversion::PARAM
        ));
    }
    Ok(())
}

impl Parameter {
    /// Checks a value for this parameter: trimmed, lower-cased when the
    /// template says so, then within its length and allowed values.
    fn accept(&self, raw: &str, lowercase: bool) -> Result<String, String> {
        let mut v = raw.trim().to_owned();
        if lowercase {
            v = v.to_lowercase();
        }
        if v.is_empty() {
            return Err("must not be empty".into());
        }
        if v.chars().count() > usize::from(self.max_length) {
            return Err(format!("must be at most {} characters", self.max_length));
        }
        if v.chars().any(char::is_control) {
            return Err("must not contain control characters".into());
        }
        if let Some(values) = &self.values
            && !values.contains(&v)
        {
            return Err(format!("must be one of {}", values.join(", ")));
        }
        Ok(v)
    }
}

impl TemplateSpec {
    /// Checks a template as written: valid, unique parameter names, each
    /// used and every reference declared, allowed values and defaults that
    /// the parameter itself accepts, and defaults the API would take.
    pub fn check(&self) -> Result<(), String> {
        if self.parameters.len() > MAX_PARAMETERS {
            return Err(format!("parameters: at most {MAX_PARAMETERS}"));
        }
        if self.query.len() > MAX_QUERY {
            return Err(format!("query: at most {MAX_QUERY} parameters"));
        }
        for (i, p) in self.parameters.iter().enumerate() {
            let at = format!("parameters[{i}]");
            if !valid_param_name(&p.name) {
                return Err(format!("{at}.name: must match [a-z][a-z0-9_]{{0,31}}"));
            }
            if self.parameters[..i].iter().any(|q| q.name == p.name) {
                return Err(format!("{at}.name: {} is declared twice", p.name));
            }
            if !(1..=MAX_VALUE_LENGTH).contains(&p.max_length) {
                return Err(format!("{at}.max_length: must be 1 to {MAX_VALUE_LENGTH}"));
            }
            if let Some(values) = &p.values {
                if values.is_empty() || values.len() > MAX_VALUES {
                    return Err(format!("{at}.values: must list 1 to {MAX_VALUES} values"));
                }
                // Each listed value must pass the same checks as a given
                // one, against a parameter without the list.
                let open = Parameter {
                    values: None,
                    ..p.clone()
                };
                for (j, v) in values.iter().enumerate() {
                    let accepted = open
                        .accept(v, self.lowercase)
                        .map_err(|e| format!("{at}.values[{j}]: {e}"))?;
                    if &accepted != v {
                        return Err(format!(
                            "{at}.values[{j}]: must be written as it is used, {accepted:?}"
                        ));
                    }
                    if values[..j].contains(v) {
                        return Err(format!("{at}.values[{j}]: {v:?} is listed twice"));
                    }
                }
            }
            if let Some(d) = &p.default {
                if p.required {
                    return Err(format!(
                        "{at}.default: a required parameter has no default; make it optional"
                    ));
                }
                p.accept(d, self.lowercase)
                    .map_err(|e| format!("{at}.default: {e}"))?;
            }
        }
        let mut used = vec![false; self.parameters.len()];
        let values = self
            .utm
            .entries()
            .map(|(k, v)| (format!("utm.{}", &k[4..]), v))
            .chain(
                self.query
                    .iter()
                    .map(|(k, v)| (format!("query.{k}"), v.as_str())),
            );
        for (at, value) in values {
            for piece in parse_value(value).map_err(|e| format!("{at}: {e}"))? {
                if let Piece::Param(name) = piece {
                    let i = self
                        .parameters
                        .iter()
                        .position(|p| p.name == name)
                        .ok_or_else(|| format!("{at}: {{{name}}} is not a declared parameter"))?;
                    used[i] = true;
                }
            }
        }
        for key in self.query.keys() {
            check_query_key(key).map_err(|e| format!("query.{key}: {e}"))?;
        }
        if let Some(i) = used.iter().position(|u| !u) {
            return Err(format!(
                "parameters[{i}]: {} is not used by utm or query",
                self.parameters[i].name
            ));
        }
        if let Some(s) = self.defaults.redirect_type
            && ![301, 302, 307, 308].contains(&s)
        {
            return Err("defaults.redirect_type: must be 301, 302, 307 or 308".into());
        }
        if let Some(d) = self.defaults.conversion_window_days
            && !(1..=365).contains(&d)
        {
            return Err("defaults.conversion_window_days: must be 1 to 365".into());
        }
        Ok(())
    }

    /// The value of each parameter for one link: given (and checked),
    /// else its default; optional parameters without either are absent.
    pub fn resolve(
        &self,
        given: &BTreeMap<String, String>,
    ) -> Result<HashMap<&str, String>, String> {
        if let Some(unknown) = given
            .keys()
            .find(|k| !self.parameters.iter().any(|p| &p.name == *k))
        {
            let known: Vec<&str> = self.parameters.iter().map(|p| p.name.as_str()).collect();
            return Err(if known.is_empty() {
                format!("params.{unknown}: the template takes no parameters")
            } else {
                format!(
                    "params.{unknown}: not a parameter of the template; it takes {}",
                    known.join(", ")
                )
            });
        }
        let mut values = HashMap::with_capacity(self.parameters.len());
        for p in &self.parameters {
            match given.get(&p.name) {
                Some(v) => {
                    let v = p
                        .accept(v, self.lowercase)
                        .map_err(|e| format!("params.{}: {e}", p.name))?;
                    values.insert(p.name.as_str(), v);
                }
                None if p.required => {
                    return Err(format!("params.{}: required by the template", p.name));
                }
                None => {
                    if let Some(d) = &p.default {
                        values.insert(p.name.as_str(), d.clone());
                    }
                }
            }
        }
        Ok(values)
    }

    /// The query parameters to add, in order (UTM first, then the others
    /// by key), rendered from `values`. A value template that names a
    /// parameter without a value is left out.
    pub fn render(&self, values: &HashMap<&str, String>) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        let entries = self
            .utm
            .entries()
            .chain(self.query.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        'entries: for (key, template) in entries {
            let mut s = String::new();
            for piece in parse_value(template).map_err(|e| format!("{key}: {e}"))? {
                match piece {
                    Piece::Text(t) => s.push_str(t),
                    Piece::Param(name) => match values.get(name) {
                        Some(v) => s.push_str(v),
                        None => continue 'entries,
                    },
                }
            }
            if s.len() > MAX_RENDERED {
                return Err(format!(
                    "params: {key} would be {} bytes; at most {MAX_RENDERED}",
                    s.len()
                ));
            }
            out.push((key.to_owned(), s));
        }
        Ok(out)
    }

    /// Expands a create request made from this template: checks
    /// `req.params`, adds the rendered parameters to every URL of the
    /// request and fills the defaults it left out. Clears `template` and
    /// `params`. Errors name the field at fault, like the API's.
    pub fn apply(&self, req: &mut CreateLink) -> Result<(), String> {
        let given = req.params.take().unwrap_or_default();
        req.template = None;
        let values = self.resolve(&given)?;
        let pairs = self.render(&values)?;
        if !pairs.is_empty() {
            let add = |u: &mut String| *u = add_query(u, &pairs, self.overwrite);
            if let Some(u) = &mut req.url {
                add(u);
            }
            for d in req.destinations.iter_mut().flatten() {
                add(&mut d.url);
            }
            for r in req.rules.iter_mut().flatten() {
                add(&mut r.url);
            }
            if let Some(u) = &mut req.fallback_url {
                add(u);
            }
        }
        let d = &self.defaults;
        req.redirect_type = req.redirect_type.or(d.redirect_type);
        req.health_check = req.health_check.or(d.health_check);
        req.conversion_window_days = req.conversion_window_days.or(d.conversion_window_days);
        Ok(())
    }
}

/// Adds `pairs` to the query of `url`, before any fragment. A key the URL
/// already has is replaced when `overwrite`, else the URL's is kept and
/// the pair skipped. The rest of the query is kept byte for byte; added
/// values are form-encoded.
pub fn add_query(url: &str, pairs: &[(String, String)], overwrite: bool) -> String {
    let (base, fragment) = match url.find('#') {
        Some(i) => url.split_at(i),
        None => (url, ""),
    };
    let (path, query) = match base.find('?') {
        Some(i) => (&base[..i], &base[i + 1..]),
        None => (base, ""),
    };
    let key_of = |part: &str| -> String {
        let raw = part.split('=').next().unwrap_or("");
        url::form_urlencoded::parse(raw.as_bytes())
            .next()
            .map(|(k, _)| k.into_owned())
            .unwrap_or_default()
    };
    let existing: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
    let has = |key: &str| existing.iter().any(|p| key_of(p) == key);
    let mut parts: Vec<String> = existing
        .iter()
        .filter(|p| !overwrite || !pairs.iter().any(|(k, _)| *k == key_of(p)))
        .map(|p| (*p).to_owned())
        .collect();
    for (k, v) in pairs {
        if !overwrite && has(k) {
            continue;
        }
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        s.append_pair(k, v);
        parts.push(s.finish());
    }
    if parts.is_empty() {
        format!("{path}{fragment}")
    } else {
        format!("{path}?{}{fragment}", parts.join("&"))
    }
}

// Templates as stored.

/// A template of a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub spec: TemplateSpec,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

macro_rules! template_columns {
    () => {
        "id, name, description, spec, created_by, created_at, updated_at"
    };
}

fn row_to_template(r: &PgRow) -> Result<Template, sqlx::Error> {
    let spec: Value = r.try_get("spec")?;
    Ok(Template {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        spec: serde_json::from_value(spec).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// A template as the audit log shows it.
pub fn template_state(t: &Template) -> Value {
    json!({ "name": t.name, "description": t.description, "spec": t.spec })
}

fn spec_json(spec: &TemplateSpec) -> Value {
    serde_json::to_value(spec).expect("a template spec serialises")
}

/// The template `name` of the transaction's workspace, read inside `tx`
/// (bulk imports read each template they use once per step).
pub async fn template_in(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
) -> Result<Option<Template>, sqlx::Error> {
    let row = sqlx::query(concat!(
        "SELECT ",
        template_columns!(),
        " FROM link_templates WHERE name = $1"
    ))
    .bind(name)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(row_to_template).transpose()
}

/// The error for a request naming a template the workspace does not have.
pub fn unknown_template(name: &str) -> String {
    format!("template: no template named {name:?} in this workspace")
}

impl Tenant<'_> {
    /// Creates a template, if the workspace has fewer than
    /// [`MAX_TEMPLATES`]. The workspace row is locked first, so concurrent
    /// requests cannot both take the last slot.
    pub async fn create_template(
        &self,
        name: &str,
        description: &str,
        spec: &TemplateSpec,
        created_by: &str,
    ) -> Result<Template, DbError> {
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                sqlx::query("SELECT 1 FROM workspaces FOR NO KEY UPDATE")
                    .execute(&mut *tx)
                    .await?;
                let n: i64 = sqlx::query_scalar("SELECT count(*) FROM link_templates")
                    .fetch_one(&mut *tx)
                    .await?;
                if n >= MAX_TEMPLATES {
                    return Ok(Err(DbError::Precondition(format!(
                        "a workspace can have at most {MAX_TEMPLATES} templates"
                    ))));
                }
                let row = sqlx::query(concat!(
                    "INSERT INTO link_templates (name, description, spec, created_by) \
                     VALUES ($1, $2, $3, $4) RETURNING ",
                    template_columns!()
                ))
                .bind(name)
                .bind(description)
                .bind(spec_json(spec))
                .bind(created_by)
                .fetch_one(&mut *tx)
                .await?;
                let t = row_to_template(&row)?;
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action: Action::TemplateCreate,
                    target: format!("template:{}", t.id),
                    before: None,
                    after: Some(template_state(&t)),
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                Ok(Ok(t))
            })
            .await?
    }

    /// This workspace's templates, by name.
    pub async fn templates(&self) -> Result<Vec<Template>, DbError> {
        let rows = self
            .db()
            .timed(async {
                let mut tx = self.begin().await?;
                let rows = sqlx::query(concat!(
                    "SELECT ",
                    template_columns!(),
                    " FROM link_templates ORDER BY name"
                ))
                .fetch_all(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(rows)
            })
            .await?;
        rows.iter()
            .map(row_to_template)
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    /// The template `name` of this workspace.
    pub async fn template(&self, name: &str) -> Result<Template, DbError> {
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                let t = template_in(&mut tx, name).await?;
                tx.commit().await?;
                Ok(t)
            })
            .await?
            .ok_or(DbError::NotFound)
    }

    /// Changes a template: `change` gets it as it is, under a row lock, and
    /// returns its new description and spec, or why the change is refused.
    pub async fn update_template(
        &self,
        name: &str,
        change: impl FnOnce(&Template) -> Result<(String, TemplateSpec), String>,
    ) -> Result<Template, DbError> {
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                let row = sqlx::query(concat!(
                    "SELECT ",
                    template_columns!(),
                    " FROM link_templates WHERE name = $1 FOR UPDATE"
                ))
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(row) = row else {
                    return Ok(Err(DbError::NotFound));
                };
                let before = row_to_template(&row)?;
                if let Err(e) =
                    crate::api_v2::check_if_match(|| crate::api_v2::stamp_etag(before.updated_at))
                {
                    return Ok(Err(e));
                }
                let (description, spec) = match change(&before) {
                    Ok(c) => c,
                    Err(m) => return Ok(Err(DbError::Invalid(m))),
                };
                let row = sqlx::query(concat!(
                    "UPDATE link_templates SET description = $2, spec = $3, updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    template_columns!()
                ))
                .bind(before.id)
                .bind(&description)
                .bind(spec_json(&spec))
                .fetch_one(&mut *tx)
                .await?;
                let after = row_to_template(&row)?;
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action: Action::TemplateUpdate,
                    target: format!("template:{}", after.id),
                    before: Some(template_state(&before)),
                    after: Some(template_state(&after)),
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                Ok(Ok(after))
            })
            .await?
    }

    /// Deletes a template. Links made from it are not touched.
    pub async fn delete_template(&self, name: &str) -> Result<Template, DbError> {
        self.db()
            .timed(async {
                let mut tx = self.begin().await?;
                let row = sqlx::query(concat!(
                    "DELETE FROM link_templates WHERE name = $1 RETURNING ",
                    template_columns!()
                ))
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(sqlx::Error::RowNotFound)?;
                let t = row_to_template(&row)?;
                if let Err(e) =
                    crate::api_v2::check_if_match(|| crate::api_v2::stamp_etag(t.updated_at))
                {
                    // Dropping the transaction rolls the delete back.
                    return Ok(Err(e));
                }
                let change = Change {
                    workspace_id: self.workspace_id(),
                    action: Action::TemplateDelete,
                    target: format!("template:{}", t.id),
                    before: Some(template_state(&t)),
                    after: None,
                };
                audit::record(&mut tx, self.actor(), change).await?;
                tx.commit().await?;
                Ok(Ok(t))
            })
            .await?
    }
}

/// Expands `req` if it names a template of the workspace; a request
/// without one is left as it is. For `POST /v1/links`.
pub async fn expand(tenant: &Tenant<'_>, req: &mut CreateLink) -> Result<(), ApiError> {
    let Some(name) = req.template.clone() else {
        return Ok(());
    };
    let t = tenant.template(&name).await.map_err(|e| match e {
        DbError::NotFound => ApiError::invalid(unknown_template(&name)),
        other => ApiError::from(other),
    })?;
    t.spec.apply(req).map_err(ApiError::invalid)
}

// The API.

/// Templates are for admins and owners: a template decides what every
/// link made from it carries, for everyone in the workspace.
fn require_admin(app: &App, role: Role) -> Result<(), ApiError> {
    if role.manages(Role::Editor) {
        Ok(())
    } else {
        app.metrics.permission_denied.inc();
        Err(ApiError::permission_denied(format!(
            "managing templates needs the admin or owner role; this member is {}",
            role.as_str()
        )))
    }
}

fn not_found(name: &str) -> impl Fn(DbError) -> ApiError + '_ {
    move |e| match e {
        DbError::NotFound => {
            ApiError::not_found_msg(format!("no template named {name:?} in this workspace"))
        }
        other => ApiError::from(other),
    }
}

fn parse_description(raw: Option<String>) -> Result<String, ApiError> {
    let d = raw.unwrap_or_default().trim().to_owned();
    if d.chars().count() > MAX_DESCRIPTION || d.chars().any(char::is_control) {
        return Err(ApiError::invalid(format!(
            "description must be at most {MAX_DESCRIPTION} characters, without control characters"
        )));
    }
    Ok(d)
}

/// `POST /v1/templates` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTemplate {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    #[serde(default)]
    pub utm: Utm,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    pub overwrite: Option<bool>,
    pub lowercase: Option<bool>,
    #[serde(default)]
    pub defaults: Defaults,
}

/// `PATCH /v1/templates/{name}` body: a field given replaces the field
/// whole, an absent one is kept.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTemplate {
    pub description: Option<String>,
    pub parameters: Option<Vec<Parameter>>,
    pub utm: Option<Utm>,
    pub query: Option<BTreeMap<String, String>>,
    pub overwrite: Option<bool>,
    pub lowercase: Option<bool>,
    pub defaults: Option<Defaults>,
}

impl UpdateTemplate {
    /// The template's spec with this change applied.
    pub fn apply(self, spec: &TemplateSpec) -> TemplateSpec {
        TemplateSpec {
            parameters: self.parameters.unwrap_or_else(|| spec.parameters.clone()),
            utm: self.utm.unwrap_or_else(|| spec.utm.clone()),
            query: self.query.unwrap_or_else(|| spec.query.clone()),
            overwrite: self.overwrite.unwrap_or(spec.overwrite),
            lowercase: self.lowercase.unwrap_or(spec.lowercase),
            defaults: self.defaults.unwrap_or_else(|| spec.defaults.clone()),
        }
    }
}

/// A template as the API shows it.
#[derive(Debug, Serialize)]
pub struct TemplateView<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub parameters: &'a [Parameter],
    pub utm: &'a Utm,
    pub query: &'a BTreeMap<String, String>,
    pub overwrite: bool,
    pub lowercase: bool,
    pub defaults: &'a Defaults,
    pub created_by: &'a str,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl<'a> TemplateView<'a> {
    pub fn new(t: &'a Template) -> TemplateView<'a> {
        TemplateView {
            name: &t.name,
            description: &t.description,
            parameters: &t.spec.parameters,
            utm: &t.spec.utm,
            query: &t.spec.query,
            overwrite: t.spec.overwrite,
            lowercase: t.spec.lowercase,
            defaults: &t.spec.defaults,
            created_by: &t.created_by,
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

#[derive(Serialize)]
struct TemplateList<'a> {
    templates: Vec<TemplateView<'a>>,
}

/// `POST /v1/templates`.
pub async fn create_template(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    StrictJson(req): StrictJson<CreateTemplate>,
) -> Result<Response, ApiError> {
    require_admin(&app, ws.principal.role)?;
    if !valid_template_name(&req.name) {
        return Err(ApiError::invalid(
            "name: must be 1 to 63 of a-z, 0-9, _ and -, starting with a letter or digit",
        ));
    }
    let description = parse_description(req.description)?;
    let spec = TemplateSpec {
        parameters: req.parameters,
        utm: req.utm,
        query: req.query,
        overwrite: req.overwrite.unwrap_or(true),
        lowercase: req.lowercase.unwrap_or(false),
        defaults: req.defaults,
    };
    spec.check().map_err(ApiError::invalid)?;
    let t = ws
        .tenant(&app.db)
        .create_template(&req.name, &description, &spec, &ws.principal.owner)
        .await
        .map_err(|e| match e {
            DbError::Conflict => {
                ApiError::conflict(format!("a template named {:?} already exists", req.name))
            }
            other => ApiError::from(other),
        })?;
    tracing::info!(template = %t.name, "template created");
    let mut resp = template_response(StatusCode::CREATED, &t);
    if let Ok(v) = HeaderValue::from_str(&format!("/v1/templates/{}", t.name)) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    Ok(resp)
}

/// `GET /v1/templates`: every template of the workspace, by name. Anyone
/// who can read links can read them, to know what a link needs.
pub async fn list_templates(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
) -> Result<Response, ApiError> {
    let all = ws.tenant(&app.db).templates().await?;
    Ok(json(
        StatusCode::OK,
        &TemplateList {
            templates: all.iter().map(TemplateView::new).collect(),
        },
    ))
}

/// `GET /v1/templates/{name}`.
pub async fn get_template(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let t = ws
        .tenant(&app.db)
        .template(&name)
        .await
        .map_err(not_found(&name))?;
    Ok(template_response(StatusCode::OK, &t))
}

/// A template as JSON, with its ETag (src/api_v2.rs).
fn template_response(status: StatusCode, t: &Template) -> Response {
    crate::api_v2::with_etag(
        json(status, &TemplateView::new(t)),
        &crate::api_v2::stamp_etag(t.updated_at),
    )
}

/// `PATCH /v1/templates/{name}`.
pub async fn update_template(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    Path(name): Path<String>,
    StrictJson(req): StrictJson<UpdateTemplate>,
) -> Result<Response, ApiError> {
    require_admin(&app, ws.principal.role)?;
    let description = req
        .description
        .clone()
        .map(|d| parse_description(Some(d)))
        .transpose()?;
    let t = ws
        .tenant(&app.db)
        .update_template(&name, move |before| {
            let spec = req.apply(&before.spec);
            spec.check()?;
            Ok((
                description.unwrap_or_else(|| before.description.clone()),
                spec,
            ))
        })
        .await
        .map_err(not_found(&name))?;
    tracing::info!(template = %t.name, "template changed");
    Ok(template_response(StatusCode::OK, &t))
}

/// `DELETE /v1/templates/{name}`: links made from it keep what it added.
pub async fn delete_template(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_admin(&app, ws.principal.role)?;
    ws.tenant(&app.db)
        .delete_template(&name)
        .await
        .map_err(not_found(&name))?;
    tracing::info!(template = %name, "template deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use relink_core::model::Destination;
    use relink_core::rules_v2::Rule;

    fn param(name: &str) -> Parameter {
        Parameter {
            name: name.into(),
            required: true,
            default: None,
            values: None,
            max_length: DEFAULT_VALUE_LENGTH,
        }
    }

    fn newsletter() -> TemplateSpec {
        TemplateSpec {
            parameters: vec![
                param("campaign"),
                Parameter {
                    required: false,
                    values: Some(vec!["a".into(), "b".into()]),
                    ..param("variant")
                },
                Parameter {
                    required: false,
                    default: Some("web".into()),
                    ..param("channel")
                },
            ],
            utm: Utm {
                source: Some("newsletter".into()),
                medium: Some("{channel}".into()),
                campaign: Some("{campaign}".into()),
                term: None,
                content: Some("{campaign}-{variant}".into()),
            },
            query: BTreeMap::from([("ref".into(), "nl".into())]),
            ..TemplateSpec::default()
        }
    }

    fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn value_templates_parse() {
        assert_eq!(
            parse_value("{a}-x{b_2}").unwrap(),
            vec![Piece::Param("a"), Piece::Text("-x"), Piece::Param("b_2")]
        );
        assert_eq!(parse_value("plain").unwrap(), vec![Piece::Text("plain")]);
        for bad in [
            "", "{", "}", "a{b", "a}b", "{}", "{A}", "{1a}", "x\ny", "{a b}",
        ] {
            assert!(parse_value(bad).is_err(), "{bad:?}");
        }
        assert!(parse_value(&"x".repeat(MAX_RENDERED + 1)).is_err());
    }

    #[test]
    fn names() {
        assert!(valid_param_name("campaign_2"));
        assert!(!valid_param_name("2x") && !valid_param_name("") && !valid_param_name("a-b"));
        assert!(!valid_param_name(&"a".repeat(33)));
        assert!(valid_template_name("q4-sale_2"));
        assert!(valid_template_name("2026"));
        assert!(!valid_template_name("-x") && !valid_template_name("Sale"));
        assert!(!valid_template_name(&"a".repeat(64)));
    }

    #[test]
    fn a_good_template_passes() {
        newsletter().check().unwrap();
        TemplateSpec::default().check().unwrap();
    }

    #[test]
    fn bad_templates_are_refused_with_the_field() {
        type Edit = Box<dyn Fn(&mut TemplateSpec)>;
        let cases: Vec<(Edit, &str)> = vec![
            (
                Box::new(|s| s.parameters[0].name = "Bad".into()),
                "parameters[0].name",
            ),
            (
                Box::new(|s| s.parameters[1].name = "campaign".into()),
                "declared twice",
            ),
            (
                Box::new(|s| s.parameters[0].max_length = 0),
                "parameters[0].max_length",
            ),
            (
                Box::new(|s| s.parameters[0].max_length = 257),
                "parameters[0].max_length",
            ),
            (
                Box::new(|s| s.parameters[1].values = Some(vec![])),
                "parameters[1].values",
            ),
            (
                Box::new(|s| s.parameters[1].values = Some(vec!["a".into(), "a".into()])),
                "listed twice",
            ),
            (
                Box::new(|s| s.parameters[1].values = Some(vec![" a".into()])),
                "written as it is used",
            ),
            (
                Box::new(|s| s.parameters[0].default = Some("x".into())),
                "required parameter has no default",
            ),
            (
                Box::new(|s| s.parameters[1].default = Some("c".into())),
                "parameters[1].default: must be one of a, b",
            ),
            (
                Box::new(|s| s.utm.term = Some("{nope}".into())),
                "utm.term: {nope} is not a declared",
            ),
            (Box::new(|s| s.utm.source = Some("a}".into())), "utm.source"),
            (
                Box::new(|s| {
                    s.query.insert("utm_x".into(), "y".into());
                }),
                "UTM parameters are set with utm",
            ),
            (
                Box::new(|s| {
                    s.query.insert("rl_cid".into(), "y".into());
                }),
                "click id",
            ),
            (
                Box::new(|s| {
                    s.query.insert("a b".into(), "y".into());
                }),
                "keys must be",
            ),
            (
                Box::new(|s| s.parameters.push(param("unused"))),
                "unused is not used",
            ),
            (
                Box::new(|s| s.defaults.redirect_type = Some(303)),
                "defaults.redirect_type",
            ),
            (
                Box::new(|s| s.defaults.conversion_window_days = Some(0)),
                "defaults.conversion_window_days",
            ),
            (
                Box::new(|s| {
                    for i in 0..=MAX_QUERY {
                        s.query.insert(format!("k{i}"), "v".into());
                    }
                }),
                "query: at most",
            ),
            (
                Box::new(|s| {
                    s.parameters = (0..=MAX_PARAMETERS)
                        .map(|i| param(&format!("p{i}")))
                        .collect()
                }),
                "parameters: at most",
            ),
            (
                Box::new(|s| {
                    s.lowercase = true;
                    s.parameters[1].values = Some(vec!["A".into()]);
                }),
                "written as it is used, \"a\"",
            ),
        ];
        for (i, (edit, want)) in cases.iter().enumerate() {
            let mut s = newsletter();
            edit(&mut s);
            let err = s.check().unwrap_err();
            assert!(err.contains(want), "case {i}: {err:?} lacks {want:?}");
        }
    }

    #[test]
    fn parameters_resolve() {
        let s = newsletter();
        let v = s
            .resolve(&params(&[("campaign", " bf "), ("variant", "b")]))
            .unwrap();
        assert_eq!(v["campaign"], "bf");
        assert_eq!(v["variant"], "b");
        assert_eq!(v["channel"], "web", "the default");
        let v = s.resolve(&params(&[("campaign", "bf")])).unwrap();
        assert!(!v.contains_key("variant"));

        let err = |p: &[(&str, &str)]| s.resolve(&params(p)).unwrap_err();
        assert_eq!(err(&[]), "params.campaign: required by the template");
        assert!(
            err(&[("campaign", "x"), ("other", "y")]).starts_with("params.other: not a parameter")
        );
        assert!(err(&[("campaign", "x"), ("variant", "c")]).contains("must be one of a, b"));
        assert!(err(&[("campaign", "  ")]).contains("must not be empty"));
        assert!(err(&[("campaign", "a\tb")]).contains("control"));
        assert!(err(&[("campaign", &"x".repeat(101))]).contains("at most 100 characters"));
        let none = TemplateSpec::default();
        assert!(
            none.resolve(&params(&[("a", "b")]))
                .unwrap_err()
                .contains("takes no parameters")
        );

        let lower = TemplateSpec {
            lowercase: true,
            ..newsletter()
        };
        let v = lower
            .resolve(&params(&[("campaign", "Black Friday"), ("variant", "B")]))
            .unwrap();
        assert_eq!(v["campaign"], "black friday");
        assert_eq!(v["variant"], "b", "lower-cased before the allowed values");
    }

    #[test]
    fn rendering_leaves_out_values_without_their_parameters() {
        let s = newsletter();
        let pairs = s
            .render(&s.resolve(&params(&[("campaign", "bf")])).unwrap())
            .unwrap();
        assert_eq!(
            pairs,
            vec![
                ("utm_source".to_owned(), "newsletter".to_owned()),
                ("utm_medium".into(), "web".into()),
                ("utm_campaign".into(), "bf".into()),
                ("ref".into(), "nl".into()),
            ]
        );
        let pairs = s
            .render(
                &s.resolve(&params(&[("campaign", "bf"), ("variant", "a")]))
                    .unwrap(),
            )
            .unwrap();
        assert!(pairs.contains(&("utm_content".into(), "bf-a".into())));

        let long = TemplateSpec {
            parameters: vec![Parameter {
                max_length: MAX_VALUE_LENGTH,
                ..param("x")
            }],
            utm: Utm {
                source: Some("{x}{x}{x}".into()),
                ..Utm::default()
            },
            ..TemplateSpec::default()
        };
        long.check().unwrap();
        let v = long.resolve(&params(&[("x", &"y".repeat(200))])).unwrap();
        assert!(long.render(&v).unwrap_err().contains("would be 600 bytes"));
    }

    #[test]
    fn query_parameters_are_added_replaced_or_kept() {
        let pairs = vec![
            ("utm_source".to_owned(), "news letter".to_owned()),
            ("ref".to_owned(), "a&b=c".to_owned()),
        ];
        assert_eq!(
            add_query("https://e.com/p", &pairs, true),
            "https://e.com/p?utm_source=news+letter&ref=a%26b%3Dc"
        );
        assert_eq!(
            add_query("https://e.com/p?x=%20y&utm_source=old#top", &pairs, true),
            "https://e.com/p?x=%20y&utm_source=news+letter&ref=a%26b%3Dc#top",
            "the rest is kept byte for byte, the fragment last"
        );
        assert_eq!(
            add_query("https://e.com/p?utm_source=old&&flag", &pairs, false),
            "https://e.com/p?utm_source=old&flag&ref=a%26b%3Dc"
        );
        assert_eq!(
            add_query("https://e.com/p?utm%5Fsource=old", &pairs[..1], true),
            "https://e.com/p?utm_source=news+letter",
            "keys compare decoded"
        );
        assert_eq!(add_query("https://e.com/p?", &[], true), "https://e.com/p");
    }

    #[test]
    fn a_request_is_expanded() {
        let s = TemplateSpec {
            defaults: Defaults {
                redirect_type: Some(301),
                health_check: Some(true),
                conversion_window_days: Some(30),
            },
            ..newsletter()
        };
        let mut req = CreateLink {
            destinations: Some(vec![
                Destination {
                    url: "https://e.com/a".into(),
                    weight: 1,
                },
                Destination {
                    url: "https://e.com/b?utm_source=x".into(),
                    weight: 2,
                },
            ]),
            rules: Some(vec![
                serde_json::from_value::<Rule>(
                    json!({"if": {"country": ["DE"]}, "url": "https://e.de/"}),
                )
                .unwrap(),
            ]),
            fallback_url: Some("https://e.com/f".into()),
            redirect_type: Some(307),
            template: Some("newsletter".into()),
            params: Some(params(&[("campaign", "bf")])),
            ..CreateLink::default()
        };
        s.apply(&mut req).unwrap();
        let q = "utm_source=newsletter&utm_medium=web&utm_campaign=bf&ref=nl";
        let d = req.destinations.as_ref().unwrap();
        assert_eq!(d[0].url, format!("https://e.com/a?{q}"));
        assert_eq!(d[1].url, format!("https://e.com/b?{q}"));
        assert_eq!(
            req.rules.as_ref().unwrap()[0].url,
            format!("https://e.de/?{q}")
        );
        assert_eq!(
            req.fallback_url.as_deref(),
            Some(&*format!("https://e.com/f?{q}"))
        );
        assert_eq!(req.redirect_type, Some(307), "the request's own value wins");
        assert_eq!(req.health_check, Some(true));
        assert_eq!(req.conversion_window_days, Some(30));
        assert!(req.template.is_none() && req.params.is_none());

        let mut req = CreateLink {
            url: Some("https://e.com/".into()),
            ..CreateLink::default()
        };
        let err = s.apply(&mut req).unwrap_err();
        assert_eq!(err, "params.campaign: required by the template");
    }

    #[test]
    fn updates_replace_fields_whole() {
        let s = newsletter();
        let same = UpdateTemplate::default().apply(&s);
        assert_eq!(same, s);
        let changed = UpdateTemplate {
            utm: Some(Utm::default()),
            lowercase: Some(true),
            ..UpdateTemplate::default()
        }
        .apply(&s);
        assert_eq!(changed.utm, Utm::default());
        assert!(changed.lowercase);
        assert_eq!(changed.parameters, s.parameters);
        // Every parameter is now unused, so the change is refused.
        assert!(changed.check().unwrap_err().contains("is not used"));
    }

    #[test]
    fn specs_round_trip_through_json() {
        let s = newsletter();
        let v = spec_json(&s);
        assert_eq!(serde_json::from_value::<TemplateSpec>(v).unwrap(), s);
        let minimal: TemplateSpec = serde_json::from_value(json!({})).unwrap();
        assert_eq!(minimal, TemplateSpec::default());
        assert!(minimal.overwrite);
        let p: Parameter = serde_json::from_value(json!({"name": "x"})).unwrap();
        assert!(p.required);
        assert_eq!(p.max_length, DEFAULT_VALUE_LENGTH);
    }
}
