//! The bulk pages: importing links from a CSV or NDJSON file, exporting
//! them, and following each job on the origin's job queue to its end.
//!
//! `/console/jobs` lists the workspace's jobs, newest first, with their
//! progress, and has the two forms: export (every member, as the API's
//! `links:read`) and import (every role that may change links). An import
//! form is `multipart/form-data`; its file is streamed to the origin as it
//! arrives ([`crate::multipart`]), which splits it into chunks inside one
//! transaction exactly as `POST /v1/jobs/import` does, so a file of
//! hundreds of megabytes is never held in memory and an upload cut short
//! queues nothing. `/console/jobs/{id}` shows one job: its counts, why it
//! failed if it did, the first rows that failed with the API's error for
//! each, a Cancel button while it is queued or running, and a download of
//! a finished export's file.

use std::sync::Arc;

use askama::Template;
use axum::body::Body;
use axum::extract::{Form, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::multipart::{Multipart, MultipartError, boundary};
use crate::{
    Backend, BackendError, Chrome, Console, CsrfForm, Session, Workspace, can_edit, page,
    query_escape, secure_headers, see_other, signed_in,
};

/// The formats a job reads and writes, as the API names them.
pub const JOB_FORMATS: [&str; 2] = ["csv", "ndjson"];

/// The columns an import's CSV header may name; `url` is the only one it
/// must have. Template parameters are `param.<name>` besides.
pub const IMPORT_COLUMNS: [&str; 13] = [
    "code",
    "domain",
    "url",
    "redirect_type",
    "expires_at",
    "max_clicks",
    "enabled",
    "health_check",
    "fallback_url",
    "conversion_window_days",
    "tags",
    "folder",
    "template",
];

/// The most bytes of a form field before the file.
const MAX_FIELD: usize = 1024;
/// The most fields before the file.
const MAX_FIELDS: usize = 8;

/// The date and time of an RFC 3339 time, to the minute, for tables.
fn minute(t: &str) -> String {
    match (t.get(..10), t.get(11..16)) {
        (Some(d), Some(hm)) => format!("{d} {hm}"),
        _ => t.to_owned(),
    }
}

/// A row a job could not do, as `GET /v1/jobs/{id}` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRowError {
    /// The record number: 1 is the first after a CSV header.
    pub row: i64,
    /// The API error code the same request would get.
    pub code: String,
    pub message: String,
}

/// A job as `GET /v1/jobs/{id}` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: i64,
    /// `import`, `export` or `patch`.
    pub kind: String,
    /// `csv` or `ndjson`; none for a patch.
    pub format: Option<String>,
    /// `queued`, `running`, `succeeded`, `failed` or `cancelled`.
    pub state: String,
    pub total: i64,
    pub processed: i64,
    pub succeeded: i64,
    pub failed: i64,
    /// Why the job failed, when it did.
    pub error: Option<String>,
    pub created_by: String,
    /// RFC 3339 in UTC.
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    /// The first rows that failed; only on a single job.
    pub errors: Vec<JobRowError>,
}

impl Job {
    pub fn href(&self) -> String {
        format!("/console/jobs/{}", self.id)
    }

    pub fn download_href(&self) -> String {
        format!("/console/jobs/{}/download", self.id)
    }

    /// "Import (CSV)", "Export (NDJSON)", "Bulk change".
    pub fn label(&self) -> String {
        let kind = match self.kind.as_str() {
            "import" => "Import",
            "export" => "Export",
            "patch" => "Bulk change",
            other => other,
        };
        match &self.format {
            Some(f) => format!("{kind} ({})", f.to_ascii_uppercase()),
            None => kind.to_owned(),
        }
    }

    /// Whether it is still to run or running.
    pub fn active(&self) -> bool {
        self.state == "queued" || self.state == "running"
    }

    /// Whether it has a file to download.
    pub fn downloadable(&self) -> bool {
        self.kind == "export" && self.state == "succeeded"
    }

    /// Rows done, as a whole percentage of the total, rounded down so a
    /// job shows 100 only when it has done every row.
    pub fn percent(&self) -> i64 {
        if self.total > 0 {
            (self.processed.clamp(0, self.total) * 100) / self.total
        } else if self.state == "succeeded" {
            100
        } else {
            0
        }
    }

    /// The progress in words: "120 of 500 rows (24%)".
    pub fn progress(&self) -> String {
        let rows = if self.total == 1 { "row" } else { "rows" };
        format!(
            "{} of {} {rows} ({}%)",
            self.processed,
            self.total,
            self.percent()
        )
    }

    pub fn created(&self) -> String {
        minute(&self.created_at)
    }

    pub fn finished(&self) -> Option<String> {
        self.finished_at.as_deref().map(minute)
    }

    pub fn started(&self) -> Option<String> {
        self.started_at.as_deref().map(minute)
    }

    /// Whether some failed rows were not kept, beyond those shown.
    pub fn more_errors(&self) -> bool {
        self.failed > self.errors.len() as i64
    }
}

/// A page of the workspace's jobs, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobPage {
    pub jobs: Vec<Job>,
    pub next_cursor: Option<String>,
}

/// An export as the form asks for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportInput {
    /// `csv` or `ndjson`.
    pub format: String,
    /// Only the links on this custom domain; every link when `None`.
    pub domain: Option<String>,
}

/// Reads the export form, or says what is wrong with it.
pub fn parse_export(format: &str, domain: &str) -> Result<ExportInput, String> {
    let format = format.trim();
    if !JOB_FORMATS.contains(&format) {
        return Err("Format: choose CSV or NDJSON".into());
    }
    let domain = domain.trim();
    if domain.len() > 253 || domain.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Domain: choose one of the workspace's domains".into());
    }
    Ok(ExportInput {
        format: format.to_owned(),
        domain: (!domain.is_empty()).then(|| domain.to_owned()),
    })
}

/// The format of an uploaded file: the one chosen in the form, or else
/// what its name or content type says.
pub fn import_format(
    chosen: &str,
    filename: &str,
    content_type: Option<&str>,
) -> Result<&'static str, String> {
    match chosen.trim() {
        "csv" => return Ok("csv"),
        "ndjson" => return Ok("ndjson"),
        "" | "auto" => {}
        _ => return Err("Format: choose CSV, NDJSON or from the file name".into()),
    }
    let name = filename.to_ascii_lowercase();
    let media = content_type
        .and_then(|c| c.split(';').next())
        .map(|c| c.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".csv") || media == "text/csv" {
        Ok("csv")
    } else if name.ends_with(".ndjson")
        || name.ends_with(".jsonl")
        || media == "application/x-ndjson"
    {
        Ok("ndjson")
    } else {
        Err("Format: the file's name does not say; choose CSV or NDJSON".into())
    }
}

/// A finished export's file, streamed from the origin.
pub struct Download {
    /// The file's name, for `Content-Disposition`.
    pub filename: String,
    pub content_type: &'static str,
    pub body: Body,
}

/// A positive ID from a path segment.
fn id(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok().filter(|&n| n > 0)
}

fn no_such_job() -> BackendError {
    BackendError::Rejected {
        status: 404,
        message: "This workspace has no such job.".into(),
    }
}

fn rejected(status: u16, message: String) -> BackendError {
    BackendError::Rejected { status, message }
}

async fn page_session<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
) -> Result<(Session<B::Caller>, Workspace), Box<Response>> {
    let s = signed_in(c, parts).await?;
    let ws = s.in_workspace()?.clone();
    Ok((s, ws))
}

// ---- The list -----------------------------------------------------------

#[derive(Template)]
#[template(path = "jobs.html")]
struct JobsPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    /// Whether the person may import (change links).
    edit: bool,
    jobs: JobPage,
    /// The custom domains an export may be limited to.
    domains: Vec<String>,
    formats: [&'static str; 2],
    columns: String,
    export: ExportForm,
    error: Option<String>,
}

impl JobsPage<'_> {
    fn older_href(&self, cursor: &str) -> String {
        format!("/console/jobs?cursor={}", query_escape(cursor))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct ExportForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    domain: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct ListParams {
    cursor: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn list_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    cursor: Option<&str>,
    status: StatusCode,
    export: ExportForm,
    error: Option<String>,
) -> Response {
    let jobs = match c.backend.jobs(parts, &s.caller, ws.id, cursor).await {
        Ok(j) => j,
        Err(e) => return s.failed(e),
    };
    let domains = match c.backend.domains(parts, &s.caller, ws.id).await {
        Ok(d) => d,
        Err(e) => return s.failed(e),
    };
    page(
        status,
        &JobsPage {
            chrome: Some(s.chrome("jobs")),
            title: "Import and export",
            csrf: s.person.csrf_token.clone(),
            edit: can_edit(&ws.role),
            jobs,
            domains,
            formats: [JOB_FORMATS[0], JOB_FORMATS[1]],
            columns: IMPORT_COLUMNS.join(", "),
            export,
            error,
        },
    )
}

/// `GET /console/jobs`: the jobs, newest first, a page at a time, and the
/// import and export forms.
pub(crate) async fn list<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(q): Query<ListParams>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let cursor = q.cursor.as_deref().filter(|c| !c.is_empty());
    let export = ExportForm {
        format: JOB_FORMATS[0].into(),
        ..ExportForm::default()
    };
    list_page(&c, &parts, &s, &ws, cursor, StatusCode::OK, export, None).await
}

/// The list again with a refusal above it: what the origin said, or what
/// was wrong with the form.
async fn refused<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    e: BackendError,
    export: ExportForm,
) -> Response {
    match e {
        BackendError::Rejected { status, message } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            list_page(c, parts, s, ws, None, status, export, Some(message)).await
        }
        e => s.failed(e),
    }
}

/// `POST /console/jobs/export`: queues an export and shows its job.
pub(crate) async fn export<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<ExportForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(ws) => ws.clone(),
        Err(resp) => return *resp,
    };
    let result = match parse_export(&f.format, &f.domain) {
        Ok(input) => {
            c.backend
                .create_export(&parts, &s.caller, ws.id, &input)
                .await
        }
        Err(message) => Err(rejected(400, message)),
    };
    match result {
        Ok(job) => see_other(&format!("{}?done=queued", job.href()), HeaderMap::new()),
        Err(e) => refused(&c, &parts, &s, &ws, e, f).await,
    }
}

/// What the import form's fields before the file said.
#[derive(Default)]
struct ImportFields {
    csrf: Option<String>,
    format: String,
}

/// `POST /console/jobs/import`: streams the form's file to the origin,
/// which queues the import, and shows its job.
///
/// The fields come in the form's order: the CSRF token and the format
/// before the file. The session is checked before any of the body is read,
/// and the token before any of the file is.
pub(crate) async fn import<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    body: Body,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(ws) => ws.clone(),
        Err(resp) => return *resp,
    };
    let export = ExportForm {
        format: JOB_FORMATS[0].into(),
        ..ExportForm::default()
    };
    let bad = |e: MultipartError| rejected(400, e.to_string());
    let Some(b) = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(boundary)
    else {
        let e = bad(MultipartError::NotMultipart);
        return refused(&c, &parts, &s, &ws, e, export).await;
    };
    let mut form = Multipart::new(body.into_data_stream(), &b);
    let mut fields = ImportFields::default();
    let mut seen = 0;
    let file = loop {
        let part = match form.next_part().await {
            Ok(Some(p)) => p,
            Ok(None) => break None,
            Err(e) => return refused(&c, &parts, &s, &ws, bad(e), export).await,
        };
        if part.filename.is_some() {
            break Some(part);
        }
        seen += 1;
        if seen > MAX_FIELDS {
            let e = bad(MultipartError::Malformed("too many fields"));
            return refused(&c, &parts, &s, &ws, e, export).await;
        }
        let value = match form.text(&part.name, MAX_FIELD).await {
            Ok(v) => v,
            Err(e) => return refused(&c, &parts, &s, &ws, bad(e), export).await,
        };
        match part.name.as_str() {
            "csrf" => fields.csrf = Some(value),
            "format" => fields.format = value,
            _ => {}
        }
    };
    // A form without the token, or with it after the file, is refused
    // as any form without it is.
    if let Some(resp) = s.refuse_csrf(fields.csrf.as_deref().unwrap_or_default()) {
        return resp;
    }
    let file = match file {
        Some(f) if f.name == "file" && f.filename.as_deref().is_some_and(|n| !n.is_empty()) => f,
        _ => {
            let e = rejected(400, "File: choose a CSV or NDJSON file to import".into());
            return refused(&c, &parts, &s, &ws, e, export).await;
        }
    };
    let filename = file.filename.unwrap_or_default();
    let format = match import_format(&fields.format, &filename, file.content_type.as_deref()) {
        Ok(f) => f,
        Err(message) => return refused(&c, &parts, &s, &ws, rejected(400, message), export).await,
    };
    let upload = Body::from_stream(form.into_content());
    match c
        .backend
        .create_import(&parts, &s.caller, ws.id, format, upload)
        .await
    {
        Ok(job) => see_other(&format!("{}?done=queued", job.href()), HeaderMap::new()),
        Err(e) => refused(&c, &parts, &s, &ws, e, export).await,
    }
}

// ---- One job ------------------------------------------------------------

#[derive(Template)]
#[template(path = "job.html")]
struct JobPageView<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    edit: bool,
    job: Job,
    notice: Option<&'static str>,
}

#[derive(Deserialize, Default)]
pub(crate) struct JobParams {
    done: Option<String>,
}

fn job_notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "queued" => Some(
            "Job queued. It runs in the background; reload this page to see how far it has got.",
        ),
        "cancelled" => Some("Job cancelled. Rows it had already done stay done."),
        _ => None,
    }
}

/// `GET /console/jobs/{id}`.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Query(q): Query<JobParams>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_job());
    };
    let job = match c.backend.job(&parts, &s.caller, ws.id, id).await {
        Ok(j) => j,
        Err(e) => return s.failed(e),
    };
    page(
        StatusCode::OK,
        &JobPageView {
            chrome: Some(s.chrome("jobs")),
            title: "Job",
            csrf: s.person.csrf_token.clone(),
            edit: can_edit(&ws.role),
            job,
            notice: job_notice(q.done.as_deref()),
        },
    )
}

/// `POST /console/jobs/{id}/cancel`: stops a queued or running job
/// between two of its steps.
pub(crate) async fn cancel<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(ws) => ws.clone(),
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_job());
    };
    match c.backend.cancel_job(&parts, &s.caller, ws.id, id).await {
        Ok(job) => see_other(&format!("{}?done=cancelled", job.href()), HeaderMap::new()),
        Err(e) => s.failed(e),
    }
}

/// `GET /console/jobs/{id}/download`: a finished export's file, streamed.
pub(crate) async fn download<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_job());
    };
    let file = match c.backend.job_output(&parts, &s.caller, ws.id, id).await {
        Ok(f) => f,
        Err(e) => return s.failed(e),
    };
    let mut resp = (StatusCode::OK, file.body).into_response();
    let h = resp.headers_mut();
    secure_headers(h);
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(file.content_type),
    );
    let name: String = file
        .filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    // A file opened on its own runs nothing.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(state: &str, total: i64, processed: i64) -> Job {
        Job {
            id: 4,
            kind: "export".into(),
            format: Some("ndjson".into()),
            state: state.into(),
            total,
            processed,
            succeeded: processed,
            failed: 0,
            error: None,
            created_by: "ada".into(),
            created_at: "2026-12-25T06:07:08Z".into(),
            started_at: Some("2026-12-25T06:07:09Z".into()),
            finished_at: None,
            errors: Vec::new(),
        }
    }

    #[test]
    fn progress_in_words_and_percent() {
        assert_eq!(job("running", 3, 1).progress(), "1 of 3 rows (33%)");
        assert_eq!(job("running", 1000, 999).percent(), 99);
        assert_eq!(job("succeeded", 1, 1).progress(), "1 of 1 row (100%)");
        assert_eq!(job("succeeded", 0, 0).percent(), 100);
        assert_eq!(job("queued", 0, 0).percent(), 0);
        assert_eq!(job("running", 5, 9).percent(), 100);
        let j = job("succeeded", 2, 2);
        assert_eq!(j.label(), "Export (NDJSON)");
        assert!(j.downloadable() && !j.active());
        assert_eq!(j.created(), "2026-12-25 06:07");
        assert_eq!(j.started().as_deref(), Some("2026-12-25 06:07"));
        assert_eq!(j.finished(), None);
        assert_eq!(j.download_href(), "/console/jobs/4/download");
        let p = Job {
            kind: "patch".into(),
            format: None,
            failed: 3,
            ..job("running", 9, 4)
        };
        assert_eq!(p.label(), "Bulk change");
        assert!(p.active() && !p.downloadable() && p.more_errors());
        let i = Job {
            kind: "import".into(),
            format: Some("csv".into()),
            ..job("queued", 9, 0)
        };
        assert_eq!(i.label(), "Import (CSV)");
        assert_eq!(minute("bad"), "bad");
    }

    #[test]
    fn export_form() {
        assert_eq!(
            parse_export(" csv ", ""),
            Ok(ExportInput {
                format: "csv".into(),
                domain: None
            })
        );
        assert_eq!(
            parse_export("ndjson", " go.example.com ")
                .unwrap()
                .domain
                .as_deref(),
            Some("go.example.com")
        );
        assert!(parse_export("xml", "").unwrap_err().starts_with("Format"));
        assert!(
            parse_export("csv", "a b")
                .unwrap_err()
                .starts_with("Domain")
        );
        assert!(
            parse_export("csv", &"a".repeat(254))
                .unwrap_err()
                .starts_with("Domain")
        );
    }

    #[test]
    fn import_formats() {
        assert_eq!(import_format("csv", "x.ndjson", None), Ok("csv"));
        assert_eq!(import_format("ndjson", "x.csv", None), Ok("ndjson"));
        assert_eq!(import_format("auto", "Links.CSV", None), Ok("csv"));
        assert_eq!(import_format("", "links.jsonl", None), Ok("ndjson"));
        assert_eq!(import_format("", "links.ndjson", None), Ok("ndjson"));
        assert_eq!(
            import_format("", "links", Some("text/csv; charset=utf-8")),
            Ok("csv")
        );
        assert_eq!(
            import_format("", "links", Some("application/x-ndjson")),
            Ok("ndjson")
        );
        assert!(
            import_format("", "links.txt", Some("text/plain"))
                .unwrap_err()
                .contains("does not say")
        );
        assert!(import_format("xml", "a.csv", None).is_err());
    }
}
