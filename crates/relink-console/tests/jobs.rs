//! The import and export pages on the in-memory backend: jobs listed with
//! their progress, exports queued, files uploaded as multipart forms and
//! streamed to the origin intact, jobs followed, cancelled and downloaded,
//! and every refusal shown above the forms.

mod common;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use relink_console::JobRowError;
use tower::ServiceExt;

const IN_TEAM: &str = "; relink_console_ws=11";
const BOUNDARY: &str = "----relinkFormBoundary7MA4YWxk";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11, which has a custom
/// domain and five jobs (#1 to #5, #5 the newest), and another workspace's
/// job (#9).
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    fake.domains
        .lock()
        .unwrap()
        .insert(11, vec!["go.example.com".into()]);
    let mut failed = job(3, "import", "succeeded", 250, 250);
    failed.succeeded = 247;
    failed.failed = 3;
    failed.errors = vec![
        JobRowError {
            row: 7,
            code: "invalid_argument".into(),
            message: "url: <not> a URL".into(),
        },
        JobRowError {
            row: 12,
            code: "conflict".into(),
            message: "alias taken".into(),
        },
    ];
    let mut broken = job(4, "export", "failed", 10, 0);
    broken.error = Some("the store went away".into());
    fake.jobs.lock().unwrap().insert(
        11,
        vec![
            job(1, "export", "succeeded", 2, 2),
            job(2, "patch", "cancelled", 9, 4),
            failed,
            broken,
            job(5, "import", "running", 1000, 240),
        ],
    );
    fake.jobs
        .lock()
        .unwrap()
        .insert(12, vec![job(9, "export", "succeeded", 1, 1)]);
    fake.files
        .lock()
        .unwrap()
        .insert(1, b"code,url\r\na,https://a.test/\r\n".to_vec());
    *fake.next_id.lock().unwrap() = 9;
    (fake, app)
}

/// A multipart form: each part a field name, a file name for a file, and
/// its content.
fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, filename, content) in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match filename {
            Some(f) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// Posts `body` to the import form, in pieces of `piece` bytes as a
/// network would deliver it.
async fn upload(app: &axum::Router, content_type: &str, body: Vec<u8>, piece: usize) -> Reply {
    let pieces: Vec<Result<Vec<u8>, std::io::Error>> =
        body.chunks(piece).map(|c| Ok(c.to_vec())).collect();
    let stream = futures_util::stream::iter(pieces);
    send_body(app, content_type, Body::from_stream(stream)).await
}

async fn send_body(app: &axum::Router, content_type: &str, body: Body) -> Reply {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/console/jobs/import")
        .header(header::COOKIE, jar())
        .header(header::CONTENT_TYPE, content_type)
        .body(body)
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

fn form_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

#[tokio::test]
async fn the_list_shows_jobs_newest_first_with_their_progress() {
    let (fake, app) = as_role("editor");
    let r = get(&app, "/console/jobs", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("<a href=\"/console/jobs\" aria-current=\"page\">Import and export</a>")
    );
    let five = r.body.find("#5 Import (CSV)").expect("the newest job");
    let four = r.body.find("#4 Export (CSV)").expect("the next");
    let three = r.body.find("#3 Import (CSV)").expect("the third");
    assert!(five < four && four < three);
    assert!(!r.body.contains("#2 "), "three to a page");
    assert!(r.body.contains("<a href=\"/console/jobs/5\">"));
    assert!(r.body.contains(
        "<progress max=\"100\" value=\"24\" aria-hidden=\"true\"></progress> 240 of 1000 rows (24%)"
    ));
    assert!(!r.body.contains("#9 "), "another workspace's job");
    assert!(
        r.body
            .contains("<a href=\"/console/jobs?cursor=3\">Older jobs</a>")
    );
    // The export form, with the workspace's domains.
    assert!(
        r.body
            .contains("<form method=\"post\" action=\"/console/jobs/export\"")
    );
    assert!(
        r.body
            .contains("<option value=\"csv\" selected>CSV</option>")
    );
    assert!(
        r.body
            .contains("<option value=\"go.example.com\">Only on go.example.com</option>")
    );
    // The import form, as multipart, the token before the file.
    let form = r
        .body
        .find("action=\"/console/jobs/import\" enctype=\"multipart/form-data\"")
        .expect("an import form");
    let token = r.body[form..].find("name=\"csrf\"").unwrap();
    let file = r.body[form..].find("type=\"file\" name=\"file\"").unwrap();
    assert!(token < file);
    assert!(
        r.body
            .contains("<code>url</code>, and any of code, domain, url,")
    );

    let older = get(&app, "/console/jobs?cursor=3", Some(&jar())).await;
    assert!(older.body.contains("#2 Bulk change"));
    assert!(older.body.contains("#1 Export (CSV)"));
    assert!(!older.body.contains("Older jobs"));
    assert_eq!(
        *fake.job_cursors.lock().unwrap(),
        [None, Some("3".to_owned())]
    );
    let bad = get(&app, "/console/jobs?cursor=x", Some(&jar())).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(bad.body.contains("cursor is not valid"));
}

#[tokio::test]
async fn viewers_export_but_do_not_import() {
    let (fake, app) = as_role("viewer");
    let r = get(&app, "/console/jobs", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("action=\"/console/jobs/export\""));
    assert!(!r.body.contains("/console/jobs/import"));
    // A forged import is refused by the origin, with its message.
    let body = multipart(&[
        ("csrf", None, CSRF.as_bytes()),
        ("file", Some("a.csv"), b"url\nhttps://a.test/"),
    ]);
    let r = upload(&app, &form_type(), body, 1 << 20).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("does not grant links:write"));
    assert!(fake.uploads.lock().unwrap().is_empty());
    // A job page has no Cancel button for them.
    let r = get(&app, "/console/jobs/5", Some(&jar())).await;
    assert!(!r.body.contains("Cancel the job"));
}

#[tokio::test]
async fn an_export_is_queued_and_its_job_shown() {
    let (fake, app) = as_role("viewer");
    let r = post(
        &app,
        "/console/jobs/export",
        Some(&jar()),
        &format!("csrf={CSRF}&format=ndjson&domain=go.example.com"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/jobs/10?done=queued");
    assert_eq!(
        *fake.exports.lock().unwrap(),
        [ExportInput {
            format: "ndjson".into(),
            domain: Some("go.example.com".into()),
        }]
    );
    let r = get(&app, r.location(), Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("<p class=\"notice\" role=\"status\">Job queued.")
    );
    assert!(r.body.contains("#10 Export (NDJSON)"));
    assert!(r.body.contains("by ada"));
    assert!(
        r.body
            .contains("<a class=\"button secondary\" href=\"/console/jobs/10\">Reload</a>")
    );

    // Every link: no domain.
    let r = post(
        &app,
        "/console/jobs/export",
        Some(&jar()),
        &format!("csrf={CSRF}&format=csv&domain="),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(fake.exports.lock().unwrap()[1].domain, None);
}

#[tokio::test]
async fn export_refusals_are_shown_above_the_forms() {
    let (fake, app) = as_role("editor");
    let r = post(
        &app,
        "/console/jobs/export",
        Some(&jar()),
        "csrf=wrong&format=csv",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Form expired"));
    let r = post(
        &app,
        "/console/jobs/export",
        Some(&jar()),
        &format!("csrf={CSRF}&format=xml"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("<p class=\"error\" role=\"alert\">Format: choose CSV or NDJSON</p>")
    );
    let r = post(
        &app,
        "/console/jobs/export",
        Some(&jar()),
        &format!("csrf={CSRF}&format=ndjson&domain=other.example"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("domain: other.example is not a domain of this workspace")
    );
    // What was chosen is kept.
    assert!(r.body.contains("<option value=\"ndjson\" selected>"));
    assert!(fake.exports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_uploaded_file_reaches_the_origin_byte_for_byte() {
    let (fake, app) = as_role("editor");
    // Line breaks of both kinds, quoted commas, and something like the
    // boundary inside the file.
    let file = format!(
        "code,url,tags\r\na,https://a.test/?x=1,\"t1,t2\"\nb,https://b.test/--{BOUNDARY}x,\r\n"
    );
    let body = multipart(&[
        ("csrf", None, CSRF.as_bytes()),
        ("format", None, b"auto"),
        ("file", Some("links.CSV"), file.as_bytes()),
    ]);
    for piece in [1, 7, 4096, 1 << 20] {
        let r = upload(&app, &form_type(), body.clone(), piece).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{piece}: {}", r.body);
        assert!(r.location().ends_with("?done=queued"));
        let (format, got) = fake.uploads.lock().unwrap().pop().unwrap();
        assert_eq!(format, "csv");
        assert_eq!(got, file.as_bytes(), "pieces of {piece}");
    }
    let r = get(&app, "/console/jobs", Some(&jar())).await;
    assert!(r.body.contains("Import (CSV)</a>"));
    assert!(r.body.contains("0 of 2 rows (0%)"));

    // NDJSON, by its name or as chosen.
    let lines = b"{\"url\":\"https://a.test/\"}\n{\"url\":\"https://b.test/\"}\n";
    for (choice, name) in [("auto", "links.jsonl"), ("ndjson", "export.txt")] {
        let body = multipart(&[
            ("csrf", None, CSRF.as_bytes()),
            ("format", None, choice.as_bytes()),
            ("file", Some(name), lines),
        ]);
        let r = upload(&app, &form_type(), body, 1 << 20).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        let (format, got) = fake.uploads.lock().unwrap().pop().unwrap();
        assert_eq!((format.as_str(), got.as_slice()), ("ndjson", &lines[..]));
    }
}

#[tokio::test]
async fn a_large_file_is_streamed_rather_than_buffered_as_a_form() {
    let (fake, app) = as_role("editor");
    // Larger than the 2 MB a urlencoded form may be.
    let mut file = b"url\n".to_vec();
    let mut n = 0;
    while file.len() < 3 << 20 {
        file.extend_from_slice(format!("https://example.com/page/{n}\n").as_bytes());
        n += 1;
    }
    let body = multipart(&[
        ("csrf", None, CSRF.as_bytes()),
        ("file", Some("big.csv"), &file),
    ]);
    let r = upload(&app, &form_type(), body, 64 * 1024).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let (_, got) = fake.uploads.lock().unwrap().pop().unwrap();
    assert_eq!(got.len(), file.len());
    assert!(got == file);
    let id = fake.jobs.lock().unwrap()[&11].last().unwrap().clone();
    assert_eq!(id.total, n);
}

#[tokio::test]
async fn import_forms_without_the_token_change_nothing() {
    let (fake, app) = as_role("editor");
    let file: &[u8] = b"url\nhttps://a.test/\n";
    for body in [
        multipart(&[("file", Some("a.csv"), file)]),
        multipart(&[("csrf", None, b"wrong"), ("file", Some("a.csv"), file)]),
        // The token after the file is not read.
        multipart(&[
            ("file", Some("a.csv"), file),
            ("csrf", None, CSRF.as_bytes()),
        ]),
    ] {
        let r = upload(&app, &form_type(), body, 1 << 20).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
        assert!(r.body.contains("Form expired"));
    }
    assert!(fake.uploads.lock().unwrap().is_empty());
    // Signed out: to the sign-in page, before the body is read.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/console/jobs/import")
        .header(header::CONTENT_TYPE, form_type())
        .body(Body::from(multipart(&[("file", Some("a.csv"), file)])))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/console/signin?return_to=")
    );
}

#[tokio::test]
async fn bad_uploads_are_refused_with_what_is_wrong() {
    let (fake, app) = as_role("editor");
    let token = ("csrf", None, CSRF.as_bytes());
    let file: &[u8] = b"url\nhttps://a.test/\n";
    let cases: Vec<(String, Vec<u8>, &str)> = vec![
        (
            "application/x-www-form-urlencoded".into(),
            format!("csrf={CSRF}").into_bytes(),
            "the form must be sent as multipart/form-data",
        ),
        (
            form_type(),
            multipart(&[token, ("file", Some(""), b"")]),
            "File: choose a CSV or NDJSON file to import",
        ),
        (
            form_type(),
            multipart(&[token]),
            "File: choose a CSV or NDJSON file to import",
        ),
        (
            form_type(),
            multipart(&[token, ("upload", Some("a.csv"), file)]),
            "File: choose a CSV or NDJSON file to import",
        ),
        (
            form_type(),
            multipart(&[token, ("file", Some("links.txt"), file)]),
            "Format: the file&#39;s name does not say; choose CSV or NDJSON",
        ),
        (
            form_type(),
            multipart(&[
                token,
                ("format", None, b"xml"),
                ("file", Some("a.csv"), file),
            ]),
            "Format: choose CSV, NDJSON or from the file name",
        ),
        (
            form_type(),
            multipart(&[token, ("file", Some("a.csv"), b"url\n")]),
            "the file has no rows",
        ),
        (
            form_type(),
            multipart(&[("csrf", None, "x".repeat(2000).as_bytes())]),
            "the form&#39;s csrf field is too long",
        ),
        (
            form_type(),
            b"--nope\r\n".to_vec(),
            "the upload was cut short",
        ),
    ];
    for (content_type, body, message) in cases {
        let r = upload(&app, &content_type, body, 1 << 20).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{message}: {}", r.body);
        assert_secure_page(&r);
        assert!(
            r.body
                .contains(&format!("<p class=\"error\" role=\"alert\">{message}</p>")),
            "{message}: {}",
            r.body
        );
    }
    // Too many fields before the file.
    let mut parts = vec![token];
    parts.extend(std::iter::repeat_n(("x", None, &b"1"[..]), 8));
    let r = upload(&app, &form_type(), multipart(&parts), 1 << 20).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("too many fields"));
    assert!(fake.uploads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_upload_cut_short_queues_nothing() {
    let (fake, app) = as_role("editor");
    let body = multipart(&[
        ("csrf", None, CSRF.as_bytes()),
        (
            "file",
            Some("a.csv"),
            b"url\nhttps://a.test/\nhttps://b.test/\n",
        ),
    ]);
    // Cut inside the file: the origin is handed a stream that fails.
    let cut = body.len() - 30;
    let r = upload(&app, &form_type(), body[..cut].to_vec(), 16).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("could not read the request body"));
    // And a connection that breaks.
    let pieces: Vec<Result<Vec<u8>, std::io::Error>> = vec![
        Ok(body[..cut].to_vec()),
        Err(std::io::Error::other("reset")),
    ];
    let r = send_body(
        &app,
        &form_type(),
        Body::from_stream(futures_util::stream::iter(pieces)),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(fake.uploads.lock().unwrap().is_empty());
    assert_eq!(fake.jobs.lock().unwrap()[&11].len(), 5);
}

#[tokio::test]
async fn a_job_page_shows_counts_failed_rows_and_why_it_failed() {
    let (_, app) = as_role("editor");
    let r = get(&app, "/console/jobs/3", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(r.body.contains("<h2>#3 Import (CSV)</h2>"));
    assert!(r.body.contains("<dt>Succeeded</dt><dd>247</dd>"));
    assert!(r.body.contains("<dt>Failed</dt><dd>3</dd>"));
    assert!(r.body.contains("250 of 250 rows (100%)"));
    assert!(r.body.contains("<dt>Finished</dt>"));
    assert!(r.body.contains("The first 2 of 3 rows that failed"));
    assert!(r.body.contains(
        "<tr><th scope=\"row\">7</th><td><code>invalid_argument</code></td><td>url: &#60;not&#62; a URL</td></tr>"
    ));
    assert!(!r.body.contains("Cancel the job"), "it has finished");
    assert!(!r.body.contains("Download"), "an import has no file");

    let r = get(&app, "/console/jobs/4", Some(&jar())).await;
    assert!(
        r.body
            .contains("<p class=\"error\">The job failed: the store went away</p>")
    );
    assert!(!r.body.contains("Rows that failed"));

    let r = get(&app, "/console/jobs/5", Some(&jar())).await;
    assert!(
        r.body
            .contains("<form method=\"post\" action=\"/console/jobs/5/cancel\">")
    );
    assert!(!r.body.contains("<dt>Finished</dt>"));

    let r = get(&app, "/console/jobs/1", Some(&jar())).await;
    assert!(r.body.contains(
        "<a class=\"button\" href=\"/console/jobs/1/download\" download>Download the file</a>"
    ));

    for missing in ["/console/jobs/9", "/console/jobs/77"] {
        let r = get(&app, missing, Some(&jar())).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{missing}");
    }
    let r = get(&app, "/console/jobs/x", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("This workspace has no such job."));
}

#[tokio::test]
async fn a_running_job_is_cancelled() {
    let (fake, app) = as_role("editor");
    let r = post(&app, "/console/jobs/5/cancel", Some(&jar()), "csrf=wrong").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(fake.jobs.lock().unwrap()[&11][4].active());

    let r = post(
        &app,
        "/console/jobs/5/cancel",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/jobs/5?done=cancelled");
    assert_eq!(fake.jobs.lock().unwrap()[&11][4].state, "cancelled");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(
        r.body
            .contains("Job cancelled. Rows it had already done stay done.")
    );

    // Once more: it has ended, and the origin says so.
    let r = post(
        &app,
        "/console/jobs/5/cancel",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("the job has already cancelled"));
    let r = post(
        &app,
        "/console/jobs/0/cancel",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_finished_export_downloads_as_a_file() {
    let (_, app) = as_role("viewer");
    let r = get(&app, "/console/jobs/1/download", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.bytes, b"code,url\r\na,https://a.test/\r\n");
    assert_eq!(r.headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    assert_eq!(
        r.headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"links-1.csv\""
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        r.headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox"
    );
    // Not an export that has finished, another workspace's, and no job.
    let r = get(&app, "/console/jobs/5/download", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("only a succeeded export has a file"));
    let r = get(&app, "/console/jobs/9/download", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = get(&app, "/console/jobs/-1/download", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_bulk_pages_need_a_session() {
    let (_, app) = as_role("editor");
    for uri in [
        "/console/jobs",
        "/console/jobs/1",
        "/console/jobs/1/download",
    ] {
        let r = get(&app, uri, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{uri}");
        assert!(r.location().starts_with("/console/signin?return_to="));
    }
}
