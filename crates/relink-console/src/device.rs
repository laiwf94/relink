//! Device sign-in (RFC 8628): the page where a signed-in person types the
//! code a program such as the relink command line shows them, checks what
//! is asking, and approves it for one of their workspaces or denies it.
//! The program then collects an API key of theirs from the origin, with
//! the scopes it asked for that their role there grants.
//!
//! The page is reached from the program's `verification_uri_complete`
//! with `?code=` filled in, or by typing the code into the empty form.
//! Approving is a POST with the session's CSRF token, like every change.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use serde::Deserialize;

use crate::{Backend, BackendError, Chrome, Console, Session, Workspace, page, signed_in};

/// A program's pending sign-in request, as the person approving sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRequest {
    /// As shown: `BCDF-GHJK`.
    pub user_code: String,
    /// What the program calls itself.
    pub client_name: String,
    /// The scopes it asks for; empty asks for every scope the role grants.
    pub scopes: Vec<String>,
    /// RFC 3339 in UTC.
    pub expires_at: String,
}

/// The person's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAnswer {
    /// A key for the program in this workspace.
    Approve {
        workspace: i64,
    },
    Deny,
}

#[derive(Template)]
#[template(path = "device.html")]
struct DevicePage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    code: String,
    request: Option<DeviceRequest>,
    workspaces: Vec<Workspace>,
    chosen: i64,
    error: Option<String>,
    done: Option<String>,
}

impl DevicePage<'_> {
    fn scope_list(&self) -> String {
        match &self.request {
            Some(r) if !r.scopes.is_empty() => r.scopes.join(", "),
            _ => "every scope your role grants".into(),
        }
    }

    fn expires_time(&self) -> &str {
        self.request
            .as_ref()
            .map_or("", |r| r.expires_at.get(11..16).unwrap_or(&r.expires_at))
    }
}

#[derive(Deserialize)]
pub(crate) struct CodeQuery {
    code: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct AnswerForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    code: String,
    workspace: Option<String>,
    #[serde(default)]
    decision: String,
}

fn device_page<C>(
    s: &Session<C>,
    status: StatusCode,
    code: String,
    request: Option<DeviceRequest>,
    error: Option<String>,
    done: Option<String>,
) -> Response {
    let chosen = s.workspace.as_ref().map_or(0, |w| w.id);
    page(
        status,
        &DevicePage {
            chrome: Some(s.chrome("keys")),
            title: "Sign in a device",
            csrf: s.person.csrf_token.clone(),
            code,
            request,
            workspaces: s.person.workspaces.clone(),
            chosen,
            error,
            done,
        },
    )
}

/// The page for a refusal: what the origin said, next to the code form.
fn refused<C>(s: &Session<C>, code: String, e: BackendError) -> Response {
    match e {
        BackendError::Rejected { status, message } => device_page(
            s,
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            code,
            None,
            Some(message),
            None,
        ),
        e => s.failed(e),
    }
}

/// `GET /console/device`: the code form, or with `?code=` the request it
/// names and the approval form.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(q): Query<CodeQuery>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let code = q.code.unwrap_or_default();
    if code.trim().is_empty() {
        return device_page(&s, StatusCode::OK, String::new(), None, None, None);
    }
    match c.backend.device_request(&parts, &s.caller, &code).await {
        Ok(r) => device_page(&s, StatusCode::OK, r.user_code.clone(), Some(r), None, None),
        Err(e) => refused(&s, code, e),
    }
}

/// `POST /console/device`: approves the request for the chosen workspace,
/// or denies it.
pub(crate) async fn answer<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<AnswerForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let answer = match f.decision.as_str() {
        "deny" => DeviceAnswer::Deny,
        "approve" => {
            let ws = f.workspace.as_deref().and_then(|w| w.parse::<i64>().ok());
            match ws.filter(|id| s.person.workspaces.iter().any(|w| w.id == *id)) {
                Some(workspace) => DeviceAnswer::Approve { workspace },
                None => {
                    return refused(
                        &s,
                        f.code,
                        BackendError::Rejected {
                            status: 400,
                            message: "Workspace: choose one of yours for the key.".into(),
                        },
                    );
                }
            }
        }
        _ => {
            return refused(
                &s,
                f.code,
                BackendError::Rejected {
                    status: 400,
                    message: "Choose Approve or Deny.".into(),
                },
            );
        }
    };
    match c
        .backend
        .answer_device(&parts, &s.caller, &f.code, answer)
        .await
    {
        Ok(()) => {
            let done = match answer {
                DeviceAnswer::Approve { workspace } => {
                    let name = s
                        .person
                        .workspaces
                        .iter()
                        .find(|w| w.id == workspace)
                        .map_or_else(|| workspace.to_string(), |w| w.name.clone());
                    format!(
                        "Approved. The program now gets a key of yours for the workspace {name}; \
                         you can close this page and go back to it. The key is listed under \
                         API keys, where you can revoke it."
                    )
                }
                DeviceAnswer::Deny => {
                    "Denied. The program gets no key; you can close this page.".to_owned()
                }
            };
            device_page(&s, StatusCode::OK, String::new(), None, None, Some(done))
        }
        Err(e) => refused(&s, f.code, e),
    }
}
