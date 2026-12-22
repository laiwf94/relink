//! The web console's [`Backend`]: `relink-console` renders the pages, and
//! this module answers its questions from the session cache and Postgres.
//! The console is mounted at [`relink_console::BASE`] on the public
//! listener (docs/DESIGN.md, "The console").

use std::sync::Arc;

use axum::Router;
use axum::http::request::Parts;
use relink_console::{Backend, BackendError, ConsoleConfig, Person, Workspace};

use crate::api::ApiError;
use crate::server::App;
use crate::session::{authenticate_session, hash_session};
use crate::store::DbError;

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

/// A session check's API error as the console reports it: the same
/// statuses, rendered as pages.
fn from_api(e: &ApiError) -> BackendError {
    match e.status.as_u16() {
        401 => BackendError::Unauthenticated,
        429 => BackendError::Busy {
            retry_after_s: e.retry_after.unwrap_or(1),
        },
        _ => BackendError::Unavailable,
    }
}

fn from_db(e: DbError) -> BackendError {
    tracing::warn!(error = %e, "console: store unavailable");
    BackendError::Unavailable
}

impl Backend for ConsoleBackend {
    async fn person(&self, req: &Parts, token: &str) -> Result<Person, BackendError> {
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
        Ok(Person {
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
        })
    }

    async fn sign_out(&self, _req: &Parts, token: &str) -> Result<(), BackendError> {
        let hash = hash_session(token);
        self.0.db.delete_session(&hash).await.map_err(from_db)?;
        self.0.auth.forget_session(&hash);
        Ok(())
    }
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
    }
}
