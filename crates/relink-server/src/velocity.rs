//! Velocity limits on link creation, and probation for new workspaces
//! (docs/DESIGN.md, "Velocity and probation"; migration 0029).
//!
//! A shortener anyone may sign up to is a phishing kit's favourite tool:
//! make an account, mint thousands of links in an hour, send them before
//! any report arrives, and start again. Two defences take that away
//! without getting in the way of a real team:
//!
//! * A workspace may create at most `RELINK_VELOCITY_LINKS_PER_HOUR` links
//!   in any hour, and `RELINK_PROBATION_LINKS_PER_HOUR` while it is on
//!   probation. The hour is counted in one-minute steps in
//!   `link_velocity`, inside the creating transaction under the workspace
//!   row's lock, so instances share one count and concurrent requests
//!   cannot overrun it. A refusal is `velocity_exceeded` (429) with the
//!   seconds until the oldest counted minute leaves the hour.
//! * A workspace is on probation for its first `RELINK_PROBATION_DAYS`,
//!   until the operator trusts it (`relink workspace-trust`). Links created
//!   meanwhile carry the instant probation ends, and until then every
//!   redirect from them, at the origin and at the edge, is answered with a
//!   page that shows where it goes (`relink_core::gate::probation_page`).

use std::fmt;

use chrono::{DateTime, Duration as Span, Utc};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};

use crate::audit::{self, Action, Actor, Change};
use crate::store::{Db, DbError};

/// `RELINK_VELOCITY_LINKS_PER_HOUR`, `RELINK_PROBATION_LINKS_PER_HOUR`
/// and `RELINK_PROBATION_DAYS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VelocityConfig {
    /// Links a workspace may create in any hour; `None` for no limit.
    pub links_per_hour: Option<u32>,
    /// The same while the workspace is on probation; `None` for no limit
    /// beyond `links_per_hour`.
    pub probation_links_per_hour: Option<u32>,
    /// Days a new workspace is on probation; zero for none.
    pub probation_days: u32,
}

impl VelocityConfig {
    /// The hourly limit for a workspace on probation or not. Probation is
    /// never looser than the ordinary limit.
    pub fn limit(&self, on_probation: bool) -> Option<u32> {
        match (
            on_probation,
            self.probation_links_per_hour,
            self.links_per_hour,
        ) {
            (true, Some(p), Some(l)) => Some(p.min(l)),
            (true, Some(p), None) => Some(p),
            (_, _, l) => l,
        }
    }

    /// When probation ends for a workspace created at `created_at` and
    /// trusted at `trusted_at`, if it has not ended by `now`.
    pub fn probation_until(
        &self,
        created_at: DateTime<Utc>,
        trusted_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if self.probation_days == 0 || trusted_at.is_some() {
            return None;
        }
        let until = created_at + Span::days(i64::from(self.probation_days));
        (until > now).then_some(until)
    }
}

/// A link refused because its workspace created as many as it may this
/// hour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VelocityExceeded {
    pub limit: u32,
    /// Whether the limit is the stricter one of probation.
    pub probation: bool,
    /// Seconds until the oldest counted minute leaves the hour.
    pub retry_after: u64,
}

impl fmt::Display for VelocityExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the workspace has created {} links in the last hour, the most it may",
            self.limit
        )?;
        if self.probation {
            f.write_str(" while it is new")?;
        }
        write!(f, "; try again in {} seconds", self.retry_after)
    }
}

impl std::error::Error for VelocityExceeded {}

/// What a new link in an admitted workspace carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// When the workspace's probation ends, if it is on probation.
    pub probation_until: Option<DateTime<Utc>>,
    /// Whether a limit applies, so the link must be counted.
    counted: bool,
}

/// Seconds from `now` until the minute starting at `oldest` stops being
/// counted: an hour after it started. At least one.
pub fn retry_after(oldest: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    let left = (oldest + Span::hours(1) - now).num_milliseconds();
    u64::try_from(left).map_or(1, |ms| ms.div_ceil(1000).max(1))
}

/// Whether the workspace of the tenant transaction `tx` may create one
/// more link under `cfg`, and what the link carries if so. Under a limit
/// this locks the workspace row until `tx` ends, so the caller must insert
/// the link and [`count`] it in the same transaction. A workspace without a
/// limit takes no lock and reads only its own row.
pub(crate) async fn admit(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &VelocityConfig,
) -> Result<Result<Admission, VelocityExceeded>, sqlx::Error> {
    if cfg.links_per_hour.is_none() && cfg.probation_days == 0 {
        return Ok(Ok(Admission {
            probation_until: None,
            counted: false,
        }));
    }
    // Row-level security leaves exactly the transaction's own workspace.
    // now() is the transaction's start, the time the link is created at.
    let row = sqlx::query("SELECT created_at, trusted_at, now() AS now FROM workspaces")
        .fetch_one(&mut **tx)
        .await?;
    let now: DateTime<Utc> = row.try_get("now")?;
    let probation_until =
        cfg.probation_until(row.try_get("created_at")?, row.try_get("trusted_at")?, now);
    let Some(limit) = cfg.limit(probation_until.is_some()) else {
        return Ok(Ok(Admission {
            probation_until,
            counted: false,
        }));
    };
    // Serialise link creation in this workspace, then read the hour with
    // a fresh snapshot, which includes every count committed by whoever
    // held the lock before.
    sqlx::query("SELECT 1 FROM workspaces FOR NO KEY UPDATE")
        .execute(&mut **tx)
        .await?;
    let row = sqlx::query(
        "SELECT COALESCE(sum(links), 0)::bigint AS links, min(minute) AS oldest
           FROM link_velocity WHERE minute > $1 - interval '1 hour'",
    )
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;
    let links: i64 = row.try_get("links")?;
    if links >= i64::from(limit) {
        let oldest: Option<DateTime<Utc>> = row.try_get("oldest")?;
        return Ok(Err(VelocityExceeded {
            limit,
            probation: probation_until.is_some() && cfg.limit(false) != Some(limit),
            retry_after: retry_after(oldest.unwrap_or(now), now),
        }));
    }
    Ok(Ok(Admission {
        probation_until,
        counted: true,
    }))
}

/// Counts one link created in `tx` under `admission`, after it was
/// written. The first link of a minute also deletes the workspace's
/// minutes that have left the hour, so the table holds at most an hour of
/// minutes for each workspace that creates links.
pub(crate) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    admission: &Admission,
) -> Result<(), sqlx::Error> {
    if !admission.counted {
        return Ok(());
    }
    let first: bool = sqlx::query_scalar(
        "INSERT INTO link_velocity (minute, links) VALUES (date_trunc('minute', now()), 1)
         ON CONFLICT (workspace_id, minute) DO UPDATE SET links = link_velocity.links + 1
         RETURNING xmax = 0",
    )
    .fetch_one(&mut **tx)
    .await?;
    if first {
        sqlx::query("DELETE FROM link_velocity WHERE minute <= now() - interval '1 hour'")
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// What trusting a workspace changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trusted {
    /// When the workspace was trusted; earlier than now if it already was.
    pub trusted_at: DateTime<Utc>,
    /// Whether this call trusted it.
    pub newly: bool,
    /// Links that were still on probation and now redirect directly.
    pub links: u64,
}

impl Db {
    /// Ends the probation of `workspace_id` now: its new links are not on
    /// probation and are held to the ordinary limit, and the links it
    /// created on probation are published again without it, each with a
    /// change notification and (with edge publishing) a KV outbox entry.
    /// Recorded in the workspace's audit chain as `workspace.trust`.
    /// `None` when there is no such workspace.
    pub async fn trust_workspace(
        &self,
        workspace_id: i64,
        actor: &Actor,
    ) -> Result<Option<Trusted>, DbError> {
        self.timed(async {
            let mut tx = self.pool().begin().await?;
            let Some(row) = sqlx::query(
                "SELECT trusted_at, now() AS now FROM workspaces WHERE id = $1
                    FOR NO KEY UPDATE",
            )
            .bind(workspace_id)
            .fetch_optional(&mut *tx)
            .await?
            else {
                return Ok(None);
            };
            let before: Option<DateTime<Utc>> = row.try_get("trusted_at")?;
            let now: DateTime<Utc> = row.try_get("now")?;
            let trusted_at = before.unwrap_or(now);
            if before.is_none() {
                sqlx::query("UPDATE workspaces SET trusted_at = $2 WHERE id = $1")
                    .bind(workspace_id)
                    .bind(trusted_at)
                    .execute(&mut *tx)
                    .await?;
            }
            // Every link created on probation, whether or not it has
            // ended: a cleared column is the same answer either way and
            // costs no visitor a page.
            let freed: Vec<(i64, Option<i64>, String)> = sqlx::query_as(
                "UPDATE links SET probation_until = NULL
                  WHERE workspace_id = $1 AND probation_until IS NOT NULL
                  RETURNING id, domain_id, code",
            )
            .bind(workspace_id)
            .fetch_all(&mut *tx)
            .await?;
            for (id, domain_id, code) in &freed {
                self.changed(&mut tx, *id, *domain_id, code).await?;
            }
            if before.is_none() || !freed.is_empty() {
                let change = Change {
                    workspace_id,
                    action: Action::WorkspaceTrust,
                    target: format!("workspace:{workspace_id}"),
                    before: Some(json!({ "trusted_at": before })),
                    after: Some(json!({
                        "trusted_at": trusted_at,
                        "links_released": freed.len(),
                    })),
                };
                audit::record(&mut tx, actor, change).await?;
            }
            tx.commit().await?;
            Ok(Some(Trusted {
                trusted_at,
                newly: before.is_none(),
                links: freed.len() as u64,
            }))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(secs, 0).unwrap()
    }

    #[test]
    fn probation_is_never_looser_than_the_ordinary_limit() {
        let both = VelocityConfig {
            links_per_hour: Some(500),
            probation_links_per_hour: Some(20),
            probation_days: 7,
        };
        assert_eq!(both.limit(false), Some(500));
        assert_eq!(both.limit(true), Some(20));
        let looser = VelocityConfig {
            probation_links_per_hour: Some(900),
            ..both
        };
        assert_eq!(looser.limit(true), Some(500));
        let only_probation = VelocityConfig {
            links_per_hour: None,
            ..both
        };
        assert_eq!(only_probation.limit(false), None);
        assert_eq!(only_probation.limit(true), Some(20));
        let only_ordinary = VelocityConfig {
            probation_links_per_hour: None,
            ..both
        };
        assert_eq!(only_ordinary.limit(true), Some(500));
        assert_eq!(VelocityConfig::default().limit(true), None);
    }

    #[test]
    fn probation_lasts_its_days_unless_the_workspace_is_trusted() {
        let cfg = VelocityConfig {
            probation_days: 2,
            ..VelocityConfig::default()
        };
        let created = t(1_000_000);
        let end = t(1_000_000 + 2 * 86_400);
        assert_eq!(cfg.probation_until(created, None, created), Some(end));
        assert_eq!(
            cfg.probation_until(created, None, t(1_000_000 + 2 * 86_400 - 1)),
            Some(end)
        );
        assert_eq!(cfg.probation_until(created, None, end), None);
        assert_eq!(cfg.probation_until(created, Some(created), created), None);
        let off = VelocityConfig::default();
        assert_eq!(off.probation_until(created, None, created), None);
    }

    #[test]
    fn the_oldest_minute_leaves_the_hour_an_hour_after_it_started() {
        // The oldest minute leaves the hour an hour after it started.
        assert_eq!(retry_after(t(600), t(600)), 3600);
        assert_eq!(retry_after(t(600), t(4199)), 1);
        assert_eq!(
            retry_after(t(600), Utc.timestamp_millis_opt(4_199_001).unwrap()),
            1
        );
        assert_eq!(retry_after(t(600), t(4200)), 1);
        assert_eq!(retry_after(t(600), t(9999)), 1);
        assert_eq!(
            retry_after(t(600), Utc.timestamp_millis_opt(3_000_500).unwrap()),
            1200
        );
    }

    #[test]
    fn refusals_say_how_long_to_wait() {
        let e = VelocityExceeded {
            limit: 20,
            probation: true,
            retry_after: 61,
        };
        assert_eq!(
            e.to_string(),
            "the workspace has created 20 links in the last hour, the most it may while it \
             is new; try again in 61 seconds"
        );
        let e = VelocityExceeded {
            probation: false,
            ..e
        };
        assert!(!e.to_string().contains("new"));
    }
}
