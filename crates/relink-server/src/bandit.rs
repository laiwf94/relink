//! Optimising a split for conversions on the origin: what the redirect
//! path samples from, and the task that keeps it current (docs/DESIGN.md,
//! "Optimising a split for conversions").
//!
//! `relink_core::bandit` chooses a destination from one [`Arm`] per
//! destination: the new visitors it was assigned and how many of their
//! clicks converted. This module fills those in.
//!
//! - **Visitors.** A redirect that assigns a new visitor to a destination
//!   of a split (`Redirect::new_visitor_arm`) queues its click with the
//!   destination's index and the link's destinations version, at the
//!   origin and at the edge alike (`WireClick::arm`). The click flusher
//!   adds them up in `split_visitors` (migration 0037) in the same
//!   transaction as the click's rollups, so a replayed batch counts them
//!   once too. Every split is counted, optimised or not.
//! - **Conversions.** Distinct click ids with a conversion attributed to
//!   the destination, from clicks made since the destinations last
//!   changed (`links.destinations_changed_at`).
//! - **Publishing.** [`run`] wakes every `RELINK_BANDIT_PUBLISH_MS` on
//!   every instance and claims the optimised links whose snapshot is at
//!   least that old with `FOR NO KEY UPDATE SKIP LOCKED`, so instances
//!   share the work and never count a link twice at once. For each it
//!   counts the arms and stores them in `links.bandit` with the
//!   destinations version they were counted under. When they changed, the
//!   link is announced like any other change (`Db::changed`): every
//!   instance drops its cached copy and the edge gets the new record
//!   through the KV outbox. Unchanged arms only move the link to the back
//!   of the queue. Counting is not a change of what the link does, so it
//!   writes no version, no audit entry and no webhook, and the link's
//!   ETag stays as it was.
//!
//! Reading a link ([`published`]) turns the snapshot into
//! `Link::bandit`: `None` unless the link optimises; empty arms when the
//! snapshot is missing or was taken under other destinations, which
//! splits evenly until the next publication; otherwise the snapshot.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use tokio::sync::watch;

use crate::metrics::DbOp;
use crate::server::App;
use crate::store::{Db, DbError, link_key};
use crate::util::stopped;
use relink_core::bandit::{Arm, Bandit};

/// Optimised links counted per query; a full batch is followed at once by
/// another.
pub const BATCH: i64 = 100;

/// The arms as `links.bandit` stores them: counted under destinations
/// version `version`, one per destination in order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: i32,
    pub arms: Vec<Arm>,
}

/// `Link::bandit` for a row read with `store::columns!`, whose
/// destinations number `n`.
pub(crate) fn published(row: &PgRow, n: usize) -> Result<Option<Bandit>, sqlx::Error> {
    if !row.try_get::<bool, _>("optimize_conversions")? {
        return Ok(None);
    }
    let version: i32 = row.try_get("destinations_version")?;
    let snapshot: Option<Json<Snapshot>> = row.try_get("bandit")?;
    Ok(Some(match snapshot {
        Some(Json(s)) if s.version == version && s.arms.len() == n => Bandit { arms: s.arms },
        _ => Bandit::new(n),
    }))
}

/// What one round of [`Db::publish_bandits`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Links whose arms were counted.
    pub counted: usize,
    /// Those whose arms changed, as `link_key`s, announced to every
    /// instance and queued for the edge.
    pub republished: Vec<(i64, String)>,
}

/// One link claimed for counting.
struct Claimed {
    id: i64,
    domain_id: Option<i64>,
    code: String,
    version: i32,
    destinations: usize,
    since: DateTime<Utc>,
    snapshot: Option<Snapshot>,
}

/// Arms for `n` destinations from visitor and conversion counts by
/// destination index. Indexes past the destinations are ignored.
pub fn arms(
    n: usize,
    visitors: &HashMap<usize, i64>,
    conversions: &HashMap<usize, i64>,
) -> Vec<Arm> {
    let count =
        |m: &HashMap<usize, i64>, i| u64::try_from(m.get(&i).copied().unwrap_or(0)).unwrap_or(0);
    (0..n)
        .map(|i| Arm {
            visitors: count(visitors, i),
            conversions: count(conversions, i),
        })
        .collect()
}

impl Db {
    /// Counts the arms of up to `limit` optimised links whose snapshot is
    /// older than `every` (or missing), stores them and announces the
    /// links whose arms changed, all in one transaction. See the module
    /// documentation.
    pub async fn publish_bandits(&self, every: Duration, limit: i64) -> Result<Round, DbError> {
        self.timed(async {
            let mut tx = self.begin().await?;
            let rows = sqlx::query(
                "SELECT id, domain_id, code, destinations_version,
                        jsonb_array_length(destinations) AS n, destinations_changed_at, bandit
                   FROM links
                  WHERE optimize_conversions
                    AND (bandit_published_at IS NULL
                         OR bandit_published_at <= now() - make_interval(secs => $1))
                  ORDER BY bandit_published_at NULLS FIRST, id
                  LIMIT $2
                    FOR NO KEY UPDATE SKIP LOCKED",
            )
            .bind(every.as_secs_f64())
            .bind(limit)
            .fetch_all(&mut *tx)
            .await?;
            let claimed = rows
                .iter()
                .map(|r| {
                    let snapshot: Option<Json<Snapshot>> = r.try_get("bandit")?;
                    Ok(Claimed {
                        id: r.try_get("id")?,
                        domain_id: r.try_get("domain_id")?,
                        code: r.try_get("code")?,
                        version: r.try_get("destinations_version")?,
                        destinations: usize::try_from(r.try_get::<i32, _>("n")?).unwrap_or(0),
                        since: r.try_get("destinations_changed_at")?,
                        snapshot: snapshot.map(|Json(s)| s),
                    })
                })
                .collect::<Result<Vec<Claimed>, sqlx::Error>>()?;
            if claimed.is_empty() {
                return Ok(Round::default());
            }
            let ids: Vec<i64> = claimed.iter().map(|c| c.id).collect();
            let versions: Vec<i32> = claimed.iter().map(|c| c.version).collect();
            let since: Vec<DateTime<Utc>> = claimed.iter().map(|c| c.since).collect();

            let mut visitors: HashMap<i64, HashMap<usize, i64>> = HashMap::new();
            let rows = sqlx::query(
                "SELECT s.link_id, s.destination, s.visitors
                   FROM split_visitors s
                   JOIN UNNEST($1::bigint[], $2::integer[]) AS u(id, version)
                     ON s.link_id = u.id AND s.destinations_version = u.version",
            )
            .bind(&ids)
            .bind(&versions)
            .fetch_all(&mut *tx)
            .await?;
            for r in &rows {
                let i: i16 = r.try_get("destination")?;
                visitors.entry(r.try_get("link_id")?).or_default().insert(
                    usize::try_from(i).unwrap_or(usize::MAX),
                    r.try_get("visitors")?,
                );
            }

            // A click id holds its time in whole seconds, so a click in
            // the same second as the change counts for the new
            // destinations whichever side of it it fell.
            let mut conversions: HashMap<i64, HashMap<usize, i64>> = HashMap::new();
            let rows = sqlx::query(
                "SELECT c.link_id, c.target_index, count(DISTINCT c.click_id) AS clicks
                   FROM conversions c
                   JOIN UNNEST($1::bigint[], $2::timestamptz[]) AS u(id, since)
                     ON c.link_id = u.id
                  WHERE c.target = 'destination' AND c.clicked_at >= date_trunc('second', u.since)
                  GROUP BY c.link_id, c.target_index",
            )
            .bind(&ids)
            .bind(&since)
            .fetch_all(&mut *tx)
            .await?;
            for r in &rows {
                let i: i16 = r.try_get("target_index")?;
                conversions
                    .entry(r.try_get("link_id")?)
                    .or_default()
                    .insert(
                        usize::try_from(i).unwrap_or(usize::MAX),
                        r.try_get("clicks")?,
                    );
            }

            let none = HashMap::new();
            let mut round = Round {
                counted: claimed.len(),
                republished: Vec::new(),
            };
            let mut unchanged: Vec<i64> = Vec::new();
            for c in &claimed {
                let snapshot = Snapshot {
                    version: c.version,
                    arms: arms(
                        c.destinations,
                        visitors.get(&c.id).unwrap_or(&none),
                        conversions.get(&c.id).unwrap_or(&none),
                    ),
                };
                if c.snapshot.as_ref() == Some(&snapshot) {
                    unchanged.push(c.id);
                    continue;
                }
                sqlx::query(
                    "UPDATE links SET bandit = $2, bandit_published_at = now() WHERE id = $1",
                )
                .bind(c.id)
                .bind(Json(&snapshot))
                .execute(&mut *tx)
                .await?;
                self.changed(&mut tx, c.id, c.domain_id, &c.code).await?;
                round
                    .republished
                    .push((c.id, link_key(c.domain_id, &c.code)));
            }
            if !unchanged.is_empty() {
                sqlx::query("UPDATE links SET bandit_published_at = now() WHERE id = ANY($1)")
                    .bind(&unchanged)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(round)
        })
        .await
    }

    /// Housekeeping: deletes up to `limit` visitor counts taken under
    /// destinations their link no longer has. Returns the rows deleted.
    pub async fn purge_split_visitors(&self, limit: i64) -> Result<u64, DbError> {
        self.timed(
            sqlx::query(
                "DELETE FROM split_visitors WHERE ctid = ANY (ARRAY(
                     SELECT s.ctid FROM split_visitors s JOIN links l ON l.id = s.link_id
                      WHERE s.destinations_version <> l.destinations_version
                      LIMIT $1))",
            )
            .bind(limit)
            .execute(self.pool()),
        )
        .await
        .map(|r| r.rows_affected())
    }
}

/// Publishes every optimised link that is due, batch after batch, and
/// drops the republished ones from this instance's cache at once (the
/// others hear of them through the change notification). Returns the
/// links counted; stops early when the database fails.
pub async fn tick(app: &App, every: Duration) -> usize {
    let mut counted = 0;
    loop {
        let round = match app.db.publish_bandits(every, BATCH).await {
            Ok(r) => r,
            Err(e) => {
                app.metrics.db_error(DbOp::Schedule);
                tracing::warn!(error = %e, "could not publish optimised splits");
                return counted;
            }
        };
        counted += round.counted;
        app.metrics.bandit_publications.add(round.counted as u64);
        app.metrics
            .bandit_republished
            .add(round.republished.len() as u64);
        for (id, key) in &round.republished {
            app.resolver.invalidate(key);
            tracing::debug!(link = id, key = %key, "optimised split republished");
        }
        if (round.counted as i64) < BATCH {
            return counted;
        }
    }
}

/// The publisher: [`tick`] every `every` until `stop`.
pub async fn run(app: Arc<App>, every: Duration, mut stop: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = stopped(&mut stop) => return,
        }
        tick(&app, every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arms_follow_the_destinations() {
        let visitors = HashMap::from([(0, 100), (1, 50), (7, 9)]);
        let conversions = HashMap::from([(1, 5), (2, 1)]);
        let a = arms(3, &visitors, &conversions);
        assert_eq!(
            a,
            vec![
                Arm {
                    visitors: 100,
                    conversions: 0
                },
                Arm {
                    visitors: 50,
                    conversions: 5
                },
                // Converted clicks with no visitor counted yet (a click
                // from before counting began): the posterior caps them.
                Arm {
                    visitors: 0,
                    conversions: 1
                },
            ]
        );
        assert_eq!(a[2].posterior(), (1.0, 1.0));
        // Negative counts cannot come from the database; they read as 0.
        let odd = arms(1, &HashMap::from([(0, -3)]), &HashMap::new());
        assert_eq!(odd, vec![Arm::default()]);
    }

    #[test]
    fn snapshots_round_trip_as_stored() {
        let s = Snapshot {
            version: 4,
            arms: vec![Arm {
                visitors: 10,
                conversions: 2,
            }],
        };
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(
            json,
            r#"{"version":4,"arms":[{"visitors":10,"conversions":2}]}"#
        );
        assert_eq!(serde_json::from_str::<Snapshot>(&json).unwrap(), s);
    }
}
