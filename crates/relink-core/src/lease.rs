//! Click leases: the escrow rule both the origin and the edge spend click
//! limits by.
//!
//! A holder (an origin process, or the edge's per-link Durable Object)
//! reserves a block of clicks from the database and serves one click per
//! unit it takes from that block. The database grants at most what is left,
//! so `clicks served <= clicks reserved <= max_clicks` at all times. Grants
//! shrink as the limit nears ([`grant_size`]), which bounds what a holder
//! that dies with an unspent lease can strand.

use serde::{Deserialize, Serialize};

/// How many clicks one reservation grants: `min(max_lease, max(1,
/// remaining / 8), remaining)`, where `remaining` is what `max_clicks`
/// leaves after `reserved`. 0 once nothing remains. The SQL function
/// `relink_reserve_clicks` (migration 0014) computes the same.
pub fn grant_size(max_clicks: i64, reserved: i64, max_lease: i64) -> i64 {
    let remaining = (max_clicks - reserved).max(0);
    // The final min() makes this 0 once nothing remains.
    max_lease.min((remaining / 8).max(1)).min(remaining)
}

/// Largest lease the edge asks for. The origin also caps every grant at
/// its own `RELINK_LEASE_MAX`.
pub const EDGE_MAX_LEASE: i64 = 100;

/// How long a holder believes "the limit is reached" before asking again,
/// in case the limit was raised.
pub const EXHAUSTED_RECHECK_MS: i64 = 30_000;

/// How long a failed reservation is remembered: an outage costs one call
/// per link per this long rather than one per click.
pub const RETRY_AFTER_FAILURE_MS: i64 = 1_000;

/// A lease unused for this long is handed back.
pub const IDLE_RETURN_MS: i64 = 600_000;

/// `POST /v1/edge/leases` body: reserve up to `max_lease` clicks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    pub link_id: i64,
    pub max_lease: i64,
}

/// The answer to a [`LeaseRequest`]: the clicks granted, 0 when the link
/// is at its limit, has none, or does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseGrant {
    pub granted: i64,
}

/// `POST /v1/edge/leases/release` body: hand back unspent clicks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRelease {
    pub link_id: i64,
    pub clicks: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_rule() {
        assert_eq!(grant_size(1000, 0, 100), 100);
        assert_eq!(grant_size(1000, 900, 100), 12);
        assert_eq!(grant_size(10, 0, 100), 1);
        assert_eq!(grant_size(10, 9, 100), 1);
        assert_eq!(grant_size(10, 10, 100), 0);
        assert_eq!(grant_size(10, 12, 100), 0);
        assert_eq!(grant_size(5, 0, 1), 1);
    }

    #[test]
    fn grants_never_sum_past_the_limit() {
        for max in [0, 1, 7, 8, 9, 100, 12_345] {
            for lease in [1, 3, 100] {
                let mut reserved = 0;
                loop {
                    let g = grant_size(max, reserved, lease);
                    if g == 0 {
                        break;
                    }
                    assert!(g <= lease);
                    reserved += g;
                }
                assert_eq!(reserved, max, "max {max} lease {lease}");
            }
        }
    }

    #[test]
    fn wire_types_round_trip_and_reject_unknown_fields() {
        let r = LeaseRequest {
            link_id: 4,
            max_lease: 100,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, r#"{"link_id":4,"max_lease":100}"#);
        assert_eq!(serde_json::from_str::<LeaseRequest>(&json).unwrap(), r);
        assert!(
            serde_json::from_str::<LeaseRequest>(r#"{"link_id":4,"max_lease":1,"x":1}"#).is_err()
        );
        let g: LeaseGrant = serde_json::from_str(r#"{"granted":12}"#).unwrap();
        assert_eq!(g.granted, 12);
        let back: LeaseRelease = serde_json::from_str(r#"{"link_id":4,"clicks":3}"#).unwrap();
        assert_eq!(back.clicks, 3);
    }
}
