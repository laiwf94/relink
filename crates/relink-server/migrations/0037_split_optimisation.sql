-- Optimising a split for conversions (docs/DESIGN.md, "Optimising a split
-- for conversions").
--
-- A link with optimize_conversions on moves its traffic towards whichever
-- destination converts best, by Thompson sampling (relink_core::bandit).
-- What it samples from is bandit: each destination's new visitors and
-- converted clicks since its destinations last changed, as src/bandit.rs
-- last published them. The redirect path and the edge read that snapshot
-- with the rest of the row, so a publication reaches them like any other
-- change to the link.

ALTER TABLE links
    ADD COLUMN optimize_conversions boolean NOT NULL DEFAULT false,
    -- {"version": <destinations_version>, "arms": [{"visitors": n,
    -- "conversions": n}, ...]}, one arm per destination. A snapshot taken
    -- under other destinations is ignored when the row is read.
    ADD COLUMN bandit jsonb CHECK (jsonb_typeof(bandit) = 'object'),
    ADD COLUMN bandit_published_at timestamptz,
    -- When destinations_version last went up: conversions of clicks from
    -- before then belong to the old destinations. Links that exist already
    -- start counting now, with split_visitors.
    ADD COLUMN destinations_changed_at timestamptz NOT NULL DEFAULT now(),
    -- The split learns from conversions, so it needs them tracked.
    ADD CONSTRAINT links_optimize_needs_tracking
        CHECK (NOT optimize_conversions OR conversion_window_days IS NOT NULL);

-- The publisher's work list.
CREATE INDEX links_optimized ON links (bandit_published_at NULLS FIRST)
    WHERE optimize_conversions;

-- Whether a link optimises is part of what it does, so its versions keep it.
CREATE OR REPLACE FUNCTION relink_link_spec(l links) RETURNS jsonb
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$
SELECT jsonb_build_object(
    'destinations', l.destinations,
    'redirect_type', l.redirect_status,
    'expires_at', to_char(l.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'max_clicks', l.max_clicks,
    'geo', CASE WHEN l.geo_mode IS NULL THEN NULL
                ELSE jsonb_build_object('mode', l.geo_mode, 'countries', to_jsonb(l.geo_countries))
           END,
    'fallback_url', l.fallback_url,
    'enabled', l.enabled,
    'health_check', l.health_check,
    'rules', l.rules,
    'app', l.app,
    'conversion_window_days', l.conversion_window_days,
    'optimize_conversions', l.optimize_conversions)
$$;

-- Versions kept so far did not optimise; without the key they would differ
-- from relink_link_spec of the same link, and its next change would record
-- a version for nothing.
UPDATE link_versions SET spec = spec || '{"optimize_conversions": false}'::jsonb
 WHERE NOT spec ? 'optimize_conversions';

-- New visitors each destination of a split was assigned, counted by the
-- click flusher from the origin's redirects and the edge's clicks, under
-- the destinations version they were assigned in. Only the link's current
-- version is read; the publisher deletes the others.
CREATE TABLE split_visitors (
    link_id              bigint   NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    destinations_version integer  NOT NULL,
    destination          smallint NOT NULL CHECK (destination BETWEEN 0 AND 9),
    visitors             bigint   NOT NULL CHECK (visitors >= 0),
    PRIMARY KEY (link_id, destinations_version, destination)
);

-- Converted clicks per destination since the destinations changed.
CREATE INDEX conversions_link_click ON conversions (link_id, clicked_at)
    WHERE target = 'destination';
