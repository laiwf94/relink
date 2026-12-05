-- Click anomalies (docs/DESIGN.md, "Click anomalies").
--
-- The flusher scores every link's clicks per minute against the link's
-- own baseline (src/clicks.rs, RateTracker) and flags minutes with a click
-- rate far above it, or with one visitor clicking again and again. Flagged
-- minutes are merged here per link and UTC hour, in the same transaction
-- as the batch's clicks, so a replayed batch adds nothing twice; several
-- instances merge into the same row. Retention follows the hourly rollups.
CREATE TABLE click_anomalies (
    link_id              bigint      NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    workspace_id         bigint      NOT NULL,
    hour                 timestamptz NOT NULL CHECK (date_trunc('hour', hour) = hour),
    -- The highest score of the hour's flagged minutes: -log10 of a bound
    -- on how likely that many clicks were under the baseline.
    score                real        NOT NULL CHECK (score >= 0),
    -- Clicks in the flagged minutes, and what their baselines expected.
    clicks               bigint      NOT NULL CHECK (clicks > 0),
    expected             real        NOT NULL CHECK (expected >= 0),
    rate_minutes         integer     NOT NULL CHECK (rate_minutes >= 0),
    repeat_minutes       integer     NOT NULL CHECK (repeat_minutes >= 0),
    peak_visitor_clicks  integer     NOT NULL CHECK (peak_visitor_clicks >= 0),
    PRIMARY KEY (link_id, hour),
    CHECK (rate_minutes + repeat_minutes > 0)
);

CREATE INDEX click_anomalies_workspace ON click_anomalies (workspace_id, hour);
-- Retention deletes by hour.
CREATE INDEX click_anomalies_hour ON click_anomalies (hour);

GRANT SELECT ON click_anomalies TO relink_tenant;
ALTER TABLE click_anomalies ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON click_anomalies TO relink_tenant
    USING (workspace_id = relink_current_workspace());
