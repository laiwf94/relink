-- Edge click batches already counted (docs/DESIGN.md, "Clicks from the
-- edge").
--
-- The edge sends its clicks through a queue that delivers at least once,
-- so the same batch can reach the origin twice. Each batch carries an id
-- (16 bytes, sent as hex) derived from the queue's message ids, and its
-- clicks are queued for counting only by the request that inserts the id
-- here. The origin accepts clicks from yesterday, today and tomorrow (UTC)
-- only, so a batch older than that is refused whatever this table says;
-- ids are kept four days and then deleted by the maintenance loop.

CREATE TABLE edge_click_batches (
    id          bytea       PRIMARY KEY CHECK (length(id) = 16),
    received_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX edge_click_batches_received_at ON edge_click_batches (received_at);
