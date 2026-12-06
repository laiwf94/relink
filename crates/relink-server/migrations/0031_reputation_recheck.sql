-- The daily recheck of stored links (docs/DESIGN.md, "Rechecking links").
--
-- Links are screened against the blocklist feeds when they are written; a
-- feed may list a destination later. A sweep, shared by every instance
-- (src/reputation.rs, Recheck), re-screens every link once per interval:
-- instances carve the links into batches of consecutive IDs under the lock
-- of the one row below, and each batch is leased to one instance until it
-- is done, so a crashed instance's batch is taken up by another once its
-- lease runs out. Nothing is written to the links themselves unless one is
-- taken down. Nothing here belongs to a workspace, so tenant transactions
-- never read these tables.

CREATE TABLE reputation_sweep (
    -- One row.
    id          boolean     PRIMARY KEY DEFAULT true CHECK (id),
    -- Whether a sweep is in progress.
    active      boolean     NOT NULL DEFAULT false,
    -- When the sweep in progress, or the last one, began. The next begins
    -- an interval after it, or when it ends if it took longer.
    started_at  timestamptz,
    -- When the last sweep ended.
    finished_at timestamptz,
    -- The highest link ID handed out to a batch in this sweep.
    next_id     bigint      NOT NULL DEFAULT 0 CHECK (next_id >= 0),
    -- Links rechecked and links taken down in this sweep (the last one's
    -- once it ended).
    links       bigint      NOT NULL DEFAULT 0 CHECK (links >= 0),
    taken_down  bigint      NOT NULL DEFAULT 0 CHECK (taken_down >= 0)
);

INSERT INTO reputation_sweep DEFAULT VALUES;

-- Batches handed out and not yet done.
CREATE TABLE reputation_sweep_batches (
    first_id    bigint      PRIMARY KEY,
    last_id     bigint      NOT NULL CHECK (last_id >= first_id),
    -- Until when the instance holding the token has the batch.
    lease_until timestamptz NOT NULL,
    token       bigint      NOT NULL
);
