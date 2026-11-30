-- Blocklist feeds (docs/DESIGN.md, "Reputation feeds").
--
-- The operator names feeds in RELINK_REPUTATION_FEEDS; instances that fetch
-- them (src/reputation.rs) keep this table in step with that list, claim
-- due feeds with SKIP LOCKED and replace a feed's entries in one
-- transaction. An entry is the SHA-256 of a canonical URL expression
-- ("evil.example/" for a whole host, "evil.example/login.php" for one
-- page); every instance keeps the first four bytes of each in memory and
-- confirms a prefix match against the full hashes here. Nothing in these
-- tables belongs to a workspace, so tenant transactions never read them.

CREATE TABLE reputation_feeds (
    name          text        PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    url           text        NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    -- Seconds between two fetches.
    refresh_s     integer     NOT NULL CHECK (refresh_s BETWEEN 1 AND 604800),
    -- Validators from the last answer, sent back on the next fetch.
    etag          text        CHECK (length(etag) <= 512),
    last_modified text        CHECK (length(last_modified) <= 128),
    -- SHA-256 of the last body applied: the same body again changes nothing.
    body_sha256   bytea       CHECK (octet_length(body_sha256) = 32),
    -- When the feed is next due. A fetcher that claims it moves this past
    -- its own timeout, so a crashed fetch comes back.
    next_fetch_at timestamptz NOT NULL DEFAULT now(),
    -- Last answer that was applied or found unchanged.
    fetched_at    timestamptz,
    -- Last time the entries changed.
    changed_at    timestamptz,
    -- Bumped whenever the entries change; instances reload their prefix
    -- sets when any feed's generation moves.
    generation    bigint      NOT NULL DEFAULT 0,
    entries       integer     NOT NULL DEFAULT 0 CHECK (entries >= 0),
    -- Lines of the last body applied that were not understood.
    skipped       integer     NOT NULL DEFAULT 0 CHECK (skipped >= 0),
    -- Failed fetches in a row, and the last one's reason.
    failures      integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
    last_error    text        CHECK (length(last_error) <= 300)
);

CREATE INDEX reputation_feeds_due ON reputation_feeds (next_fetch_at);

CREATE TABLE reputation_hashes (
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    feed text  NOT NULL REFERENCES reputation_feeds (name) ON DELETE CASCADE,
    -- Lookups by full hash, and prefix set loads in hash order.
    PRIMARY KEY (hash, feed)
);

-- Replacing one feed's entries.
CREATE INDEX reputation_hashes_feed ON reputation_hashes (feed);
