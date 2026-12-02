-- Abuse reports, the moderation queue and takedowns (docs/DESIGN.md,
-- "Reports and takedowns").
--
-- Anyone may report a short link, after solving a proof-of-work challenge
-- (src/abuse.rs). Reports on one link gather in one open moderation case;
-- the operator's moderators take the link down or dismiss the case. A link
-- that is taken down keeps its row, with the reason and time below: every
-- visit gets the warning page, and the edge is sent a tombstone instead of
-- the link. Nothing here belongs to a workspace's API: tenant transactions
-- cannot read the cases or the reports, and cannot set or clear a takedown.

ALTER TABLE links
    ADD COLUMN takedown_reason text
        CHECK (takedown_reason IN ('phishing', 'malware', 'spam', 'other')),
    ADD COLUMN takedown_at timestamptz,
    ADD CONSTRAINT links_takedown_both
        CHECK ((takedown_reason IS NULL) = (takedown_at IS NULL));

-- A workspace cannot lift its own takedown, or write one, even through a
-- bug in the API: only the connecting role, which runs moderation, may.
CREATE FUNCTION relink_takedown_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF current_user = 'relink_tenant' AND (
        (TG_OP = 'INSERT' AND (NEW.takedown_reason IS NOT NULL OR NEW.takedown_at IS NOT NULL))
        OR (TG_OP = 'UPDATE' AND (NEW.takedown_reason IS DISTINCT FROM OLD.takedown_reason
                                  OR NEW.takedown_at IS DISTINCT FROM OLD.takedown_at))
    ) THEN
        RAISE EXCEPTION 'a workspace cannot change a takedown'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER links_takedown_guard BEFORE INSERT OR UPDATE ON links
    FOR EACH ROW EXECUTE FUNCTION relink_takedown_guard();

CREATE TABLE moderation_cases (
    id          bigserial   PRIMARY KEY,
    link_id     bigint      NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    -- open: waiting for a moderator. taken_down: the link is down.
    -- dismissed: the reports were not upheld. restored: the link was taken
    -- down and later put back.
    status      text        NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'taken_down', 'dismissed', 'restored')),
    -- Distinct reporters, and reports by category.
    reporters   integer     NOT NULL DEFAULT 0 CHECK (reporters >= 0),
    phishing    integer     NOT NULL DEFAULT 0 CHECK (phishing >= 0),
    malware     integer     NOT NULL DEFAULT 0 CHECK (malware >= 0),
    spam        integer     NOT NULL DEFAULT 0 CHECK (spam >= 0),
    other       integer     NOT NULL DEFAULT 0 CHECK (other >= 0),
    opened_at   timestamptz NOT NULL DEFAULT now(),
    reported_at timestamptz NOT NULL DEFAULT now(),
    -- The last decision: who made it (a moderator's name, or
    -- "blocklist:<feed>" for an automatic takedown), why and when.
    decided_at  timestamptz,
    decided_by  text        CHECK (length(decided_by) BETWEEN 1 AND 64),
    reason      text        CHECK (reason IN ('phishing', 'malware', 'spam', 'other')),
    note        text        CHECK (length(note) <= 2000)
);

-- One open case per link: new reports join it.
CREATE UNIQUE INDEX moderation_cases_open ON moderation_cases (link_id) WHERE status = 'open';
-- The queue, by status in case order, and a link's cases.
CREATE INDEX moderation_cases_status ON moderation_cases (status, id);
CREATE INDEX moderation_cases_link ON moderation_cases (link_id, id);

CREATE TABLE abuse_reports (
    id         bigserial   PRIMARY KEY,
    case_id    bigint      NOT NULL REFERENCES moderation_cases (id) ON DELETE CASCADE,
    category   text        NOT NULL CHECK (category IN ('phishing', 'malware', 'spam', 'other')),
    -- The short URL as reported.
    url        text        NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    comment    text        CHECK (length(comment) <= 2000),
    contact    text        CHECK (length(contact) <= 254),
    -- A keyed hash of the reporter's address: tells reporters apart
    -- without storing where they are.
    reporter   bytea       NOT NULL CHECK (octet_length(reporter) = 16),
    -- The challenge the report solved, so each is spent once.
    challenge  bytea       NOT NULL UNIQUE CHECK (octet_length(challenge) = 16),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX abuse_reports_case ON abuse_reports (case_id, id);
