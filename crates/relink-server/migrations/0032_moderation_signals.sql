-- Links held for review (docs/DESIGN.md, "Holding links for review").
--
-- A link whose URL, or a URL its redirect chains reach, looks like a
-- protected brand is still written, but it is held for review: its open
-- moderation case (opened if it has none) gets one signal row per
-- suspicious URL, with the score the lookalike check gave it. Signals are
-- kept per link and URL and kind of signal, so a URL that was already
-- held, and perhaps dismissed by a moderator, never opens another case.
-- Like the cases, nothing here belongs to a workspace's API: tenant
-- transactions cannot read the signals.

ALTER TABLE moderation_cases
    -- Signals on the case, the highest score among them, and when the
    -- last one was added; NULL for a case with none.
    ADD COLUMN signals     integer     NOT NULL DEFAULT 0 CHECK (signals >= 0),
    ADD COLUMN score       smallint    CHECK (score BETWEEN 1 AND 100),
    ADD COLUMN flagged_at  timestamptz;

CREATE TABLE moderation_signals (
    id         bigserial   PRIMARY KEY,
    case_id    bigint      NOT NULL REFERENCES moderation_cases (id) ON DELETE CASCADE,
    link_id    bigint      NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    -- lookalike: the host looks like a protected brand.
    kind       text        NOT NULL CHECK (kind IN ('lookalike')),
    -- The field whose URL, or whose chain, it is, and the URL scored: the
    -- field's own (hop 0), or one its chain leads to.
    field      text        NOT NULL CHECK (length(field) BETWEEN 1 AND 64),
    url        text        NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    hop        smallint    NOT NULL CHECK (hop BETWEEN 0 AND 5),
    -- What the check found: the signal (homograph, name, typo, embedded,
    -- mixed_script), the brand it looks like, the label that matched and
    -- the score, 1 to 100.
    signal     text        NOT NULL CHECK (length(signal) BETWEEN 1 AND 32),
    brand      text        CHECK (length(brand) BETWEEN 1 AND 253),
    label      text        NOT NULL CHECK (length(label) BETWEEN 1 AND 253),
    score      smallint    NOT NULL CHECK (score BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Each suspicious URL of a link is held once.
CREATE UNIQUE INDEX moderation_signals_once ON moderation_signals (link_id, kind, url, signal);
-- A case's signals, highest score first.
CREATE INDEX moderation_signals_case ON moderation_signals (case_id, score DESC, id);
