-- API v2: idempotency keys and ETags (docs/DESIGN.md, "API v2").
--
-- A write under /v2/ may carry an Idempotency-Key header. The first
-- request with a key claims it here (status NULL while it runs) and, once
-- answered, stores the answer; a retry with the same key and the same
-- request gets that answer again instead of making the change twice, and a
-- different request with the same key is refused. Keys belong to the
-- caller (an API key or a person's session) in one workspace, so no caller
-- can read another's answers, and are kept 24 hours: src/api_v2.rs treats
-- an older one as unused and the maintenance loop deletes it.

CREATE TABLE idempotency_keys (
    workspace_id bigint      NOT NULL DEFAULT relink_current_workspace()
                             REFERENCES workspaces (id) ON DELETE CASCADE,
    -- Who used the key, as the audit log names callers ("key:12").
    caller       text        NOT NULL CHECK (length(caller) <= 200),
    key          text        NOT NULL CHECK (key ~ '^[!-~]{1,255}$'),
    -- SHA-256 of the method, path, query, If-Match and body.
    fingerprint  bytea       NOT NULL CHECK (octet_length(fingerprint) = 32),
    -- The stored answer; all NULL while the first request is running.
    status       smallint    CHECK (status BETWEEN 100 AND 599),
    headers      jsonb       CHECK (headers IS NULL OR jsonb_typeof(headers) = 'object'),
    body         bytea       CHECK (body IS NULL OR octet_length(body) <= 1048576),
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, caller, key),
    CHECK ((status IS NULL) = (headers IS NULL) AND (status IS NULL) = (body IS NULL))
);

-- The maintenance loop's purge.
CREATE INDEX idempotency_keys_created ON idempotency_keys (created_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_keys TO relink_tenant;
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON idempotency_keys TO relink_tenant
    USING (workspace_id = relink_current_workspace());

-- A domain's ETag is the time of its last change through the API (its
-- settings, or its verification); certificate renewals do not change it.
ALTER TABLE domains ADD COLUMN updated_at timestamptz;
UPDATE domains SET updated_at = COALESCE(verified_at, created_at);
ALTER TABLE domains ALTER COLUMN updated_at SET DEFAULT now(),
                    ALTER COLUMN updated_at SET NOT NULL;
GRANT UPDATE (updated_at) ON domains TO relink_tenant;
