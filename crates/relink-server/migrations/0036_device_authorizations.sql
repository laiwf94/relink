-- Device sign-in (RFC 8628, docs/DESIGN.md "Device sign-in"): a program
-- with no browser of its own, such as the relink command line, asks for a
-- device code and a short user code, shows the user code, and polls with
-- the device code while its person approves the request in the console.
--
-- Only the SHA-256 of the device code is stored, and no key: approving
-- records who approved, for which workspace and with which scopes, and
-- the poll that then presents the device code deletes the row and makes
-- the API key in the same step, so its secret exists only in that answer.
-- Requests nobody answered expire, and the maintenance loop deletes them.

CREATE TABLE device_authorizations (
    device_code_hash bytea       PRIMARY KEY CHECK (octet_length(device_code_hash) = 32),
    -- Eight consonants (RFC 8628, 6.1), shown as XXXX-XXXX.
    user_code        text        NOT NULL UNIQUE CHECK (user_code ~ '^[BCDFGHJKLMNPQRSTVWXZ]{8}$'),
    -- What the program calls itself (its client_id), shown to the person
    -- approving and in the key's name.
    client_name      text        NOT NULL CHECK (length(client_name) BETWEEN 1 AND 64),
    -- The scopes asked for, empty for every scope the role grants; once
    -- approved, the scopes the key gets.
    scopes           text[]      NOT NULL DEFAULT '{}',
    -- Least seconds between polls; raised by 5 each time a poll is early
    -- (RFC 8628, 3.5, slow_down).
    interval_s       integer     NOT NULL DEFAULT 5 CHECK (interval_s BETWEEN 1 AND 300),
    polled_at        timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    status           text        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'approved', 'denied')),
    -- Who answered, and for an approval the workspace the key is for.
    user_id          bigint      REFERENCES users (id) ON DELETE CASCADE,
    workspace_id     bigint      REFERENCES workspaces (id) ON DELETE CASCADE,
    CHECK (expires_at > created_at),
    CHECK ((status = 'pending') = (user_id IS NULL)),
    CHECK ((status = 'approved') = (workspace_id IS NOT NULL))
);

CREATE INDEX device_authorizations_expires ON device_authorizations (expires_at);
