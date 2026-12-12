-- Versioned edge records (docs/DESIGN.md, "Invalidation at the edge").
--
-- Every change queued for KV takes the next number of one sequence, and the
-- record the sync then publishes leads with it, so a later change to a key
-- always carries a larger version than an earlier one. After writing a
-- round of records the sync pushes their keys and versions to the edge,
-- which stops trusting older copies of those keys at once instead of when
-- KV has caught up. Entries already queued get versions here.
CREATE SEQUENCE kv_record_version AS bigint;
ALTER TABLE kv_outbox
    ADD COLUMN version bigint NOT NULL DEFAULT nextval('kv_record_version');
ALTER SEQUENCE kv_record_version OWNED BY kv_outbox.version;
-- Tenant transactions queue link changes.
GRANT USAGE ON SEQUENCE kv_record_version TO relink_tenant;
