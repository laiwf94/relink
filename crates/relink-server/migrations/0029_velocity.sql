-- Velocity limits on link creation and probation for new workspaces
-- (docs/DESIGN.md, "Velocity and probation").
--
-- A workspace may create at most so many links an hour, fewer while it is
-- on probation: for its first RELINK_PROBATION_DAYS, until the operator
-- trusts it. Links created during probation carry the instant it ends, and
-- until then every redirect from them is answered with a page that shows
-- where it goes. Neither can be changed from a tenant transaction.

ALTER TABLE workspaces ADD COLUMN trusted_at timestamptz;

-- Set when the link is created, from its workspace's age; cleared when the
-- operator trusts the workspace.
ALTER TABLE links ADD COLUMN probation_until timestamptz;

CREATE FUNCTION relink_probation_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF current_user = 'relink_tenant'
       AND NEW.probation_until IS DISTINCT FROM OLD.probation_until THEN
        RAISE EXCEPTION 'a workspace cannot change its probation'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

-- On insert the creating transaction sets it from the workspace it reads;
-- a workspace could only make its own links stricter by setting it.
CREATE TRIGGER links_probation_guard BEFORE UPDATE ON links
    FOR EACH ROW EXECUTE FUNCTION relink_probation_guard();

-- Links created per workspace and minute, for the hour the limit counts.
-- Written only under a limit; rows older than an hour are deleted by the
-- workspace's next new minute.
CREATE TABLE link_velocity (
    workspace_id bigint      NOT NULL DEFAULT relink_current_workspace()
                             REFERENCES workspaces (id) ON DELETE CASCADE,
    minute       timestamptz NOT NULL CHECK (minute = date_trunc('minute', minute)),
    links        integer     NOT NULL CHECK (links > 0),
    PRIMARY KEY (workspace_id, minute)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON link_velocity TO relink_tenant;
ALTER TABLE link_velocity ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON link_velocity TO relink_tenant
    USING (workspace_id = relink_current_workspace())
    WITH CHECK (workspace_id = relink_current_workspace());
