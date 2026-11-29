-- Link templates and UTM rules (docs/DESIGN.md, "Link templates").
--
-- A template is a named recipe a workspace's admins write once: the
-- parameters a link made from it must be given, the UTM and other query
-- parameters those values fill in on every URL of the link, and defaults
-- for a few link fields. POST /v1/links and imports name a template and
-- give its parameters; src/templates.rs checks them and expands the
-- request before it is validated like any other. Links keep no reference
-- to the template: what it added is in their URLs, and changing or
-- deleting a template leaves links already made from it as they are.

CREATE TABLE link_templates (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id bigint      NOT NULL DEFAULT relink_current_workspace()
                             REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    description  text        NOT NULL DEFAULT '' CHECK (length(description) <= 200),
    -- Parameters, UTM and query rules and defaults, as src/templates.rs
    -- writes them after checking them (TemplateSpec).
    spec         jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'
                                             AND octet_length(spec::text) <= 65536),
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, name)
);

DO $$
BEGIN
    EXECUTE format('GRANT USAGE ON SEQUENCE %s TO relink_tenant',
                   pg_get_serial_sequence('link_templates', 'id'));
END
$$;

GRANT SELECT, INSERT, UPDATE, DELETE ON link_templates TO relink_tenant;
ALTER TABLE link_templates ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON link_templates TO relink_tenant
    USING (workspace_id = relink_current_workspace());
