-- Tags, folders and search for links (docs/DESIGN.md, "Tags, folders and
-- search").
--
-- Tags and a folder organise a workspace's links; they change nothing about
-- what a link does, so they are not part of its versions (relink_link_spec
-- leaves them out) and a rollback keeps them. Both are plain columns: a tag
-- or folder exists while some link has it, and GET /v1/tags and
-- /v1/folders list them with their counts. src/store.rs checks and
-- normalises the values; the checks here only bound what a row may hold.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

ALTER TABLE links
    -- Lower case, sorted, each at most once (src/store.rs, normalize_tags).
    ADD COLUMN tags   text[] NOT NULL DEFAULT '{}' CHECK (cardinality(tags) <= 20),
    ADD COLUMN folder text CHECK (char_length(folder) BETWEEN 1 AND 64);

-- ?tag=: links that have every tag named, tags @> ARRAY[...].
CREATE INDEX links_tags ON links USING gin (tags);

-- ?folder=: one folder's links, newest first, and the folder listing.
CREATE INDEX links_folder ON links (workspace_id, folder, id DESC) WHERE folder IS NOT NULL;

-- ?q=: a case-insensitive substring of the code or of any destination URL.
-- Queries must use relink_link_search_text, the expression the index is
-- built on; a trigram index serves LIKE '%...%' for patterns of three
-- characters or more.
CREATE FUNCTION relink_link_search_text(code text, destinations jsonb) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN lower(code || ' ' || jsonb_path_query_array(destinations, '$[*].url')::text);

CREATE INDEX links_search ON links
    USING gin (relink_link_search_text(code, destinations) gin_trgm_ops);

-- The IDs of the tenant's links that match a list request, newest first:
-- below p_before, at most p_limit, with every tag in p_tags, in folder
-- p_folder when p_by_folder (NULL for links in no folder), and with search
-- text matching the LIKE pattern p_pattern.
--
-- Why a function: under row-level security the planner may use a
-- condition as an index condition only if its operator is leakproof, and
-- LIKE and @> are not, so as the tenant role these filters would read
-- every link of the workspace. This runs as the owner, which the policy
-- does not apply to, and restricts itself to relink_current_workspace()
-- instead; with no workspace set it returns nothing. Each statement holds
-- only the predicates asked for and is planned for the values given. The
-- caller reads the rows by ID under its own policy.
--
-- Tags need care. The planner cannot tell a tag on half the links from
-- one on none (array statistics only know the most common elements), and
-- with ORDER BY id DESC LIMIT it walks the primary key hoping to meet
-- matches early: right for a common tag, a scan of the whole workspace
-- for a rare one. So with tags, the newest 10,000 candidates (in the
-- folder, if one is given, through links_folder) are read in order first,
-- which fills the page whenever a tag is common. Only if that falls short
-- does a second statement continue below them through links_tags, sorting
-- what it finds; a tag that rare has few links to sort.
CREATE FUNCTION relink_filter_links(p_before bigint, p_limit integer, p_tags text[],
                                    p_by_folder boolean, p_folder text, p_pattern text)
    RETURNS SETOF bigint
    LANGUAGE plpgsql STABLE SECURITY DEFINER PARALLEL SAFE
    AS $$
DECLARE
    probe  constant integer := 10000;
    ws     bigint := relink_current_workspace();
    scope  text := 'workspace_id = $1 AND ($2::bigint IS NULL OR id < $2)';
    cond   text := 'true';
    seen   integer := 0;
    found  integer := 0;
    last   bigint;
    r      record;
BEGIN
    IF ws IS NULL OR p_limit < 1 THEN
        RETURN;
    END IF;
    IF p_by_folder AND p_folder IS NULL THEN
        scope := scope || ' AND folder IS NULL';
    ELSIF p_by_folder THEN
        scope := scope || ' AND folder = $4';
    END IF;
    IF p_pattern IS NOT NULL THEN
        cond := 'relink_link_search_text(code, destinations) LIKE lower($5)';
    END IF;
    IF cardinality(p_tags) = 0 THEN
        RETURN QUERY EXECUTE 'SELECT id FROM links WHERE ' || scope || ' AND ' || cond
                             || ' ORDER BY id DESC LIMIT $6'
            USING ws, p_before, p_tags, p_folder, p_pattern, p_limit;
        RETURN;
    END IF;
    cond := cond || ' AND tags @> $3';
    FOR r IN EXECUTE 'SELECT id, ' || cond || ' AS ok FROM links WHERE ' || scope
                     || ' ORDER BY id DESC LIMIT $6'
        USING ws, p_before, p_tags, p_folder, p_pattern, probe
    LOOP
        seen := seen + 1;
        last := r.id;
        IF r.ok THEN
            found := found + 1;
            RETURN NEXT r.id;
            IF found = p_limit THEN
                RETURN;
            END IF;
        END IF;
    END LOOP;
    IF seen < probe THEN
        -- Every candidate was read.
        RETURN;
    END IF;
    RETURN QUERY EXECUTE 'SELECT id FROM links WHERE ' || replace(scope, '$2', '$7')
                         || ' AND ' || cond || ' ORDER BY id + 0 DESC LIMIT $6'
        USING ws, p_before, p_tags, p_folder, p_pattern, p_limit - found, last;
END
$$;

DO $$
BEGIN
    EXECUTE format('ALTER FUNCTION relink_filter_links(bigint, integer, text[], boolean, text, text) '
                   'SET search_path = %I, pg_temp', current_schema());
END
$$;
REVOKE ALL ON FUNCTION relink_filter_links(bigint, integer, text[], boolean, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION relink_filter_links(bigint, integer, text[], boolean, text, text)
    TO relink_tenant;
