# relink design

The interesting part of a URL shortener is the redirect: it is the only
request strangers send, it is most of the traffic, and it has to keep working
when everything behind it is having a bad day. Most decisions below follow
from three requirements. A popular link must not touch the database or any
lock shared by all requests. Recently used links must keep redirecting while
Postgres is down. And a link with a click limit must never be followed more
times than allowed, on any number of instances, without a database write per
click.

Out of scope for now: storage other than Postgres.

## Five crates, and why the split is where it is

`relink-core` holds everything that decides what a redirect does: alias and
URL validation, expiry, the geo rule, health-aware destination choice, A/B
assignment and the cookie that makes it sticky, and the JSON shape of a link.
It also holds the HyperLogLog++ sketches for unique counts, so the origin
and the edge build the same bytes, the QR encoder, and lookalike scoring.
It does no I/O, owns no clock and no random source (callers pass both in), and
depends only on `url` (and the `idna` it brings), `chrono` without its
clock, `serde`, `sha2` and `hmac`.
That is what lets it build for `wasm32-unknown-unknown`, and CI checks that
it still does.

The reason to share this code rather than write it twice is the cookie. A
visitor assigned variant B by the origin must get B from the edge and the
other way round, because traffic moves between them all the time: a link KV
has not received yet goes to the origin, a link with a click limit always
does. Two implementations of the weighting, the MAC input or the cookie
attributes would drift, and the symptom would be visitors silently switching
variants mid-experiment. `crates/relink-edge/tests/stickiness.rs` sends
cookies from one target to the other in both directions.

`relink-server` owns everything with state: Postgres, the cache, click
leases, the analytics pipeline, health checks and the KV sync.
`relink-edge` is deliberately thin. Its handler (`src/logic.rs`) is written
against two traits, `Kv` and `Origin`, so it runs and is tested natively;
`src/worker.rs` is the wasm-only glue to the workers-rs API (pinned at 0.8.7).
`relink-console` renders the web console the origin mounts at `/console`
and is written the same way, against a `Backend` trait that `relink-server`
implements (see "The console" below).
`relink-cli` is the command line (see "The command line" below): a client
of the public API v2 like the SDKs, sharing no code with the server, so it
can only do what any API caller can.

## Data model

| Table | Holds |
|---|---|
| `workspaces` | The tenant boundary: name, and `personal_owner` for the workspace each API key owner gets implicitly. |
| `workspace_members` | Member, workspace and role (`owner`, `admin`, `editor` or `viewer`). |
| `links` | Code, workspace, custom domain (none for the default domain), owner (its creator), destinations as a JSON array of `{url, weight}`, options, `clicks_reserved`, per-destination health failure counts. |
| `domains` | Custom domains: workspace, hostname, verification token, who added it, when it was verified, and the outcome of the last check; the certificate's expiry and renewal time, and the last issuance attempt's outcome, failure count and next attempt. |
| `domain_certificates` | Each domain's current certificate chain, PEM, its private key sealed with AES-256-GCM, validity, renewal time and when it was issued. Server role only. |
| `acme_accounts` | The ACME account per CA directory: its URL and sealed key. Server role only. |
| `acme_challenges` | HTTP-01 challenges being validated: token, hostname, key authorization, expiry. |
| `idempotency_keys` | API v2 idempotency keys per workspace and caller: the request's fingerprint and, once answered, its status, kept headers and body. Kept 24 hours. |
| `api_keys` | Workspace, owner, name, SHA-256 of the key, scopes, expiry, the key that replaced it on rotation, revocation time. |
| `click_daily` | Click counts per link, UTC day, country, device class and referrer host. |
| `visitor_daily` | Visitor hashes for unique counts, today and yesterday only. |
| `visitor_rollup` | Unique visitor counts for older days. |
| `visitor_salts` | One random salt per UTC day. |
| `click_hourly` | `click_daily` at the resolution of a UTC hour, with the link's workspace. Kept for `RELINK_CLICK_HOURLY_RETENTION_DAYS`. |
| `visitor_sketch_hourly`, `visitor_sketch_daily` | A HyperLogLog++ sketch of each link's visitors per UTC hour and per UTC day. |
| `click_batches` | The random key of every click batch written in the last week, so a retried batch is applied once. Server role only. |
| `click_events` | Raw clicks, one row each: time, workspace, link, domain, country, device class, referrer host, visitor hash (none for bots) and a bot flag. Partitioned by UTC calendar month (`click_events_pYYYYMM`); retention drops whole months. |
| `kv_outbox` | KV keys whose copy must be rewritten or deleted, each with the version its record is published with. |
| `users` | People who signed in: issuer and subject at the provider, their member name, email address and display name. |
| `oidc_logins` | Sign-ins between the redirect to the provider and its return: SHA-256 of `state`, nonce, PKCE verifier, return path, expiry. |
| `sessions` | SHA-256 of each session cookie, its person, CSRF token and expiry. |
| `audit_log` | Every change made by a person or an operator: workspace, sequence number, time, actor, how they acted, action, target, the state before and after, and the hash chain. |
| `audit_heads` | The last sequence number and hash of each workspace's audit chain. |
| `link_versions` | Each link's settings after every change that altered them, numbered per link, with who made the change, how (`create`, `update`, `rollback`, `schedule`, `migration`), the version a rollback restored and the schedule that applied it. The newest 100 per link. |
| `link_schedules` | Changes to apply to a link later: when, the new destinations and/or `enabled`, who scheduled it, and its state (`pending`, `applied`, `failed`, `canceled`) with the version it produced or why it failed. |

`code` uses the `C` collation (bytewise and case-sensitive, as base62 needs)
and a `CHECK` repeats the API's character rules. The destination list is
checked to hold 1 to 10 entries, and a row with a zero weight is refused when
read, so a hand-edited row produces an error instead of a panic.

| Index | Query it serves |
|---|---|
| `links (COALESCE(domain_id, 0), code)` unique | Redirect lookups by domain and code, alias conflicts per domain as a constraint violation rather than a race, and the KV reconciliation's walk of default-domain codes. |
| `domains (hostname) WHERE verified_at IS NOT NULL` unique | Only one workspace can prove a hostname; loading the verified hostnames for routing. |
| `domains (workspace_id, hostname)` unique | A workspace adds a hostname once; finding one by hostname. |
| `domains (tls_next_attempt_at NULLS FIRST, id) WHERE verified_at IS NOT NULL` | The certificate worker's claim of domains due for issuance or renewal. |
| `links (owner, id DESC)` | Keyset pagination `WHERE owner = $1 AND id < $cursor ORDER BY id DESC`; each page is a range scan whatever its depth. |
| `links (health_checked_at NULLS FIRST) WHERE health_check AND enabled` | The health worker's "next due"; links without checks cost nothing. |
| `api_keys (key_hash)` unique | One probe per uncached key. |
| `click_daily` primary key | The flusher's upsert; stats use its `(link_id, day)` prefix. |
| `visitor_daily` primary key | `ON CONFLICT DO NOTHING` deduplication; the table holds two days, so the roll-up scan by day stays small. |
| `click_hourly` primary key `(link_id, hour, country, device, referrer_host)`; `(workspace_id, hour)`; `(hour)` | The flusher's upsert and one link's hours; a workspace's hours, also the row-level security predicate; retention. |
| `visitor_sketch_hourly (link_id, hour)`, `visitor_sketch_daily (link_id, day)` primary keys; `visitor_sketch_hourly (hour)` | Locking a sketch to merge into it, and one link's sketches over a range; retention. |
| `click_batches (id)` primary key, `(at)` | The replay check that opens every flush transaction; expiring old keys. |
| `click_events (link_id, at)`, `(workspace_id, at)`, on every partition | One link's events over a time range; a workspace's events over a time range, which is also the row-level security predicate. Partition pruning on `at` limits either to the months asked for. |
| `kv_outbox (next_attempt_at)` | The sync worker's "what is due". |
| `link_versions (link_id, version)` primary key | A link's history newest first, by keyset; the current version's snapshot for the "did anything change" check; pruning the oldest. |
| `link_schedules (run_at, id) WHERE state = 'pending'` | The scheduler's "what is due"; finished schedules cost nothing. |
| `link_schedules (link_id, id DESC)` | One link's schedules, newest first, by keyset, and its pending count. |
| `links (workspace_id, id DESC)` | Workspace listing with keyset pagination, and the row-level security predicate. |
| `workspace_members (member)` | The workspaces one person belongs to. |
| `workspaces (personal_owner)` unique | Finding an owner's personal workspace; concurrent first uses create one. |
| `users (issuer, subject)` unique, `users (member)` unique | Finding a person at sign-in; two people can never get the same member name. |
| `oidc_logins (state_hash)` primary key, `(expires_at)` | Taking a sign-in on return; clearing abandoned ones. |
| `sessions (token_hash)` primary key, `(expires_at)`, `(user_id)` | One probe per uncached session; clearing expired ones. |
| `audit_log (workspace_id, seq)` primary key | Reading a chain in order for verification, in batches by keyset. |
| `audit_heads (workspace_id)` primary key | Taking the next sequence number; the row lock orders a workspace's entries. |

### Tenancy

Every link and API key carries a `workspace_id`; statistics belong to the
workspace of their link. Migration 0003 created one personal workspace per
existing owner, with that owner as its `owner` member, and moved every row
into it.

The boundary is enforced by Postgres, not only by `WHERE` clauses in the
service. A transaction that acts for a tenant (`Db::begin_tenant`) runs as the
role `relink_tenant` and sets `relink.workspace_id`, both with `SET LOCAL`, in
the same simple-query message as its `BEGIN`, so scoping costs no round trip
of its own. Row-level security policies on `workspaces`, `workspace_members`,
`links`, `api_keys` and the three statistics tables compare against that
setting through `relink_current_workspace()`, which reads an unset or reset
setting as NULL. So a tenant query that forgot to name a workspace matches no
rows and can write none, and an insert or update that names another workspace
is refused by the same policy acting as its `WITH CHECK`. Inserts default
`workspace_id` to the transaction's workspace. Because both settings are
transaction-local, a pooled connection returns to the pool unscoped whether
the transaction committed, rolled back or was dropped.

On the request path, every management handler takes the `Workspace` extractor
(`src/tenant.rs`). It authenticates the key and takes the key's workspace; a
request may name its workspace in a `Relink-Workspace` header, and one that
names a different workspace from its key's is refused with
`permission_denied` (403) before anything is read, rather than quietly served
from the key's own. Every query the API runs lives on `Tenant`
(`Db::tenant(workspace_id)`), and each runs in its own tenant transaction.
Those queries filter only by code or cursor: the workspace comes from the
policies alone, so a link in another workspace is "not found" exactly like a
code that does not exist, and links belong to the workspace, not to the key
owner who created them (`links.owner` records the creator). Codes are
unique per domain: the short URL carries no workspace, but it does carry
its host ("Custom domains" below). Statistics read
the link and its four aggregates in one transaction, so all parts come from
one snapshot. A read that was one round trip is now three (`BEGIN` with the
scoping, the query, `COMMIT`); the API is not latency-critical the way
redirects are, and the guarantee is worth it.

The connecting role owns the tables, so policies do not apply to it. It runs
the work that crosses workspaces by design: click flushes, health checks, the
KV outbox, click leases and key lookups during authentication (a key is how
the workspace is found, so that lookup cannot be scoped by it).
`relink_tenant` is `NOLOGIN NOBYPASSRLS`, holds only the table privileges the
API needs, and is created by the migration if missing (roles are
cluster-wide); where the migrating user lacks `CREATEROLE`, an administrator
creates it in advance and grants it to that user.

Redirect lookups by code, from the redirect path, the edge publisher and
`relink kv-record`, run as a third role, `relink_redirect` (migration 0004),
on a pool of their own (`RELINK_DB_LOOKUP_CONNECTIONS`, default 8) whose
connections `SET ROLE` once when they open, so the lookup is still one round
trip. The role has no table privileges at all. Its one grant is `EXECUTE` on
`relink_link_by_code(text)`, a `SECURITY DEFINER` function with a pinned
`search_path` that returns the link with exactly that code. A connection on
this pool cannot list links, read keys, statistics or salts, or write
anything, so a bug on the hottest path cannot become a dump of every tenant's
links. The separate pool also keeps a burst of cache misses from queueing
behind API transactions, and the reverse.

### Roles and API key scopes

A member's role in a workspace is `viewer`, `editor`, `admin` or `owner`. A
key carries scopes, a non-empty subset of `links:read`, `links:write`,
`stats:read` and `conversions:write` (migration 0005, and 0023 for the last;
keys made before 0005 keep the first three, and keys keep the scopes they
were made with). What a
request may do is the intersection of the two: the key must carry the scope
and its owner's role must grant it. Viewers are granted `links:read` and
`stats:read`; editors, admins and owners all four. `conversions:write`
posts conversions and nothing else, so the key a destination's server
holds cannot read or change links. Admins and owners differ
in whom they manage (admins manage editors and viewers, owners everyone),
which the member and key administration built on this uses.

Both halves are checked because they change for different reasons. A scope
narrows one key for one job (a dashboard that only reads statistics); a role
says what a person may do at all. Reading the role at authentication, rather
than copying it into the key, means demoting someone narrows every key they
hold and removing them disables those keys, without finding and rewriting
the keys. The role comes from a primary-key probe of `workspace_members`
joined into the key lookup, so it costs no round trip, and it is cached with
the key for the same 30 s as revocation.

Each management route declares its scope as a type (`Allowed<LinksWrite>`
and so on in `src/tenant.rs`), and the OpenAPI document lists the same scope
on each operation; a test reads the document and checks, route by route, that
a key with every other scope gets `permission_denied` (403) and a key with
only that scope succeeds. The check runs in the extractor, before the body is
read, so a read-only key learns it cannot write before it learns its JSON is
malformed. The message says which half failed: the key lacks the scope, or
the role does not grant it. `relink create-key` refuses scopes the owner's
role does not grant, so such a key exists only after a demotion.

A key may expire. The lookup filters expired keys, and a cached key's expiry
is checked against the clock on every request, so expiry is exact rather
than "within the cache TTL". Rotation (`relink rotate-key ID --overlap 1d`)
is one transaction: it locks the old key, inserts a successor with the same
owner, workspace, name and lifetime (counted from now) and the scopes the
owner's role grants today, records it in `rotated_to`, and moves the old
key's expiry to the end of the overlap (never later than it already was).
Both keys work during the overlap, so a deployment can roll to the new key
with no moment where neither works. A key is rotated once; rotating it again
is refused and names the successor, so a chain of keys never forks. The
overlap is capped at 30 days and a lifetime at ten years. An instance that
cached the old key before the rotation honours the new end within the cache
TTL, the same bound as revocation.

### Console sign-in

People sign in with any OpenID Connect provider (`RELINK_OIDC_ISSUER`,
`RELINK_OIDC_CLIENT_ID`, optionally `RELINK_OIDC_CLIENT_SECRET`), using the
authorization code flow with PKCE (`src/oidc.rs`). Programs keep using API
keys; the two never mix in one request, and an `Authorization` header wins
over a cookie.

`GET /v1/auth/login` stores the pending sign-in in Postgres (`oidc_logins`:
the SHA-256 of a random `state`, a random `nonce`, the PKCE verifier and the
return path, for ten minutes), puts `state` in a `relink_login` cookie, and
redirects to the provider's authorization endpoint with the S256 challenge.
`GET /v1/auth/callback` then requires, in order: the cookie equals `state`
(compared in constant time), which stops anyone completing their own sign-in
in another person's browser; the pending sign-in exists and has not expired,
taken with `DELETE ... RETURNING` so each completes at most once, even if the
provider said no; the code exchanges at the token endpoint with the verifier
(client secret in HTTP basic authentication, or a public client); and the ID
token passes every check of OpenID Connect Core 3.1.3.7 that applies to a
token from the token endpoint. The signature must be RS256 or ES256 by a key
in the provider's published key set, verified with `ring`; `none`, the HMAC
algorithms (which would let a key set's public key act as a shared secret)
and anything with `crit` are refused before the payload is read. Then `iss`
must equal the configured issuer exactly, `aud` must include our client ID,
`azp` must be our client ID when present (and is required with several
audiences), `exp`, `iat` and `nbf` are checked with 60 s of clock skew, and
`nonce` must equal the stored one. Because state, verifier and nonce live in
Postgres, the callback can land on any instance. Both endpoints write to
Postgres before anyone is authenticated, so they draw on the same
per-address (5 per second) and global (200 per second) budget as lookups of
unknown API keys, and beyond it get 429.

Provider metadata and keys are fetched on first use and cached for an hour.
A token signed by a key we do not have refetches the key set, at most once
every 30 s, which is how a provider's key rotation is followed without
letting a stream of bogus key IDs turn into a stream of fetches. Discovery
must name the configured issuer, and the endpoints it lists must be https
(http is accepted only when the issuer itself is on loopback, for tests).

The first sign-in of an identity (issuer and subject) creates a `users` row
and a personal workspace the person owns. Their member name comes from the
preferred username, the email local part or the display name, reduced to the
member-name alphabet, and is chosen so that it matches no existing member,
API key owner, link creator or personal workspace, adding `-2`, `-3`... and
then a random suffix. Taking an existing name would hand whoever registers
`alice` at the provider all of alice's memberships. The name never changes
afterwards; the email address and display name are refreshed at each
sign-in. `RELINK_OIDC_ALLOWED_DOMAINS` limits sign-in to verified email
addresses at the listed domains.

A session is a `relink_session` cookie: `rls_` and 256 random bits,
`HttpOnly`, `SameSite=Lax`, `Secure` unless `RELINK_COOKIE_SECURE=false`, and
`Path=/v1` so redirects never carry it (the callback sets the same
cookie for `/console` too, see "The console"). Only its SHA-256 is stored, like an
API key's, and it ends at a fixed time (`RELINK_SESSION_TTL_S`, 12 hours).
Each session has its own CSRF token, returned by `GET /v1/auth/session`
together with the person's workspaces and roles. Every request
authenticated by the cookie whose method is not GET, HEAD or OPTIONS must
carry it in `X-CSRF-Token`, so another site cannot make a signed-in browser
create, change or delete anything, sign-out included. `SameSite=Lax` alone
would not do: it still sends the cookie on top-level navigations, and
browsers differ on what counts as same-site.

A session acts in the workspace named by `Relink-Workspace`, or in the
person's personal workspace, with the rights of their role there and nothing
else: the same `Allowed<S>` check as keys, with every scope present so the
role alone decides. Session lookups share the key path's defences: unknown
tokens are cached for 5 s and their lookups limited per address and
globally; known sessions are cached for 10 s and roles for 30 s. Sign-out
deletes the row and the cached copy, so it is immediate on the instance that
served it and takes at most 10 s elsewhere. A per-person token bucket (all
of a person's sessions share one) limits requests like the per-key one.
Expired sessions and abandoned sign-ins are deleted by the minute-by-minute
maintenance task.

### Device sign-in

A program with no browser of its own, such as the `relink` command line,
signs in with the OAuth 2.0 device authorization grant (RFC 8628,
`src/device.rs`) and ends up holding an ordinary API key of the person who
approved it. Nothing new authenticates requests: device sign-in is only a
way to hand a key to a terminal without copying it from the console.

1. `POST /v1/auth/device` with `client_id` (the program's name, 1 to 64
   printable characters) and an optional space-separated `scope` answers a
   device code (`rld_` and 256 random bits, of which only the SHA-256 is
   stored, in `device_authorizations`, migration 0036), a user code, the
   console page `/console/device` as `verification_uri` (and with the code
   filled in as `verification_uri_complete`), `expires_in` (900 s) and
   `interval` (5 s).
2. The person opens the page, signed in through the usual console sign-in
   (which returns to it, code included), sees the program's name, the code
   and the scopes asked for, picks one of their workspaces and approves or
   denies. Approving records their user ID, the workspace and the scopes:
   those asked for that their role there grants, or every scope it grants
   when none were asked for. A role that grants none of those asked for is
   refused on the page. The answer is one `UPDATE ... WHERE status =
   'pending' AND expires_at > now()`, so a request is answered once.
3. The program polls `POST /v1/auth/device/token` with the device code.
   Each poll locks the row and records its time; one sooner than the
   interval after the last is answered `slow_down` and lengthens the
   interval by 5 s (to at most 300 s), as RFC 8628 3.5 asks. The first poll
   after an approval deletes the row and creates the key in one tenant
   transaction that re-reads the person's role, exactly as creating a key
   on the console's API keys page does, audited as `key.create` by their
   session. The key is named "*client_id* (device sign-in)", lasts 90
   days, and is in that answer only; the next poll is `invalid_grant`.
   Someone demoted or removed between approving and collecting gets
   `access_denied` instead.

The user code is eight letters from the twenty consonants
`BCDFGHJKLMNPQRSTVWXZ` (RFC 8628 6.1: no vowels, so no words, nothing to
confuse with digits), drawn by rejection sampling so each letter is equally
likely, and shown as `XXXX-XXXX`; the page accepts it in any case with or
without the dash. 20^8 is about 2.6 × 10^10: guessing a live code takes a
signed-in person, through the session rate limit, within 15 minutes, and
the device code that collects the key is 256 bits that never leave the
program. The key is never stored in a form that could be read back: the row
holds who approved and with which scopes, and the key's hash is written by
the poll that returns it.

Both endpoints speak OAuth rather than the API's own conventions: requests
are `application/x-www-form-urlencoded` (a parameter sent twice is
refused), errors are `{"error", "error_description"}` with status 400
(`invalid_request`, `invalid_scope`, `unsupported_grant_type`,
`invalid_grant`, `authorization_pending`, `slow_down` with `interval`,
`access_denied`, `expired_token`), and every answer is `Cache-Control:
no-store`. A poll that sends `client_id` must send the one the request was
started with. Both write to Postgres before anyone is authenticated, so they
draw on the sign-in endpoints' per-address and global budget. Requests
nobody collected are deleted by the maintenance task once expired.

### The console

`relink-console` serves the web console at `/console` on the public
listener. Pages are rendered on the server from askama templates, which are
compiled into the binary and checked at build time: a template that names a
field its page does not have fails the build, and every value is
HTML-escaped unless a template says otherwise, so a display name from the
provider is text, never markup. Pages are plain HTML forms with no script
and no JavaScript framework, which is what keeps the console a few hundred
kilobytes of binary rather than a separate application to build and ship.

The console holds no data and opens no database connection. Everything it
needs goes through its `Backend` trait, which `src/console.rs` implements
over the same session cache and store the API uses, so the console's tests
run against an in-memory backend and the server's against Postgres
(`tests/console.rs`).

Sign-in is the flow above. The sign-in page links to
`/v1/auth/login?return_to=/console/...` (only paths under `/console`, with
no `//` or backslash, are sent back to), and the callback sets the session
cookie twice, for `Path=/v1` and for `Path=/console`, with the same token
and lifetime; redirects still never carry it. Both sign-outs, the API's and
the console's, clear both. A page then needs a live session, looked up
through the same cache, negative cache and limits as an API request, and
otherwise sends the browser to the sign-in page with a way back.

A page is about one workspace: the one in the `relink_console_ws` cookie if
the person still belongs to it, else their personal workspace, else their
oldest. The cookie is only a preference; it is checked against their
memberships on every page, so leaving a workspace takes effect at once.

Every form that changes anything is a POST with the session's CSRF token
(the one `GET /v1/auth/session` returns) in a hidden `csrf` field, compared
in constant time; a form without it is refused with 403 and changes nothing.
Pages are sent with `Cache-Control: no-store` and a content security policy
that loads nothing from other origins, runs no script, posts forms only
here and cannot be framed. `console` is a reserved alias, so no link is
hidden behind the console's path. On a regional origin the console's form
posts are forwarded to the primary region like API writes.

#### Link pages

`/console/links` lists the workspace's links newest first, 50 to a page,
with the API's search (`q`, part of a code or a destination URL, ignoring
case) and its tag and folder filters; the "older links" link carries the
API's cursor and the filters. `/console/links/new` creates a link and
`/console/links/{code}` shows one (`?domain=` names a custom domain, as in
the API) with its QR code, its rules in words and the form that changes its
settings: destinations one per line with optional weights, redirect type,
tags, folder, expiry, click limit, fallback URL, conversion window, on or
off and health checks. Passwords, consent pages and app targets stay with
the API; the page says when a link has them, and saving the form leaves
them as they are.

The console does not check links itself. `src/console.rs` turns each form
into the API's own request (`CreateLink` or `PatchLink`) and runs it
through the same functions the API's handlers call (`api::create`,
`api::update`): template expansion, every field's validation, the
reputation screen, quotas and the hourly limit, cache invalidation, the
audit entry and webhooks. The session acts in the page's workspace exactly
as an API request with `Relink-Workspace` would, with the person's role
there checked for `links:read` or `links:write`, so a viewer who posts a
form is refused by the origin and not only by the page that hid it. The
refusal's status and message are shown above the form, with what was typed
kept. Reads go through the read-replica path with the session's own write
positions, so the page after a save shows the save.

Every form that changes a link carries the version it was filled in from
(`version` in the API's view), and the change is applied only if the link
is still at that version once its row is locked (`update_link_at` in
src/tenant.rs); otherwise it is refused with 409 and the page is shown
again from the current link. Two people editing one link cannot silently
undo each other, and a rule moved by its position cannot move a different
rule. An expiry left as it was is not sent, so a link whose expiry has
passed can still have its other settings changed.

The rules editor (`/console/links/{code}/rules`) lists the rules in order,
each condition in words ("country is US or CA and device is mobile"), with
buttons that move a rule up or down or remove it. A form adds a rule from
the common conditions (countries, regions, devices, operating systems,
browsers, languages, referrers, a query parameter, days, hours with a UTC
offset, and a from and until), all or any of them, optionally turned
around with `not`. Anything the form does not cover, such as an `any`
inside an `all`, is edited as the whole list in JSON, in the API's
grammar. Every change sends the whole new list.

The QR code is drawn in the console with the same encoder as
`GET /v1/links/{code}/qr` (relink-core's `qr`), from the link's short URL
on its own domain, as SVG in the page and as an SVG or PNG download at a
chosen error-correction level. It is sent with `no-store` and, being a
document when opened on its own, a sandboxing content security policy.

#### Dashboards

`/console/analytics` shows a period's clicks as a time series and the top
ten countries, devices and referrers, for the whole workspace or for one
link (`link=code` or `link=host/code`; each link's page links to its own).
The form is a GET, so a dashboard is a URL that can be bookmarked or sent
to someone else in the workspace. It takes a first and last day (UTC, both
included; the last 30 days by default, with links to the last 7, 30 and 90
days and 12 months), hours, days, weeks or months (automatically hours for
up to two days, days up to 92 and weeks beyond), a comparison with the
period just before or the same dates a year earlier, and whether bots
count.

`src/console.rs` answers with the API's analytics, not a query of its own:
the form becomes `GET /v1/analytics` parameters, checked by the same
`analytics::parse` (period, points, hourly retention) and run by the same
`api::run_analytics` (cost limit, metrics) with the person's `stats:read`
in the workspace, so a viewer sees dashboards and a refusal reads as the
API's would. A dashboard is five queries, run one after another so a page
holds one connection at a time: the totals and series, the same grouped by
country, by device and by referrer (each group with the compared period's
clicks), and the compared period's own series, which is drawn point for
point under the current one.

Charts are SVG drawn on the server (`relink-console`'s `chart` module) and
put inline in the page, so they need no script, no image requests and no
charting library: a few kilobytes of markup per chart. They carry no
colours or inline styles of their own; every mark has a class the
stylesheet colours, so charts follow the light or dark scheme, and the
compared period is dashed as well as a second colour so it does not depend
on colour alone. Each chart is an image with a title and a description
that sums it up (total, peak, the compared total) for screen readers, and
the same numbers follow it in a table: the series in a disclosure, each
breakdown with its share and, when comparing, the earlier clicks and the
change. A series of more than 96 points drops its per-point tooltips, so
an hourly month stays a small page. Text from clicks (referrer hosts) is
escaped in the SVG as in the rest of the page.

#### Members

`/console/members` lists the workspace's members by name with their role
and the day they joined. Every member sees it. Next to each person the
signed-in person's role manages (`Role::manages`: owners everyone, admins
editors and viewers), it offers a role picker limited to the roles they may
give and a Remove button. Next to the person themselves it offers Leave,
except in their personal workspace.

The changes are tenant queries in `src/members.rs`, shared by nothing else
yet, because the API has no member routes. Each is one transaction. It
locks the workspace row (`FOR NO KEY UPDATE`), locks and re-reads both the
acting person's membership and the target's, and checks:

- that the acting role manages the target's present role and, for a role
  change, the new one (leaving needs no role);
- that the target is not the owner of this personal workspace, where their
  sign-ins are recorded;
- that the target is not the workspace's last owner, if they are an owner.

It then updates or deletes the row and appends `member.role` or
`member.remove` to the audit chain, with the membership before and after.
Reading the acting role inside the transaction, rather than using the one
cached at authentication (30 s), means someone demoted a moment ago cannot
act on the old role. The workspace lock means two owners demoting each
other at once cannot leave the workspace without one. Giving someone the
role they already have changes and records nothing. The instance that made
the change forgets its cached copy of the target's role; other instances
follow within the cache's 30 s. A member's API keys act with their role,
read at authentication, so they narrow, widen or stop with the change,
within the key cache's 30 s, and are not rewritten. Refusals are 403 for a
role that does not manage the target, 404 for no such member and 409 for
the last or personal owner, with the message shown above the page.

Admins and owners also see the invitation form and the workspace's
invitations, pending first, with Revoke on the pending ones whose role
they manage. The form takes one field, read as an email address if it has
an `@` and as a member name otherwise, a role they may give and a lifetime
of 1 to 30 days. It goes through the same `CreateInvitation::validate` and
`create_invitation` as `POST /v1/invitations`, so the same address checks,
pending limit, role rules and audit entry apply. The link it shows, once,
is the console's `/console/invites/rli_...` rather than the API's
`/v1/invites/...`, so a browser gets a page and not JSON. That page shows
the person invited, once signed in (the sign-in page brings them back),
what accepting gives, with a Join button. Joining runs the API's
`accept_invitation`, with the same check that they are the person invited,
and makes the joined workspace the console's current one. Both invitation
paths are logged with the token replaced by `{token}`.

#### API keys

`/console/keys` lists the workspace's active (unrevoked, unexpired) keys,
newest first: every key for admins and owners, only the person's own for
editors and viewers. Each row shows the name, ID, owner, scopes, creation
day and expiry, and marks a key that was rotated (it ends at its expiry)
and a key whose owner has left (it can no longer authenticate). There was
no API for keys before, only the command line, so the queries are new
tenant queries in `src/keys.rs`, under row-level security like the link
queries.

Anyone may create a key, always for themselves and in the workspace the
page is about. The form takes a name, the scopes their role grants (a
viewer is offered `links:read` and `stats:read`; `conversions:write` is
offered but left unticked) and a lifetime of 1 to 3,650 days, 90 by
default, or empty for none. The secret is generated by the origin, shown
once in the page that answers the form, and stored only as its hash, as
`relink create-key` stores it. Revoke appears next to the person's own keys
and, for admins and owners, next to the keys of the people their role
manages (`Role::manages`) and of people who have left. Rotation with an
overlap stays on the command line.

Both changes are one transaction that re-reads the acting person's role
(`FOR SHARE` on their membership), so someone demoted a moment ago cannot
make a key with the old role's scopes or revoke with it. Revoking also
locks the key row, so two revocations cannot both record one. A key the
acting person may not see is "no such active key" (404) rather than a
refusal, so an editor cannot learn which IDs exist; a key they see but may
not revoke (an owner's key, for an admin) is 403. Each change appends
`key.create` or `key.revoke` to the audit chain with the session as the
actor, as the command line's changes appear with `cli`. The instance that
revoked a key drops it from its key cache at once; other instances follow
within the cache's 30 s, as for `relink revoke-key`.

#### Domains

`/console/domains` lists the workspace's custom domains by hostname, as
`GET /v1/domains` does, and every member may open it. Each row says where
the domain stands: verified (and on which day), waiting for its first
check, or not verified, with the TXT record to publish (its name and
value), the day of the last check and what that lookup found instead of
the record. A verified domain shows its certificate (issued until a day,
being ordered, or not issued with the day it is tried again, and the last
renewal error if there was one) and its root redirect if it has one.

Admins and owners also get the forms: add a hostname, Check now for an
unverified domain, and Delete. They call the same functions as the API
(`domains::add`, `domains::verify`, `domains::remove` in
`src/domains.rs`), which the API's handlers now call too, so the console
gets the API's hostname rules (IDNA, public names only, not the server's
own), the plan's limit on domains, the first-to-prove rule, routing the
domain on this instance at once and waking the certificate worker, and the
refusal to delete a domain that still has links. A refusal is shown above
the page with what was typed kept in the form; a change goes back to the
list with a notice. A hostname in a check or delete form that no stored
domain could have is "no such domain" (404) before the origin is asked.
Each change is in the audit chain as `domain.create`, `domain.verify` or
`domain.delete` with the session as the actor. A domain's other settings
(root redirect, pages, prefixes, case, apps) are still set with
`PATCH /v1/domains/{hostname}`.

#### Webhooks

`/console/webhooks` lists the workspace's endpoints, oldest first, and
registers new ones; `/console/webhooks/{id}` changes one (URL, events,
description, enabled), rotates its signing secret, deletes it, and shows
its delivery log newest first, a page of 50 at a time, filtered by state,
with a retry for each delivery that is pending or failed while the
endpoint is enabled. `/console/webhooks/{id}/deliveries/{delivery}` shows
the payload that was sent, indented, and every try with its status, time
and the start of the endpoint's answer. Webhooks are for admins and owners,
as `/v1/webhooks` is, because an endpoint receives every link of the
workspace: other members get a page saying so and nothing is asked of the
origin, and the origin refuses their forged forms with the API's message.

The pages call the API's own functions (`webhooks::create`, `list`, `get`,
`update`, `remove`, `deliveries`, `delivery` and `retry` in
`src/webhooks.rs`), which its handlers now call too, so the console gets
the same URL rules (https and a public destination unless private ones are
allowed), the same event names, the limit of 50 endpoints, the same
cursor paging and the same refusal to retry a delivered delivery or one of
a disabled endpoint. A new or rotated secret is shown once, in the page
that answers the form, never in a URL or a later page. The form's
"Enabled" box is a checkbox, so a box left unchecked disables the
endpoint. Each change is in the audit chain as `webhook.create`,
`webhook.update` or `webhook.delete` with the session as the actor, and the
chain's copy of an endpoint never holds its secret.

#### Audit log viewer

`/console/audit` reads the workspace's audit chain (below) newest first,
50 entries a page, narrowed by an action (`link.create`) or a family of
them (`link`), the member who acted and the target (`link:42`). Each entry
shows its number and the start of its hash, the time in UTC, who acted and
how (signed in, with API key #n, an operator at the command line, or
relink itself), and its before and after as indented JSON. The next page
is `?before=<seq>` with the filter kept. Above the entries is the chain's
head, `WORKSPACE:SEQ:HASH` whatever the filter, which an operator can copy
somewhere else and later hand to `relink audit-verify --anchors` to detect
the log being rewritten up to that entry.

The log holds every member's changes and sign-ins, so only admins and
owners read it (`audit::log_page` checks the role before the filter). It
is read in a tenant transaction (on a replica that has the session's own
writes, like the API's other reads), so row-level security keeps every
other workspace's entries out, and the head is read in the same snapshot
as the page. The query names the workspace and pages on `seq`, so it walks
the primary key `(workspace_id, seq)` backwards from `before`; a filter
that matches few entries in a long chain scans further, bounded by the
statement timeout. A filter no entry could match (an action that is not
lowercase words, a member name that is not one) is refused with what is
wrong, rather than answered with nothing.

#### Import and export

`/console/jobs` lists the workspace's jobs (imports, exports and bulk
changes) newest first, 50 to a page, each with its state, rows done out of
the total as a bar and in words, and failed rows. It has the export form,
for every member as `links:read` allows (CSV or NDJSON, every link or only
those on one of the workspace's custom domains), and the import form, for
every role but viewer. `/console/jobs/{id}` shows one job: its counts, when
it was created, started and finished, why it failed, the first 100 rows
that failed with the API's error code and message for each, a Cancel
button while it is queued or running, and for a finished export a download
of its file (`/console/jobs/{id}/download`, sent as an attachment with
`no-store` and a sandboxing content security policy). The pages run no
script, so a running job's page offers a Reload link rather than
refreshing itself, which WCAG 2.2.1 would count against it.

They call the job queue's own functions ("Bulk jobs", below):
`Tenant::create_export`, `create_import` and `cancel_job` with the
session's role in the workspace, and `jobs::list` and `jobs::output`,
which `GET /v1/jobs` and `GET /v1/jobs/{id}/output` now call too. So the
console gets the same limit of 10 active jobs a workspace, the same audit
entry (`job.create`, with the session as the actor), the same cursor
paging and the same refusal to download an export that has not succeeded.

A browser sends a file only as `multipart/form-data`, and an import can be
hundreds of megabytes, so the console reads that format itself as a stream
(`relink-console`'s `multipart` module) rather than through a form
extractor that would hold the body. The session is checked before any of
the body is read. The fields before the file, the CSRF token and the
format, are read whole but bounded (1 KiB each, at most eight); the token
is checked before any of the file is read, so a forged form uploads
nothing. The file's part is then handed to `create_import` as the body
stream it reads for `POST /v1/jobs/import`: pieces of about 16 KiB, which
end where the part's closing boundary begins. Up to the boundary's length
less one byte is held back between pieces in case it is the start of the
boundary, so memory stays a few kilobytes whatever the size of the file,
and `RELINK_JOB_MAX_UPLOAD_MB` bounds it as it does an API upload. A body
that ends, or a connection that breaks, before that boundary is an error
in the stream, not a shorter file: `create_import` then rolls back its
transaction and nothing is queued. The format is the one chosen in the
form, or else the file name's extension (`.csv`, `.ndjson`, `.jsonl`) or
the part's content type. Fields after the file are not read.

#### Browser and accessibility tests

The page tests read HTML; they cannot say whether a person can use it.
`crates/relink-console/browser/` drives the console in Chromium with
Playwright and checks every page with axe-core against the WCAG 2.0, 2.1
and 2.2 A and AA rules. Both are development tools only: they live in that
directory's `package.json`, run in their own CI job, and nothing from them
is built into relink or its image.

They run against `examples/console_demo.rs`, the console over the same
in-memory backend as the page tests (it includes `tests/common`), seeded
with a workspace that has links on the default and a custom domain, a
split link, members, keys, a verified and a pending domain, webhooks with
deliveries, audit entries and finished, failed and running jobs, and
signed in with a fixed session cookie. So the browser sees what the page
tests check, and needs no database or provider.

Every page (22, the sign-in and 404 pages included) is checked in the
light and dark colour schemes and again at 320 CSS pixels wide, where it
must also not scroll sideways (WCAG 1.4.10); that check found that every
signed-in page did, because the navigation, tables, long URLs and form
fields could not wrap or shrink; they now do, and every page fits at 280. The
keyboard tests take the skip link to the content, walk pages with Tab and
require a visible focus indicator on every stop. The flow tests use the
forms as a person would, and run axe on the page each one leads to:
search, creating and editing a link (a second tab's older form is refused),
a refused destination shown beside the form that keeps what was typed, QR
downloads, a dashboard period with a comparison, an invitation link, an
API key and a webhook secret each shown once, a domain added and deleted,
a delivery retried, an export, an import of a file chosen in the browser,
a job cancelled, the audit log filtered, switching workspace and signing
out. Each test also fails on any console error, script error or failed
request, since pages run no script and load nothing from elsewhere.

#### The console, start to finish

`crates/relink-server/tests/console_walk.rs` runs a team from the console
alone, on a real server and Postgres, with people signed in through an
OpenID Connect provider the test runs. Nothing in it is done through the
API except to check what the console did.

- Grace opens the links page, is sent to sign in, goes through the
  provider and lands back on the same page, in her personal workspace; she
  switches to the team's, which she owns.
- She adds the team's domain, publishes the TXT record the domains page
  shows, and verifies it there; the domain is then offered for new links.
- She creates a link on it, adds a rule that sends Germany elsewhere,
  changes its destination and tags from a form of the current version,
  and downloads its QR code, which is exactly the API's for the short URL.
- Seven visits from three countries, on phones and desktops, from two
  referrers and one crawler, are answered by the redirect path as the rule
  says. The dashboard counts six clicks, with the crawler left out, the
  countries, devices and referrers in its tables and an SVG chart drawn on
  the server, as the analytics API counts them; asked to, it shows seven
  and the bot.
- She invites Carol by email; Carol opens the invitation's link, is sent
  through the provider and back to it, and joins as an editor.
- Grace registers a webhook for new links; Carol creates one in the
  console, and its delivery arrives signed with the secret the console
  showed once and is in the endpoint's delivery log.
- An API key made in the console, with only the read scopes, reads the
  dashboard's numbers through the API and may not create a link; its
  secret is not on the page again.
- A CSV of two links is imported and every link exported on the job
  queue; the download holds all four.
- The audit chain holds each change in order, every one made through a
  session, Carol's as hers; the viewer lists them newest first, and the
  head it shows is verified by `relink audit-verify`.
- Moved to viewer, Carol sees no forms, a settings form posted anyway is
  refused with 403 and the link still redirects as before. Signing out
  ends Grace's session in the console, and her key keeps working.

The walk takes about 1.5 s. `examples/demo.sh` step 13 does the same with
curl and a one-person provider, `examples/demo-idp.py`, which approves
whoever asks as the person on its command line, signs RS256 ID tokens with
a key openssl makes at start-up and checks each code's PKCE verifier; it is
for loopback only.

### Audit log

Every change made by a person or an operator is appended to an audit log
(`src/audit.rs`, migration 0007) in the same transaction as the change, so
an entry exists exactly when its change committed: a refused or rolled-back
change leaves neither. That covers creating, changing and deleting links;
creating, rotating and revoking keys (from the command line or the
console); creating workspaces; creating,
accepting and revoking invitations; changing a member's role and removing
a member (or leaving); signing in (the first sign-in creates
the person) and signing out. Bookkeeping the server
does on its own (click counts, leases, health results, the KV outbox) is
not logged: nobody decided it, and it would bury the log.

An entry names the actor (a member, or none for an operator at the command
line or the server itself), how they acted (`key:<id>`, `session:<user id>`,
`cli` or `system`), the action (`link.update` and so on), the target
(`link:<id>`, `key:<id>`, `workspace:<id>`, `user:<id>`) and the state
before and after as JSON. A link's state is its redirect record plus its
creator; a key's is its ID, owner, name, scopes and expiry, never its hash.
Sign-ins and sign-outs land in the person's personal workspace.

Each workspace has its own hash chain. Entry *n* stores the hash of entry
*n − 1* and its own hash, SHA-256 over a version tag, that previous hash,
the workspace, the sequence number, the time in microseconds and every other
field, each length-prefixed so text cannot move from one field to the next
unnoticed. `before` and `after` are hashed in jsonb's text form, which
Postgres produces deterministically, so a dump and restore keeps the chain
valid. The hashes are computed by a `BEFORE INSERT` trigger, not by the
writer: whatever sequence number or hash a writer supplies is replaced, so
no code path can break or skip the chain. The trigger takes the next number
with one `INSERT ... ON CONFLICT DO UPDATE` on `audit_heads`, which locks
that workspace's head row until the transaction ends. Entries of one
workspace are therefore numbered in commit order with no gaps (a rolled-back
change returns its number), and workspaces never wait for each other. Each
change costs one more statement in its transaction; two changes in the same
workspace serialise on the head for the rest of their transactions, which
for API changes is one statement plus `COMMIT`.

The log is append-only: triggers refuse `UPDATE`, `DELETE` and `TRUNCATE`
even from the table owner, and `relink_tenant` holds only `SELECT` and
`INSERT`, under a row-level security policy that keeps it inside its own
workspace's chain and away from `audit_heads` entirely. Someone who owns the
tables can still drop the triggers; that is what the chain is for.

`relink audit-verify [--workspace ID]` reads each chain in batches of 1,000
(so memory stays flat), recomputes every hash in Rust, independently of the
trigger, and stops at the first break, naming the workspace, the entry and
whether it was altered, is missing, does not follow from its predecessor, or
disagrees with the chain's head. An edit anywhere breaks that entry; an
entry removed from the middle leaves a gap; one removed from the end leaves
the head ahead of the chain. On success it prints each head as
`WORKSPACE:SEQ:HASH`. A chain can only be rewritten without detection by
someone who also recomputes every later hash and the head; keeping printed
heads somewhere the database's owner cannot write, and passing them back
with `--anchors`, detects that too, back to the oldest anchor.

### Plans and quotas

A plan (`src/quota.rs`, migration 0008) is a named row of limits: how many
links and custom domains a workspace may hold and how many clicks it may
receive in a calendar month, UTC. A missing limit is no limit. Every workspace is on one plan; the
seeded `unlimited` plan is the default, so a self-hosted install behaves as
before until an operator defines plans with `relink plan-set` and moves
workspaces with `relink plan-assign`, which is recorded in the workspace's
audit chain as `workspace.plan` with the limits before and after.
`relink_tenant` may read every plan and its own workspace's usage but holds
`UPDATE` on `workspaces` only for the `name` column, so no tenant query can
move a workspace to another plan.

Clicks are metered from the click pipeline, not the redirect: the flusher's
transaction that adds a batch to `click_daily` also adds it to
`workspace_usage (workspace_id, month)`, grouped by the month of each
click's own day, so a late flush after an outage lands in the month the
clicks happened and the meter always equals the statistics. It costs one
more statement per flushed chunk and nothing per redirect. Concurrent
flushers on several instances touch usage rows in sorted order, so they
queue rather than deadlock. Clicks trail redirects by the flush interval
(one second by default), which is the meter's only inaccuracy.

Limits are checked when a link is created, inside the creating
transaction, and a refusal is `quota_exceeded` (403) naming the limit and,
for clicks, the day it resets. Under a link limit the transaction first
locks the workspace row (`FOR NO KEY UPDATE`, which foreign-key checks from
other inserts do not wait for) and then counts with a fresh snapshot, so
concurrent requests cannot both take the last slot: 20 racing for 3 slots
create exactly 3. The count stops at the limit (`SELECT count(*) FROM
(SELECT 1 FROM links LIMIT n)`), so a check reads at most `n` index entries
however large the workspace, and workspaces without a link limit take no
lock and count nothing. Lowering a limit below what a workspace holds keeps
every link; only new ones are refused.

Quotas never refuse a redirect. A printed QR code or a link in a sent email
must keep working when its workspace runs out of clicks, so over the
monthly allowance links keep redirecting and keep being counted, and only
creating new links stops until the month turns. `GET /v1/usage` (scope
`stats:read`) returns the plan, the link and domain counts and the month's
clicks, each with its limit.

The domain limit (migration 0010) is checked when a domain is added, under
the same workspace row lock, so concurrent adds cannot overrun it either;
unverified domains count, since each one is a pending claim. Whatever the
plan, a workspace holds at most 1,000 domains, so listing them is always
one bounded answer.

### Invitations

People join a workspace by invitation (`src/invite.rs`, migration 0009). A
signed-in admin or owner invites by email address or by member name, with a
role their own role manages (`Role::manages`: admins invite editors and
viewers, owners anyone) and a lifetime between five minutes and 30 days,
seven by default. The answer carries a one-time link,
`/v1/invites/rli_<64 hex>`, shown only then: like an API key, only the
token's SHA-256 is stored. The request path is logged with the token
replaced by `{token}`, and neither the token nor its hash is in the audit
log.

Invitations are managed with a session, never an API key. A key's scopes
cover links and statistics; letting a read-only dashboard key mint owner
invitations would make every leaked key a way in. The same reasoning
applies to acceptance, which needs the session cookie and its CSRF token.

Holding the link is not enough to use it. Accepting requires a signed-in
person who is the one invited: for an email invitation, an address equal
(case-insensitively) to the invited one that the provider marked verified at
their latest sign-in (`users.email_verified`, refreshed at each sign-in);
for a member-name invitation, exactly that name. A name can only be invited
if someone already has it, because a name nobody has yet could later be
taken by whoever signs in first with a matching username. So a forwarded,
logged or guessed link is useless to anyone else, and the check reads the
person's row in the accepting transaction, not the cached session.

Acceptance is one transaction as the server's own role: the person is not a
member yet, and the token is what names the workspace, so it cannot be a
tenant query (key lookups are the same). It locks the invitation row
(`FOR UPDATE`), so concurrent acceptances queue and exactly one finds it
pending; it then inserts the membership, marks the invitation accepted and
appends `invitation.accept` to the workspace's chain. Someone who is
already a member gets `already_exists` and the invitation stays pending, so
a mistaken click does not burn it. The accepting instance drops its cached
"not a member" for that person and workspace at once; other instances follow
within the 30 s role cache, the same bound as any role change.

Creating, listing and revoking are tenant queries, so row-level security
keeps them inside the workspace and an invitation in another workspace is
`not_found`. `relink_tenant` holds `SELECT`, `INSERT` and `UPDATE` on
`invitations` but not `DELETE`: revoking stamps `revoked_at` and
`revoked_by`, and the record stays listed. Only a pending invitation can be
revoked, by someone whose role manages the invited role. A workspace may
have at most 100 pending invitations whatever its plan, checked under the
same workspace row lock as link quotas, so concurrent requests cannot
overrun it; beyond that is `quota_exceeded`. `GET /v1/invitations` lists
every pending invitation, then the newest others, 200 in all, with a
status computed from the database clock: `pending`, `accepted`, `revoked`
or `expired`.

### Custom domains

A workspace can serve links on its own hostnames (`src/domains.rs`,
migration 0010). `POST /v1/domains` adds a hostname, unverified, with a
random 128-bit token; the workspace publishes it as a TXT record
`relink-domain-verification=<token>` at `_relink-challenge.<hostname>`, and
`POST /v1/domains/{hostname}/verify` checks for it. Adding, verifying and
deleting need `links:write` and the admin or owner role (reading needs
`links:read`), and each lands in the audit chain as `domain.create`,
`domain.verify` or `domain.delete`.

A hostname is stored lowercase with IDNA applied and no final dot, and
must pass the public-host rules destinations follow (no IP addresses,
single labels, `localhost`, `.internal` and the like) and be letters,
digits and hyphens; the server's own host is refused. Many workspaces may
claim the same hostname, but a unique index over verified hostnames lets
only the first to prove it have it. A claim that cannot be proved
therefore blocks nobody, which matters because anyone can type anyone's
domain into the form.

The lookup speaks DNS itself (`src/dns.rs`): the operating system's
resolver only answers address queries. One question over UDP to the
resolvers in `RELINK_DNS_SERVERS` (or `/etc/resolv.conf`), retried over
TCP when truncated, with a random query ID, a connected socket and the
question checked in the answer, and CNAME chains followed only within the
answer. relink never connects to the domain being verified, and the name
it asks about has already passed the public-host rules, so verification
cannot be aimed at an internal service. Each verify request costs one
query, limited by the per-key API rate. A failed check stores what was
found (no record, records of another kind, another token, a resolver
error) and answers 200 with the domain, so a console can show why.

Codes are unique per domain: a unique index on `(COALESCE(domain_id, 0),
code)`, with 0 for the default domain, so `promo` on the default domain and
`promo` on `go.example.com` are two links. A link's domain must belong to
its workspace, which a foreign key on `(workspace_id, domain_id)` enforces
even against the table owner, and must be verified when the link is
created. A domain with links cannot be deleted (`failed_precondition`):
their short URLs are printed and sent, and deleting the domain would break
them silently. The API addresses a link on a domain with `?domain=` on
`/v1/links/{code}` and its statistics; links carry `domain` and a
`short_url` on it.

Redirects are routed by `Host`. Every instance keeps the verified
hostnames in memory, in 16 shards behind reader-writer locks, loaded at
start, whenever a `domains` change notification arrives (sent in the
verifying or deleting transaction), whenever the change listener
reconnects and once a minute. A request whose host is a verified domain
looks its code up there and nowhere else; any other host, including the
one in `RELINK_PUBLIC_BASE_URL`, is the default domain, exactly as before
custom domains existed. The default host is compared first without
allocating, and with no verified domains the map is not touched at all,
so the default domain's hot path is unchanged. The cache key of a link on
a domain is `<domain id>/<code>`, so the two never collide in the cache,
the single flight or change notifications. Lookups run as
`relink_redirect` through `relink_link_by_domain_code(domain, code)`, as
narrow as the default-domain function, which now matches only links
without a domain. Until the first load succeeds, a request for a host that
could be a custom domain gets 503: serving the default domain's link of
the same code could send a visitor somewhere the domain's owner never
chose. IP addresses and single-label hosts can never be one, so they are
always the default domain.

The edge serves custom domains too, keyed by host and code; see "Custom
domains at the edge".

### Per-domain settings

Each domain has settings (`relink_core::site`, migration 0015, a `jsonb`
column), changed with `PATCH /v1/domains/{hostname}` by an admin or owner
and audited as `domain.update` with the settings before and after:

| Setting | Effect |
|---|---|
| `root_url` | `/` redirects there (302, `no-store`); validated like a destination |
| `not_found_page` | HTML served with 404 for unknown codes, disabled links and paths that cannot be a code here |
| `gone_page` | HTML served with 410 for expired links and links at their click limit |
| `prefixes` | up to 8 lowercase segments accepted in front of a code: `/campaign/abc` is `abc` |
| `case_insensitive` | `/ABC` is `abc`; codes created on the domain are stored lowercase |
| `apps` | the iOS (`team_id`, `bundle_id`) and Android (`package`, `sha256_cert_fingerprints`) apps the domain belongs to, served as its association files ("Deep links") |

The decisions are functions in `relink_core::site`, called by the origin
and the Worker alike. `target(path, settings)` reads the path as sent,
still percent-encoded (codes are plain ASCII, so an encoded path never
names one): empty is the root, one segment is a code, two segments are a
code behind one of the domain's prefixes, and anything else is a miss.
`page(kind, ...)` picks the domain's page or the built-in plain text and
fills in `{{code}}` and `{{host}}`, HTML-escaped. A domain's page is the
workspace's HTML on the workspace's own hostname, but it is served with a
`Content-Security-Policy` that allows no scripts, forms or framing (only
images, styles and fonts), and `nosniff`. Prefixes may not be reserved
words, so `/v1/links` on a custom domain is still the API. The default
domain has no settings and is answered exactly as before: `/` and paths
with a `/` are unknown paths there, with the API's JSON 404.

Case-insensitivity is only sound if no stored code on the domain has an
uppercase letter, so turning it on is refused while one does
(`failed_precondition`, naming a code). The check runs under `FOR UPDATE`
on the domain row; a link being created holds `FOR KEY SHARE` on it until
it commits, so the two serialise, and a link created afterwards reads the
new rule and stores its code in lowercase (a generated code too, which
then retries on collision like any other).

Settings travel with the domain: in the in-memory map every instance
routes by (reloaded on the same change notification as verification), and
inside the domain's `host:` record at the edge, except `apps`, which the
record carries as the rendered association files.

### Certificates

With `RELINK_ACME_DIRECTORY` set, relink gets a certificate for every
verified domain from that ACME certificate authority (RFC 8555) with its
own client (`src/acme.rs`, migration 0011). There is no certbot or sidecar
to run, and no shared volume between instances: the state is in Postgres.

The client is the protocol and nothing else. Every request is a JWS
(RFC 7515) signed with the account's P-256 key, by `ring`, over a nonce the
CA issued; spare nonces from responses are kept, and a request the CA
refuses with `badNonce` is retried with a fresh one, at most three times.
The account is registered once per directory and its key stored in
`acme_accounts`; if two instances register at once, the first stored wins
and the other's account is never used. An order is placed for the
hostname, its authorization is answered over HTTP-01 (the key
authorization is the token and the account key's RFC 7638 thumbprint), and
once the order is ready it is finalized with a PKCS#10 request for a fresh
P-256 key, written by `src/der.rs`. The chain is downloaded as PEM, and the
leaf is read back: it must name the hostname and certify exactly the key
relink generated. Polling follows the CA's `Retry-After` within 50 ms to
10 s, and the whole order is bounded by `RELINK_ACME_ORDER_TIMEOUT_S`.
Every URL the CA hands out must be https, like the directory. Each
certificate gets its own key, so renewals rotate keys.

`AcmeWorker` runs on every instance. A round claims up to four verified
domains that have no certificate, or whose certificate has reached its
renewal time, and are not waiting out a failure, with `FOR NO KEY UPDATE
SKIP LOCKED`. The claim sets `tls_next_attempt_at` 15 minutes ahead, so
instances never order the same domain at once and a crashed instance's
claims lapse. A round runs every `RELINK_ACME_INTERVAL_MS` (a minute by
default), and immediately when a domain is verified on any instance (the
`domains` change notification). A certificate is renewed two thirds of the
way through its lifetime: after 60 days for a 90-day certificate, leaving
30 days for retries. A failure records the CA's reason in `tls_error` and
waits 5 minutes, doubling per failure in a row up to a day, and never less
than a `Retry-After` the CA sent with a rate limit. A CA that no longer
knows the account (`accountDoesNotExist`) gets a new one at the next
attempt. Success stores the chain and key in `domain_certificates` and the
expiry and renewal time on the domain in one transaction, and clears the
failures.

The CA validates by fetching `http://<domain>/.well-known/acme-challenge/
<token>`, and reaches whichever instance the domain's address points at.
So every instance answers it. Challenges are written to `acme_challenges`
with a `pg_notify`, and each instance keeps the pending ones in memory,
loaded the way verified domains are: at start, on the notification, on
reconnect and every minute. The answer is given only for the hostname the
challenge was made for, matched without case or port. A token not in
memory may have been published a moment ago, so it is looked up in
Postgres, at most 20 times a second per instance. A flood of made-up
tokens therefore costs memory lookups once that budget is spent, and never
a query each. Challenges are withdrawn when the order ends, whatever the
outcome, and expire after an hour if an instance dies first. The key
authorization is not secret: the CA fetches it over plain HTTP.

Tenants see a verified domain's certificate state in `GET
/v1/domains/{hostname}`: `pending`, then `issued` (a failed renewal shows
its error while the certificate is still valid) or `failed`, with the
error and the next attempt. They cannot read `domain_certificates`,
`acme_accounts` or `acme_challenges`, which have no grants for the tenant
role. Private keys are stored sealed, as the next section describes.

### Terminating TLS

With `RELINK_TLS_ADDR` set, relink serves the public routes over TLS too
(`src/tls.rs`), with rustls on the aws-lc-rs provider: TLS 1.2 and 1.3,
HTTP/1.1 by ALPN. Each custom domain gets its own certificate, chosen by
the SNI name in the client's hello (without case or a final dot) from a
map in memory; the server's own host, clients that send no SNI and names
without a certificate get the default certificate from
`RELINK_TLS_CERT_FILE` and `RELINK_TLS_KEY_FILE`, or no handshake at all
when there is none. A chain is served only if its leaf certifies the key
it is stored with.

Certificates are swapped in without a restart. Storing a certificate sends
a `certificates` change notification in the same transaction, and every
instance then reloads: one query lists each verified domain's certificate
by issue time, without the certificate, and only those that differ from
the map are read, opened and parsed, so a renewal costs one row however
many domains there are. Handshakes in progress keep the certificate they
started with; the next one gets the new. A certificate that cannot be
opened or parsed is logged and counted, and its domain keeps serving the
one it had. Reloads also run when a domain is verified or deleted (its
certificate goes with it), when the change listener reconnects and once a
minute, which also re-reads the default certificate files and keeps the
old ones if the new ones do not load.

Private keys, the certificates' and the ACME account's, are sealed before
they reach Postgres, with AES-256-GCM under `RELINK_KEY_ENCRYPTION_KEY`
(`ring`). The key encryption key is configuration, never stored, and the
same on every instance; ACME requires it. A sealed key is a 4-byte header
(`rlk` and a version), a random 96-bit nonce, the ciphertext and the
128-bit tag. The associated data names the row (`relink certificate key`
and the domain's id, or `relink acme account key` and the directory URL),
so a key copied to another row, altered or sealed under another key does
not open. Check constraints on both tables refuse any key without the
header, whatever role writes it. A database dump therefore holds no usable
key. Migration 0012 deleted the plaintext keys stored before it; the
worker registers a new account and orders every domain a new certificate.
Changing the key encryption key leaves stored keys unreadable in the same
way: delete the rows of `acme_accounts`, and set `tls_renew_at` to now on
the domains, and they are ordered again.

The listener accepts connections and runs each handshake in its own task,
at most 1,024 at once (the rest wait in the kernel's accept queue), each
bounded by `RELINK_TLS_HANDSHAKE_TIMEOUT_MS` (10 s), so a client that
opens a connection and says nothing holds one slot for that long and
nobody else up. Finished connections go to axum like a plain listener's,
with the peer's address, so trusted proxies, rate limits and click
counting work the same on both. On shutdown the listener closes with the
others and its requests drain within the same budget.

### A custom domain, start to finish

The domain pieces meet in this order for each branded domain:

1. **Added.** An admin or owner adds the hostname (`POST /v1/domains`).
   It is checked and stored with a verification token, unverified, and
   counted against the plan's domain limit under the workspace row lock.
   An unverified domain routes nothing and is published nowhere.
2. **Proved.** `POST /v1/domains/{hostname}/verify` asks the configured
   resolvers for `_relink-challenge.<hostname>` TXT. Once the token is
   there, the first workspace to prove the hostname gets it, and the
   `domains` notification puts it in every instance's domain map: from then
   on `Host` (or `x-forwarded-host` from a trusted proxy) routes codes on
   that domain only.
3. **Certified.** Verifying wakes the ACME worker. One instance claims the
   domain, orders the certificate, and any instance answers the CA's
   HTTP-01 request. The sealed key and chain are stored, the
   `certificates` notification makes every TLS listener serve them by SNI,
   and the domain is due again at two thirds of the certificate's
   lifetime.
4. **Shaped.** `PATCH /v1/domains/{hostname}` sets the root redirect, the
   404 and 410 pages, prefixes and case folding. `relink_core::site`
   decides what a path means, the same code at the origin and in the
   Worker.
5. **Published.** The outbox queues `host:<hostname>` with the settings and
   `link:<hostname>/<code>` for each link. The KV sync registers the
   custom hostname in the zone before writing the domain record, so the
   edge never routes a host its zone does not serve.
6. **Removed.** A domain with links cannot be deleted. Deleting an empty
   one drops it from the domain maps and the certificate store, deletes its
   KV record and then its custom hostname. Its hostname is the default
   domain again. Every step but the certificate is audited.

`tests/custom_domains.rs` drives all six through the HTTP API, the binary,
real TLS connections and the edge's request logic in front of the origin.
Step 6 of `examples/demo.sh` shows steps 1, 2 and 4 from the command line,
with a one-record DNS server (`examples/txt-dns.py`) standing in for the
domain's zone.

### A management request, start to finish

The pieces above meet on every management request, in this order:

1. **Who.** The `Workspace` extractor authenticates an API key from
   `Authorization`, or else a session cookie, which must also send
   `X-CSRF-Token` on anything but a read. Unknown credentials share the
   per-address budget for guessing.
2. **Where.** A key acts only in its own workspace; a session acts in the
   workspace named by `Relink-Workspace`, or the person's personal one. A
   key that names another workspace, or a person who is not a member, gets
   `permission_denied`.
3. **May they.** The route's scope (`Allowed<S>`) must be both on the key
   and granted by the member's current role, so a demotion narrows old keys
   too. Refusals happen before the body is read.
4. **What they see.** The query runs in a tenant transaction as
   `relink_tenant` with `relink.workspace_id` set, so row-level security,
   not the handler, decides which rows exist.
5. **Whether it fits.** Creating a link checks the plan inside that same
   transaction, under the workspace row lock when a link limit applies.
6. **The record.** The audit entry is inserted in that transaction too, so
   a change and its entry commit or roll back together, and a refused
   request leaves none.

`tests/workspaces.rs` drives all six steps through the real sign-in flow,
the HTTP API and the binary. Step 5 of `examples/demo.sh` shows them from
the command line.

### API v2: idempotency keys, ETags and the end of v1

v2 (`src/api_v2.rs`) is the v1 management API with two additions, served
by the same handlers. A layer in front of the router rewrites `/v2/...`
to `/v1/...` before a route is chosen and points `Location` back at
`/v2/`; the edge's routes stay v1 only, so `/v2/edge/...` is 404. That
keeps one handler, one validation and one OpenAPI operation per resource
rather than two copies drifting apart. The layer sits inside the request
middleware (so its errors are rendered with the request ID like any
other) and inside write forwarding, so a regional origin passes a v2 write
on unchanged and the primary region's origin claims its key.

**Idempotency keys.** A v2 write may send `Idempotency-Key` (1 to 255
visible ASCII characters). The layer authenticates the caller once (the
handler's extractor then takes that principal from the request instead of
counting it against the rate limit again), reads the body (64 KiB at
most, as for any API body) and claims the key with one statement in the
new `idempotency_keys` table (migration 0035): `INSERT ... ON CONFLICT DO
UPDATE ... WHERE` the old row has expired. A key belongs to its caller in
one workspace, under row-level security like every API table, so no
caller can read another's answers. The row holds a SHA-256 fingerprint of
the method, path, query, `If-Match` and body; then

- a claim that inserted (or took over) the row runs the request, and
  stores its status, `Content-Type`, `Location` and `ETag` and its body
  (1 MiB at most), or the error's code and message, which the request
  middleware renders again with the new request's ID;
- the same fingerprint with a stored answer gets that answer, with
  `Idempotent-Replayed: true`, and nothing runs;
- another fingerprint is 422 `idempotency_key_reused`;
- the same fingerprint still running is 409 `idempotency_in_progress`
  with `Retry-After: 1`.

Answers a retry may change release the key instead of being stored:
server errors, 401, 408 and 429; so does a request whose client went
away before the answer (a drop guard deletes the claim), and an answer
too large to keep. A claim nobody answered (the process died mid-request)
is taken over after 5 minutes, and keys last 24 hours: an older row is
treated as unused, and the maintenance loop deletes them in batches of
10,000. Imports refuse a key: their uploads stream and may be far larger
than any answer worth a stored copy, and an import is a job the caller can
look for before starting another. A replay is counted in
`relink_api_idempotent_replays_total`.

**ETags and `If-Match`.** Every answer that returns a link, domain,
template or webhook carries an `ETag`. A link's is its creation time and
version (`"<µs hex>.<version>"`), the number the console's forms already
compare, so a change the server makes itself (a health result, a takedown)
does not invalidate a client's copy, and a link deleted and made again
with the same code does not match an old tag. The others' is their
`updated_at` in microseconds; domains gained that column in migration
0035, set by a settings change or a verification attempt but not by the
certificate worker. On `PATCH` and `DELETE` of those four, `If-Match`
(a list of tags, or `*`) is checked by the store itself: the layer puts
it in a task-local for the request, and the query function compares it
with the row it has just locked (or deleted, before committing) in the
transaction that makes the change, so no other writer can come between
the check and the change. A mismatch is 412 `precondition_failed` and
rolls back. The check is taken once, so writes the change causes after it
(holding a link for review) are not held to it. Weak tags never match, as
RFC 9110's strong comparison says. Elsewhere v2 refuses `If-Match` with
400 rather than ignore a condition the client thinks protects it; v1
checks it on the same routes and ignores it elsewhere, as it always did.
A `GET` whose `If-None-Match` matches is answered 304.

**The end of v1.** Every v1 management answer carries `Deprecation:
@1799020800` (RFC 9745: 2027-01-04, when v2 shipped), `Sunset: Mon, 05
Jul 2027 00:00:00 GMT` (RFC 8594) and `Link: </v2/...>;
rel="successor-version"`. The edge's routes, the sign-in redirects (an
identity provider has their URLs registered) and invitation links (in
emails already sent) are not deprecated.

`tests/api_v2.rs` runs twenty conflict and replay cases against a real
server and Postgres: replays of creates, errors, conflicts and deletes,
reused and concurrent keys, running, abandoned and expired claims, the
purge, and `If-Match` and `If-None-Match` on all four resources.

### SDK models from the OpenAPI document

The TypeScript, Python and Go SDKs share their types with the server
through `crates/relink-server/src/openapi.json`, the document the API's
tests already hold to the router and to real responses. `cargo xtask
openapi-gen` (the `xtask/` crate, with `serde_json` as its only
dependency) reads its `components.schemas` and writes
`sdk/typescript/src/models.ts`, `sdk/python/relink/models.py` and
`sdk/go/models.go`; `--check` writes nothing and fails if a committed file
differs, and CI runs it, so a change to the document that is not
regenerated, or a hand edit of a generated file, fails the build.
`xtask/tests/openapi_gen.rs` makes the same comparison under `cargo test`.

The generator first lowers the schemas to a small model every language can
say: objects, enums of strings or integers, unions of objects (`oneOf`),
and primitives, arrays and maps; nullability (`["string", "null"]`, or a
`oneOf` with `{"type": "null"}`) and whether a property is required are
kept apart. `allOf` is flattened into one object. An inline object or enum
is named after where it sits (`Link.destinations` items are
`LinkDestination`), and an enum used in several places is one type, named
after its component (`WebhookEvent`), after the property when every place
shares it (`RedirectType`, `Role`), or after its first place. A few such
names are replaced by a short table where the rule reads badly
(`ErrorCode`, not `ErrorDetailCode`). Anything the model cannot say
(`anyOf`, mixed enums, a name two types would share) stops generation with
the place it was found, rather than produce a looser type.

The difference that matters to a client is between a property left out
and one set to null: a PATCH leaves the first alone and removes the
second. TypeScript says it directly (`geo?: Geo | null`, checked under
`exactOptionalPropertyTypes`). Python's dataclasses default every
property the API does not require to `UNSET`, which `to_json` leaves out,
while `None` is null; `from_json` checks types and required properties,
ignores properties it does not know (a newer server may add them), and
decodes a union by trying its forms. Go has `Optional[T]` with
`omitzero` (Go 1.24): unset is left out, and for a nullable property
`Some[*T](nil)` writes null; a required nullable property is a pointer.
Go has no unions, so `Condition` is one struct holding every form's
fields. Dates stay strings in all three, as the API writes them. The Go
file is written as gofmt formats it, and CI checks that and `go vet`, runs
mypy `--strict` and `tsc --strict` on the other two, and runs each
language's tests of decoding and encoding real link, error and PATCH
bodies.

### The TypeScript client

`sdk/typescript/src/client.ts` is `RelinkClient`: one method per API v2
operation for API keys, over the generated models, built on what every
JavaScript runtime has (`fetch`, `AbortSignal`, `URL`,
`crypto.randomUUID`). It has no runtime dependencies. The published
JavaScript is 12.6 KB unminified (3.1 KB gzipped), and CI fails if it
reaches 15 KB.

**Retries.** A 429, a 503 and a 409 `idempotency_in_progress` are tried
again, up to `maxRetries` (3) times. The wait is the `Retry-After` the
server sent, as delay-seconds or an HTTP date. Without one it backs off
exponentially with full jitter (up to 250 ms, then 500 ms, and so on). A
`Retry-After` longer than `maxRetryDelayMs` (30 s) is not waited out: the
error is thrown with its `retryAfterMs`, so the caller decides. A
connection that fails or an attempt over `timeoutMs` (30 s) is retried
too, but only when sending the request again is safe. Other errors
(including 502 and 504, after which a write may have been applied) are
thrown at once. The caller's `AbortSignal` cancels the request and any
wait.

**Idempotency.** Every `POST`, `PATCH` and `DELETE` sends a fresh random
`Idempotency-Key`, or the caller's own, and keeps it across its retries.
So a write whose answer was lost is answered from the server's stored
copy instead of being applied twice. That is what makes it safe to retry
writes. Imports are the exception: the server refuses keys for them, so
the client sends none and never retries an upload.

**ETags and cursors.** The `ETag` of a returned link, domain, template or
webhook is kept in a `WeakMap` keyed by the returned object, so the
models stay plain data. `etagOf(resource)` gives it back for
`{ ifMatch }` on a change or deletion. Each cursor-paged list has an
`iterate*` method, an async iterator that keeps the filters and fetches
the next page only when the last one is used up.

**Errors.** A `RelinkError` carries the status, the API's code (typed as
`ErrorCode`, with unknown codes from a newer server passed through as
strings), the request ID and `Retry-After`. An error page that is not
the API's JSON, such as a proxy's, gets a code from its status.

### The Python client

`sdk/python/relink/client.py` is the same client for Python 3.10 and
later, on the standard library alone: `urllib.request` sends, `json`,
`uuid` and `random` do the rest. It is synchronous; `RelinkClient` has
one snake_case method per operation of the TypeScript client, takes the
generated dataclasses as bodies (`to_json`, so a field left `UNSET` is
left out of a PATCH and `None` is null) and returns them decoded and
checked by `from_json`. An answer that is not its model raises
`DecodeError` with where it differs rather than handing back a dict.

Retries, idempotency keys, `Retry-After` (seconds, or any of the three
HTTP date formats, parsed by hand so that no locale is involved), backoff
with full jitter, imports without a key and never retried, and the codes
given to error pages that are not the API's JSON are all as in the
TypeScript client, with times in seconds: `max_retry_delay` (30) and
`timeout` (30 per attempt, `None` for none). A refused connection, a
socket timeout or a broken answer (`OSError` or
`http.client.HTTPException`) is retried only for a read or a keyed write.
There is no cancellation signal: a call is bounded by `timeout` times its
attempts plus the waits, each at most `max_retry_delay`.

The default transport is an opener without urllib's redirect handler, so
a 3xx comes back as a `RelinkError` and the `Authorization` header is
never sent to wherever a redirect points; it keeps urllib's proxy
settings. A `transport` callable replaces it in tests, and the tests also
run it against a real `http.server`.

ETags are kept in a dict keyed by `id()` of the returned object, with a
`weakref.finalize` that removes the entry when the object is collected, so
the dataclasses stay plain and an id reused later never finds a stale
ETag. `etag_of(resource)` gives it back for `if_match=`. `iter_*` methods
are generators that fetch the next page only when the last one is used
up. `RelinkError` carries `status`, `code` (unknown codes from a newer
server pass through as strings), `request_id` and `retry_after`. CI runs
the 40 tests on Python 3.10 under mypy `--strict`.

### The Go client

`sdk/go/client.go` is the same client for Go 1.24 and later, on the
standard library alone: `net/http` sends, `encoding/json`, `crypto/rand`
(for version 4 UUID keys) and `math/rand/v2` (for jitter) do the rest.
`Client` has one method per operation of the TypeScript client; each
takes a `context.Context` first, the generated structs as bodies (an
`Optional` left unset is left out of a PATCH, `Some[*T](nil)` is null)
and returns them decoded. Query parameters are small structs whose zero
values are left out; the few where zero means something, such as a QR
code's border or `include_bots`, are `Optional`. Writes take
`WithIdempotencyKey` and `WithIfMatch` as variadic options.

Retries, idempotency keys, backoff with full jitter, imports without a
key and never retried, and the codes given to error pages that are not
the API's JSON are as in the other two clients. `Retry-After` is read by
`ParseRetryAfter` with `http.ParseTime`, which accepts the three HTTP
date formats. Each attempt runs under its own `context.WithTimeout`
(`WithTimeout`, 30 s by default, 0 for none) below the caller's context:
an attempt that times out is retried when that is safe, but once the
caller's context is done the call returns its error at once, and the
wait between attempts is a timer raced against `ctx.Done()`. A 2xx body
is handed back with the attempt's cancel attached to its `Close`, so
`JobOutput` can stream a large export without the deadline firing under
it. The default `http.Client` answers a redirect with
`http.ErrUseLastResponse`, so a 3xx comes back as an `*APIError` and the
key goes nowhere else; `WithHTTPClient` replaces it.

ETags are kept in a map keyed by a `weak.Pointer` to the returned value,
with a `runtime.AddCleanup` that removes the entry once the value is
garbage. A weak pointer, unlike an address, is never equal to one made
for a later value at the same address, so no stale ETag can be found.
`ETagOf` accepts the four mutable resources: `*Link`, `*Domain`,
`*Template` and `*Webhook`. The `Iter*` methods return `iter.Seq2[T,
error]`; a page is fetched only when the last one is used up, and an
error is yielded once and ends the sequence.

**Typed errors.** `*APIError` carries the status, the `ErrorCode` (unknown
codes from a newer server pass through), message, request ID and
`RetryAfter`. `ErrorCode` itself implements `error`, and
`APIError.Is` compares codes, so `errors.Is(err,
relink.ErrorCodeNotFound)` works through any wrapping, for every code
the generator writes; a test reads the constants from `models.go` with
`go/parser` and checks each one, so a code added to the OpenAPI document
is covered without editing the test. CI runs gofmt, `go vet`, staticcheck
and the 37 tests under `-race` on Go 1.24.

### The command line

`crates/relink-cli` builds `relink-cli`, which signs in with the device
flow and then manages links, domains, imports and stats over API v2. It is
a library (`relink_cli::run`, the whole program with its arguments,
environment and output passed in) and a ten-line `main` that runs it on a
single-threaded tokio runtime, so tests drive the real program in-process.

**Sign-in.** `relink-cli login --server URL` starts a device sign-in as
`relink-cli` (with `--scope` repeated to ask for less than the role
grants), prints `verification_uri_complete` and the user code, and polls
`/v1/auth/device/token` no sooner than `interval`, taking the longer
interval a `slow_down` names, waiting out a 429 or 503 and a dropped
connection, and stopping at `access_denied`, `expired_token` or the
request's expiry. The key it gets is written with the server, member,
workspace, scopes and expiry to `credentials.json` in `$RELINK_CONFIG_DIR`,
else `$XDG_CONFIG_HOME/relink`, else `~/.config/relink`: created with mode
0600 under a temporary name and renamed into place, so it is never
readable by others or half-written. `logout` deletes the file and says
that the key itself lives until it expires or is revoked on the console's
API keys page, since the API has no way for a key to revoke itself.
`whoami` reads the file; no output ever contains the key.

**Which key goes where.** `RELINK_API_KEY` wins over the stored key, and
`--server`, then `RELINK_SERVER`, then the stored server picks the server.
The stored key is sent only to the server it came from: naming another
server without `RELINK_API_KEY` is an error, not a request carrying the
key somewhere new. `--workspace` (or `RELINK_WORKSPACE`) becomes
`Relink-Workspace`.

**Requests** follow the SDKs' rules (see "The TypeScript client"): a 429,
503 or `idempotency_in_progress` is retried up to 3 times, waiting as
`Retry-After` says (seconds or an HTTP date) or with full-jitter backoff
from 250 ms, and a `Retry-After` over 30 s is reported rather than waited
out; a failed connection is retried only for a read or a keyed write;
every write sends a fresh idempotency key kept across its retries (or
`--idempotency-key`); an import sends none and is never retried; redirects
are not followed; each attempt has 30 s. `--if-match` sends `If-Match` on
changes and deletions, and the table view of a link or domain prints its
`etag` to use there. A path segment from the command line (a code, a
hostname) is percent-encoded, so `a/b` cannot reach another route.

**Commands.** `links list|get|create|update|delete`, `domains
list|get|add|verify|delete`, `imports create FILE` (CSV or NDJSON by
extension or `--format`, `-` for standard input) and `imports get ID`,
`stats CODE`, and `completions bash|zsh|fish`. `links list --all`
follows `next_cursor` to the end. `imports ... --wait` polls the job
every half second, backing off to five, then fetches it once more for the
failed rows, and exits 1 unless it succeeded with none. Output is a table
(`field  value` for one record) or, with `--output json`, the API's JSON
as the server sent it; `links list --all` joins the pages into one
`{"links", "next_cursor": null}`, and a delete prints `{"deleted"}`.
Errors go to standard error with the API's code, status and request ID;
the exit status is 0, 1 for a failure, 2 for a usage error.

**One table for parsing, help and completion.** Commands and flags are
declared once in `src/spec.rs`. The parser (`src/args.rs`) accepts flags
before or after arguments, `--flag=value`, repeated flags only where
declared, choices only from the declared set, and `--` to end flags; help
text and the bash, zsh and fish completion scripts are generated from the
same table, so nothing can be added to one and missed by the others. The
bash script is tested by running its completion function in bash.

No argument-parsing or completion crate is used: the table, the parser and
the three generators are about 800 lines with comments before their tests, smaller than
`clap` with its derive macros, and every dependency the CLI has (`reqwest`,
`tokio`, `serde_json`, `url`, `chrono`, `getrandom`) is already in the
tree through `relink-server`, so it adds no crate to `Cargo.lock`.

`src/tests.rs` runs every command against a scripted HTTP server and
checks what it sent and printed; `crates/relink-server/tests/cli.rs` signs
in against a real server, approving the code on the console page, then
uses the stored key for links (a stale `--if-match` refused with 412),
paging, stats, an import with a bad row, domains, a narrower sign-in that
cannot write, and a key from the environment.

### One contract for every client

Each SDK and the command line has unit tests of its own transport, but
nothing in those says the four agree with the server, or with each other.
`sdk/contract/cases.json` does: twelve cases, each a few steps naming an
operation (`create_link`, `update_link`, `list_links`, `import`,
`delete_domain`, ...), its arguments, and either the API error code and
status it must fail with or a pattern its result must match. Every client
has a small runner that maps the operations onto its own API and compares
the answer as JSON: TypeScript (`typescript.mjs`, on the built bundle),
Python (`python_runner.py`, under mypy `--strict`), Go (`go/`, its own
module on the SDK's) and the command line
(`crates/relink-server/tests/contract.rs`, through `relink_cli::run`).
CI's `sdk-contract` job starts a server on Postgres, makes a key with
`relink create-key` and runs the three SDKs on the oldest Node, Python and
Go they support; the command line's runs in the test job.

The cases cover what a client adds to raw HTTP: errors by code and status
(`not_found`, `already_exists`, `invalid_argument`,
`precondition_failed`, `idempotency_key_reused`), the ETag kept from a
read and sent back as `If-Match` (a stale one refused, a fresh one
accepted, on links and domains), an idempotency key that gives back the
first link, cursor iteration to the end with a small page size, list
filters, stats, CSV and NDJSON imports with failed rows, and domains.

Matching is deliberately loose in one way and strict in another. An
expected object names only the fields it cares about, so a server adding
a field breaks nothing, and `$includes` and `$excludes` test lists that
other runs share (domains). But lists are compared whole and in order,
numbers never equal booleans (Python's `True == 1` is guarded), and
`null` must be null or absent. The same 24 `matcher_checks` run in each
runner before any case, so four implementations of the rules cannot drift
apart unnoticed. A run puts a random token in every code, tag and
hostname it makes, so runs can share a server, a workspace and a key.

The command line can only send what it has flags for, so case bodies are
limited to those fields; its runner rejects anything else rather than
skip it. It shows ETags only in its table view, so its runner reads them
there. The runners poll an import every 200 ms, so CI's server runs with
the test harness's API rate (1,000 a second); the SDKs' handling of 429
is covered by their own tests.

### API v2 and its clients, start to finish

`crates/relink-server/tests/clients_walk.rs` runs a team from the command
line over API v2, on two instances sharing one database, with Grace
signed in to the console through an OpenID Connect provider the test runs.
The command line is the real program, `relink_cli::run`, with its own
configuration directory.

- `relink-cli login` against instance A prints the console page and the
  code; Grace opens it on instance B, sees `relink-cli` asking with that
  code and the team's workspace chosen, and approves. The command line's
  next poll gets a key for the team, stores it and never prints it.
- It adds the team's domain and prints the TXT record to publish; once
  the record is in DNS, `domains verify` proves it. It creates a link on
  the domain, and `links get` shows the link's ETag.
- Grace changes the link's destination in the console on B. The ETag the
  command line holds is now stale, so its `links update --if-match` is
  refused with 412 and the console's change stands; read again, the new
  ETag lets its change through.
- A program with the same key creates a link with an `Idempotency-Key` on
  A and retries on B: the retry is answered from storage with
  `Idempotent-Replayed: true`, the same body and ETag, and one link
  exists; the same key with another body is 422 `idempotency_key_reused`,
  and `If-None-Match` with the ETag is 304.
- On B, v1's answer for the link carries `Deprecation`, `Sunset` and a
  `Link` to `/v2/links/launch`, with the same body as v2's, which carries
  none of them, and neither does a redirect.
- An NDJSON import with a bad middle line: `imports create --wait` waits
  for the job, names line 2 and exits 1; the other two links are there.
- Five visits to the link on its domain, at both instances, go where the
  console sent them; `stats` prints exactly what `/v2/links/{code}/stats`
  answers.
- The audit chain holds the key's creation by Grace's session, then every
  change in order, each by the command line's key except the console's
  edit, and `relink audit-verify` checks it.
- `logout` deletes the stored key, which keeps working, as it says.
  Revoked on A's console, it is refused at once there, where the command
  line sends it; other instances follow within their key cache's 30 s.

The walk takes about 7 s, 5 of them the command line waiting out the
device flow's poll interval. `examples/demo.sh` step 14 does the same with
the release binary: Ada approves its code on the console, it changes a
link under an ETag (and is refused with a stale one), imports a CSV with
a bad row and reads stats, and curl shows a retried create replayed and
v1's deprecation headers.

### Versions and schedules

Every change to what a link does is kept as a numbered version, so a bad
edit can be undone and a campaign can be switched over at a set time
(`src/schedule.rs`, migration 0018).

**Snapshots are written by the database.** A version holds the link's
settings, the fields `PATCH` can change, as one JSON object built by the
SQL function `relink_link_spec(links)` from the row itself; the server
only reads it back, as `LinkSpec`. A snapshot therefore cannot drift from
the row it describes, and links that existed before the migration got
their version 1 from the same function, marked `migration`. Timestamps in
it are written in UTC with microseconds whatever the session's time zone,
so equal settings always give equal JSON.

**Recording a version** happens inside the transaction of the change,
after the row is written: one query compares the row's snapshot with the
stored snapshot of its current version (`links.version`). If they are
equal (a `PATCH` that sets what was already set, a schedule that enables
an enabled link), nothing is recorded and the version number stays. If
not, `links.version` goes up by one and the new snapshot is inserted with
the actor, how the change was made, and, for a rollback, the version it
restored or, for a scheduled change, its schedule. Versions beyond the
newest 100 are deleted in the same transaction, by primary key. The cost
is three statements on a write, none on the redirect path: the redirect
role's functions return `links.*`, which carries `version`, and nothing
else there reads history.

**A rollback** (`POST /v1/links/{code}/rollback` with `{"version": n}`)
locks the link, reads version `n` and applies all of its settings through
the same code as a `PATCH`. So it is itself a new version, history only
grows, a rollback can be rolled back, and everything a `PATCH` does
follows: health counters reset if the destinations changed, other
instances and the edge hear of it through the change notification and
the KV outbox, and the audit log gets `link.rollback` with the state before
and after. The settings are restored as they were stored, not validated
again: they were valid when written, and refusing to restore a version
because, say, its `expires_at` has passed would make undo unreliable
exactly when it is needed. A version the link no longer keeps is
`not_found`.

**Schedules.** `POST /v1/links/{code}/schedules` takes `run_at` (in the
future, within 10 years) and new destinations (`url` or `destinations`,
validated and normalised like a `PATCH`), `enabled`, or both. A link has
at most 20 pending schedules, counted under the link's row lock so two
concurrent requests cannot both take the last slot. `DELETE` on a
schedule cancels it if it is still pending (`failed_precondition`
otherwise); finished schedules are kept, so the list shows what happened.

Every instance runs the scheduler, which every `RELINK_SCHEDULE_POLL_MS`
(default 1000) reads up to 100 due pending schedules, oldest first, with
their link's workspace, through the partial index. Each is then applied in
a tenant transaction for that workspace: it takes the schedule's row lock
with `FOR UPDATE SKIP LOCKED` and re-checks that it is pending and due,
locks the link, applies the change through the `PATCH` path (version
source `schedule`, audit action `schedule.apply`, as the server) and marks
the schedule `applied` with the version it produced, all before one
commit. Another instance that reads the same schedule skips it while the
lock is held and finds it applied afterwards, so each change is applied
exactly once however many instances run; an instance that dies before the
commit leaves it pending for the next tick. The instance that applied it
drops its cached copy at once, the others on the change notification. A
database outage stops the tick and leaves due schedules pending, counted
in `relink_db_errors_total{op="schedule"}`; they apply on the first tick
after it ends. A change the server cannot read (a row edited by hand) is
marked `failed` with the reason instead of being retried forever, and
counted in `relink_schedules_failed_total`. Lock order is schedule, then
link, and nothing takes them the other way round: creating a schedule
locks only the link, cancelling only the schedule.

Scheduled changes are limited to destinations and `enabled` because those
are what a campaign switches at a set time, and a change chosen long in
advance must still be valid when it runs: an `expires_at` or a targeting
rule set months ahead could be in the past, or refer to a policy that has
changed, by then.

## The redirect path on the origin

### The cache

Links live in a fixed-capacity map split into 64 shards behind reader-writer
locks, keyed with SipHash under a random key so clients cannot aim codes at
one shard. Eviction is CLOCK (Corbató, "A Paging Experiment with the Multics
System"): a read sets a per-entry bit with a relaxed atomic store under the
shard's read lock, and an insert into a full shard sweeps a hand until it
finds a clear bit. Reads never take the write lock, which true LRU would need.

Freshness follows HTTP's stale-while-revalidate and stale-if-error
(RFC 5861), counted from when the entry was loaded:

| Age | State | What a request does |
|---|---|---|
| under the TTL (30 s) | fresh | serves it |
| under TTL + 5 min | stale | serves it and starts one background refresh |
| under TTL + 24 h | expired | waits up to 100 ms for a refresh, else serves it |
| older | gone | treated as a miss |

Codes the database does not know are cached as negative entries for 10 s,
and most never reach the database at all ("Codes that do not exist").
Strings that cannot be codes are refused before the cache.

A fourth state, *suspect*, covers entries that may describe a link as it was
before a change: a load that was in flight when the link was invalidated, or
everything cached before the change listener reconnected (notifications may
have been lost while it was down). A suspect entry is never served while the
database can answer; the request waits for a fresh load and falls back to the
old entry only on a database error. Without this, a link disabled while a
cache miss for it was in flight would keep redirecting until its TTL ran out.

### Coalescing, shedding and the breaker

A miss goes through a single flight (the pattern of Go's
[`x/sync/singleflight`](https://pkg.go.dev/golang.org/x/sync/singleflight)):
the first request starts the lookup in its own task, later ones for the same
code wait for it, and a client hanging up does not cancel it for the rest.
Lookups for different codes share 32 slots; a miss that cannot get one in
250 ms is answered 503, which keeps a flood of made-up codes from becoming a
flood of queries.

During an outage every lookup fails only after the 2 s query timeout. So
after any failed lookup the resolver stops trying on the request path for one
second: expired and suspect entries are served at once, misses are refused at
once. The first successful lookup closes the breaker. Once the database has
failed, cached links cost nothing extra, and when it comes back it sees at
most one probe per code per second per instance.

### Coherence between instances

Every change to a link (create, update, delete, health flip) runs
`pg_notify('relink_link_changes', '<id>:<code>')` in the same transaction, so
a notification is delivered exactly when the change commits. Each instance
listens and evicts the code. If the listening connection drops, every cached
entry becomes suspect when it reconnects.

The bound on serving a disabled link from the origin is therefore: zero on the
instance that made the change, the notification delay (milliseconds) on the
others, and, if the listener is down, until the entry is next used after its
30 s TTL plus one refresh round trip. If the database is also down, cached
entries are served as they were, by design, for up to a day.

### Read replicas

With `RELINK_DATABASE_REPLICA_URLS`, a cache miss is read from a streaming
replica instead of the primary. A replica may be behind, and the danger is
specific: a change is announced (or made on this instance), the entry is
evicted, and the reload brings the old row back from a replica that has not
replayed the change yet, to be cached for a TTL. So every read that could go
to a replica carries a *floor*, a position in the primary's write-ahead log
that whoever answers must have replayed.

- A link's floor is set when it is invalidated, by notification or locally.
  At that moment the commit's position is not known (a notification does not
  carry it), so the floor is *pending* and the link's lookups go to the
  primary. One background query, `pg_current_wal_lsn()`, resolves every
  floor marked before it was sent; a burst of changes costs one round trip.
  A mark made while that query is out waits for the next one. If the
  primary cannot be asked, floors stay pending: those links are read from
  the primary, the safe side. When the change listener reconnects, every
  link gets a pending floor, alongside every cached entry turning suspect.
- An API caller's floor (by API key or sign-in session) is set after each
  request that may have written (any method but GET, HEAD and OPTIONS,
  failed ones too, since a timeout can follow a commit): the primary's
  position once the request is done. With `synchronous_commit` on, the
  default, a commit has been flushed before it returns, so that position is
  past it. API reads go to replicas only with `RELINK_REPLICA_API_READS`;
  reads made for the server or an operator stay on the primary.

Each lookup on a replica returns, in the same round trip, the position the
replica has replayed (`pg_last_wal_replay_lsn()`; a server not in recovery
reports its own position, so the primary can stand in for a replica in
tests). A replica short of the floor is not believed: the primary answers.
The last position each replica reported is kept, so once it is known to be
far enough along nothing extra is asked; an API read that does not know
costs one query to the replica first. A replica that fails is passed over
for a second.

Floors are kept per instance, at most 16,384 of each kind. Floors every
replica has passed are dropped; if that is not enough, the rest fold into
one floor for all keys, which only sends more reads to the primary until the
replicas pass it. A caller whose next request lands on another instance
keeps read-your-writes by sending back the `Relink-Read-After` header its
write was answered with; a position beyond any the instance has seen is
treated as pending and resolved by asking the primary, so a made-up one
cannot hold reads to the primary. The KV sync, abuse checks and everything
else that must see the latest row read from the primary.

### Codes that do not exist

A made-up code misses the cache, and without help each one costs a lookup:
a flood of them takes the lookup slots from real misses. So each instance
keeps a cuckoo filter of every link key (`src/codefilter.rs`; Fan et al.,
"Cuckoo Filter: Practically Better Than Bloom", CoNEXT 2014): 16-bit
fingerprints in buckets of four, two candidate buckets per key, keys hashed
with SipHash under a random key. A table has a power of two buckets, built
for at most 80% load: 2.5 to 5 bytes per link (4 MiB for a million), and
one made-up code in about 8,000 is a false positive, which costs the lookup it would have cost
anyway. A cuckoo filter rather than a Bloom filter because it is smaller at
this false-positive rate and a check reads two cache lines, not one per
hash function.

The filter is built when the change listener connects: its size from the
planner's row estimate, then every key read in pages of 10,000 by ID, while
change notifications already insert into the new table. Each notification
inserts its link's key. Nothing is removed, since a notification does not say
whether the link was deleted; deleted codes stay as false positives until the
next build. A build happens on every reconnect, and when an insert finds the
table full (a relocation chain of 500 kicks failed), at twice the size; the
key that did not fit is kept aside, so nothing inserted is lost meanwhile.
Until a build has read every key, and from the moment the listener drops,
the filter answers nothing and misses are looked up as before.

A "no" from the table is not enough. A link created on another instance can
be requested here before its notification arrives: the creator has the
short URL as soon as the transaction commits. The *sync handshake* closes
that window. Each instance listens on a channel of its own,
`relink_sync_<random>`, on the same connection as the link changes. To
answer "no such code" it sends `pg_notify(<channel>, <n>)` and waits for
`n` to come back. Postgres delivers notifications in commit order, so by
then every transaction that committed before the sync was sent has had its
notification applied. Whoever asks for a new code learnt it after the
commit, so before the request arrived, so before the sync; the filter is
asked again and the answer is exact. Requests share syncs: a request needs
one numbered above every sync already started, and at most one is in
flight, so a flood of made-up codes costs one statement that touches no
table per round trip, however many codes. If the sync fails or does not
come back within 500 ms, the code is looked up. The answer is cached as a
negative entry like any other, so the same made-up code again costs nothing.

The filter's state is in /metrics (`relink_code_filter_ready`, `_keys`,
`_bytes`, `_syncs_total`, and `result="filtered"` on
`relink_cache_requests_total`). `RELINK_CODE_FILTER=false` turns it off.

### Regional origins

An origin far from the primary database serves redirects from memory and
misses from a replica in its own region, but a write it ran itself would
pay the distance to the primary once per statement: creating a link is a
dozen round trips (the tenant's settings, the quota, the code, the audit
chain, the outbox), each one inter-regional. With `RELINK_PRIMARY_ORIGIN`
set, the origin is a *regional origin*: every API request that may write
(any method but GET, HEAD and OPTIONS under `/v1/`, the edge's click
batches and leases included) is sent as it came, in one HTTP request, to
an origin in the primary's region, and the answer is passed back as it
came (`src/region.rs`). One long round trip instead of a dozen. Its
database settings stay as they were: the primary for background work and
for the change listener (a standby cannot `LISTEN`), the regional replica
in `RELINK_DATABASE_REPLICA_URLS` for reads.

What crosses is the request itself, with three changes. Hop-by-hop headers
are dropped (RFC 9110, section 7.6.1). The client's address, as this origin
determined it, is written into `RELINK_CLIENT_IP_HEADER`, which a regional
origin must have, and the primary's origins list the regional ones in
`RELINK_TRUSTED_PROXIES`: otherwise every client of a region would share
one address in the primary's per-address limits (key lookups, abuse
reports). The country and region headers are dropped unless this origin
believed them itself, since the primary now believes whatever this origin
sends. And `Relink-Forwarded` marks the request: an origin never forwards
a request that carries it, so two origins misconfigured to name each other
cannot pass a write back and forth (a client that sends it only gets its
write run on the origin it reached, slower but no less correct). Bodies
stream both ways: a 256 MiB import is never held here. The answer keeps
the primary origin's error body and request ID; this origin forwarded its
own ID, so both logs carry the same one.

Reads stay in the region and keep read-your-writes: the forwarded write
is answered with `Relink-Read-After`, and the regional origin records that
position for the caller (looking the key or session up in its auth cache,
without charging its rate limit again), exactly as for a write it made
itself. The position is beyond anything this origin has seen, so the
caller's reads go to the primary until the background query has learnt
where the primary's log is, then to the replica once it has replayed that
far ("Read replicas"). A primary origin that does not read from replicas
itself sends no position; the caller's reads are then held to the
primary's position as it is once the answer has arrived, which is past
the write, and so they are after a 502 or 504, when the write may have
been applied.

A write is never retried: once any of it has been sent it may have been
applied, and only the client knows whether repeating it is safe. If no
connection could be made within 2 seconds, nothing was sent, and the
answer is 503 `unavailable` with `Retry-After: 5`. If the primary origin
was reached and sent no byte for `RELINK_PRIMARY_ORIGIN_TIMEOUT_MS`
(30 s; a bound between bytes, not on the whole exchange, which may be a
long upload), the answer is 504 `gateway_timeout`; if the connection
failed, 502 `bad_gateway`; both say that the write may have been
applied. `relink_region_forwards_total{outcome}` counts `answered`,
`unreachable` and `failed`, and `relink_region_forward_duration_seconds`
times the primary origin's answers up to their headers.

### Connection poolers

Every instance opens its own pools (`RELINK_DB_MAX_CONNECTIONS` plus
`RELINK_DB_LOOKUP_CONNECTIONS`, per replica too), so many instances can
want more connections than Postgres should hold. A transaction-mode pooler
(PgBouncer, or one of its kind) in front of the database multiplexes them:
each transaction, or each statement outside one, gets whichever server
connection is free, and the next client gets it after. That breaks
anything left in a session. `RELINK_DATABASE_POOLER=transaction` says the
database and replica URLs go through such a pooler, and the server then
leaves nothing there:

- **Startup parameters.** The pooler refuses `options` and
  `extra_float_digits` at connect. Neither is sent: results come back in
  binary, where the float setting means nothing, and the statement timeout
  (`RELINK_DB_TIMEOUT_MS`), which otherwise rides in `options`, becomes the
  role's default in this database (`ALTER ROLE CURRENT_USER IN DATABASE ..
  SET statement_timeout`, which any role may do for itself), set after
  every migration run. Server connections the pooler opened earlier keep
  the default they started with until it replaces them.
- **The redirect role.** Lookup connections normally run as
  `relink_redirect` for their whole session: one round trip per lookup.
  Behind a pooler that role would stay on the server connection for the
  next client, so each lookup takes it in its own transaction instead:
  `BEGIN READ ONLY; SET LOCAL ROLE relink_redirect` as one round trip, the
  lookup, the commit. Three round trips to the pooler on a cache miss (and
  on a replica too); hits never reach the database. Tenant transactions
  already used `SET LOCAL` only.
- **Sessions of their own.** The migrator holds a session-level advisory
  lock, and `LISTEN` only hears a session that stays: both use
  `RELINK_DATABASE_DIRECT_URL`, the primary without the pooler, on a pool of
  at most two connections. Required with the pooler, refused without it.
  `pg_notify` itself is sent inside ordinary transactions and works
  through the pooler.
- **Prepared statements.** sqlx prepares each query once per connection
  under a name (`sqlx_s_<n>`) and keeps it, and a statement prepared on one
  server connection is unknown on the next. They stay named and cached:
  the pooler must keep prepared statements per client and prepare them
  again on whichever server connection the client gets (PgBouncer 1.21 and
  later with `max_prepared_statements` above 0). Unnamed statements are no
  way around it, since sqlx parses and executes in separate round trips
  that a pooler may give to different server connections. A pooler that
  does not keep them fails with "prepared statement does not exist" or
  "already exists"; the first such error is logged once with the setting
  to change, and the request answers `unavailable`.

When the pooler loses its server connection under a query ("server conn
crashed?") or cannot log in to the server ("server login has been
failing"), as while a standby is promoted, it answers with SQLSTATE
08P01. Errors of class 08, connection exceptions, count as the database
being unavailable, like an I/O error: 503 `unavailable`, and stale
entries served on error, never a 500.

`tests/pooler.rs` runs a server, a second instance and a replica through
PgBouncer 1.22 in transaction mode with four server connections for dozens
of concurrent clients, and checks that every server connection it is
handed runs as the connecting user; CI starts that PgBouncer.

### Point-in-time recovery

Replicas copy a mistake as faithfully as everything else: a bulk delete
or a bad migration reaches them in milliseconds. Recovery to a moment
before it needs a base backup older than the moment and every WAL file
since, which is what [examples/pitr/](../examples/pitr/) keeps, with no
tool beyond Postgres's own and coreutils. The archive is a directory (a
mounted volume or a synced bucket):

```
ARCHIVE/wal/000000010000000A0000003F.gz      one per WAL segment, plus .history and .backup files
ARCHIVE/base/20261220T031700Z/base.tar.gz     the data directory, with the WAL that makes it consistent
                             /backup_manifest
                             /backup.info     start_epoch, end_epoch, start_wal, timeline
```

- **Archiving** (`archive-wal.sh`, the `archive_command`). Each finished
  file is gzipped to a temporary name, fsynced, renamed, and the
  directory fsynced, so the archive holds a whole file or none: a short
  segment would pass for a real one and stop a restore early without an
  error. A segment is 16 MB, and a mostly idle one compresses to tens of
  kilobytes. A name already archived with the same contents is success
  (Postgres archives a file again after a crash between the copy and its
  own record of it); with different contents it is refused, so two
  clusters pointed at one archive by mistake cannot overwrite each
  other's history. Postgres keeps a refused file and retries it, and
  `pg_stat_archiver.failed_count` shows the refusals.
- **Base backups** (`base-backup.sh`). `pg_basebackup` with the WAL it
  needs streamed alongside, so a backup restores on its own, verified
  against its manifest before it is kept and renamed into place only when
  whole. It records the server's clock before and after: a restore to any
  time from `end_epoch` on may start from it. Before that, the backup is
  not yet consistent, and Postgres would refuse a stop point inside it.
  The clock is the server's, not the backup host's, because recovery
  targets are compared with commit times the server stamped.
- **Retention** (`prune.sh ARCHIVE DAYS`). To restore to the first second
  of the window, the newest backup that ended before it must stay, with
  all WAL from its start. So it keeps that one and every backup that
  ended inside the window, removes older ones, and removes WAL segments
  and backup history files named before the oldest kept backup's start
  (`pg_archivecleanup`). Timeline history files stay; recovery needs them
  to follow a timeline switch, and they are a few bytes each. With seven
  days and nightly backups, the archive holds eight base backups and
  seven to eight days of WAL.
- **Restoring** (`restore.sh ARCHIVE PGDATA TARGET`). The newest backup
  that ended by `TARGET` is unpacked into an empty directory and checked
  against its manifest again; then `recovery.signal`, `restore_command`
  (`fetch-wal.sh`), `recovery_target_time`, `recovery_target_action =
  promote` and `archive_mode = off`. Postgres replays every transaction
  that committed at or before the target and stops before the first one
  after it, so a restore to a second between two writes keeps the first
  and not the second. Archiving stays off in the restored cluster, so a
  trial restore never writes its new timeline into the production
  archive; turn it on when the restore becomes the primary. With
  `--start` the script waits until `recovery.signal` is gone and the
  control file says "in production", and prints the stop point from the
  log. A target past the end of the archive makes Postgres stop with
  "recovery ended before configured recovery target was reached"; the
  script prints that and fails, rather than handing back a database that
  silently lacks the last writes. A target before the oldest kept backup
  is refused before anything is written, with the earliest time the
  archive can still reach.

The origin needs nothing of its own after a restore: its cache and code
filter are built from the database when an instance starts. Clicks
counted after the target are gone with the rest. The edge's copies in
Workers KV are another matter. KV reconciliation (`RELINK_KV_RECONCILE_S`,
an hour) compares key lists, so keys of links the restore took away are
deleted and links it brought back are published again; but a link that
exists on both sides with different contents, `two` below, keeps its
newer copy at the edge until it is next written. Run `relink
kv-republish` once the restored database is serving to write every
published record to KV again.

`check-restore.sh` is the test, run nightly by
`.github/workflows/restore-check.yml` and on every change to the
scripts. It starts a cluster that archives through `archive-wal.sh`, runs
relink on it, takes base backup B1, creates link `one`, marks the
server's clock (T1), creates `two`, takes B2 and marks T2, then deletes
`one`, changes `two` and creates `three`. It stops the primary with an
immediate shutdown and deletes its data directory. Restores to T1 (from
B1), to T2 (from B2) and to the end of the archive are each started with
relink in front, and each link is followed: exactly the writes before
the target answer, as they were then. A target an hour past the archive
fails with Postgres's reason; archiving the same segment twice succeeds
and a different one under its name is refused. Last, `prune.sh` runs with
the clock eight days on: B1 and the WAL before B2 go, a restore to T1 is
refused with the earliest time left, and the end of the archive still
restores. Every second covered is restored the same way: from the
newest backup ended by then, through the archive.

### Failover

relink does not choose a new primary. Whatever promotes a standby
(Patroni, a managed service, an operator with `pg_ctl promote`) also moves
the address in `RELINK_DATABASE_URL`, as a DNS name, a virtual IP or a
proxy, and the instances follow it with nothing restarted:

- While nothing answers at that address, cached links keep redirecting
  (stale entries are served on error, "The cache"), and writes and
  uncached codes get 503. Each pooled connection to the old primary fails
  one query and is dropped; new ones go to the new address.
- The change listener reconnects to the new primary within its backoff
  (5 s at most). As after any reconnect, every cached entry turns suspect,
  every link's floor waits for the new primary's position, and the code
  filter is rebuilt, so changes made on either side of the failover reach
  every instance.
- A replica that was promoted keeps answering reads: a server not in
  recovery reports its own position as replayed.

Which writes survive is Postgres's decision. With
`synchronous_standby_names` naming the standby, a commit is acknowledged
only once the standby has flushed it, so every write a client was told
succeeded is on the new primary. With asynchronous replication the last
commits the standby had not received are lost. Positions the old primary
handed out may then be past the end of the new primary's log; reads held
to them go to the primary until its log passes them, the safe side. Log
positions of two timelines are not comparable, so a replica that had
replayed further than the standby that was promoted must be rewound
(`pg_rewind`) or rebuilt before an instance reads from it again.

`tests/failover.rs` is the test. It starts a primary and a synchronous
standby with the Postgres binaries, and two instances that reach the
primary through a proxy and read from the standby. Redirects of cached
links, and writers that read each link back with the position they were
given, run on both instances while the primary is stopped with an
immediate shutdown. After 1.5 s the standby is promoted and the proxy
moves to it. Every redirect is answered with the right destination
throughout; no read-back finds its link missing (unavailable while there
is no primary, never 404); every link whose creation was answered 201 is
on the new primary and redirects at both instances; an edit through one
instance reaches the other, and a link created after the failover is
found at once by the other's code filter. Locally, writes resume about
50 ms after the promotion.

### Scale-out, start to finish

`crates/relink-server/tests/scaleout_walk.rs` walks the week on a real
primary with a synchronous streaming standby (the pair `tests/failover.rs`
uses, now in `tests/common/pg_pair.rs`), the primary archiving its WAL
through `examples/pitr/archive-wal.sh` from a base backup taken by
`base-backup.sh`. Origin A is in the primary's region and reaches it
through a transaction-mode PgBouncer with four server connections (and
around it for migrations and its listener); origin B is a regional origin
that forwards its writes to A and reads from the standby. Both reach "the
primary" through an address that moves when the standby is promoted.

- With the standby's replay paused, ten links created at B are each
  forwarded once and written by A; the standby has none of them, yet
  alice reads each back at B and each redirects at B, all from the
  primary, none from the standby. bob, who wrote nothing, is answered by
  the standby.
- 300 made-up codes at each origin are answered 404 by the code filter
  with no more than two lookups, and ten links created through B
  redirect at once at A and at B. Once replay resumes, alice's reads at B
  go to the standby again.
- One of them is deleted and another changed through B, and a third
  link created, a moment after the primary's clock was read. The archive
  is restored with `restore.sh` to that moment, and an instance on the
  restore follows both to where they went before, and does not
  know the third.
- Two writers create links through B while the primary is stopped with an
  immediate shutdown; a second later the standby is promoted and the
  address moves. Writes in flight through the outage wait in PgBouncer
  and mostly succeed; the rest are refused with 503 (502 or 504 from B).
  Cached links keep redirecting at B throughout; every link B
  acknowledged is on the new primary and redirects at both origins; and
  both code filters, rebuilt from the new primary, answer again. Locally,
  writes through B are back within about a second of the promotion, and
  the walk takes 10 s.

The walk found two faults, fixed beside it: PgBouncer's 08P01 errors
during the failover were answered 500 ("Connection poolers"), and a
regional origin in front of a primary origin without replica reads lost
read-your-writes ("Regional origins").

### Targeting rules

`relink-core/src/rules_v2.rs` holds the rules engine both targets run:
an ordered list of `{"if": condition, "url": ...}` where conditions combine
`all`, `any` and `not` over country, ISO 3166-2 region, device, OS, browser,
preferred language, referrer host, a time window (instants, weekdays and
hours at a UTC offset) and query parameters. The first rule that holds picks
the destination; none falls through to the link's own destinations.

`compile` validates a list and flattens it into a decision list: one step
per leaf, each with a jump for true and one for false, so `all`, `any` and
`not` become jumps (`not` swaps them) and evaluation short-circuits like the
tree without a stack. Every jump goes forward, and a list holds at most 64
leaves over all its rules, so no visit tests more than 64. Each test is
bounded too: country lists are binary-searched, User-Agent and
Accept-Language reads stop at 512 bytes, and query strings at 64 parameters
within 2,048 bytes (a parameter crossing the limit is dropped, never seen
cut short). Facts are gathered once per visit and only those some leaf
reads, so a country-only list never classifies the User-Agent. On the
benchmark machine a one-leaf list takes about 26 ns and the worst case, 64
leaves all tested and every fact read, about 0.8 µs
(`cargo bench --bench hot_path -- rules_v2`).

`crates/relink-core/tests/rules.rs` checks the compiler against a naive
interpreter that walks the written tree recursively, computes every fact
up front, reads the time of day through chrono and decodes query strings
into new buffers. Each run generates 1,000 rule lists (about a fifth of them at
exactly 64 leaves, the bound) and 100 requests for each, 100,000 in all,
from small vocabularies so that rules often match, with random headers
mixed in and query strings that land around the parameter and byte limits.
For every request the compiled list, in all three forms it is loaded (by
the API, by the origin from a row, by the edge from the published decision
list), must pick the same rule and test the same number of leaves as the
tree walk: the decision list is short-circuit evaluation of the tree, so it
must stop exactly where the walk stops. Moving the query byte limit by one,
dropping the dot check from referrer subdomains or misreading a clock time
each makes it fail within seconds.

Links carry their rules as `rules` in the API (`POST /v1/links`,
`PATCH /v1/links/{code}`, where a list replaces the old one and `null` or
`[]` removes it). The server compiles every list it is given under the
destination policy, so a refused list is `invalid_argument` with the JSON
path of the part at fault (`rules[1].if.all[0].country[2]: "USA" is not a
two-letter country code`), and serde's own errors cover unknown leaves and
fields. A list that compiles is stored as written, with each rule's
destination normalised, in `links.rules` (migration 0016, a `jsonb` array
bounded to 64 KiB). It is part of `relink_core::model::Link`, so the
redirect role reads it with the rest of the row, audit entries show it,
and the edge gets it inside the link's KV record; the field is left out
of that record when a link has no rules.

On the redirect path a link's rules are compiled once. `Link.rules` is a
`RuleSet`, holding the written list and its compiled decision list. The
database column holds the written list, and the origin compiles it when it
loads a row into its cache; stored destinations are taken as the API
normalised them, so a destination policy made stricter later cannot make a
link unreadable. The KV record carries the compiled decision list instead
(`rules_v2::program`: `{"steps": [...], "urls": [...]}`), which the edge
loads after checking every promise the compiler makes (at most 64 steps and
32 rules, jumps forward and in range, value lists bounded, country lists
sorted). The edge therefore never links the compiler. Shipping it would
have cost about 19 KB of the gzipped Worker bundle, which is 249,224 bytes
with rules evaluated, under the 250 KB target (239,760 before). A record
published before this change holds the written list under `rules`, which
does not parse as a decision list, so the edge sends that link to the
origin until it is next published. `relink_core::rules::evaluate` runs them after the
disabled, expiry and country checks and before the link's destinations: a
matching rule sends the visitor to its URL with the link's status, no A/B
cookie, no health or fallback, and still takes a click (and a lease, for a
link with a click limit). Every answer from a link with rules is
`no-store`, whether or not a rule held, because a cache in between would
give one visitor's answer to the next.

Both targets pass the same facts. The origin reads `User-Agent`,
`Accept-Language`, `Referer` and the query string from the request, and the
country and region from `RELINK_COUNTRY_HEADER` and `RELINK_REGION_HEADER`,
believed only from `RELINK_TRUSTED_PROXIES`. The edge reads the country and
`regionCode` from Cloudflare's `cf` object and the rest from the request,
and when it forwards it sends all of them to the origin: the visitor's
query string on the URL, the three headers as received, and the region as
`cf-region-code` (set `RELINK_REGION_HEADER=cf-region-code` behind the
Worker). `crates/relink-edge/tests/rules.rs` generates links with random
rule lists over every leaf type and random visitors, answers each request at
the origin and at the edge (which forwards click-limited links to that same
origin), and checks that the responses are the same and that both are
`no-store`. A redirect a rule chose is counted as
`relink_redirects_total{outcome="rule"}`.

On the benchmark machine a cached link whose 64 leaves are all tested costs
about 2.2 µs in the origin handler, against about 0.96 µs for a link
without rules (`cargo bench --bench hot_path -- handler_cache_hit`).
Parsing and compiling that 64-leaf list takes about 38 µs
(`rules_v2_parse_and_compile_64_conditions`), which is why it happens once
per cached link and not per request.

### Deep links

`relink-core/src/deeplink.rs` holds both halves of mobile deep linking, and
both targets call it.

**Domain association.** A custom domain's `apps` setting names the iOS and
Android apps it belongs to (up to 8 of each). Team IDs are 10 letters or
digits, stored uppercase; bundle IDs and package names are checked for
their platform's syntax; each Android app lists 1 to 8 SHA-256 signing
fingerprints, accepted with or without colons and stored as uppercase pairs
joined by colons. A refused list names the part at fault
(`apps.android[0].sha256_cert_fingerprints[1]: ...`). The domain then
answers `/.well-known/apple-app-site-association` (and the legacy
`/apple-app-site-association`) and `/.well-known/assetlinks.json` with
`application/json`, cached for five minutes (Apple fetches the first
through its own CDN, Android the second when the app is installed), and
counts each as `relink_redirects_total{outcome="app_file"}` at the origin. The
Apple file lists each app under both `appIDs` with `components` (iOS 13
and later) and `appID` with `paths`, so every iOS version associates every
path; the domain only serves links, and an app can hand a URL it does not
handle back to the browser. A domain without apps for a platform answers
that file with its 404 page, and the default domain has neither. Both are
`relink_core::site::Target::AppFile`, read from the path before codes and
prefixes, and `apple-app-site-association` is a reserved word, so no code
can shadow it. The Worker does not parse the app list: the origin renders
both files into the domain's `host:` record (`EdgeDomain::publish`, which
leaves `apps` out of the published settings), and the edge serves them as
they are.

**App targets on links.** A link's `app` says where phones go instead of
its destinations: `ios.store_url`, the App Store page, and
`android.package`, `android.url` (the deep link, such as
`myapp://item/42` or an https app link) and an optional
`android.store_url`. Store URLs are validated and normalised like
destinations. A deep link must be `scheme://...` in at most 1,024
printable ASCII characters without `#`, with a lowercase scheme other than
`http` and the ones a browser would act on itself (`javascript`, `data`,
`file`, `intent` and the like); a refused part is named
(`app.android.url: ...`). The written form is stored in `links.app`
(migration 0017, `jsonb`, at most 8 KiB) and returned by the API.

`rules::evaluate` applies them after targeting rules and before the
destinations: a visitor whose User-Agent is iOS (iPhone or iPad) goes to
the App Store page, and an Android one to

```text
intent://item/42#Intent;scheme=myapp;package=com.example.app;S.browser_fallback_url=<store URL, percent-encoded>;end
```

which opens the app at `myapp://item/42` when it is installed and sends
the browser to the store URL, by default the package's Play Store page,
when it is not. A visit that reaches relink on iOS is one the app did not
take (with the domain's association file, an installed app opens the link
before the request is sent), so the store is the right answer there.
Crawlers, desktops and other systems follow the destinations, so link
previews show the web page. An app redirect keeps the link's status, sets
no A/B cookie, counts a click (and takes a lease for a limited link), is
counted as `relink_redirects_total{outcome="app"}`, and, like every answer
from a link with app targets, is `no-store`.

The redirect path never builds an intent per request. `Link.app` is
`AppTargets`, the two `Location` values, compiled when the origin loads
the row; a stored part that fails the API's checks (a row edited by hand)
compiles to nothing rather than to a bad header. The KV record carries the
same two strings, as the list `[ios, android]` with `""` for a platform
that is not set, so the Worker reads a list of strings it already knows
how to parse. `crates/relink-edge/tests/rules.rs` generates links with app
targets among its rule lists and checks that origin and edge answer every
visitor alike; `crates/relink-edge/tests/domains.rs` does the same for the
association files on random domains.

Fitting this into the Worker took two changes to what it parses. Records
carry compiled forms only, as above. And `Link.expires_at` is now read with
chrono's strict RFC 3339 parser instead of its `FromStr`, whose general
format parser was about 2 KB of the gzipped bundle; every record is
written by chrono, so the strict parser reads them all. The bundle went
from 249,224 to 241,476 bytes gzipped.

### Protected links

A link can ask for a password, for consent, or both, before it redirects
(`protection` in the API; `relink-core/src/gate.rs` has the pages and the
cookie, `relink-server/src/protect.rs` the rest). Disabled, expired and
geo-blocked links answer as they would without it: the page only comes in
front of a redirect. Until the visitor holds a grant, `GET /{code}`
answers 200 with an interstitial: a password field, the link's consent
text, or both, and one button. The form has no `action`, so it posts to
the page's own URL with its query string and any path prefix. When the
origin accepts it, it answers 303 back to that same URL with a grant
cookie, and the visitor's browser asks again and is redirected as usual:
rules, app targets, A/B assignment, click limits and click counting all
happen in the one place they always do. Nothing about the destination is
in the page, and a protected link's answers are never cacheable.

**Passwords.** They are 4 to 256 bytes without control characters, and
stored only as an argon2id hash in PHC form (`links.password_hash`,
migration 0019): 19 MiB of memory, two passes, one lane, a 16-byte random
salt, the OWASP baseline. argon2 is the one dependency added for this,
because a password hash for a secret people choose must be memory-hard; a
fast hash such as SHA-256 would let anyone who reads the table try
billions of guesses a second. Hashing runs on tokio's blocking pool, at
most two at once, so it can take at most 38 MiB however many requests
arrive, and never stalls the async workers. Verification uses the
parameters stored in the hash, so raising them later keeps old passwords
working. The hash never leaves the server: `Link.protection` serialises
`password: true` without it, which is all the API, the audit log and the
version history see. Protection is not part of a link's versions at all,
so a rollback leaves it as it is and no snapshot keeps an old hash.

**Attempt limits.** Every password check first takes one of the link's
attempts for the hour (`max_attempts`, 1 to 1,000, 10 by default) from
`link_password_attempts`, through `relink_password_attempt`, which locks
the link's row for the decision, so instances racing for the last attempt
cannot both win. A right password gives its attempt back
(`relink_password_refund`), so the limit counts wrong ones, and since the
attempt is taken before hashing, an attacker can make the origin compute at
most `max_attempts` hashes per link per hour. With the attempts used up, a
form answers 429 with `Retry-After` until the hour from the first attempt
is over, without hashing, and the page says how long to wait. The limit
is per link, not per visitor: a guesser can lock a link's legitimate
visitors out for an hour, but cannot get around it by changing address,
and an owner can raise the limit, which applies at once. The trade suits
links whose password is shared with a known group; a per-address limit
would be the other choice, and belongs with the threat model of week 43.

**Consent.** The consent text (1 to 1,000 characters, trimmed, newlines
kept, other control characters refused) is shown as escaped plain text;
the form carries `consent=yes`, and a submission without it is asked
again (400). With a password as well, both are on one page and both are
needed.

**Grants.** The cookie is `rl.<code>` (`.` is not a code character, so it
never meets an A/B cookie), `HttpOnly; SameSite=Lax; Path=/`, `Secure`
unless `RELINK_COOKIE_SECURE=false`, with the value
`<expiry in unix seconds>.<tag>`: the first 16 bytes of HMAC-SHA256, under
the cookie key, over the link ID, a digest of the password hash and the
consent text, and the expiry. A grant lasts 12 hours with a password and
30 days for consent alone. It cannot be moved to another link, extended,
or kept across a change: a new password or new consent text changes the
digest and revokes every grant at once, with nothing stored per visitor.
`Path=/` lets one grant cover `/abc` and `/campaign/abc` on a custom
domain.

**The pages.** Both the interstitial and the preview are a few hundred
bytes of HTML with one inline style sheet, under
`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none';
form-action 'self'; frame-ancestors 'none'`, with `no-store`, `nosniff`
and `Referrer-Policy: no-referrer`. They run no script, so a visitor
without JavaScript gets the same page, and they cannot be framed for
clickjacking. A form is read only as `application/x-www-form-urlencoded`
(415 otherwise) and only up to 4 KiB (413).

**Previews.** `/{code}+`, and `/{prefix}/{code}+` on a custom domain, is
the link's preview page (`site::Target::Preview`): the link's path and
where this visit would go, decided by `rules::evaluate` exactly as the
redirect would be (so a link with targeting rules previews the visitor's
own destination), with a note when an A/B split has more than one, and a
Continue link to the short link itself. It sets no A/B cookie, takes no
click lease and counts no click (`outcome="preview"`). A disabled, expired
or geo-blocked link answers its usual 404, 410 or 451, and a protected
link's preview says only that it is protected. Only GET previews; a POST
to one is 405.

**At the edge.** A protected link is published to KV with
`Protection::published` in place of its protection: whether it asks for a
password, its attempt limit and consent text, and, as `tag`, the
`Protection::tag` its grants are signed over. The password hash is never
serialised. The tag is a digest of the hash, whose salt never leaves the
origin, so it cannot be used to test guesses; it changes with the
password or the consent text, as grants do. With it the edge answers the
link the way the origin does, through the same `relink-core` code: the
link is evaluated first, so a disabled, expired or geo-blocked one
answers as it would without protection; a visitor without a valid grant
cookie gets `gate::gate_page`, the same bytes and headers as the origin's,
with no click, no A/B cookie and nothing taken from a click counter; and a
visitor whose `rl.<code>` cookie `Signer::verify_grant` accepts (the
Worker's `COOKIE_KEY` is the origin's `RELINK_COOKIE_KEY`) is redirected at
the edge, by the link's rules and app targets, with a click, exactly as a
link without protection. The Worker forwards a POST, only as a form of at
most 4 KiB, to the origin unread, with the visitor's facts as for a GET:
only the origin holds the hash, counts wrong guesses across instances and
issues grants. A protected record without a well-formed tag goes to the
origin, since the edge could never accept the grant the origin issues for
it. Previews of links in KV, protected ones included, are rendered at the
edge by the same `gate::preview` the origin calls.

Until week 7 a protected link was not published at all, which also kept
a Worker older than protected links (week 3), which would not know the
field, from redirecting past it. Upgrade such a Worker before the origin.

**Metrics.** `relink_redirects_total` counts `gate` (a page shown),
`gate_accepted`, `gate_rejected` (a wrong password or missing consent),
`gate_locked` and `preview`.

### A routed link, start to finish

Week 3's features meet on one visit, in this order, at the origin and at
the edge alike:

1. **Which link.** `site` reads the path on the host: a code, a
   `/{code}+` preview, or on a custom domain one of its app association
   files, which are answered from the domain's record without a link.
2. **May they.** A protected link shows its password or consent page
   until the visitor holds a grant cookie for its current password and
   text. Only the origin holds the hash, so the edge forwards these.
3. **Is it live.** Disabled, expired, click-limited and geo rules answer
   as they did before.
4. **Targeting rules.** The compiled decision list runs over the visit's
   facts; the first rule that holds picks the destination.
5. **App targets.** With no rule holding, iPhones and iPads go to the App
   Store and Android browsers to the intent URL with its store fallback.
6. **Destinations.** Everyone else gets the link's own destinations, with
   A/B and health checks as before.

Any answer from steps 4 and 5, or from a link that has either, is
`no-store`, so no cache keeps an answer meant for another visitor. Edits,
rollbacks and applied schedules all go through the `PATCH` path. They
update the cache on every instance, notify the other instances and queue
the KV record, so the next visit at either target sees the new version.

`tests/smart_links.rs` walks this on two instances, with the edge's
request logic in front of them reading what the KV sync published:

- a verified domain's association files
- a link with rules over every kind of fact and app targets, giving 16
  visitors the same answer from either instance and the edge (the edge
  answers all of them itself)
- an edit, a schedule both schedulers race to apply, and a rollback, each
  followed by the edge
- a password and consent page that the edge never holds, wrong guesses
  limited across instances, and a grant that works at both
- previews, and the audit chain verified by the binary

Step 7 of `examples/demo.sh` shows the same from the command line.

## Click limits without a write per click

This is escrow (O'Neil, "The Escrow Transactional Method"). Each instance
reserves a block of clicks with one call to `relink_reserve_clicks`
(migration 0014) and spends it from an atomic counter. The function locks
the row, then updates the version it locked:

```sql
SELECT clicks_reserved, max_clicks INTO reserved, lim
  FROM links WHERE id = p_link FOR NO KEY UPDATE;
-- 0 when there is no limit or nothing is left
grant_n := LEAST(p_max_lease, GREATEST(1, (lim - reserved) / 8), lim - reserved);
UPDATE links SET clicks_reserved = reserved + grant_n WHERE id = p_link;
RETURN grant_n;
```

This used to be one `UPDATE ... FROM (SELECT ... FOR NO KEY UPDATE)` that
joined the row to a locked copy of itself. Under load, with click flushes
holding key-share locks on the row through their foreign keys, two
reservations could deadlock: the outer update waited a second time for a
tuple lock that the next reservation already held while waiting on the
first (#76). Locking and then updating as separate statements, inside one
function call, waits at most once and still costs one round trip.
`NO KEY UPDATE` rather than `UPDATE` keeps reservations from queueing behind
those flushes.

The row lock serialises reservations, and a grant never exceeds what is
left, so the grants sum to at most `max_clicks`. A redirect is served only
after taking one unit of a grant. Clicks served ≤ clicks reserved ≤
`max_clicks`: the overshoot is zero.

What it costs is undershoot. An instance that dies keeps its unspent lease
forever. Lease size is `min(max_lease, max(1, remaining / 8))`, up to 100
clicks early on (one round trip per 100 clicks) and shrinking to single clicks
near the end, so a crash late in a link's life loses little. Shutdown, link
updates and idle sweeps hand unspent clicks back. Measured with three
instances and 180,000 requests for a 100,000-click link: 100,000 served, and
99,996 when one instance was killed with SIGKILL mid-run.

If the lease is empty and the database cannot be reached, the click is
refused with 503; serving it might exceed the limit. After a failed
reservation the limiter waits a second before asking again, so clicks are
refused at once instead of queueing behind a timeout. During shutdown it
stops reserving before it hands everything back.

One race needed care. Updating a link retires its local lease and returns
the balance. A refill in flight at that moment adds its grant to the retired
lease and then re-checks the retired flag; the retirer sets the flag before
swapping the balance out. With sequentially consistent operations on both
sides at least one of them sees the other, so nothing is stranded. The
property test in `limiter.rs` drives this with random invalidations, and
removing the re-check makes it fail.

## The edge

### What it serves and what it passes on

The Worker looks up `link:<code>` in KV (read with a 60 s colo cache) and
evaluates it with `relink-core`. It answers itself when the record exists:
redirects, 404 for disabled links, 410 for expired ones, 451 or the fallback
for geo-blocked visitors, taking a click from the link's counter first when
it has a click limit ("Click limits at the edge" below). It forwards to the
origin, without following redirects, when the record is missing (KV may not
have caught up with a new link), when KV fails, and for a limited link whose
counter cannot admit the click. A protected link's page is shown, and a
visitor holding its grant redirected, at the edge, and a POST (a protected
link's form) is forwarded unread ("Protected links" above). The country and
region come from Cloudflare's `cf` object,
which clients cannot set; the visitor's address from `CF-Connecting-IP`. They
are passed to the origin, which believes them because the edge is in its
`RELINK_TRUSTED_PROXIES`, with the visitor's query string, `User-Agent`,
`Referer` and `Accept-Language`, so targeting rules decide there as they
would have at the edge.

Each isolate keeps the link records it has parsed, by KV key
(`logic::Parsed`: at most 256 records and 2 MiB of text, oldest dropped
first). An entry is reused only while KV returns exactly the text it was
parsed from, so a hot link costs a string comparison instead of a parse,
and a changed record is parsed afresh on its first read: the cache can
never answer with something KV no longer says.

### Custom domains at the edge

Both sides read the host the same way, with `relink_core::host`:
`custom_host` drops the port and a final dot and returns `None`, meaning
the default domain whatever domains exist, for a missing `Host`, an IP
address, a single label, a malformed port or the default host itself
(`RELINK_PUBLIC_BASE_URL`'s host at the origin, `DEFAULT_HOST` in the
Worker). Anything else might be a verified domain, compared in lowercase.

KV holds three kinds of record (`relink_core::wire`):

| Key | Value | Written while |
|---|---|---|
| `link:<code>` | the link, or its tombstone while it is taken down ("Reports and takedowns") | the link exists on the default domain |
| `link:<host>/<code>` | the link, or its tombstone | the link exists on the verified domain `<host>` |
| `host:<host>` | `{"id": <domain id>, "settings": {...}, "files": [<apple-app-site-association>, <assetlinks.json>]}` (settings left out while they are the defaults, `apps` always; `files` left out without apps) | `<host>` is a verified domain |

Hostnames and codes never contain `/`, so no two records share a key, and
only canonical keys parse (`KvKey::parse`): lowercase hostnames the
`domains` table accepts and plausible codes.

For a host that might be a custom domain the Worker reads
`link:<host>/<code>` first. When it is missing, `host:<host>` decides: a
verified domain without that code goes to the origin (KV may not have the
link yet, and a custom domain must never fall back to the default domain's
link of the same code), while a host that is not a domain is the default
domain, read from `link:<code>`, exactly as the origin routes it. A failed
read or a record that will not parse goes to the origin. So a link on a
custom domain costs one KV read, the same as a default-domain link
requested on `DEFAULT_HOST`; only default-domain links requested on other
hostnames cost three. The record for the host is read only on a miss
because a hit already proves the domain is verified: domain links are
published only while their domain is.

A domain's settings are in its record. `/` and paths that are not a plain
code read the record first (one read), then the link they name (a second):
`/campaign/abc`, or `/ABC` on a case-insensitive domain. The root redirect
and the domain's 404 page for paths that cannot be a code are answered at
the edge from the record alone. A link found by the one-read path reads
the record only if it needs the domain's 404 or 410 page. Codes the domain
may have but KV does not still go to the origin, which answers with the
same page.

A Worker cannot set `Host` on a fetch, so when it forwards to the origin
it names the visitor's host in `x-forwarded-host`. The origin routes by the
first value of that header when the peer is in `RELINK_TRUSTED_PROXIES`,
and by `Host` otherwise. A visitor gains nothing by sending it: `Host` is
theirs to choose anyway. The Worker forwards the host part it routed by
itself (`relink_core::host::host_part`: no port, no final dot), not the
raw header, and nothing when there is none. Forwarding the raw value let a
`Host` of `a.example.com,b.example.com`, which the edge reads as the
default domain, reach the origin as `a.example.com`; the property test
below found it.

`crates/relink-edge/tests/domains.rs` checks that the two agree on every
domain decision. Each case generates verified domains with random settings
(root redirect, pages, prefixes, case rule) and links on them and on the
default domain (live, expired, disabled, click-limited), loads them into
an origin `App` and into the KV records the sync would publish, and sends
random `Host` values (any case, ports, final dots, IP literals, unknown,
listed and malformed hosts) and paths (prefixes, mixed case,
percent-encoding, junk) to both: to the origin directly, and to the edge,
which forwards what it cannot answer to that same origin from a trusted
address. Status, `Location`, content type, security headers and body must
be equal. The one allowed difference is the default domain's `/` and
multi-segment paths, which the origin answers as unknown API paths and the
edge, which serves no API, with its plain 404. A second test pins the
cases the edge must answer itself, so the property cannot pass by
forwarding everything. The `host` fuzz target feeds arbitrary bytes to the
`Host` reader, the forwarded value, the origin's routing, hostname
validation for new domains and path reading on a custom domain, and checks
that they agree.

With `RELINK_KV_ZONE_ID` set, the sync also manages the zone's custom
hostnames (Cloudflare for SaaS), which is what routes a domain's traffic to
the Worker and gives it Cloudflare's certificate. Syncing `host:<host>` for
a verified domain first makes sure the hostname is registered (looked up by
name, created with HTTP validation if absent), then writes the record; for
a domain that is gone it deletes the record, then removes the hostname. A
failure at either step fails the whole entry, which is retried. The same
API token is used, so it then needs custom hostname edit rights on that
zone. Without a zone ID the operator routes custom domains to the Worker
by other means, and the KV records work the same.

### Getting records into KV

The origin publishes through a transactional outbox (Chris Richardson,
["Pattern: Transactional outbox"](https://microservices.io/patterns/data/transactional-outbox.html)).
Every link change inserts the link's KV key into `kv_outbox` in the same
transaction, and verifying or deleting a domain inserts its `host:` key, so a
committed change cannot be forgotten. Migration 0013 turned the outbox from
codes into whole KV keys (and prefixed the entries already queued), with a
check that every entry is a `link:` or `host:` key. A worker claims due
entries with `FOR UPDATE SKIP LOCKED`, reads the current state (the link by
domain and code through the redirect role's lookup, or the verified domain
by hostname), and PUTs its JSON to the Cloudflare KV REST API, or DELETEs
the key if the record is gone. A key relink would never write is deleted. The entry is
removed only after KV accepted the write and only if it was not re-queued in
the meantime. A failed write pushes the entry's next attempt back
exponentially, from 1 s up to 10 minutes. Queueing a key again does not make
it due while an instance may still be writing it: the entry keeps the end of
its claim's backoff, but never more than 10 s ahead, so a change after
several failures is not held for minutes. Otherwise a second instance could
claim the key, write the newer record, and have the first instance's older
write land after it with nothing left in the outbox to correct it. The worker wakes on the same change
notifications the caches use, and polls once a second as a fallback.

An outbox only covers changes made through relink. Keys deleted by hand, or a
namespace restored from an old copy, are caught by a reconciliation that runs
at start and hourly: it lists every `link:` and `host:` key in KV, walks every
published link (default domain and verified domains, 5,000 at a time in
domain and code order) and every verified domain, and queues the
differences. It compares key sets, not values; stale values are the outbox's
job. With a zone configured it also lists the zone's custom hostnames and
queues every verified domain missing there, so a hostname deleted in the
dashboard comes back. It never removes a hostname on its own: the zone may
hold names relink did not add. If the hostname list fails, the whole
reconciliation fails and runs again on the next tick, rather than queueing
every domain. Domains verified before migration 0013 are published by the
first reconciliation after it.

After a point-in-time restore, or after the KV namespace is restored from an
old copy, a key that exists on both sides can still hold older contents, and
reconciliation does not look at contents. `relink kv-republish` repairs that:
it queues every published link and every verified domain's `host:` key, in
pages of 5,000, and prints `queued=N`. The running workers then write each
record again with a new version, which the edge also hears of through the
invalidation channel. Run it once the restored database is serving; it adds
one KV write per published link, so on a large namespace the workers take a
while to drain it, at the rate they always write.

Disabled links are published with `enabled: false` rather than deleted, so
the edge answers 404 itself instead of asking the origin every time. Publishing
is off unless `RELINK_KV_ACCOUNT_ID`, `RELINK_KV_NAMESPACE_ID` and
`RELINK_KV_API_TOKEN` are all set. The token only ever goes to
`RELINK_KV_API_BASE`, which must be https.

### Consistency between KV and Postgres

KV is eventually consistent. Cloudflare's documentation puts propagation of a
write to other locations at up to about 60 seconds, and our reads cache in the
colo for 60 seconds, which fits inside that. So, for links the edge serves:

- A change (disable, new destination, new geo rule, health flip, delete,
  takedown) stops the old record being served within the outbox delay
  (under a second normally) plus the time an isolate takes to hear of it
  (under two seconds) when the Worker has its invalidation hub ("Invalidation
  at the edge" below): until KV has the new record there, requests for it go
  to the origin. Without the hub, or while it cannot be reached, the change
  reaches a given location within the outbox delay plus about 60 seconds,
  and a disabled link can keep redirecting at the edge for roughly a minute
  after the origin has stopped serving it.
- If writes to the KV API keep failing, the edge keeps serving the last record
  it received until a retry succeeds. The outbox guarantees the write happens
  eventually, not when. An operator who cannot wait can point traffic at the
  origin directly.
- Expiry is exact at the edge: the record carries `expires_at` and the
  Worker compares it with its own clock.
- Click limits are exact at the edge as well: limited links are admitted by
  a Durable Object holding a lease from the same store as the origin's
  ("Click limits at the edge" below), never by an isolate. A limit changed
  in the database applies at once to new grants; a counter still holding a
  lease taken under the old limit hands it back when the link's new record
  reaches it, so a lowered limit can be exceeded only by what that one
  counter held, for as long as the record takes to arrive.
- A new link is served by the origin until its record arrives.

### Invalidation at the edge

KV's propagation and the colo cache are the slow part of a change, and
waiting them out is wrong for a delete or a takedown. So every record the
sync publishes leads with a version, `{"rv":<n>,...}`
(`relink_core::wire::versioned`): each time a key is queued in `kv_outbox`
it takes the next number of the `kv_record_version` sequence (migration
0034), so a later change to a key always carries a larger version, and the
record written for the entry carries the entry's. Readers of the record
ignore the field, and a record without one is version 0.

With `RELINK_EDGE_INVALIDATE_URL` set (it needs `RELINK_EDGE_TOKEN`), each
round of the sync, after writing its records to KV, pushes their keys and
versions (deletes included) in one `POST /.relink/invalidate` to the Worker,
authorised with the edge token; codes never contain `.`, so the path is
never a link. A round's entries are finished only once the push has
succeeded as well, so a refused push leaves them queued: they are written
again and pushed with the same versions on the next attempt, and
`relink_edge_invalidation_errors_total` counts the failures.

The Worker hands the batch to one Durable Object for the whole Worker
(`crates/relink-edge/src/invalidate.rs`, class `InvalidationHubObject`,
binding `INVALIDATIONS`), which numbers the entries, holds them, and stores
each batch and its numbering before answering. It keeps entries for five
minutes, longer than KV's propagation and the colo cache together, after
which KV says what they said; it refuses keys relink never writes. A hub
restored from storage keeps its numbering, and one whose storage is gone
starts a new epoch, so an isolate asking with the old one is sent
everything. Past 100,000 entries the oldest go early, and an isolate that
had not seen them is told the newest version among them (`floor`) and
distrusts every record up to it for five minutes: slower, never wrong.

Each isolate keeps a `View`, the newest version it has heard of per key,
and asks the hub for the entries after the last one it saw
(`GET /since?epoch=..&seq=..`) at most once a second: in the background
while it serves, and before serving when its view is more than 3 seconds
old (a new isolate, or one that sat idle), waiting up to a second for the
answer. KV reads go through `Checked`, which reads a record older than the
version the view holds for its key as a failed read, so the request goes to
the origin, which answers from the database. Checking costs nothing while
the view is empty and a few byte comparisons and a binary search
otherwise: the version is read from the front of the text, not parsed.

So a change applies at the edge once the outbox has written it and the
isolate has asked: a delete or takedown committed at time t is not served
from an old copy after about t + 1 s (outbox) + 1 s (poll) plus two round
trips. Without the binding, or while the hub cannot be reached, isolates
serve what KV says, as before: the channel only ever sends more requests to
the origin, never fewer, and never stops the edge answering. The price is
one Durable Object request per active isolate per second, all to one
object.

`crates/relink-edge/src/invalidate.rs` tests the hub and the view natively:
numbering, storage and restore, expiry, the cap and its floor, bad pushes,
failed writes, late and out-of-order answers, and when an isolate asks.
`crates/relink-edge/tests/invalidation.rs` serves a deleted and a taken-down
link from a colo whose KV keeps the old copies, with an isolate answering a
request every 50 ms: neither is served at the edge from a second after the
push on, an unrelated link stays at the edge throughout, and the takedown's
tombstone is served at the edge again once KV holds it. `tests/kvsync.rs` in
the server checks the versions and pushes against Postgres, including a
push refused and retried.

The hub, the view and their glue add 26.3 KB to the gzipped Worker bundle
(303,094 to 329,395 bytes).

### Click limits at the edge

A click-limited link is served at the edge by one Durable Object per link
(`crates/relink-edge/src/counter.rs`, class `ClickCounterObject`, binding
`COUNTERS`, named by the link's id). A Durable Object is a single instance
worldwide that handles one event at a time except where it awaits, so it is
the only holder of that link's edge lease. When the link's decision is a
redirect, the Worker asks the counter (`/admit?link=<id>&max=<max_clicks>`),
which answers 200, 410 or 503. 200 serves the redirect with its click; 410
serves the 410 page the origin serves for a link at its limit, the domain's
own when it has one; 503, or a counter that cannot be reached, sends the
request to the origin, which admits it from its own lease. Disabled, expired,
geo-blocked and taken-down links are answered without asking. Without the
binding the Worker sends every request for a limited link to the origin, as
it did before.

The counter spends leases exactly like an origin process. It reserves up to
100 clicks with `POST /v1/edge/leases`, which calls the same `LeaseStore`
the origin's limiter uses, so the grant comes from the same row, by the same
`relink_core::lease::grant_size` rule, capped at `RELINK_LEASE_MAX`. The
origin's own leases and the counter's are drawn from one balance, and
clicks served at the edge and at every instance together never exceed
`max_clicks`. Callers that arrive while a reservation is in flight wait for
it and share its grant, so a burst costs one round trip, and a cancelled
request cannot leave the counter waiting forever (its busy mark is a guard
cleared on drop). After a grant of 0 it answers 410 for 30 seconds before
asking again (in case the limit was raised); after a failed reservation, 503
for a second.

What isolates could not offer is durability, and Durable Object storage
does. Every change to the balance is written (`"<remaining> <max_clicks>"`
under `lease`) before the click it admits is answered: writes are applied in
the order they are made and the runtime holds a response until the writes
before it are durable, so the stored balance is never more than what is
really unspent. An evicted object restores it when it is next created, and a
click whose write fails is refused (503, so the origin decides) rather than
served. A restart can therefore lose clicks, never serve one twice. The
same order applies to handing clicks back: the balance is zeroed in storage
first and only then returned with `POST /v1/edge/leases/release`, and if the
write fails nothing is returned, because storage still holds those clicks.
Clicks are handed back when a request carries a different `max_clicks` than
the lease was taken under (the link was edited), and when the lease sits
unused for 10 minutes: the object sets an alarm for then, and an object
woken only by its alarm reads its link id from its name.

`crates/relink-edge/src/counter.rs` tests the state machine natively: 1,000
clicks of a 1,000-click link served in 48 round trips, 2,000 concurrent
callers sharing reservations without passing 500, an object evicted every
seven clicks losing nothing, failed writes and failed hand-backs, a raised
and a lowered limit, idle return and a cancelled reservation.
`crates/relink-edge/tests/counter.rs` runs the edge's request logic with
counters that are evicted and restored at random, against the origin's real
lease endpoints and redirect handler sharing one store, with 900 requests
for a 300-click link split between edge and origin: exactly 300 are served,
the edge's 410 page equals the origin's, and a lowered limit hands the
counter's lease back.

The counter and its glue add 22.4 KB to the gzipped Worker bundle (255,040
to 277,455 bytes); most of it is the runtime's Durable Object bindings.

### Clicks from the edge

The Worker computes the same fingerprint as the origin (`relink-core`'s
`visitor::fingerprint`). Each click it serves is one message on the `CLICKS`
queue (Cloudflare Queues; `crates/relink-edge/src/ingest.rs`), sent through
`ctx.wait_until`, which keeps the isolate alive until the queue has stored
it. An isolate evicted a moment after answering has already handed its
clicks over, so a click is lost only if the queue refuses it, and then it is
posted to the origin directly, once.

The same Worker consumes the queue. The queue hands it up to 100 messages,
or what has arrived after 5 seconds, and `ingest::deliver` posts them to the
origin's `POST /v1/edge/clicks` as one batch whose id is
`wire::batch_id` of their message ids (the first 16 bytes of a SHA-256 over
the sorted ids), so the same messages make the same id in any order. The
origin checks a shared token in constant time and validates every click as
strictly as its own, the whole batch before anything else, so a refused
batch counts nothing. It then inserts the id into `edge_click_batches`
(migration 0033) with `ON CONFLICT DO NOTHING`, and only the request whose
insert lands queues the clicks; one that finds the id answers 202 with
`"duplicate": true` and counts `relink_edge_duplicate_batches_total`. An
insert the database cannot make is 503, and the batch is sent again later.
Ids are deleted after four days by the maintenance loop: the origin accepts
clicks from yesterday to tomorrow (UTC) only, so an older batch is refused
whatever the table says.

The queue delivers at least once, so the consumer decides per message:

- 202, new or duplicate: acknowledged.
- The origin unreachable, an answer lost, or a 5xx: the same batch, under
  the same id, is posted again after half a second and after one more
  second. A batch the origin counted but whose answer was lost is therefore
  recognised on the next attempt, nearly always within the same delivery.
- Still failing, or 401, 404 or 413 (which will not pass in a second): the
  messages are retried by the queue after 60 seconds, up to 100 times, and
  then go to the dead-letter queue `relink-clicks-dlq`, from which they can
  be replayed while their clicks are inside the origin's window.
- 400: some click is refused, which counts nothing. Each click is then sent
  alone under its own message's id, so one click the origin will never take
  (held in the queue past its window) cannot hold back the others; those
  refused alone are acknowledged and dropped, as are bodies that are not
  clicks.

The one way a click can be counted twice: the origin counts a batch, every
attempt within that delivery loses its answer, and the queue redelivers the
messages grouped with others, under a new id. That needs the origin to be
reachable for one request and then unreachable for three over 1.5 seconds,
at the moment of that batch. Closing it entirely would mean remembering
every click's message id instead of one id per batch of up to 100, a
hundred times the rows, for a window that narrow.

Without the `CLICKS` binding the Worker falls back to batching clicks per
isolate and posting them directly: the first click into an empty batch
schedules a send five seconds later, fifty send at once, and a batch lost
to eviction or a failed POST is gone (at most fifty clicks or five seconds
of one isolate's traffic).

`crates/relink-edge/src/ingest.rs` tests the consumer against a fake origin
that counts by id: a lost answer recognised on the next attempt, answers
lost every time retried by the queue and counted once when redelivered in
another order, which failures are attempted again at once and which are
left to the queue, a refused click not holding back the others, bodies that
are not clicks, a message repeated within a delivery, and groups larger
than a batch. `crates/relink-server/tests/edge_clicks.rs` drives 1,500
queued clicks into two origin instances on one database through a queue
that delivers groups of random size from random positions (so retried
messages return among others), with every fourth answer lost after the
origin replied and the database cut for four deliveries: each link's
clicks and unique visitors are counted exactly, the two messages that can
never be delivered are dropped, and the instances' `relink_edge_clicks_total`
sum to 1,500.

### Bundle size

The Worker is built with `worker-build --profile edge` (the `[build]`
command in `wrangler.toml`). The workspace's `edge` cargo profile is the
release profile at `opt-level = "s"`, and worker-build then runs wasm-opt
`-Oz` over the wasm-bindgen output (`[package.metadata.wasm-pack.profile.custom]`
in the crate's `Cargo.toml`), keeping the name section so a panic in the
logs names its function. The gzipped wasm is what Cloudflare's upload limit
counts and the raw wasm is what every new isolate compiles before its first
request, so both are worth keeping small; the request work itself is a few
microseconds of rules, URL checks and HMACs.

Measured on the Worker at this commit (gzip -9), and with the same
`relink-core` code compiled to wasm32-wasip1 and run under Node 22 for the
CPU cost:

| Build | wasm | gzipped | Rules, 64 conditions | Parse and compile 64 rules | Normalise a URL | Mint a click id |
|---|---|---|---|---|---|---|
| opt-level 3, wasm-opt `-O` (before) | 941,230 | 329,395 | 1.66 µs | 29.7 µs | 0.58 µs | 1.01 µs |
| opt-level 3, no wasm-opt | 1,090,091 | 340,289 | | | | |
| opt-level "s", wasm-opt `-Oz` (now) | 921,541 | 305,683 | 1.72 µs | 35.3 µs | 0.74 µs | 1.10 µs |
| opt-level "z", wasm-opt `-Oz` | 901,363 | 299,778 | 2.42 µs | 44.1 µs | 1.44 µs | 1.61 µs |

"s" saves 23.7 KB gzipped (7.2%) for 4% to 27% more CPU on the request
path; "z" would save 5.9 KB more but run up to 2.5 times slower, and fat
LTO saves nothing over thin here. wasm-opt `-O3` instead of `-Oz` is 0.9 KB
smaller gzipped and 0.8 KB larger raw. Dropping the name section would save
another 25 KB gzipped at the cost of anonymous stack traces; that, and
moving the edge's JSON off serde_json and its URL checks off the `url` and
`idna` crates (50 KB of the 584 KB code section is the `url` crate alone), is
the week 47 work towards the 250 KB target in ROADMAP.md.

CI builds the Worker the same way and runs `crates/relink-edge/check-bundle.sh`,
which fails when the gzipped wasm exceeds 310,000 bytes, the raw wasm
935,000 or the gzipped JavaScript glue 9,000 (today 305,683, 921,541 and
7,645). The budgets are ceilings a little above the current bundle, not
targets: a change that grows the bundle past one raises it in the same
commit and says why, so growth is always a decision someone wrote down. A
build that skipped wasm-opt is about 11% larger gzipped and fails too.
`crates/relink-edge/tests/bundle_budget.rs` checks that the script passes a
bundle within every budget and fails one over any single budget, measures
compressible output gzipped, treats a missing or empty build as an error,
and that `wrangler.toml`, the cargo profile, the wasm-opt setting and the CI
step agree.

### End to end

`crates/relink-server/tests/edge_walk.rs` walks the week on two
instances sharing one database, with an edge assembled from the Worker's
own parts the way `worker.rs` wires them: a colo copy of KV that only
catches up when the test says, the `Hub` behind an HTTP endpoint the
origins push every KV round to, an isolate's `View` asked inline or in the
background as the Worker asks it, one `ClickCounter` per limited link
spending leases from the origins' lease endpoints over HTTP and saving its
balance in storage that outlives it, and a click queue fed one message per
click and drained by `ingest::deliver`.

- Rules, app targets and a protected link's interstitial and grant are
  answered at the edge, each identical to either instance's answer; the
  form alone goes to the origin.
- A link with a click limit of 40 and a rule, visited in turn at the edge
  and at each instance until every one of them refuses, served exactly
  40 (14 at the edge, 13 at each instance) while its counter was evicted
  every fourth edge visit and the isolate every tenth, and the edge then
  answered with the origin's own limit page without asking the origin.
- With the colo still holding the old records, a delete at one instance and
  a takedown at the other stopped being served at the edge after about
  1.0 s (the outbox's poll, the push and the isolate's next question); a
  new isolate asked before serving and refused both too. Once the colo
  caught up the tombstone was answered at the edge with the origin's page.
- The queue, filled by four isolates since evicted, was delivered in groups
  of seven to both instances with every third answer lost after counting:
  every edge click was counted once, and each link's total equals the
  redirects visitors were given, at the edge or the origin.

A version of the test whose hub never answers fails at the 5 s mark with
both links still redirecting at the edge.

## Analytics

A redirect computes the click's dimensions and a visitor fingerprint, then
calls `try_send` on a bounded channel; a full channel counts a drop rather
than delaying the visitor. One flusher aggregates by `(link, hour, country,
device, referrer)`, keeps the raw events, and every second or 5,000 clicks
writes with `INSERT ... SELECT FROM UNNEST(...) ON CONFLICT DO UPDATE`
(see "Rollups" below for everything one write feeds). Rows are merged by
their stored key first, because Postgres refuses a statement that updates the
same row twice; a missing referrer is stored as `(direct)`, which no parsed
host can equal.

Writes go in transactions of at most 5,000 hourly count rows, 5,000 visitor
rows and 5,000 raw events, so a large backlog after an outage never needs
one statement that outlives the query timeout. On failure the batch is kept
whole and retried with backoff, and the rest stays pending, bounded by
`RELINK_CLICK_BACKLOG` rows; past that, clicks are dropped and counted. Raw
events take one entry per click, so they have their own bound,
`RELINK_CLICK_EVENT_BACKLOG`; past it a click still reaches every rollup and
only its raw event is dropped, counted in
`relink_click_events_dropped_total`. A batch the database refuses three times
for a reason other than unavailability is dropped and counted as `rejected`,
because retrying it forever would block every later click.

What counts as a click: a redirect to a destination, or to the fallback when
nothing is healthy. Geo refusals, expired and over-limit links show up only in
`relink_redirects_total` by outcome.

### Unique visitors without storing addresses

The fingerprint is `SHA-256("relink-visitor" | address | User-Agent
prefix)[0..16]` and never leaves memory. What gets stored is `HMAC-SHA256(salt,
link_id | fingerprint)[0..16]`, where the salt is 32 random bytes created on
first use for each UTC day and shared by all instances through
`visitor_salts`. This is the scheme Plausible describes in its
[data policy](https://plausible.io/data-policy).

Salts and the hashes made with them are kept for today and yesterday. Then
the hashes are rolled up into a count and the salt is deleted. After that,
nobody holding the database and the code can test whether a given address
visited (IPv4 is small enough to brute-force a hash with a known salt), and
including the link ID stops correlation across links within a day. A flush
delayed past that window keeps its click counts but drops its visitor hashes,
counted in `relink_visitors_dropped_total`; creating a fresh salt for the old
day would count those visitors twice. Unique visitors are therefore per day
only.

### Rollups

One flush transaction feeds everything at once, so the tables never
disagree about which clicks they hold:

| Table | Written as |
|---|---|
| `click_daily` | Upsert adding counts per link, day and dimension. |
| `click_hourly` | The same per UTC hour, with the link's workspace. |
| `workspace_usage` | The quota meter: the day's clicks added to the workspace's month. |
| `visitor_daily` | Visitor hashes, `ON CONFLICT DO NOTHING`. |
| `visitor_sketch_hourly`, `visitor_sketch_daily` | Sketches merged into the stored ones. |
| `click_events` | One row per click. |

The daily rows of a batch are its hourly rows added up by day, so the two
always agree, and both agree with the raw events per dimension; a test
checks that against Postgres.

**Idempotent on replay.** A batch gets 16 random bytes as its key when it
is formed, and its transaction starts with `INSERT INTO click_batches ...
ON CONFLICT DO NOTHING`. A failed batch is kept whole, with its key, and is
the first thing written on the next attempt. Most failures roll the
transaction back, and the retry simply writes it. But a connection can drop
after `COMMIT` reached the server and before its answer came back. Then the
retry finds its key, writes nothing and reports a replay
(`relink_click_batches_replayed_total`), so no count, quota or event is added
twice. Keys are kept a week (a batch is only ever retried by the flusher
that made it, which gives up at shutdown) and deleted by housekeeping.

**Lock order.** Next, the transaction takes `FOR KEY SHARE` on every link
the batch writes, in ID order, before it touches a rollup row. A link
delete takes the link first and then, through its cascade, the rows. A
batch that updated a link's existing daily row and only then locked the
link, through the foreign-key check of a new hourly row, took the same
two locks the other way round. Postgres broke that deadlock by failing
one side, and a delete that lost answered 500 (#101). `KEY SHARE`
conflicts only with deletes and key changes, so redirects, patches and
click reservations never wait for a flush.

**Visitor sketches.** Each batch builds, per link, a sketch for every hour
and every day it covers, and merges them into `visitor_sketch_hourly` and
`visitor_sketch_daily`. A plain upsert cannot merge, because the new value
depends on the stored one, so the transaction:

1. creates the missing rows empty with `ON CONFLICT DO NOTHING`, in key
   order, which also waits for any other flusher inserting the same key;
2. locks and reads the rows with `SELECT ... FOR UPDATE`, in key order;
3. merges here and writes the results back.

Concurrent flushers therefore lock the same rows in the same order: no
deadlock, and no flusher overwrites another's visitors. Eight flushers
merging into the same rows at once end with exactly the sketch of all
their visitors, in a test. Merging is idempotent too, but the batch key
already guarantees a sketch is merged once.

A sketch is fed `HMAC-SHA256(day's salt, "hll" | fingerprint)[0..8]`. This is
the same value for every link on a day, so sketches of different links merge
into the visitors of all of them: someone who clicked two links counts
once. The link ID is left out on purpose here, unlike `visitor_daily`. The
key is the day's salt, which is destroyed after two days, and a sketch keeps
at most 25 bits of each hash (see "Unique visitor sketches"). Across days a
returning visitor counts once per day, because the salt changes. That is the
same rule as the daily counts.

**Edge clicks** carry only their UTC day (`WireClick::day`). The origin places
such a click at the time it arrived, moved into the reported day if that is
yesterday or tomorrow. The edge sends within five seconds, so the hour is
right but for clicks sent across the hour.

**Retention.** Hourly rows and hourly sketches are kept for
`RELINK_CLICK_HOURLY_RETENTION_DAYS`, 92 by default (1 to 3,660). Daily rows
and daily sketches stay as long as their link. Housekeeping deletes at most
50,000 expired rows per table per minute, so a lowered retention drains
gradually and never holds locks for long.

**Cost.** Against a local Postgres 16, 100,000 clicks that are each a new
row in every table (a distinct referrer and visitor per click, the worst
case) drain in 7.9 s, in 20 transactions of about 0.4 s. Before this, when
only the daily tables and visitor hashes were written, the same clicks took
3.5 s. Raw events are the largest part. Typical traffic repeats its
dimension keys, so most clicks add to an existing hourly row and only the
raw event is new.

### Raw events and partitions

The daily aggregates answer one question each. To slice by any dimension
over any period, every click is also kept as a row in `click_events`
(migration 0020). The table is partitioned by range on `at`, one partition
per UTC calendar month, named `click_events_pYYYYMM`.

Retention is in whole months, counting the current one:
`RELINK_CLICK_EVENTS_RETENTION_MONTHS`, 13 by default, so a full year
before the current month is always there. Expiring a month is a
`DROP TABLE` of its partition. It frees the space at once, writes no WAL
per row, leaves no dead tuples for vacuum and takes the same time for a
million rows as for ten. A `DELETE ... WHERE at < cutoff` on one large
table does none of that.

The partition manager (`src/partitions.rs`) runs in every instance's
housekeeping loop, once a minute. It creates the partitions for
yesterday's month, the current month and the two after it, and drops those
older than the retention. Months are created two ahead, so a month boundary
never finds its partition missing, even after the servers were stopped for
weeks. Yesterday's month is there because clicks from yesterday are still
written (an edge batch or a flush late across midnight), and on the 1st it
is the month before: a database created this month would otherwise have
nowhere to put them, and a one-month retention would drop it at midnight.
It is kept, whatever the retention, until the 2nd (#91).
Without a partition an insert fails, and the table has no default
partition. A default partition would hide the problem, and Postgres would
then have to scan it before it could create the missing month.

Each run is one transaction, in which the manager:

- takes `pg_try_advisory_xact_lock`. If another instance holds it, the run
  does nothing, so instances never race to create the same month;
- sets `lock_timeout = '1s'`. Creating or dropping a partition takes a
  strong lock, and Postgres queues every later insert behind a waiting
  lock request. Behind a long analytics query the run gives up after one
  second, rolls back everything, and tries again a minute later;
- creates months through `relink_click_events_partition(date)`. The
  migration uses the same function for its first three months. It writes
  the bounds in UTC with an explicit offset, so the session's time zone
  cannot move a month boundary;
- drops only partitions whose name is exactly `click_events_p` and six
  digits. An operator's own partition, for example an archive attached by
  hand, is reported and left alone.

`relink_click_partitions_created_total` and
`relink_click_partitions_dropped_total` count the changes.
`relink_housekeeping_runs_total` counts finished housekeeping passes (the
first runs as the server starts, then one a minute). A test that ages rows
the housekeeping would purge waits for the first pass before it does.

An event holds no client address, for the same reason the aggregates do.
`visitor` is the HMAC of the day's salt, the link and the fingerprint,
the value stored in `visitor_daily`. Two days later the salt is destroyed,
and from then on nobody can link the hash to an address. Within one link
and day it still tells visitors apart, which unique counts over any slice
need.

There is no foreign key to `links`. Checking one would add a lookup to
every insert, and `ON DELETE CASCADE` would search every partition when a
link is deleted. Events of a deleted link leave with their month.
`workspace_id` is stored on each event, so the tenant policy
(`workspace_id = relink_current_workspace()`) needs no join and uses the
`(workspace_id, at)` index. Neither policies nor grants pass from a
partitioned table to its partitions, and `relink_tenant` holds no grant on
any partition. A tenant transaction therefore reads events only through
`click_events` and its policy, and reading a partition by name is refused.
Tenants cannot write events.

### Unique visitor sketches

Counting unique visitors from `visitor_daily` rows costs a row per visitor
per link and day, and a count over many links or days has to read and
de-duplicate all of them. A HyperLogLog sketch holds a fixed amount of state
per link and period instead, and the sketches of two periods merge into the
sketch of their union. `relink-core/src/hll.rs` implements HyperLogLog++
(Heule, Nunkesser and Hall, "HyperLogLog in Practice", EDBT 2013), in the
core so the edge can build the same bytes:

- **Hash.** 64 bits. Visitor hashes are already uniform keyed hashes, so
  their first 8 bytes are used as they are (`insert_hash`); any other item
  goes through the first 8 bytes of SHA-256 (`insert`), which never changes
  between builds, as stored sketches require.
- **Dense form.** Precision 14: the first 14 bits pick one of 16,384
  registers, and a register keeps the longest run of leading zeros, plus
  one, seen in the remaining 50 bits (0 to 51, 6 bits). In memory a byte per
  register, 16 KiB; stored packed, 12,288 bytes.
- **Sparse form.** For small sets, a sorted list of the first 25 bits of
  each hash, with the run length of the remaining 39 bits kept only when the
  11 bits after the dense index are all zero (otherwise the dense value can
  be read from the index itself). The estimate is linear counting over 2^25
  buckets, which is exact but for two hashes sharing 25 bits: about
  n²/2^26 pairs, 0.14 at the limit. Past 3,072 entries, where 4 bytes each
  would outgrow the dense registers, the sketch converts to dense, and
  converting gives exactly the registers a dense sketch of the same hashes
  would hold. Most links get far fewer visitors than that per hour or day,
  so most sketches stay sparse, at 2 to 3 bytes per visitor stored.
- **Estimate.** The paper corrects the dense estimate with empirical bias
  tables for each precision. Here the dense estimate is Ertl's improved
  estimator ("New cardinality estimation algorithms for HyperLogLog
  sketches", 2017, algorithm 6), computed from the histogram of register
  values. It needs no tables and is unbiased from a few thousand items to
  billions. The relative standard error is 1.04/√16384 = 0.81%.
- **Merge.** Sparse with sparse is the union of two sorted lists, keeping
  the larger value per index; anything with a dense sketch is a
  register-wise maximum. A sketch depends only on the set of hashes put
  into it, not on their order or on how it was assembled from merges, so a
  merged sketch is byte for byte the sketch of the union. A property test
  checks this, together with commutativity, associativity and idempotence.
- **Stored form.** Version, precision and kind bytes, then either the
  entry count and per entry the varint gap from the previous index (and the
  run-length byte where there is one), or the packed registers. Decoding
  refuses anything the encoder could not have written: another version or
  precision, unsorted or out-of-range indexes, non-minimal varints,
  impossible values and trailing bytes.

Accuracy is tested against exact counts from fixed seeds
(`crates/relink-core/tests/hll.rs`). Sparse sketches up to 3,000 items are
within 0.1% in every trial. From 3,500 to 1,000,000 items, 384 dense
sketches have an RMS relative error of 0.65% and a bias of −0.03%; the
worst single sketch is 2.2% off, under three standard errors. Merging 40
links over 30 days, or 48 trials of 30 overlapping daily sketches, gives the
sketch of the union exactly, with an RMS error of 0.65%.

The sparse form keeps 25 bits of each hash, enough to test whether a known
item is in a sketch. Sketches are therefore only ever fed keyed hashes
whose key is not stored next to them, such as the salted visitor hash,
never addresses or fingerprints.

On the benchmark machine (4 cores of a 2.1 GHz Xeon; `cargo bench --bench
hot_path -- hll`), adding a visitor hash takes 3 ns to a dense sketch and
21 ns to a sparse one with 1,000 entries; through SHA-256, 78 ns. Merging
30 daily sketches into a month takes 13 µs when they are dense and 38 µs
when they are sparse with 100 visitors each (the list is rebuilt on every
merge). A dense estimate takes 11 µs, a sparse one 25 ns. Decoding a stored
dense sketch takes 10 µs and a 1,000-entry sparse one 2.8 µs.

### Querying analytics

`GET /v1/analytics` (`src/analytics.rs`) answers the questions the daily
stats endpoint cannot: any period of whole UTC hours, a series by hour,
day, ISO week, month or one point for the whole period, grouped by up to
three of link, country, device and referrer, filtered on any of them, the
top N groups by clicks, and the same numbers for the period just before or
a year earlier. It needs `stats:read`.

```console
$ curl -s "localhost:8080/v1/analytics?from=2026-11-01&to=2026-11-30&group_by=country&device=mobile&compare=previous" \
    -H "Authorization: Bearer $KEY"
```

**Which rollups answer it.** A period of whole days at a granularity of a
day or longer reads `click_daily` and `visitor_sketch_daily`, which are
kept as long as their link. Anything else reads `click_hourly` and
`visitor_sketch_hourly`, and is refused with a clear message if it reaches
further back than `RELINK_CLICK_HOURLY_RETENTION_DAYS`, rather than
returning a silently short answer. Dates as `to` are included (the period
ends at the next midnight); RFC 3339 times must be whole hours, and `to` is
excluded. Points start where `date_trunc` puts them in UTC, the series has
every point with 0 for those without clicks, and the period is at most 366
days and 1,000 points.

**Unique visitors** are the merge of the sketches the period covers (see
"Unique visitor sketches"), estimated once per point, per top link and for
the total. Sketches exist per link and hour or day, not per country, device
or referrer, so `visitors` is null whenever the query groups or filters by
one of those: a number there would be wrong, not approximate. Sketches are
fed a hash keyed by the day's salt, so over several days a visitor counts
once per day, as in the daily stats. The sketches are streamed in time
order and merged one point at a time, so a query holds at most one sketch
per point being built, per top link and for the totals (16 KiB each when
dense), never all the rows it reads.

**One statement for the clicks.** The clicks query is a single statement
over a `MATERIALIZED` CTE that reads the rollup rows once. From it the
statement returns, tagged by kind: the number of rows read, the total per
point, the compared period's total, and, for the top N groups (ranked by
clicks, ties in byte order of their values so the database and the server
agree), their clicks per point and in the compared period. The compared
period is read in the same scan (`cur` marks rows of the period itself), so
it costs no second query. Dimension names and `date_trunc` units come from
fixed lists in the code; every value is a bound parameter. Without a link
filter the scan goes through `link_id IN (SELECT id FROM links)`, which
row-level security limits to the workspace, so the rollups' primary keys
(which start with `link_id`) serve it. Links in a filter are named `code` or
`hostname/code` and resolved first; one the workspace does not have is a
404, as everywhere else.

**Cost limit.** A query may read at most `RELINK_ANALYTICS_MAX_ROWS`
rollup rows and sketches in total (1,000,000 by default, 1,000 to 10⁸). The
CTE carries `LIMIT max + 1`, and the sketch scan `LIMIT` of what remains, so
however broad the query, Postgres stops one row past the limit, and the
query is refused with 422 `query_too_expensive` and a hint to narrow it.
The answer reports `rows_scanned`, so callers can see how close they are.
Everything runs in one `REPEATABLE READ, READ ONLY` transaction, so the
clicks, the sketches and the link names come from the same snapshot, and
within the query timeout like every other API query.
`relink_analytics_queries_total`, `relink_analytics_queries_refused_total`
and `relink_analytics_rows_scanned_total` count them.

**Cost.** On the benchmark machine (4 cores of a 2.1 GHz Xeon, local
Postgres 16), with one workspace of 1,000 links, 1.2 million hourly rows
over 30 days and a sparse daily sketch per link and day, measured over HTTP:

| Query | Rows read | Time |
|---|---|---|
| 30 days by day, grouped by country | 60,000 | 60 ms |
| 30 days by day, grouped by link, with visitors | 89,000 | 140 ms |
| 15 days by hour, total only | 603,000 | 330 ms |
| 15 days by hour, grouped by country | 603,000 | 470 ms |
| 26 days by hour, refused at the limit | 1,000,001 | 550 ms |
| 26 days by hour, two links named | 2,087 | 50 ms |

A refused query costs about as much as the largest one allowed, well inside
the 2-second query timeout. The transaction turns JIT off: the planner's
estimates for scans under row-level security cross JIT's threshold, and
compiling took about 300 ms, longer than the 60 ms query it was compiling.

### Bots and link previews

Pasting a link into a chat app or a social post makes the app fetch it to
draw a card, and crawlers, uptime monitors and scripts follow links too.
Counted as people, they inflate clicks the moment a link is shared.
`relink-core/src/classify.rs` recognises them from the User-Agent, at the
origin and at the edge alike, with a versioned list:

| Kind | Examples |
|---|---|
| `crawler` | Googlebot, Bingbot, Applebot, AhrefsBot, GPTBot, ClaudeBot, CCBot |
| `preview` | facebookexternalhit (also iMessage), Twitterbot, Slackbot, Discordbot, WhatsApp, TelegramBot, LinkedInBot, Mastodon, Bluesky |
| `monitor` | UptimeRobot, Pingdom, StatusCake, Datadog Synthetics, Lighthouse |
| `tool` | curl, Wget, python-requests, Go's client, axios, Postman, headless Chrome |

`AGENTS` holds about 90 named tokens; when none matches, the generic words
`bot`, `crawl`, `spider`, `preview` and `headless` catch the rest, except
inside words of real browsers such as the CUBOT phone brand. Real in-app
browsers (Facebook's FBAN, Instagram, LinkedInApp, Telegram-Android) are not
bots: they are people reading the page. The list is checked when the crate
compiles (sorted by first byte, lowercase, no token shadowed by an earlier
one), and `BOT_LIST_VERSION` (now 1) must change with it: a test pins a
digest of the list to the version.

Matching reads the first 512 bytes, lowercased. Named tokens match where a
word starts (at the start or after a byte that is not a letter or digit),
which is where every real client puts its name; the first one found wins,
so a preview fetcher built on an HTTP library is still a preview. The scan
finds word starts eight bytes at a time with SWAR range tests, rejects
almost every word with an 8 KiB bitmap of the tokens' first two bytes, and
compares only the few tokens that share the word's first two bytes, both
tables built at compile time. The generic words are then five `contains`
calls. On the benchmark machine `device_class` of a browser's User-Agent
went from 153 ns (ten hard-coded tokens) to 222 ns, and the cached-redirect
handler benchmark showed no significant change; the Worker bundle grew by
2.1 KB gzipped, to 249,111 bytes, close to the 250 KB target.

A User-Agent is whatever the client sends, so this catches clients that
announce themselves, which the well-behaved ones do; one that claims to be a
browser counts as a browser.

What happens to a bot's click:

- It is counted, in every rollup, under the device class `bot`, so nothing
  is lost and the stats endpoint still shows it in its device breakdown.
- Its raw event has `bot = true` and no visitor hash.
- It is never a visitor: it feeds no visitor hash and no sketch. Sketches
  have no device dimension, so this is the only way to keep bots out of
  unique visitors.
- `GET /v1/analytics` leaves it out (`device <> 'bot'` on the click scan)
  unless the query has `include_bots=true`; filtering by `device=bot`
  without it is refused, since it could only return nothing. Every answer
  says `include_bots` and the `bot_list_version` that classified it.
  `visitors` are people either way.
- Targeting rules can route `device: ["bot"]`, for example to send
  previews a static page.

Quotas and click limits count bot clicks like any other: the redirect was
served either way.

### Live clicks

`GET /v1/links/{code}/live` is a server-sent events stream of one link's
clicks as they happen, for a console showing a launch or a campaign going
out. It needs `stats:read`, like every other analytics read, and shows what
the rollups keep: time, country, device class, referrer host and whether it
was a bot. Bots are left out unless the stream asks for
`include_bots=true`. The stream opens with an `open` event, then sends one
`click` event per click.

`src/live.rs` keeps one broadcast channel per workspace with a stream open
and a map from each watched link to its workspace. A click is offered to
it as it is taken, before the click queue, at the origin and from the edge
batch alike. With no link watched anywhere that is one atomic load; with
some, a read lock and a map lookup. A click on a watched link is sent once
to its workspace's channel, and each stream keeps the clicks on its own
link. The redirect never waits for a stream.

**Backpressure.** A channel is a ring of `RELINK_LIVE_BUFFER` (256) clicks.
A stream reads it only as fast as its connection takes bytes, so a slow
client falls behind alone. Once it is a ring behind, the oldest clicks are
overwritten; the stream gets a `lag` event with how many it missed and
carries on from the oldest click still held. That count covers the
workspace's channel, so it is an upper bound for the stream's link. Clicks
waiting when a stream is woken go out in one write, up to 64.

**Limits.** At most `RELINK_LIVE_MAX_PER_WORKSPACE` (50) streams per
workspace and `RELINK_LIVE_MAX_STREAMS` (10,000) per instance; more are
refused with 429 `resource_exhausted`. An idle stream gets a comment every
`RELINK_LIVE_KEEPALIVE_MS` (15 s) so proxies keep it open, and
`X-Accel-Buffering: no` asks nginx not to buffer it. A stream ends after
`RELINK_LIVE_MAX_AGE_S` (an hour). `EventSource` reconnects by itself, and
signs in again, so a revoked key or session stops streaming within the
hour. Shutdown ends every stream first, so the drain waits only for
ordinary requests.

**Across instances.** A visitor's click lands on whichever instance the
load balancer chose, and the stream may be open on another. An instance
with streams announces its watched link IDs on the `relink_live`
notification channel, at once when a link is first watched and then every
`RELINK_LIVE_ANNOUNCE_MS` (10 s). Every instance remembers links watched
elsewhere for three intervals. A click on such a link goes on a bounded
relay queue (`RELINK_LIVE_RELAY_QUEUE`, 4,096; dropped and counted when
full, never waited for). The relay task sends everything queued at once
with `pg_notify`, split under Postgres's 8,000-byte payload limit, about
150 clicks per notification. Receivers parse each line as strictly as an
edge click and hand the clicks to their streams; an instance ignores its
own notifications. Nothing is written to a table, and with no stream open
anywhere, nothing is sent. A stream opened on another instance gets
relayed clicks once the first announcement arrives, normally a few
milliseconds after it opens.

**Latency.** A click on the same instance is in the stream as soon as the
redirect has been answered; a relayed one adds a notification round trip.
`tests/live.rs` checks both are under a second. Clicks served by the edge
reach the origin in its batches (50 clicks or 5 s), so they appear with
that delay.

### A click, start to finish

Week 4's parts meet on every click, in this order, at either instance and
for clicks the edge sends in its batches alike:

1. **Classify.** The redirect reads the click's country, device class and
   referrer host; `classify::bot_kind` marks crawlers, link-preview
   fetchers, monitors and tools as device class `bot`. A person also gets
   a fingerprint from their address and User-Agent, which never leaves
   memory.
2. **Live.** The click is offered to `LiveHub` before anything else: to
   the streams on this instance watching its link, and to the relay when
   another instance has announced it watches the link.
3. **Queue.** The click goes on the bounded click queue with `try_send`.
   Nothing in steps 2 to 6 makes the redirect wait.
4. **Flush.** One transaction, keyed against replay, adds the click to
   the daily and hourly rollups and the quota meter. For a person it adds
   a keyed hash to the hourly and daily visitor sketches. The raw event,
   without the fingerprint or any address, goes to its UTC month's
   partition of `click_events`.
5. **Query.** `GET /v1/analytics` reads the daily or the hourly rollups
   and merges the sketches of the links and periods asked for. It leaves
   bots out unless asked to include them.
6. **Retention.** Hourly rows expire after their retention and whole
   months of raw events are dropped, while the daily rollups stay as long
   as their link.

`tests/click_analytics.rs` walks this on two instances:

- two days of edge batches for two links that share 300 people
- live streams on one instance, getting each click within a second from
  either instance and from the edge, and bots only when asked for
- people, a crawler and two link previews over HTTP
- the query API answering alike at both instances: by day and by hour,
  grouped by link, country, device and referrer, filtered, top N and
  compared with the day before; unique visitors are within 1% of the exact
  count of people per link, per day and over both
- raw events in their month's partition, with no column for an address and
  no address or User-Agent in any value
- an old month dropped by the partition manager, with the rollups intact
- another workspace seeing none of it

Step 8 of `examples/demo.sh` shows the same from the command line.

## Webhooks

A workspace admin registers an endpoint (`POST /v1/webhooks`) for any of
four events: `link.created` and `link.updated` when someone creates or
changes a link (through the API, a rollback or a schedule), `link.expired`
when a link's `expires_at` passes, and `health.changed` when a
destination's health check result flips. `src/webhooks.rs` holds all of
it; migration 0022 the tables.

**Written with the change.** An event becomes one row per subscribed,
enabled endpoint in `webhook_deliveries`, inserted by `webhooks::emit` in
the same transaction as the change: `Tenant::insert_link` and
`Tenant::apply_patch` for link changes, `Db::record_health` for health.
A change that commits is always delivered eventually; one that rolls back
never is. With no endpoint subscribed, `emit` is one insert that selects
nothing from a workspace's few `webhooks` rows. A patch that changes
nothing a client sees (only bookkeeping such as `version` or
`updated_at`) sends nothing. `link.updated` carries the link now, the
names of the fields that changed and their previous values.

**Expiries.** Nothing happens in the database when an expiry passes, so the
delivery worker looks for links whose `expires_at` is past and differs from
`links.expiry_announced`, through a partial index that holds only links
with an expiry not yet announced. Each is marked announced and its event
written in one transaction, with `SKIP LOCKED` so instances split the work.
Keeping the expiry that was announced, rather than a flag, means moving
`expires_at` later announces the new expiry in its turn. Links that had
already expired when the migration ran are marked announced, not sent.

**Delivery, at least once.** `WebhookWorker` claims up to
`RELINK_WEBHOOK_CONCURRENCY` (16) due rows with `FOR UPDATE SKIP LOCKED`,
and in the same statement moves their due time past twice the request
timeout. The tries then run concurrently, with no lock held. A 2xx answer
marks the delivery delivered; anything else (another status, a refused
connection, a timeout, a blocked address) adds one to its tries and makes
it due again after `backoff`: `RELINK_WEBHOOK_RETRY_BASE_MS` (30 s) doubled
for each failed try after the first, capped at `RELINK_WEBHOOK_RETRY_MAX_MS`
(6 h), then scaled by a random factor between 0.5 and 1 so endpoints that
failed together do not all retry together. With the defaults the twelve
tries of `RELINK_WEBHOOK_MAX_ATTEMPTS` span 7 to 15 hours; after the
last, the delivery is failed. An instance that dies mid-try never records
it, so the row comes back when its claim runs out and is sent again. That,
and an endpoint that answers after the timeout, are why delivery is at least
once rather than exactly once. Two instances never hold the same row at
once, so in normal running each event reaches each endpoint once
(`tests/webhooks.rs` checks 40 events through two instances). Deliveries
are not ordered: a retried event can arrive after a later one.

**What is sent.** A `POST` of the stored payload, byte for byte the same on
every try:

```json
{"id": "evt_6c1f...", "type": "link.updated", "created_at": "2026-11-22T10:15:02.113Z",
 "workspace_id": 3, "data": {"link": {...}, "changed": ["destinations"], "previous": {...}}}
```

`data.link` is the link as `GET /v1/links/{code}` shows it. Headers:
`Relink-Event`, `Relink-Event-Id` (the same for every try and every
endpoint, for dropping duplicates), `Relink-Delivery` (the row in the
delivery log) and `Relink-Signature: t=<unix seconds>,v1=<hex>`, where the
hex is HMAC-SHA256 under the endpoint's secret of the timestamp, a dot and
the body. The timestamp is the time of the try, so a receiver can refuse
anything signed more than a few minutes ago; `webhooks::verify` is the
check, and its unit test pins a known answer. The secret (`whsec_` and 64
hex characters, the whole string being the key) is shown when the endpoint
is registered and when `rotate_secret` replaces it, and never again. It is
stored as is, because the server must sign with it; sealing it under the
key encryption key belongs with the encryption at rest of week 38.

**The delivery log.** Every try is a row in `webhook_attempts`: when, the
status (or none), how long it took, the error, and the first 512 bytes of
the answer. `GET /v1/webhooks/{id}/deliveries` lists an endpoint's
deliveries newest first, filtered by state; `GET .../deliveries/{delivery}`
adds the payload and every try; `POST .../retry` makes a failed or pending
delivery due now, giving a failed one one more try. Disabling an endpoint
fails its pending deliveries, so a paused endpoint does not keep the worker
scanning them; they can be retried once it is enabled again. Finished
deliveries are deleted `RELINK_WEBHOOK_RETENTION_DAYS` (30) after they were
created, 10,000 at a time each minute; pending ones never are.

**Boundaries.** Endpoints, deliveries and tries are under row-level
security like links: a workspace sees only its own, and a delivery's
composite foreign key ties it to its endpoint's workspace. Managing and
reading webhooks needs the admin or owner role (`links:write` or
`links:read`), since an endpoint receives every link of the workspace;
each change is in the audit log as `webhook.create`, `webhook.update` or
`webhook.delete`, without the secret. A workspace holds at most 50
endpoints. The URL must be https on a public host by the destination
rules, and the requests follow the health checker's SSRF defences below:
the resolver drops non-public addresses, IP literals are checked against
the same list, redirects are not followed, no proxy is used, and only the
start of an answer is read. `RELINK_WEBHOOKS_ENABLED=false` keeps an
instance from sending; events are still queued for the others.

## Conversions

A link with `conversion_window_days` (1 to 365) tracks conversions: every
redirect appends `rl_cid=<click id>` to the URL it sends the visitor to,
replacing any `rl_cid` already there and keeping the fragment last. The
destination keeps the id (in its session or with the sign-up), and its
server posts it back with what happened. `relink-core/src/conversion.rs`
mints and reads ids, `src/conversions.rs` takes the postbacks, migration
0023 the table.

**Nothing is written per click.** The id is 36 bytes, 48 characters of
base64url, and carries what attribution needs, signed:

| Bytes | Field |
|---|---|
| 0 | format version, 1 |
| 1..9 | link id |
| 9..13 | click time, Unix seconds |
| 13..15 | what chose the URL (destination, rule, app target or fallback) and its index |
| 15..19 | `SHA-256("relink-cid-url\0" \| url)[0..4]` |
| 19..26 | nonce |
| 26..36 | `HMAC-SHA256(key, "relink-cid\0" \| bytes 0..26)[0..10]` |

The key is `RELINK_COOKIE_KEY`, under its own label so a tag never passes
as an A/B cookie or a grant, and the Worker holds the same key, so the edge
mints ids with the same code and its clicks convert like the origin's. A
redirect with a click id is never cacheable (each click needs its own),
which is the one cost tracking adds to the redirect besides one SHA-256
and one HMAC. On the development machine minting and appending an id takes
0.32 µs and checking one 0.22 µs, and a cached redirect with an id 1.59 µs
against 1.03 µs without (`cargo bench --bench hot_path -- click_id`). The id is signed, not encrypted: it shows its
holder the link id, the time and the variant, nothing about the visitor,
and unlike the visitor hashes it is not stored per click anywhere. Changing
`RELINK_COOKIE_KEY` invalidates ids already handed out, as it does A/B
assignments. 80 bits of tag make a forgery a guess the API refuses.

**Postbacks.** `POST /v1/conversions` takes `click_id`, `event` (1 to 64 of
`[A-Za-z0-9_.:-]`), an optional `value` in minor units with an optional
ISO 4217 `currency`, an optional `external_id` and an optional `occurred_at`
(default now, at most 5 minutes ahead). It needs `conversions:write`. The
server checks the tag (400 otherwise), finds the link in the caller's
workspace under row-level security (404 for another workspace's link, or a
deleted one), and requires that the link still tracks conversions and that
`occurred_at` is from 5 minutes before the click to `conversion_window_days`
after it, using the link's window at the time of the post (409 otherwise).
Turning tracking off stops both the ids and the postbacks.

**Attribution.** The id names the target kind and index, so a conversion is
attributed to the destination index (the A/B variant), the targeting rule,
the app target or the fallback. The URL is named by comparing the id's hash
with what the link has at that index now and, if the destinations changed
since the click, with its kept versions (newest first). A conversion whose
URL has left all of them keeps its kind and index with `destination` null.

**Counted once.** Each conversion is one row, unique per workspace and
event on `dedup`: `x:` and `external_id` when one is given, otherwise `c:`
and the click id. So a signup counts once per click however often it is
posted, and an order counts once even if two clicks claim it. A repeated
post answers 200 with the stored row and `duplicate: true` (201 for a new
one); `ON CONFLICT DO NOTHING` makes two concurrent posts of the same
conversion store one. Rows are deleted with their link.

**Stats.** `GET /v1/links/{code}/conversions` (`stats:read`) adds up the
conversions that happened in a range of UTC days, optionally of one event,
in total and per (target, index, URL): count, distinct converted clicks,
counts per event and value totals per currency (null for plain numbers),
read in one repeatable-read snapshot from the `(link_id, occurred_at)`
index. The link's current destinations come first, in order and with zeros,
so every variant shows; then URLs it no longer has and other targets, most
conversions first. There are no conversion rates yet: the click rollups are
not kept per destination.

`relink_conversions_total`, `relink_conversions_duplicate_total` and
`relink_conversions_rejected_total` count posts by outcome.

### Optimising a split for conversions

A split can move its traffic to whichever destination converts best
instead of keeping fixed weights. `relink-core/src/bandit.rs` does the
choosing, with Thompson sampling; `Link.bandit` carries what it chooses
from: one arm per destination with the new visitors assigned to it and
how many of them converted, as the origin last published them.

**Choosing.** Each arm's conversion rate has the posterior
`Beta(1 + conversions, 1 + visitors - conversions)`, a uniform prior plus
the counts. A new visitor goes to the arm whose sampled rate is highest, so
an arm gets traffic in proportion to the chance that it is the best one:
while the counts are thin the split stays close to even, and it narrows as
they grow. A Beta draw is two Gamma draws (Marsaglia and Tsang, with
normals from Marsaglia's polar method); every parameter is at least 1, so
no small-shape correction is needed.

**The floor.** 5% of new visitors are spread evenly over the usable arms
whatever the posteriors say, so a destination that started badly, or whose
page improved later, keeps getting enough visitors for the counts to turn.
In the simulation a destination that converts at 1% for the first 5,000
visitors and at 12% after that, against another at 5%, gets 97.5% of
visitors 30,000 to 40,000. An
unhealthy destination is not usable and gets nobody, floor included.

**Same answer on both sides.** The only randomness is the 64 bits every
`Visit` already carries, which seed a SplitMix64 stream for the floor and
the draws, so the origin and the edge choose alike from the same record;
`crates/relink-edge/tests/differential.rs` mixes optimised splits into its
10,000 links. A snapshot whose arms do not match the destinations (from
before one was added) is ignored and the weights decide.

**Stickiness.** Only visitors without a valid assignment cookie are
sampled. The cookie is the one fixed splits use, signed over the link's
destinations version, so a visitor keeps the destination they were first
sent to and a later conversion lands on the arm that earned it.

**Regret.** `crates/relink-core/tests/bandit.rs` sends 10,000 visitors
through a link whose arms are republished every 100 visitors, as the
origin does, and measures expected conversions lost against sending
everyone to the best destination, averaged over 40 seeds:

| Destinations' rates | Regret | Last 1,000 visitors | Even split | Share to the best |
|---|---|---|---|---|
| 5%, 3% | 3.34% | 1.28% | 20.00% | 91.6% |
| 5.5%, 5% | 2.95% | 2.41% | 4.55% | 67.5% |
| 4%, 5%, 6% | 6.50% | 3.51% | 16.67% | 69.1% |
| 30%, 20%, 25% | 2.00% | 0.95% | 16.67% | 91.0% |
| 1%, 2% | 5.07% | 2.05% | 25.00% | 89.9% |
| 3%, 3%, 3%, 6% | 6.41% | 2.66% | 37.50% | 87.2% |
| ten, 1% to 10% | 11.90% | 5.78% | 45.00% | 55.4% |

The test holds every case to 10% of the best destination's conversions
over the whole run except the last: learning ten rates that low costs about
10.5% by itself in 10,000 visitors (measured with a 0.1% floor) and the 5%
floor adds 1.4%, so there it holds
the last 1,000 visitors to 10% and the whole run to under a third of an
even split's loss. Batching the updates costs little: republishing after
every visitor instead of every 100 changes the three-arm case from 6.50% to
5.98% and the ten-arm case from 11.90% to 11.49%.

**Cost.** One draw per arm, two Gammas each: on the development machine a
new visitor costs 194 ns with two arms and 920 ns with ten, against 3 ns
for the weighted choice (`cargo bench --bench hot_path -- choose`).
Returning visitors are not sampled, and a split is never cacheable either
way. The record grows by the counts, about 40 bytes per destination. The
sampler, with the logarithm and square root it links, grew the Worker by
2,047 bytes gzipped (306,843 to 308,890) and 8,018 raw, inside the budgets
in `check-bundle.sh`.

**Turning it on.** `optimize_conversions` on a link (`POST` or `PATCH
/v2/links`, the same handlers as v1) needs `conversion_window_days`, in
the same request or already: the split learns from conversions. A change
that would leave a link optimising without tracking, on create, patch,
rollback or import, is `invalid_argument`; the database holds the rule as
the check `links_optimize_needs_tracking` (migration 0037), and the store
turns its violation into that answer, so no path can get round it. The
setting is part of the link's versions (`relink_link_spec`), so a rollback
restores it together with the window it needs. Off, `Link.bandit` is
`None` and the split is the weights again.

**Counting visitors.** `Redirect::new_visitor_arm` names the destination
a split assigned a visitor who had no assignment cookie: exactly the
redirects that set one. The origin queues the click with that index and
the link's destinations version; the edge sends the same pair as the
click's `arm` (`WireClick`, left out for every other click, so a batch
from an older Worker still parses; an older origin would refuse a batch
that carries it, so the origin is deployed first). The origin refuses an
arm outside the 10 destinations a split can have. The click flusher adds
them up per (link, version, destination) beside its other aggregates and
writes them to `split_visitors` in the batch's transaction, so a replayed
batch counts them once, like its clicks. A bot is never a new visitor; it
never converts. Every split is counted, optimised or not, so a fixed split
has the same counts for its report. The insert joins the link's current
destinations version, so a count from before a change is dropped, and
housekeeping deletes rows of versions a link no longer has, up to
50,000 a minute.

**Counting conversions.** An arm's conversions are the distinct click ids
with a conversion attributed to that destination, from clicks made since
the destinations last changed (`links.destinations_changed_at`, set when
`destinations_version` goes up; links from before migration 0037 start at
the migration, when their visitor counts start too). A click id holds its
time in whole seconds, so a click in the same second as a change counts for
the new destinations. Two events on one click count that click once. A
returning visitor's click can convert too, so the conversions are of
clicks, not of visitors; the posterior caps them at the visitor count. The
partial index `conversions_link_click` on `(link_id, clicked_at)` for
destination conversions keeps the count to the link's own rows.

**Publishing.** `src/bandit.rs` runs on every instance. Every
`RELINK_BANDIT_PUBLISH_MS` (60 s by default) it claims up to 100
optimising links whose snapshot is at least that old, oldest first, with
`FOR NO KEY UPDATE SKIP LOCKED`, so instances share the work and a link is
counted by one of them at a time, and then the next 100 until none are
due. For each it counts visitors and conversions as above, in the same
transaction, and stores them in `links.bandit` as `{"version", "arms"}`.
When the arms changed, the link is announced as any change is
(`Db::changed`): every instance drops its cached copy (this one at once,
the others on the notification) and, with edge publishing on, its KV key
joins the outbox, so the edge reads the new arms within the outbox delay.
Unchanged arms only move the link to the back of the queue, so a quiet
link costs one small transaction per period and no KV write. Counting is
not a change of what the link does: it writes no version, audit entry or
webhook, and leaves the link's ETag alone. Reading a link turns the
snapshot into `Link.bandit`; one counted under other destinations, or none
yet, gives empty arms, an even split, until the next publication.
`relink_bandit_publications_total` counts links counted and
`relink_bandit_republished_total` those republished.

So the origin and the edge sample from the same snapshot, up to a period
(plus the outbox delay at the edge) behind the clicks; the regret figures
above republish every 100 visitors, and batching costs little (above), so
a link with more than 100 new visitors a minute learns a little more
slowly than they suggest until its counts are large.

### Sequential testing

`src/experiments.rs` says whether a split's destinations convert
differently, with p-values that stay valid however often they are read. A
fixed-horizon test keeps its 5% only when it is read once, at a size chosen
beforehand; read at every publication and stopped at the first
"significant", a pooled z-test called a difference in 37.7% of 1,000 A/A
tests of 10,000 visitors each.

**The test.** A mixture sequential probability ratio test (mSPRT;
Robbins 1970, as Johari, Pekelis and Walsh 2017 apply it to A/B tests).
Each destination is compared with the first, the control, on the
difference of their conversion rates `θ̂`, with variance
`V = p̂(1 − p̂)(1/v₀ + 1/v₁)` under no difference (`p̂` the pair's pooled
rate). The likelihood ratio of `θ̂ ~ N(θ, V)` against `θ = 0`, mixed over
`θ ~ N(0, τ²)`, is `√(V/(V + τ²)) · exp(θ̂²τ² / (2V(V + τ²)))`. Under the
null it is a martingale with mean 1, so by Ville's inequality it ever
reaches 20 with probability at most 5%, whatever assigns the visitors as
long as it looks only at the past: an even split, weights, or the bandit.
The always-valid p-value is `1 / Λ` at its largest over every look so far,
capped at 1, so it only falls. The counts are the bandit's arms (new
visitors and converted clicks since the destinations changed); nothing
is counted twice for it.

**The prior.** `τ = 0.2 p̂`: the mixture expects lifts of about a fifth of
the rate. A sweep over 300 A/A runs at 5% and at 1% and 200 runs of 5%
against 7.5% (10,000 visitors, a look every 100):

| `τ / p̂` | A/A at 5% | A/A at 1% | 5% vs 7.5% found | Median visitors |
|---|---|---|---|---|
| 0.1 | 0.0% | 0.0% | 97.0% | 5,200 |
| 0.2 | 0.7% | 0.0% | 98.5% | 3,700 |
| 0.3 | 1.3% | 0.7% | 98.5% | 3,200 |
| 0.5 | 1.3% | 1.7% | 99.0% | 3,300 |

0.2 keeps the most room under 5% for little delay. An exact test was tried
first: Beta-binomial mixtures against the null at its best pooled rate,
valid with no normal approximation. It paid for the unknown common rate
twice, called none of the A/A tests, and found 5% against 7.5% in only
64.5% of runs.

**Several destinations.** Each comparison's p-value is multiplied by the
number of comparisons (Bonferroni) and the split's is the smallest of
them, so together they keep the 5%.

**State.** `Sequential` holds the largest evidence per destination under
one destinations version and the number of looks, and serializes as it is;
counts from another version, or of another number of destinations, start
it again, since evidence about other destinations says nothing about
these.

**Simulation.** `crates/relink-server/tests/experiments.rs`, 10,000
visitors (5,000 for the last two A/A rows) with a look every 100:

| Case | Runs | Called significant | Median visitors |
|---|---|---|---|
| A/A, 5% and 5%, even split | 1,000 | 1.5% | |
| A/A, three at 20%, bandit | 1,000 | 0.0% | |
| A/A, 1% and 1%, even split | 1,000 | 0.1% | |
| 5% vs 7.5%, even split | 200 | 98.0% | 3,500 |
| 5% vs 7.5%, bandit | 200 | 16.5% | 7,600 |
| 10% vs 20%, even split | 200 | 100.0% | 700 |

The test asserts each A/A rate under 5% and each difference found often
enough. The bandit row is the price of optimising: once it has a favourite
the control gets little more than its 2.5% of the floor, so the report
learns slowly about a split that is already sending most visitors to the
better destination. A split run to prove a difference should keep fixed
weights.

## Bulk jobs

Imports, exports and changes to many links run as background jobs
(`src/jobs.rs`, migration 0024). Each one is a row in `jobs`, under
row-level security like links, with its kind, its parameters, a state
(`queued`, `running`, `succeeded`, `failed`, `cancelled`), counters and a
cursor saying where its next step starts.

**Uploads.** `POST /v1/jobs/import` takes the file as the body, `text/csv`
or `application/x-ndjson`, up to `RELINK_JOB_MAX_UPLOAD_MB` (256 MB). The
handler reads it as it arrives and cuts it into chunks of whole records,
at most 500 records or 1 MiB each, written to `job_chunks` in the same
transaction as the job; an upload that fails half-way leaves nothing, and
the server holds one chunk at a time. Record boundaries are found by a
scan that tracks whether it is inside a quoted CSV field, so a quoted
field may hold newlines and the cut falls in the same place however the
body arrives (a property test cuts random files at random places). A
byte order mark and blank lines are dropped. What refuses a whole upload
is what can be told without looking at a record's meaning: an unknown or
repeated CSV column, no `url` column, a record over 64 KiB, an open quote
at the end, no rows. The limit on queued and running jobs (10 per
workspace) is checked last, with the workspace row locked, just before the
commit, so a slow upload does not hold the lock.

**Rows.** A CSV record becomes the body `POST /v1/links` would take (the
columns are `url` and any of `code`, `domain`, `redirect_type`,
`expires_at`, `max_clicks`, `enabled`, `health_check`, `fallback_url`,
`conversion_window_days`, with an export's other columns skipped); an
NDJSON line is that body. Each is checked by the same function as the API
(`api::validate_create`) and inserted by the same one
(`Tenant::insert_in`), with its audit entry, first version, change
notification and `link.created` event. A record that fails is counted and
the first 100 are kept in `job_errors` with their number and the error
code and message the API would have answered; the rest of the chunk still
goes in. Every reason to refuse a row (the checks, a taken code, the
plan's link limit, an unverified domain) is found before anything of the
row is written, which is why the link insert is `ON CONFLICT DO NOTHING`:
a step needs no savepoint per row, so it never opens hundreds of
subtransactions, which past 64 would slow every snapshot on the server.

**Steps, exactly once.** `JobWorker` claims the runnable job that ran
least recently (`ORDER BY last_run_at NULLS FIRST`, `FOR UPDATE SKIP
LOCKED`), setting a lease (`RELINK_JOB_LEASE_MS`, 60 s) and a random
token. A step is one transaction in the job's workspace: lock the job row,
check it is still running under this token, do one chunk of an import (or
a page of an export or patch), move the cursor and counters on, extend the
lease, commit. A worker that dies mid-step loses that step only; once its
lease runs out another worker claims the job and does the step again from
the stored cursor, and a worker that comes back after losing its lease
finds a different token and stops before writing. So each record is done
exactly once (`tests/jobs.rs` takes a job over mid-way and counts the
links). Within a step, an import's rows are
parsed and their templates expanded in order, then validated 16 at a
time (`SCREEN_CONCURRENCY`), results kept in row order, then written in
row order. Validating a row screens its URLs and their redirect chains
("Redirect chains"), and with `RELINK_CHAIN_FOLLOW=all` that asks a
remote server for every URL that is not a link here: one row at a time,
a 500-row chunk held its transaction for 500 round trips, and an import
of a thousand links to one shop's site took the 90 ms of a request per
row (#100). Sixteen at a time, `tests/jobs.rs` imports 63 rows whose
chains each take 150 ms to answer in 0.85 s rather than 11 s, with the
two whose chains reach a listed host refused under their row numbers.
A step may run for half the lease. After `RELINK_JOB_SLICE_MS`
(2 s) the worker releases the job and claims again, so jobs take turns
and one big import does not hold up another workspace's export. A step
that fails is tried again after the poll interval; five in a row fail the
job, as does a patch whose change no longer passes its checks (a time
that has since passed).

**Exports and patches.** An export reads its workspace's links in ID order
up to the newest one when the job was made, 1,000 a step, and writes each
step's lines as one output chunk (at most about 1 MiB); `GET
/v1/jobs/{id}/output` streams the chunks back one at a time once it has
succeeded. CSV holds a link's first destination and imports again as it
is; NDJSON lines are the link as the API shows it. A patch applies one
`PATCH /v1/links/{code}` body, checked when the job is made, to up to
1,000 codes or to every link (on one domain), 200 links a step, each
through `Tenant::apply_patch` with its version, audit entry and
`link.updated` event. Codes the workspace does not have are listed as
failed rows when the job is made.

**Progress and retention.** `GET /v1/jobs/{id}` has the state, `total`,
`processed` (succeeded plus failed), `progress` from 0 to 1, the first
100 failed rows and, for a failed job, why. `POST .../cancel` stops a job
before its next step; what it did stays. Making and cancelling a job are in
the audit log (`job.create`, `job.cancel`). An import's chunks are
deleted when it finishes; finished jobs, with an export's file, are
deleted after `RELINK_JOB_RETENTION_DAYS` (7). `RELINK_JOBS_ENABLED=false`
keeps an instance from running jobs; any other instance runs them.

**How fast.** On a 4-core container with Postgres 16 on the same machine,
a 1,000,000-row CSV (46 MB) uploads in 0.7 s and imports in 13 minutes
(775 s), about 1,290 links a second, each with everything a single
`POST /v1/links` writes; the server's resident memory stayed under 19 MB
throughout. Exporting the million as CSV takes 8 s and downloading the
172 MB file 0.5 s, with the server under 24 MB. The import is bound by the per-link writes on one
connection; set-based inserts of a step's links would be the next step
if it needs to be faster.

## Link templates

A template is a recipe a workspace's admins write once and everyone who
makes links uses: the parameters a link must or may give, the UTM and other
query parameters those values fill in, and defaults for a few link fields.
`src/templates.rs` holds all of it; migration 0025 the table.

```json
{"name": "newsletter",
 "parameters": [{"name": "campaign"},
                {"name": "variant", "required": false, "values": ["a", "b"]},
                {"name": "channel", "required": false, "default": "email"}],
 "utm": {"source": "newsletter", "medium": "{channel}",
         "campaign": "{campaign}", "content": "{campaign}-{variant}"},
 "query": {"ref": "nl"}, "lowercase": true,
 "defaults": {"redirect_type": 301, "conversion_window_days": 30}}
```

**Checked when written.** `TemplateSpec::check` refuses a template, naming
the field, unless every parameter name is `[a-z][a-z0-9_]{0,31}` and
declared once, every `{name}` in a value names a declared parameter and
every parameter is used, a brace is never stray, query keys are plain
(`[A-Za-z0-9_.~-]{1,64}`, not `utm_*`, which belong in `utm`, and not
`rl_cid`), allowed values and defaults pass the parameter's own checks
(written lower-case when the template lower-cases), only optional
parameters have defaults, and the defaults are values `POST /v1/links`
takes. A `PATCH` replaces each field it names whole and is checked the
same way, under a row lock, so a template is never stored inconsistent.

**Applied at create.** `POST /v1/links` and imports name a template and
give `params`. Before the request is validated, `TemplateSpec::apply`:

1. checks the parameters: no unknown name, every required one given; each
   value trimmed, lower-cased if the template says so, then 1 to
   `max_length` characters without control characters and, if the
   parameter lists values, one of them. An optional parameter not given
   takes its default, or has no value;
2. renders each UTM and query value, leaving out a value that uses a
   parameter without a value (no `utm_content=bf-` for a missing variant),
   and refuses one rendered past 512 bytes;
3. adds the rendered parameters to `url`, every destination, every rule
   URL and the fallback URL, UTM first and then the others by key, before
   any fragment. A key the URL already has (compared decoded) is replaced,
   or with `overwrite: false` kept and the template's skipped. The rest of
   the query is kept byte for byte and added values are form-encoded;
4. fills `redirect_type`, `health_check` and `conversion_window_days` from
   the defaults where the request left them out.

The expanded request then goes through `validate_create` like any other, so
a template cannot make a link the API would refuse: a URL that grows past
2,048 characters is refused as that URL. `params` without a template is
refused, and so is a template the workspace does not have. An import reads
each template it meets once per chunk, in the step's own transaction, and
CSV files give the template in a `template` column and parameters in
`param.<name>` columns; a row that fails is listed with the reason like any
other.

**Links do not point at their template.** What a template added is in the
link's URLs, so changing or deleting a template changes no link and needs
nothing rewritten or cached anew, and a link reads back exactly what
redirects. Listing links by the template they came from belongs to tags
and search.

**Who.** Admins and owners write templates (403 for editors and viewers,
like webhooks): a template decides what every link made from it carries.
Anyone with `links:read` reads them, and anyone with `links:write` uses
them. Templates live under row-level security like links, names are unique
per workspace, a workspace holds at most 100 (the workspace row is locked
while counting), and creating, changing and deleting one are in the audit
log (`template.create`, `template.update`, `template.delete`) with the
template before and after.

## Tags, folders and search

Links carry tags and a folder so a workspace with a million of them can
find its way around: `GET /v1/links` takes `tag=`, `folder=` and `q=`, and
`GET /v1/tags` and `/v1/folders` list what is in use with link counts.
`src/store.rs` checks the values and builds the filter; migration 0026
adds the columns, the indexes and the function that applies them.

**What they are.** A tag is 1 to 40 letters, digits and `- _ . : / + #`,
stored lower case; a link has at most 20, kept sorted and each once, so
`["Launch", "launch"]` is one tag. A folder is a name of 1 to 64
characters without control characters, trimmed, matched exactly and with
its case kept; `/` in it is an ordinary character. Both are plain columns
(`tags text[]`, `folder text`): a tag or folder exists while some link has
it, so there is nothing to create, rename or delete, and no row to keep in
step. Moving many links is a bulk patch job (`{"folder": "Archive"}`).
CSV imports and exports have `tags` (comma-separated) and `folder` columns.

**Not part of a version.** Tags and folders organise links and change
nothing about where a visitor goes, so `relink_link_spec` leaves them out:
changing them records no version and a rollback keeps them. They are in
the audit log's before and after, and in `link.updated` webhooks, which
compare the link as the API shows it.

**Filters.** Every filter given must match: `tag=a,b` is links with both
(up to 5), `folder=X` links in X and `folder=` links in none, `q=` links
whose code or a destination URL contains the text, ignoring case. `q` is a
`LIKE` pattern with `%`, `_` and `\` escaped, over
`relink_link_search_text(code, destinations)`: the lower-cased code and
the URLs of the destinations array, never its JSON keys. Paging is the same
keyset cursor as the unfiltered list, with the filters repeated.

| Filter | Index |
|---|---|
| none | `links_workspace_id (workspace_id, id DESC)`, in order |
| `folder` | `links_folder (workspace_id, folder, id DESC)`, in order |
| `tag` | `links_tags`, GIN on `tags`, after an ordered read (below) |
| `q` | `links_search`, GIN `gin_trgm_ops` on the search text, from three characters |

**Why a function.** Under row-level security the planner uses a condition
as an index condition only if its operator is leakproof, and `LIKE` and
`@>` are not: as the tenant role, a tag or search filter reads every link
of the workspace. `relink_filter_links` runs as the owner, which the
policy does not bind, and restricts itself to `relink_current_workspace()`
instead (nothing at all without one); only the tenant role may call it,
and its `search_path` is pinned like the redirect functions'. It builds a
statement holding only the predicates asked for, with every value bound,
and it is planned for those values each time. It returns IDs; the list
query reads the rows by primary key under the policy as before.

**Tags and LIMIT.** Array statistics know only the most common elements,
so the planner cannot tell a tag on half the links from one on none, and
with `ORDER BY id DESC LIMIT` it walks the primary key hoping to meet
matches early: right for a common tag, a scan of the whole workspace for
one nobody has. So with tags the function first reads the newest 10,000
candidates in order (through `links_folder` when a folder is given), which
fills a page whenever the tag is common, and only if that falls short goes
on below them through `links_tags`, sorting what it finds. A rare tag has
few links to sort; the worst case is a common tag found only on old links.

Measured on a 4-core container with Postgres 16 alongside, one million
links in two workspaces of 500,000, 51 rows asked for as the tenant role,
warm cache:

| Request | Time |
|---|---|
| no filter | 1.5 ms |
| `folder` (2% of links) | 1.7 ms |
| `tag`, common (10%) / 1% / on no link | 2.1 / 6 to 9 / 8 to 13 ms |
| `tag` on 30% of links, none among the newest 10,000 | 37 to 45 ms |
| `q`, matching every link / none / 100 links | 2.7 / 2.0 / 56 to 77 ms |
| `tag` + `folder` + `q` | 41 to 62 ms |

The indexes there took 210 MB for the trigram index (random 32-character
path segments; ordinary URLs repeat more trigrams), 5 MB for tags and
24 MB for folders, beside 269 MB of table. Without the function the same
tag or search requests took 350 to 400 ms, reading every row. The listings
count with one pass over the workspace's links (`unnest(tags)`, and
`links_folder` for folders) and return at most 1,000 names.

`pg_trgm` ships with Postgres and is a trusted extension, so a database
owner without superuser can install it; the migration does
`CREATE EXTENSION IF NOT EXISTS pg_trgm`.

## QR codes

`relink-core/src/qr.rs` encodes QR codes (ISO/IEC 18004:2015) and writes
them as SVG or PNG. It is in the core so the origin and the Worker can draw
the same symbol from the same bytes, and like the rest of the core it does
no I/O and builds for wasm32.

**What it encodes.** One segment in byte mode, versions 1 to 40, at any of
the four error-correction levels: L (about 7% of codewords recoverable), M
(15%), Q (25%) and H (30%). A link is a URL, and byte mode reads the same in
every scanner, so there are no numeric, alphanumeric or kanji segments, no
ECI and no structured append. The smallest version that holds the data at
the asked level is used, and the level is never raised to fill spare room,
so the same input always gives the same symbol. The data, a terminator, and
the pad bytes `EC 11` fill the version's data codewords, which are split into
its blocks, each given its Reed-Solomon codewords over GF(256) (polynomial
`0x11D`), and interleaved. Codewords are placed in two-module columns from
the bottom right, around the finder, timing and alignment patterns and the
version information (version 7 and up). Each of the eight data masks is
applied in turn with its format information (BCH(15,5)), scored by the
standard's four penalty rules (runs of five or more, 2×2 blocks, 1:1:3:1:1
finder-like patterns with four light modules on a side, the quiet zone
counting as light, and the dark share's distance from half), and the lowest
score wins, ties going to the lower mask.

**Writers.** Both draw a quiet zone, four modules unless asked for 0 to 16,
in the light colour; colours are `#rgb` or `#rrggbb`. The SVG has a
background `<rect>` and one `<path>` with a rectangle per horizontal run of
dark modules, and `shape-rendering="crispEdges"`; its width and height are
the scale (1 to 32 pixels per module, 8 by default) times the modules.
The PNG is a 1-bit palette image, light at index 0 and dark at index 1,
with filter type 0 on every row. Its pixels go into deflate's stored
(uncompressed) blocks of up to 65,535 bytes, in a zlib stream with its
Adler-32: no deflate implementation and no dependency, and every decoder
reads stored blocks. At one bit per pixel a short link's code at the
defaults is 9 KB; the largest image (version 40, border 16, scale 32) is
6,688 pixels a side and 5.6 MB, which is why the scale stops at 32.

**Tests.** `crates/relink-core/tests/qr.rs` compares every symbol, module
for module and with the same chosen mask, against Nayuki's `qrcodegen`, an
independent encoder used only as a dev-dependency: both ends of every
version at every level, every mask forced at seven versions, and 200 random
inputs. Unit tests check the capacities and codeword counts against the
standard's tables, the format and version codes against its annexes, and
the Reed-Solomon codewords against its worked example in annex I. The PNG
is read back by a separate reader (its own bit-by-bit CRC-32 and Adler-32)
and the SVG's path is parsed back into modules, both compared pixel for
pixel with the symbol.

**Speed.** A short link (version 2-M) encodes in about 50 µs, almost all of
it scoring the eight masks; its SVG takes about 15 µs and its PNG about
30 µs. A version 40 symbol takes about 3 ms (`cargo bench --bench hot_path -- qr_`).

**Serving.** `GET /v1/links/{code}/qr` (in `src/qr.rs` of the server, with
`links:read`) draws the link's `short_url`, on its custom domain when it
has one, exactly as the link's view gives it. It asks for `format` (`svg`
by default or `png`), `ec` (M by default), `border`, `scale`, `dark` and
`light`; a bad option is 400 before the link is looked up, and dark equal
to light is refused because nothing could scan it. The symbol holds only
the short URL, so a scan is an ordinary click that goes through targeting,
A/B, limits and analytics like any other, and the printed code keeps
working when the link's destinations change. The answer is cached
privately for five minutes, so a deleted link stops answering soon, and
carries `nosniff` and a `default-src 'none'; sandbox` policy, so an SVG
opened on its own runs nothing. Nothing is stored: a short link's code is
drawn in well under a millisecond.

## Integrations, start to finish

Week 5's parts meet when a team runs a campaign through them, as
`tests/integrations.rs` does on two instances sharing one database:

1. **Template.** An admin writes `spring`, whose `campaign` parameter is
   required, with UTM values made from the parameters and a 7-day
   conversion window as a default.
2. **Import.** 200 links and an A/B link, each with tags and a folder, plus
   one row missing the campaign, go up as NDJSON at one instance. Either
   instance's worker runs the job, and its progress is read at the other.
   Every good row is created through the template, with its UTM values on
   every destination, and the bad row is listed by number with
   `params.campaign: required by the template`.
3. **Webhooks.** Each created link is a signed `link.created`, written in
   the transaction that made it. The receiver refuses the first try, which
   comes again with the same body and event id. The delivery log lists all
   201 as delivered, the refused one with two tries.
4. **Search.** The tag, folder and text filters, alone and together and
   across pages, and the tag and folder counts answer alike at both
   instances.
5. **Conversions.** Forty clicks on the A/B link at one instance each
   carry an `rl_cid`. Purchases posted at the other, some clicks buying
   twice under two order numbers, are attributed to the click's URL and
   variant. A repeated order is a duplicate, and the per-destination
   stats add up to what was posted.
6. **Bulk patch and expiry.** A bulk patch moves ten links to another
   folder, each move a `link.updated` with `changed: ["folder"]`. An expiry
   set by PATCH is announced once as `link.expired`.
7. **QR codes.** The link's SVG and PNG, with options, are byte for byte
   the encoder's own drawing of its short URL.
8. **Export.** An NDJSON export carries every link with its tags and
   folder.
9. **Isolation.** Another workspace sees none of the links, tags, webhooks,
   templates, jobs or conversions, cannot draw the QR code, and cannot post
   a conversion for the campaign's clicks.

Step 9 of `examples/demo.sh` shows the same from the command line, against
a webhook endpoint that does not exist, so its delivery log shows the tries
failing and being retried.

## Reputation feeds

A shortener anyone can use is a way to hide a phishing or malware URL
behind a trusted domain, so relink checks where its links go against
blocklists the operator chooses (`src/reputation.rs`). This first part is
the blocklist itself and the check when a link is written; lookalike
scoring, redirect chains (see "Redirect chains"), reports and takedowns
build on it.

**Feeds.** `RELINK_REPUTATION_FEEDS` names them as `name=url` pairs. A
feed is plain text, one entry a line, in whichever of the shapes public
lists use: a URL (`http://site.example/login/`, scheme optional), a host
(`evil.example`, or `*.evil.example`), a hosts-file line
(`0.0.0.0 evil.example other.example`) or a `||evil.example^` filter rule.
Comments (`#`, `!`, and text after ` #`) and the names hosts files give the
machine itself are ignored; anything else, including filter rules with
paths or wildcards and lines over 4 KiB, is counted as skipped. Hosts must
have two labels or be addresses, so no line can block a whole top-level
domain. Feed URLs are https, or http on loopback: a feed decides which
links are refused, so nobody on the path may write it, and redirects are
followed (five at most) only to URLs that meet the same rule.

**Expressions.** An entry is stored as the SHA-256 of a canonical
expression, as in the Safe Browsing protocol: `evil.example/` for a host,
`site.example/login/` for a page or directory, with the query when the
entry has one. Canonical means the WHATWG parse (lower-case punycode host,
IPv4 in any of its spellings as a dotted quad, no port), the path and query
percent-decoded until nothing changes, `.` and `..` segments and repeated
slashes removed, and then control characters, spaces, non-ASCII, `#` and
`%` escaped again in upper case. So `http://EVIL.example:8080/a/../%2561`
and `evil.example/%61` hash the same. A URL is looked up by up to 30
expressions: its exact host and up to four parent domains (from the last
five labels down to two), each with the full path and query, the path
alone, and up to four directory prefixes starting at `/`. A host entry
therefore covers every subdomain and path, a directory entry everything
under it, and a page entry that page with any query.

**Storage.** `reputation_feeds` has one row per feed with its validators,
the digest of the last body applied, counts and the last error;
`reputation_hashes` has `(hash, feed)` pairs. Fetching instances
(`RELINK_REPUTATION_FETCH`, on by default) make the stored list match
their configuration when they start: new feeds are due at once, a feed
whose URL changed starts over, and a feed left out is deleted with its
entries (`none` removes them all). An instance started without
`RELINK_REPUTATION_FEEDS` leaves the list alone, so the feeds can be configured on the instances that fetch
them only.

**Fetching.** Each round, a fetching instance claims the feed due longest
with `FOR UPDATE SKIP LOCKED` and moves its due time past the fetch
timeout, so several instances share the feeds and a crashed fetch comes
back. The request carries `If-None-Match` and `If-Modified-Since`; a 304
only reschedules. A 200 is streamed line by line, never held whole, into a
temporary table inside one transaction whose statement timeout is the
fetch timeout: chunks of 5,000 hashes, deduplicated by the table's key.
Then the feed's rows that are not in the new set are deleted and the new
ones inserted, so an hourly refresh of a large, slowly changing feed
writes only what changed. A body identical to the last one applied (its
SHA-256 is kept, for servers without validators) changes nothing. A fetch
that fails in any way, answers non-2xx, is larger than
`RELINK_REPUTATION_MAX_FEED_MB`, has more than
`RELINK_REPUTATION_MAX_ENTRIES` entries, runs past its timeout, or suddenly
lists nothing where it listed something, rolls back, so the feed keeps its
entries; it is retried after 30 seconds, doubling up to the refresh
interval. When the entries did change, the feed's `generation` is bumped and
a notification sent in the same transaction.

**Checking.** Every instance, fetching or not, holds the first four bytes
of every stored hash in one sorted array: 4 bytes an entry, 4 MB for a
million, loaded in pages of 65,536 rows in hash order. It reloads when the
feed generations in the table are not the ones it loaded, which it checks
when a notification arrives, after its change listener reconnects, and every
`RELINK_REPUTATION_POLL_MS` in case one was lost. Checking a URL hashes its
expressions and binary-searches their prefixes; only if one is present does
it read the full hashes for those prefixes from Postgres. A URL no feed
lists, almost every URL, costs no query, and a prefix that is shared by
chance costs one indexed read. The answer names the most specific
expression listed and the first feed, by name, that lists it.

**Where links are checked.** Creating a link (through the API, a template
or an import), changing it and scheduling a change screen every URL a
visitor can be sent to: destinations, the fallback, targeting rules' URLs,
and the app targets' web URLs. A listed one is refused with 422
`destination_blocked`, naming the field, the feed and the expression. A
prefix match that cannot be confirmed because Postgres is down is refused
with 503 like any other write. Links written before a feed listed their
destination are found by the daily recheck ("Rechecking links"), or
sooner when someone reports them ("Reports and takedowns").

## Rechecking links

A feed usually lists a phishing host days after links to it were made,
so a link that passed every check when it was written may lead to a
listed URL a week later. Every instance therefore takes part in a sweep
that re-screens every stored link once per `RELINK_REPUTATION_RECHECK_S`
(a day): `Recheck` in `src/reputation.rs`, migration 0031.

**Sharing a sweep.** One row, `reputation_sweep`, says whether a sweep is
in progress, when it began and the highest link ID handed out so far. An
instance looking for work locks that row and, in the same transaction,
takes the first of these that exists:
1. a batch in `reputation_sweep_batches` whose holder's lease ran out;
2. the next `RELINK_REPUTATION_RECHECK_BATCH` (200) link IDs, as a new
   batch under its own lease and a random token;
3. when no batch is left, the end of the sweep.

With no sweep in progress, an instance begins one if the last began an
interval ago or more. Sweeps therefore start a day apart however long
each takes, and every instance agrees on when one is due.

Claims are a few indexed statements under one row lock. The links
themselves are written only when one is taken down, so a sweep adds no
bloat or WAL to the busiest table. A lease lasts long enough for every
link of the batch to walk its chains until the chain timeout,
`RELINK_REPUTATION_RECHECK_CONCURRENCY` (4) links at a time, plus a
minute. An instance that dies or stalls holding a batch only delays those
links until the lease runs out, when another instance takes them up.

If a batch's recheck fails because Postgres did not answer, the batch is
handed back at once. A finished batch is deleted only by the instance
holding its token, and the same statement adds to the sweep's counts of
links rechecked and taken down. While no feed lists anything, no instance
claims at all, since no link could fail; the first sweep begins when a
feed is first loaded.

**What is rechecked.** Every link that is not already down, enabled or
not, since a disabled link can be enabled again without changing its
URLs. A link is screened on the same URLs a write screens (destinations,
fallback, rules' URLs, app targets' web URLs) and on their redirect
chains, followed and bounded exactly as in "Redirect chains" and set by
`RELINK_CHAIN_FOLLOW`. Hosts are not scored for lookalikes again; that
was done when the link was written. A chain that runs through a
taken-down link here still reaches the listed URL behind it, so the link
at its start goes down too.

A link a moderator restored, and that nobody has changed since, is
skipped: the moderator overruled the feeds for it. Once its owner changes
it, the sweep rechecks it again.

**Taking a link down.** A link that fails goes down the way a report on
it would ("Reports and takedowns"): through its open case, or a new one
if it has none, decided by `blocklist:<feed>`. The case decision, the
change notification, the KV tombstone and the audit entry are written in
one transaction.

The reason is the one the case's reports give most. Ties go to the more
harmful category, in the order phishing, malware, spam, other. With no
reports, the reason is `RELINK_REPUTATION_RECHECK_REASON` (`phishing`).

The note tells the moderator who reads the case what was found, cut to
the 2,000 characters a case keeps:
`Recheck: destinations[0].url https://s.example.com/x leads, 1 hop on, to
https://kit.phish.example/login, on the urlhaus blocklist (as
phish.example/)`. A link a moderator or a report took down in the
meantime is left as it is.

**Cost.** Take a link that no feed lists and whose URLs do not redirect.
Rechecking it costs the in-memory prefix lookups of its URLs. With
`RELINK_CHAIN_FOLLOW=all`, it also costs one `GET` that reads no body for
each URL on another site. Links on this deployment are resolved through
the redirect cache.

**Metrics.** Links rechecked are counted in
`relink_reputation_rechecked_total`. Recheck takedowns are counted in
`relink_reputation_recheck_takedowns_total`, and also in
`relink_takedowns_automatic_total`. Finished sweeps are counted in
`relink_reputation_recheck_sweeps_total`. Each sweep's totals are logged
when it ends and kept in its row.

**Tests.** `crates/relink-server/tests/reputation.rs` runs two instances
over one sweep and checks that each link is rechecked exactly once
between them.

## Lookalike domains

A phishing link rarely points at a domain a feed lists yet; it points at
one registered this morning that reads like a brand the visitor trusts:
`pаypal.com` with a Cyrillic `а`, `paypa1.com`, `paypal-verify.example`.
`relink-core/src/lookalike.rs` scores hosts against the brands the operator
protects, so the origin and, later, the edge score them alike.

**Brands.** `RELINK_LOOKALIKE_BRANDS` lists the domains the brands own
(`paypal.com, paypal.me, example-bank.co.uk`), up to 256. A brand's name is
the first label of its domains, and domains with the same first label are
one brand. A name must have three letters or more: `hp` or `ups` is inside
too many honest words. A host that is one of a brand's domains, or under
one, is never compared with that brand.

**Skeletons.** Both sides are reduced to a skeleton before they are
compared, the TR39 idea restricted to what passes for ASCII. The host is
decoded from punycode and lower-cased. Characters drawn like a Latin letter
become that letter: 258 of them from the Latin, IPA, Greek, Cyrillic and
Armenian blocks, such as `а`, `ο`, `é`, `ı`, `ɡ` and `ӏ`. Fullwidth forms
are narrowed. Combining marks and characters that draw nothing are dropped:
zero-width spaces and joiners, the soft hyphen and the byte order mark. Then
`0` reads as `o`, `1` as `l`, `rn` as `m` and `vv` as `w`. A skeleton of a
skeleton is the same skeleton, which the `lookalike` fuzz target checks.

**Scores.** Every label but the top-level one is compared with every brand,
and the host gets its highest score:

| Signal | Example for `paypal.com` | Score |
|---|---|---|
| Homograph: the brand's skeleton, other characters, some non-ASCII | `pаypal.com` | 95 |
| Homograph in ASCII | `paypa1.com`, `rnicrosoft.com` | 90 |
| The name on a domain the brand does not own | `paypal.co`; `paypal.evil.example` | 80; 70 below the registered label |
| One edit (insert, delete, change, swap two neighbours), names of 5 letters or more | `paypall.com`, `pyapal.com` | 75 |
| Two edits, names of 9 letters or more | `mikrosoftt.com` | 60 |
| The name as a hyphen-separated part; inside a longer label, names of 6 letters or more | `paypal-login.example`; `mypaypalaccount.example` | 65; 60 |
| Latin mixed with Greek, Cyrillic or Armenian in one label | `gооgle-docs.example` | 55 |

The edit distance is the optimal string alignment distance, bounded: it
keeps two rows of the table and stops when a whole row is over the bound,
and it is checked against the full table on every pair of strings of up
to four letters over three characters. Mixed scripts are flagged without
any brand, because TR39's "highly restrictive" level forbids every such
pair in a label and no honest name needs one; Latin with Han, kana or
Hangul is not mixed. Fifty is the flag: everything above is suspicious.

**Where hosts are scored.** Wherever links are screened against the feeds
(create, import, template, patch and schedule), the host of every distinct
URL is scored too. A flagged host is counted in
`relink_lookalike_flagged_total` and logged with the field, label, brand,
signal and score, and the link is still written: a lookalike is evidence
for a moderator, not proof, so the link is held for review instead ("Holding
links for review"). Scoring costs about 47 µs for a host of two
ordinary labels against 256 brand domains and about 9 µs for a homograph,
once per URL when a link is written and never per click (`cargo bench --
lookalike`).

## Redirect chains

A clean URL can still be a door to a listed one: a link here whose
destination is another link here, or another shortener's link, or a page
that answers with a redirect. When a link is screened, relink therefore
walks the redirect chain from every URL a visitor can be sent to and
scores every hop the way it scores the link's own URLs
(`Resolver::follow` in `src/resolver.rs`, scored in `src/reputation.rs`).

**Hops.** A URL on this deployment's domains (the host of
`RELINK_PUBLIC_BASE_URL`, or a verified custom domain, read with the same
path rules as a visit) is resolved through the redirect cache, so a hop
here costs what a visit costs and usually no query. Its next hops are the
link's destinations, rules' URLs and fallback; a link that is disabled or
does not exist ends its chain, and so does one of the domain's other paths.
Any other URL is asked with one `GET` that follows no redirect and reads
no body, through the health checker's resolver (see "Health checks and
SSRF"), so a chain can never be walked into a private network; a 301, 302,
303, 307 or 308 with a `Location` continues the chain at that URL, resolved
against the one that sent it, if it is http or https. Anything else ends it.

**Bounds.** A chain is followed at most five hops from the link's URL, and
one screening visits at most 32 URLs, each once, so loops and fan-out end.
A depth's URLs are asked concurrently, and each depth is scored before the
next is asked for: a chain stops at its first listed URL, which is never
requested. Remote servers are asked only until `RELINK_CHAIN_TIMEOUT_MS`
(3 s) after screening began; a hop that could not be learnt in time, or
whose server or database did not answer, is counted in
`relink_chain_unresolved_total` and the chain is scored as far as it is
known. Hops past the bounds are counted in `relink_chain_cut_total`.

**Scores.** Every hop is looked up in the feeds and scored for lookalikes.
A listed hop refuses the write with 422 `destination_blocked`, naming the
field whose chain reached it, how many hops on, the feed and the
expression. A lookalike hop is counted and logged with its hop number,
and holds the link for review like a lookalike of its own.

**Settings.** `RELINK_CHAIN_FOLLOW` is `all` (the default), `links` to
follow only links on this deployment, which asks nobody, or `off`. A
write's latency grows by the round trips of its longest chain, bounded by
the timeout; links whose destinations do not redirect pay one request
each.

## Reports and takedowns

Feeds and scores catch what is already known or looks wrong when a link is
written. What slips past them is found by people, so anyone may report a
short link, and the operator's moderators decide (`src/abuse.rs`,
migration 0028).

**Reporting.** `GET /v1/abuse/challenge` hands out a proof-of-work
challenge: a version byte, an expiry ten minutes away, the number of bits
of work (`RELINK_ABUSE_POW_BITS`, 18 by default) and 16 random bytes,
with an HMAC-SHA256 tag under the cookie key (domain-separated from A/B
cookies and click ids), 56 characters of base64url in all. Issuing one
costs an HMAC and stores nothing. `POST /v1/abuse/reports` carries the
short URL, a category (`phishing`, `malware`, `spam`, `other`), an optional
comment and contact, the challenge and a nonce of up to 32 letters and
digits such that SHA-256 of `challenge:nonce` starts with that many zero
bits. That is about 2^18 hashes, a second or two of a browser's WebCrypto
and nothing to a person, while a flood of reports costs the flooder the
same work for every one. The tag is checked before the work, so a forged
or altered challenge (less work, a later expiry) costs one HMAC to refuse,
and the challenge's random bytes are stored with the report under a
unique index, so each is spent once, in the same transaction. Only then
is the reporter's address (the trusted proxy's, as everywhere) charged
one report against `RELINK_ABUSE_REPORTS_PER_HOUR` (30, in bursts of up to
10): an address cannot be locked out by someone else's unsolved
challenges. The URL is routed exactly as a visit would route it, on the
default domain or a verified one, with or without its scheme; one that is
not a link here is 404. The address itself is never stored, only a keyed
hash that tells reporters apart.

**Cases.** Reports on one link gather in its one open case (a partial
unique index on `link_id` where the status is `open`, so concurrent
reports cannot open two), which counts distinct reporters and reports by
category. A report on a link that is already down joins the case that
took it down. When a reported link has a URL a blocklist feed now lists,
which happens when the link was written before the feed listed it, the
report takes it down at once, recorded as decided by `blocklist:<feed>`
with the expression in the note; any other report waits for a moderator.

**Holding links for review.** A link written with a URL that looks like
a protected brand, or whose redirect chain reaches one at any hop, is
written and keeps redirecting, and is held: once its write commits, its
open case (opened if it has none) gets a row in `moderation_signals`
(migration 0032) for each such URL, with the field whose URL or chain it
is, the hop, the signal, brand, label and score. The case counts its
signals and keeps the highest score, so the queue shows a held link next
to reported ones, and a report on a held link joins its case. Creating,
importing, patching (one link or in bulk) and scheduling hold alike; a
schedule holds the link when it is made, as it is screened then. Signals
are unique per link, URL and signal: writing the same URL again, or
re-screening it, adds nothing, and a URL whose case a moderator dismissed
never holds that link again, while a new suspicious URL opens a new case.
A link that is down is not held. The hold takes the case's row lock
before the link's, the order a decision takes them in, so the two cannot
deadlock. It runs after the write because tenant transactions cannot see
moderation; a hold that fails is logged and counted in
`relink_lookalike_hold_failed_total`, and the link stays written. Holds
that add a signal are counted in `relink_lookalike_held_total`. One
screening holds at most 32 URLs, as many as it visits; a case shows its
20 highest-scoring.

**Moderation.** The moderation API exists only with
`RELINK_MODERATION_TOKEN` (32 characters or more, compared in constant
time), held by the operator's moderators rather than any workspace: it
lists cases by status, oldest first, with each link's code, workspace and
every URL it can send a visitor to, and the signals it is held for;
shows a case's newest 100 reports;
and decides. A case that is `open` can be taken down (with a reason) or
dismissed; one that is `taken_down` can be restored. `POST
/v1/moderation/takedowns` takes down a link nobody reported, through its
open case or a new one. A decision names its moderator, which may not
start with `blocklist:`, and may carry a note.

**Takedowns.** A takedown is two columns on the link,
`takedown_reason` and `takedown_at`, written in one transaction with the
case's decision, the link's change notification, its KV outbox entry and
a `link.takedown` entry in the workspace's audit log (`link.restore` when
lifted). Every instance drops the link from its cache on the notification
and answers visits, previews and protected links' forms alike with the
warning page: 410, so crawlers and caches drop the short link, with the
reason in words and nothing about the destination, under the same
headers as the other HTML pages (`no-store`, a CSP without scripts,
`no-referrer`). `relink_core::rules::evaluate` decides it before anything
else, so neither a disabled, expired, geo-blocked or limited link nor a
change by its owner can reach a redirect. The owner sees the takedown on
the link and can still edit or delete it, but cannot lift it: a trigger
refuses any change to the two columns from a tenant transaction, so not
even a bug in the API can.

**At the edge.** The KV sync publishes a taken-down link as its
tombstone (`Link::tombstone`): the ID, code and takedown, no destinations,
rules, fallback or app targets, and `enabled: false`, protected or not.
The Worker answers it with the same warning page, from the same function,
without asking the origin; a Worker deployed before takedowns existed
reads a disabled link with nowhere to go and answers 404. Neither can
redirect, and the destination never reaches KV. The tombstone reaches a
location within the outbox delay plus KV's propagation (about a minute,
see "Consistency between KV and Postgres"); the origin answers with the
warning page from the moment the transaction commits. Restoring the link
publishes the link again. `crates/relink-edge/tests/domains.rs` generates
taken-down links among the others and checks that origin and edge answer
them alike.

**End to end.** `crates/relink-server/tests/trust.rs` walks the week on
two instances and the edge's own request logic reading what they publish
to a fake of the KV API, with an origin the edge is never allowed to
call. A moderator's takedown at one instance reached the other's cached
redirect and the KV record in about 70 ms (the sync polls its outbox
every 50 ms there), and the edge answered the tombstone with the same
warning page, byte for byte, as the origin. What KV itself adds,
propagation to every location in up to a minute, is what the week 7
edge work shortens.

## Velocity and probation

Feeds, scores and reports catch a phishing link once it is known, looks
wrong or has been seen. The cheapest attack on a public shortener needs
none of that to work: open an account, mint links by the thousand within
the hour, send them before the first report, and open the next account.
Two settings take that away from new accounts without getting in a real
team's way (`src/velocity.rs`, migration 0029). Both are off until an
operator turns them on, so a private install behaves as before.

**Hourly limits.** `RELINK_VELOCITY_LINKS_PER_HOUR` caps the links any
workspace creates in an hour; `RELINK_PROBATION_LINKS_PER_HOUR` (100 by
default) caps a workspace on probation, and is never looser than the
ordinary limit. The hour is counted in `link_velocity`, one row per
workspace and minute, by the same transaction that creates the link:
`Tenant::insert_in`, which the API, templates and imports all go through,
so an import of 10,000 rows is counted row by row and refused past the
limit with the same `velocity_exceeded` each row would get on its own. A
check locks the workspace row (`FOR NO KEY UPDATE`, as the plan's link
limit does) and then sums the minutes later than an hour before the
transaction began, so concurrent requests on several instances cannot
overrun it: ten racing for two free links create exactly two. The link
is counted after it is written, so a taken alias costs nothing. A refusal
is 429 `velocity_exceeded` with `Retry-After`, the seconds until the
oldest counted minute leaves the hour, which is when the first link can
be created again. The first link of a minute also deletes the workspace's
minutes that have left the hour, so the table holds about sixty rows for
a workspace that creates links every minute, and none for one that has
not created any under a limit. A workspace without a limit reads nothing and takes no lock.
Refusals are counted in `relink_velocity_exceeded_total`, and those under
probation also in `relink_velocity_exceeded_probation_total`.

**Probation.** A workspace is on probation for `RELINK_PROBATION_DAYS`
after it was created (0, the default, is none), unless the operator has
trusted it. A link created meanwhile stores the instant probation ends in
`links.probation_until`, read from the workspace in the creating
transaction, so probation ends by itself with no job and no write, and a
link created after a workspace was trusted, or once it is old enough,
never has it. Until that instant, every redirect the link would answer,
including a geo-blocked visitor's fallback, is answered instead with a
page (`relink_core::gate::probation_page`, 200, `no-store`, the
interstitials' CSP and `no-referrer`) that names the site the visit would
land on, as a browser reads the host after any `user@`, shows the whole
URL, and offers a Continue link to it. The visit is counted and the A/B
cookie set as for the redirect, since the page is where the link sent the
visitor; the redirect outcome is `probation`. Previews, protected links'
forms, takedowns and the other stops answer as before. The instant is
part of the link's wire format (`probation_until_ms`), so the Worker
decides with the same `Link::on_probation` and answers with the same page
without asking the origin; the edge/origin property test generates links
on probation and links whose probation has ended. A Worker deployed
before probation existed ignores the field and redirects. The link's
owner sees `probation_until` on the link until it passes.

**Trust.** `relink workspace-trust WORKSPACE` ends a probation early: it
stamps `workspaces.trusted_at`, clears `probation_until` on every link of
the workspace that has it, and sends each one's change notification and
KV outbox entry in the same transaction, so every instance and the edge
redirect from then on, and it records `workspace.trust` in the
workspace's audit chain. Running it again changes nothing and records
nothing. A trigger refuses any change to `probation_until` from a tenant
transaction, and `trusted_at` is outside the columns a tenant may update,
so no workspace can lift its own probation; it can only read it.

## Click anomalies

Blocklists, reports and velocity limits look at links. Click fraud looks
like traffic: a script or a paid click farm sends one link a burst of
visits to inflate a campaign's numbers or to drain an advertiser's budget,
or one client fetches a link again and again. The flusher scores every
link's clicks as they arrive (`RateTracker` in `src/clicks.rs`) and the
analytics API reports what it flagged; nothing is blocked or dropped, and
the counts stay as they were.

**The baseline.** Each link the instance sees keeps its clicks per minute:
the open minute's count, and the mean and variance of the closed minutes,
idle ones included, weighted exponentially with a time constant of an hour
(the first sixty minutes weigh equally, so the first minutes are averaged
exactly rather than biased toward zero). Idle stretches are folded in
closed form: `n` empty minutes take the mean `m` to `m·qⁿ` and the variance
`v` to `qⁿ(v + m²(1 − qⁿ))`, with `q = 1 − 1/60`, so a link that is quiet
for a day costs one step when it is clicked again. Bot clicks (the device
class `bot`) are left out: they are already counted apart.

**The score.** When a minute closes, on the link's next click or at the
next flush once the minute is over, its `k` clicks are compared with the
baseline as a quasi-Poisson count: expected `λ` = the mean (at least 1),
dispersion `d` = variance over mean (between 1 and 25), and the score is
`(k ln(k/λ) − k + λ) / (d ln 10)`, which is `−log₁₀` of the Chernoff bound
on the chance of at least `k` clicks if the baseline held. A score of 6
means fewer than one minute in a million would be that busy; scores are
capped at 99. A minute is flagged for its **rate** when it has at least
`RELINK_CLICK_ANOMALY_MIN_CLICKS` clicks (20) and a score of at least
`RELINK_CLICK_ANOMALY_SCORE` (6), once the link has 15 minutes of history:
an instance that just started knows nothing, and a link that is steady at
500 clicks a minute must not be flagged by every deploy. A minute is
flagged for **repeats** at once, history or not, when one visitor
fingerprint (the in-memory hash of address and User-Agent, never stored)
made at least `RELINK_CLICK_ANOMALY_MIN_CLICKS` of its clicks. Four
Misra–Gries counters per link find any visitor with more than a fifth of
the minute's clicks and count them low by at most a fifth, so a repeat flag
is never raised by mistake. A flagged minute teaches the baseline at most
four deviations above it, so one burst cannot hide the next for an hour,
while a lasting rise still becomes the new normal.

In the unit tests, over 200 seeds of three days of Poisson traffic swinging
between 2 and 40 clicks a minute, no minute was flagged; bursts of 200
clicks against a baseline of 5, ten minutes apart, were both flagged every
time; and a link that rose for good from 5 to 60 clicks a minute stopped
being flagged within 12 minutes.

**Storage.** Flagged minutes are merged per link and UTC hour and written
with the click batch, in the same transaction and under the same replay
key, to `click_anomalies` (migration 0030): the highest score, the clicks
of the flagged minutes and what their baselines expected, the minutes
flagged for rate and for repeats, and the most clicks one visitor made in a
minute. Rows from several instances, or from later batches, merge
(`GREATEST` for the score and the peak, sums for the rest), and they expire
with the hourly rollups (`RELINK_CLICK_HOURLY_RETENTION_DAYS`). Tenants
read their own rows under row-level security and write none.

**Reading them.** `GET /v1/analytics` reports, for the query's links and
period, `flagged_hours` (how many link-hours were flagged) and `anomalies`,
the 100 with the highest scores (link, hour, score, clicks, expected,
`rate_minutes`, `repeat_minutes`, `peak_visitor_clicks`), and marks each
point of the series, and of each link's group, with the highest
`anomaly_score` of an hour within it. The link filter narrows them; the
country, device and referrer filters do not, since scores are per link.
The rows read count against `RELINK_ANALYTICS_MAX_ROWS` like any other.
`relink_click_anomalies_rate_total` and `relink_click_anomalies_repeat_total`
count flagged minutes as they happen.

**Cost and limits.** A link's state is 56 bytes, 64 with its key, and at
most `RELINK_CLICK_ANOMALY_LINKS` links are held (50,000 by default, about
3 MB; 0 turns scoring off); a link whose baseline has decayed below 0.01
clicks a minute is forgotten, and clicks of links beyond the limit are
counted in `relink_click_anomaly_untracked_total`. `relink_click_anomaly_links`
is the number held. On the benchmark machine (a 2.3 GHz Xeon), absorbing
two million clicks over 10,000 links took 666 ns a click without scoring
and 719 ns with it, all of it on the flusher task, never on the redirect
path. Each instance scores the clicks it receives: behind a balancer that
spreads a link's visitors over several instances, each sees a share of
every burst and flags it with a correspondingly lower score.

## Health checks and SSRF

The worker claims due links with `FOR NO KEY UPDATE SKIP LOCKED`, so several
instances share the work without coordination. The weaker lock matters:
click flushes take key-share locks on the links they count (through the
foreign key), and `FOR UPDATE` conflicts with those, so busy links were
silently skipped round after round. A test caught it as an intermittent
failure. Each destination gets a `GET`
with a 5 s timeout. A 2xx, 3xx, 401, 403, 405 or 429 counts as alive; after two
consecutive failures the destination is taken out of rotation, and a flip
publishes a change notification (and a KV update). Results are written only if
the destinations did not change since the claim. Probes to the same host are
spaced at `RELINK_HEALTH_PER_HOST_RPS` (one per second by default); a probe
whose turn would come after the check interval waits for the next round.

A health check is a request from inside your network to a URL a stranger
chose, so it gets three layers. At creation, destinations must be http(s)
without credentials, and hosts that cannot be public are refused: IP literals
unless allowed, single-label names, `localhost`, `.local`, `.internal`,
`.home.arpa`, `.test`, `.invalid`, `.example`, `.onion`, `.alt`, and the private-use names
`.lan`, `.home`, `.corp`, `.intranet` and `.private`. At probe time the
client's DNS resolver drops every address that is not globally routable (the
IANA special-purpose registries, RFC 6890; for IPv6 only `2000::/3` minus
documentation and protocol ranges, with mapped, NAT64 and 6to4 forms judged by
the IPv4 address inside), and the connection uses exactly the addresses the
resolver returned, so a name cannot be rebound between check and connect.
And redirects are never followed, proxy variables are ignored and bodies are
not read. The resolver is the layer that matters: a public-looking name can
resolve to `169.254.169.254` tomorrow.

## Trust boundaries

`X-Forwarded-For`, `CF-Connecting-IP` and `CF-IPCountry` are ordinary headers
that any client can send. relink reads them only when the socket peer is in
`RELINK_TRUSTED_PROXIES`, and takes the client address as the rightmost
forwarded hop that is not itself a trusted proxy (the leftmost entry is
whatever the client wrote). With no trusted proxies configured, no header is
believed, and configuring a country or client-address header without trusted
proxies is a startup error. The CDN must also strip or overwrite these headers
on requests from clients; Cloudflare does this for `CF-Connecting-IP` and
`CF-IPCountry`.

API keys are `rlk_` plus 256 random bits. Only SHA-256 hashes are stored; a
fast hash suits a secret with full entropy, unlike a password. A key is found
through the unique hash index and the stored hash compared in constant time.
Known keys are cached for 30 s (so revocation and role changes take up to
30 s everywhere, while expiry is exact);
unknown ones for 5 s in a separate cache, so a flood of made-up keys cannot
evict real ones. Lookups of uncached keys are limited per client address
(5 per second) and globally (200 per second), so guessing keys costs a bounded
number of index probes and cannot lock out clients already authenticated.
Per-key request limits (10 per second, burst 20) apply after authentication.
Session cookies get the same treatment, plus a CSRF token on every
state-changing request ("Console sign-in" above).

Requests must be `application/json` with at most 64 KiB (256 KiB for edge
click batches), unknown fields and duplicate keys are refused, and every value
is range-checked. Internal errors carry a request ID and nothing else.
`/metrics` is on its own listener bound to loopback by default.

## Shutdown

On SIGTERM the server stops accepting connections and gives every phase one
shared budget (`RELINK_SHUTDOWN_TIMEOUT_S`, 10 s): ending live click streams,
draining requests, stopping lease reservations, flushing the click queue,
stopping background tasks, returning unspent leases and closing the pool. A phase that runs long takes
time from the next rather than stretching the total past an orchestrator's
grace period; a test with Postgres gone at shutdown finishes inside the budget
and counts the clicks it could not write.

## Failure modes

| Failure | Behaviour |
|---|---|
| Postgres down during a scheduled change | Due schedules stay pending and are applied on the first scheduler tick after the database returns. |
| Postgres down | Cached links redirect (no added latency once the breaker opens); uncached codes and API calls get 503 within the 2 s timeout; clicks are buffered up to the backlog bound; readiness stays 200 and reports `"database":"down"`. |
| Primary region's origin unreachable (on a regional origin) | API writes get 503 within 2 s and nothing is written; reads and redirects are served in the region as before. |
| Primary region's origin silent or hanging up mid-write | 504 after `RELINK_PRIMARY_ORIGIN_TIMEOUT_MS` without a byte, or 502; the write may have been applied, and is not retried. |
| Postgres slow | Every query, including waiting for a connection, is bounded by the same timeout on the client and by `statement_timeout`. |
| Postgres restarts | Dead pooled connections fail one query and are replaced; the change listener reconnects and marks every cached entry suspect. |
| Primary fails over to a standby | Cached links redirect throughout; writes get 503 until the address in `RELINK_DATABASE_URL` reaches the promoted standby, then succeed on the next connection; the change listener follows within 5 s. With synchronous replication no acknowledged write is lost. |
| Miss storm for one code | One query. |
| Flood of unknown codes | At most 32 lookups in flight; the rest 503 after 250 ms. |
| Flood of made-up API keys | At most 5 lookups per second per address and 200 overall; the rest get 429. |
| Click queue full | Click dropped and counted; the redirect is unaffected. |
| Instance crash | Up to one flush interval of clicks and one lease per limited link are lost; no limit is exceeded. |
| KV API failing | Changes wait in the outbox and are retried with backoff; the edge serves the last records it has. |
| KV missing a record | The edge forwards to the origin. |
| KV missing a `host:` record | Until the outbox or reconciliation writes it, the edge serves that host's codes from the default domain where the domain's own link is not in KV either; links that are in KV are still served correctly. |
| Custom hostname API failing | The domain's `host:` entry waits in the outbox; links already in KV keep being served. |
| Worker isolate evicted | Up to 50 unsent edge clicks are lost. |
| Verified domains not loaded | Possible only when Postgres went away between migrations and start; requests whose host could be a custom domain get 503 until the change listener connects and loads them. |
| DNS resolver down | Verification answers 200 with the resolver error in `check_error`; verified domains are unaffected. |
| ACME CA down or refusing | The domain keeps its current certificate; the error is stored on the domain and retried after 5 minutes, doubling to a day, or after the CA's `Retry-After`. A first certificate stays `pending` or `failed` meanwhile. |
| Stored certificate unreadable (another key encryption key, corrupt row) | Logged and counted in `relink_tls_certificate_errors_total`; the domain keeps the certificate in memory, or gets the default one after a restart. |
| Default certificate files replaced with a bad pair | The old certificate keeps being served; the reload logs why. |
| Slow or stalled TLS clients | Each handshake is cut off after 10 s; at most 1,024 run at once, the rest wait in the accept queue. |
| Instance dies mid-order | Its claim lapses after 15 minutes and another instance orders again; its challenges expire after an hour. |
| Health target hangs | 5 s timeout, counted as a failure. |
| Blocklist feed down, wrong or empty | The fetch rolls back and the feed keeps the entries it had; retried after 30 s, doubling to the refresh interval, with the reason in `reputation_feeds.last_error`. |
| Reports while Postgres is down | 503; the challenge is not spent, so the reporter can send it again within its ten minutes. |
| Takedown while the KV API is failing | The origin serves the warning page at once; the tombstone waits in the outbox and the edge keeps serving the old record until a retry succeeds. |
| Instance dies holding a recheck batch | Another instance rechecks those links once the batch's lease runs out (a few minutes); the sweep ends only when every batch is done. |
| Postgres down during a recheck | The batch is handed back for any instance to retry; links already taken down stay down and are skipped. |
| Blocklist notification lost | The prefix set is reloaded at the next poll (`RELINK_REPUTATION_POLL_MS`, 10 s). |

## Limits

| Limit | Value |
|---|---|
| Destination URL | 2048 characters, before and after normalisation |
| Destinations per link | 10, weights 1 to 1000 |
| Countries per geo rule | 300 |
| Targeting rules | 32 rules and 64 leaf conditions per link, nested 8 deep, 300 values per leaf; queries read up to 64 parameters within 2,048 bytes |
| App targets | deep link 1,024 printable ASCII characters; package name 255; stored object 8 KiB |
| Version history | the newest 100 versions per link |
| Conversions | attribution window 1 to 365 days; event 64 characters; `external_id` 128; value 0 to 10¹⁵ minor units; 5 minutes of clock skew either way |
| Jobs | 10 queued or running per workspace; uploads up to 256 MiB (`RELINK_JOB_MAX_UPLOAD_MB`, 1 to 4,096), records up to 64 KiB, chunks of 500 records or 1 MiB; 100 failed rows kept per job; patches of 1 to 1,000 codes or every link; 5 failed steps in a row fail a job; kept 7 days after they finish (`RELINK_JOB_RETENTION_DAYS`) |
| Tags and folders | 20 tags of 1 to 40 characters per link; folder names 1 to 64 characters; list filters of up to 5 tags and 100 characters of search text; 1,000 tags or folders listed |
| Templates | 100 per workspace; 16 parameters of up to 256 characters, 64 allowed values each; 16 query parameters besides the five UTM ones; values 512 bytes, as written and rendered |
| Idempotency keys (v2) | 1 to 255 visible ASCII characters; kept 24 hours; answers up to 1 MiB stored; a claim left unanswered is taken over after 5 minutes; purged 10,000 per maintenance round |
| Optimised splits | need `conversion_window_days`; arms counted and republished every minute (`RELINK_BANDIT_PUBLISH_MS`, 100 ms to 1 hour), 100 links per query |
| Schedules | 20 pending per link; `run_at` within 10 years; due schedules looked for every second (`RELINK_SCHEDULE_POLL_MS`), 100 per query |
| QR codes | byte mode, versions 1 to 40: 2,953 bytes at L, 2,331 at M, 1,663 at Q, 1,273 at H; quiet zone 0 to 16 modules (4 by default); 1 to 32 pixels per module (8 by default); `GET /v1/links/{code}/qr` cached privately for 5 minutes |
| Blocklist feeds | 32; bodies up to 64 MiB (`RELINK_REPUTATION_MAX_FEED_MB`, 1 to 4,096); 2,000,000 distinct entries each (`RELINK_REPUTATION_MAX_ENTRIES`, 1 to 10⁸); lines up to 4 KiB; fetched hourly (`RELINK_REPUTATION_REFRESH_S`) within 2 minutes (`RELINK_REPUTATION_TIMEOUT_MS`); 5 redirects; 30 expressions per URL checked; 4 bytes of memory per entry |
| Recheck of stored links | Every link once a day (`RELINK_REPUTATION_RECHECK_S`: 1 s to 30 days, or 0 to take no part), in batches of 200 (`RELINK_REPUTATION_RECHECK_BATCH`: 1 to 10,000), 4 links at a time per instance (`RELINK_REPUTATION_RECHECK_CONCURRENCY`: 1 to 64) |
| Redirect chains screened | 5 hops from each URL, 32 URLs per screening, remote servers asked for 3 s (`RELINK_CHAIN_TIMEOUT_MS`, 100 to 60,000); `Location` up to 4 KiB |
| Abuse reports | proof of work of 18 bits (`RELINK_ABUSE_POW_BITS`, 0 to 28); challenges valid 10 minutes and spent once; 30 reports per address and hour in bursts of 10 (`RELINK_ABUSE_REPORTS_PER_HOUR`); URL 2,048 characters, comment 2,000, contact 254; 100,000 addresses tracked |
| Velocity and probation | hourly link limits of 1 to 10,000,000 or none (`RELINK_VELOCITY_LINKS_PER_HOUR`, unlimited by default; `RELINK_PROBATION_LINKS_PER_HOUR`, 100); counted in one-minute steps; probation of 0 to 365 days (`RELINK_PROBATION_DAYS`, 0 by default) |
| Moderation | moderator names 64 characters, notes 2,000; 1 to 100 cases a page; the newest 100 reports shown with a case |
| Brand domains for lookalike scoring | 256 (`RELINK_LOOKALIKE_BRANDS`); names of 3 letters or more; hosts of 253 bytes or fewer are scored |
| Domain apps | 8 iOS and 8 Android apps per domain, 8 fingerprints per Android app; bundle ID 155 characters |
| Alias | 3 to 64 of `[A-Za-z0-9_-]`, alphanumeric at both ends |
| Generated code | 7 base62 characters by default (4 to 32); collisions retried 5 times |
| `max_clicks` | 1 to 10¹² |
| `expires_at` | in the future, within 10 years |
| Request body | 64 KiB; 256 KiB and 1,000 clicks for edge batches |
| Page size | 1 to 100, default 50 |
| Stats range | 366 days, top 50 per dimension |
| Cache | 100,000 entries |
| Unique-count sketch | precision 14; sparse up to 3,072 entries (4 bytes each in memory), then dense: 16 KiB in memory, 12,291 bytes stored |
| Click queue / backlog | 65,536 clicks / 200,000 aggregated rows |
| Raw click events | 13 calendar months, the current one included (`RELINK_CLICK_EVENTS_RETENTION_MONTHS`, 1 to 120), and on the 1st also the month before; partitions created two months ahead |
| Flush transaction | 5,000 hourly count rows (and the daily rows they add up to), 5,000 visitor rows and 5,000 raw events |
| Raw event backlog | 200,000 events while the database is down (`RELINK_CLICK_EVENT_BACKLOG`, 0 to 5×10⁷); past it only raw events are dropped |
| Analytics queries | 1,000,000 rollup rows and sketches read (`RELINK_ANALYTICS_MAX_ROWS`, 1,000 to 10⁸); 366 days and 1,000 points; 3 group-by dimensions; 50 values per filter; top 1 to 100 groups |
| Live streams | 50 per workspace and 10,000 per instance; 256 clicks buffered per workspace; a 4,096-click relay queue; announcements every 10 s, kept 30 s; one hour per stream |
| Hourly rollups | 92 days (`RELINK_CLICK_HOURLY_RETENTION_DAYS`, 1 to 3,660); 50,000 rows per table deleted per minute; replay keys kept 7 days |
| User-Agent scanned | 512 bytes (256 in the fingerprint) |
| Forwarded writes | connection to the primary region's origin within 2 s; 30 s without a byte (`RELINK_PRIMARY_ORIGIN_TIMEOUT_MS`, 100 to 600,000 ms); bodies streamed, not buffered |
| Lookup concurrency | 32 |
| Uncached key lookups | 5/s per address, 200/s overall |
| API rate | 10/s, burst 20, per key and instance |
| KV outbox retry | 1 s doubling to 10 min |
| Custom hostnames listed per reconciliation | 1,000 pages of 50 |
| Edge click batch | 50 clicks or 5 s |
| Plan limits | 0 to 10¹⁵ links, domains and monthly clicks, or unlimited (the default plan) |
| Custom domains | 1,000 per workspace whatever the plan; hostnames up to 253 characters |
| DNS answer | 2 s per resolver (`RELINK_DNS_TIMEOUT_MS`); 4 KiB over UDP, 64 KiB over TCP |
| ACME | 4 domains claimed per round; an order within 300 s (`RELINK_ACME_ORDER_TIMEOUT_S`); responses up to 1 MiB; 16 spare nonces; 3 attempts on a bad nonce; retries 5 min doubling to a day; challenge database lookups 20/s per instance |
| TLS | 1,024 handshakes at once, 10 s each (`RELINK_TLS_HANDSHAKE_TIMEOUT_MS`); sealed keys up to 16 KiB |

## Observability

JSON logs on stderr with request IDs; one line per API request, redirects at
debug level so the hot path does not pay for a log line. Prometheus metrics on
the admin listener cover redirect latency, redirects by outcome, cache results
(`hit`, `negative_hit`, `stale`, `stale_on_error`, `miss`), coalesced and shed
lookups, click queue depth, backlog, drops by reason, late visitor hashes,
raw events dropped, click batches replayed, analytics queries answered and
refused and the rows they read,
database errors by operation, lease grants, health probes, KV writes, deletes,
custom hostnames added and removed,
errors and reconciled drift, edge clicks, API requests and refusals, link creations refused per plan
limit, certificates issued and failed orders, HTTP-01 answers served, TLS
handshakes completed and failed, certificates loaded and those that could
not be, blocklist feed fetches that changed, kept or failed a feed, URLs
checked and refused and the prefixes held, redirect chain hops followed,
unresolved and cut, abuse challenges issued, reports filed and refused,
links taken down (automatically among them) and takedowns lifted,
redirects answered with the warning page (`outcome="taken_down"`), API
writes forwarded to the primary region's origin by outcome and how long it
took to answer, and pool usage.

## Dependencies

Direct dependencies are pinned to exact versions in the manifests (and every
transitive one in `Cargo.lock`), each at least two weeks old when chosen,
with one exception: tokio is on 1.53.3 because every older 1.53 release is
affected by RUSTSEC-2026-0386 (`AsyncFd` I/O safety), and a known advisory
outweighs the age rule. `cargo deny` checks licenses and sources, `cargo
audit` known advisories.

| Crate | Why it earns its place |
|---|---|
| `tokio` | The async runtime under axum, sqlx and reqwest. |
| `axum` | Routing and extractors on hyper. Writing HTTP/1 parsing and graceful shutdown ourselves would be the riskiest code in the repo. |
| `sqlx` | Postgres driver with a pool, `LISTEN/NOTIFY` and embedded migrations, without an ORM. Queries are plain SQL strings. |
| `reqwest` | HTTP client for health probes, the KV API, the OpenID Connect provider and the ACME CA. It accepts a custom DNS resolver, which the SSRF defence depends on. |
| `serde`, `serde_json` | JSON for the API, the KV record and the edge wire format. |
| `url` | WHATWG URL parsing and IDNA; not something to hand-roll when the result decides where a server sends requests. Its `idna` is named directly by relink-core to decode punycode labels for lookalike scoring, at the version `url` already brings. |
| `rustls`, `tokio-rustls` | TLS termination: the handshake, record layer and certificate selection by SNI, on the aws-lc-rs provider. TLS is not code to hand-roll, and both are already in the tree through reqwest at these versions, so they add no new code to the build. |
| `ring` | RS256 and ES256 signature verification for OpenID Connect ID tokens, and P-256 key generation and ES256 signing for ACME requests and certificate requests, and AES-256-GCM for keys at rest. RSA and ECDSA are not code to hand-roll, and `ring` is already in the tree through rustls, so it adds no new code to the build. |
| `askama` | The console's templates, compiled and type-checked at build time with HTML escaping by default. It adds its own four crates to `Cargo.lock` and nothing else (`winnow`, `memchr` and `rustc-hash` were there already); the parser and code generator run only at build time, so the binary gains the rendering code and the escaping functions. |
| `hmac`, `sha2`, `subtle` | HMAC-SHA256 for A/B cookies and visitor hashes, SHA-256 for keys and the audit chain, constant-time comparison. |
| `getrandom` | The OS CSPRNG for codes, keys and salts. |
| `argon2` | argon2id for protected links' passwords. A password people choose needs a memory-hard hash, and argon2 is not code to hand-roll; it shares `digest` and `getrandom` with crates already in the tree, so it adds only itself, `blake2`, `password-hash` and `base64ct`. Built at `opt-level = 3` in the dev profile too, so tests hash in milliseconds. |
| `http-body` | The body trait, to stream a forwarded write's body from axum into reqwest without holding it; already in the tree through axum, hyper and reqwest, so it adds no code to the build. |
| `futures-util` | Reads a query's rows as a stream, so sketches are merged as they arrive instead of all held at once; already in the tree through axum and sqlx. |
| `chrono` | Timestamps and UTC dates; the core uses it without its clock so it stays wasm-friendly. |
| `tracing`, `tracing-subscriber` | Structured JSON logs with request-scoped spans. |
| `worker` | The workers-rs binding to the Cloudflare Workers runtime; wasm32 only. |
| `proptest`, `criterion`, `tower` (dev) | Property tests, benchmarks, and driving the router in-process in benchmarks. |
| `qrcodegen` (dev) | A second, independent QR encoder that every symbol is compared with in `relink-core`'s tests. It has no dependencies and is not in any build. |

Metrics, the cache, single flight, token buckets, CIDR parsing, hex,
base64 and base64url are each a few dozen lines and written here instead of
pulled in. So are the QR encoder and its PNG writer (`relink-core/src/qr.rs`,
about 1,050 lines with comments, before its tests), which need Reed-Solomon
over GF(256), CRC-32, Adler-32 and stored deflate blocks, and no image or
compression crate. So is the DER the ACME client needs (`src/der.rs`, under 500
lines with comments): writing one fixed shape of certificate request and reading the
validity, names and key of a certificate. A general ASN.1 crate would be
larger than that.

## At a larger scale

Every instance holds the whole code filter: about 270 MB at a hundred million
links. Past that, each instance could hold the filter
for the domains it serves.
Partitioning `click_daily` by month would make retention a `DROP PARTITION`.
Per-key rate limits are per instance; a global limit needs a shared counter.
At the edge, a click-limited link now costs a hop to wherever its Durable
Object lives ("Click limits at the edge"); placing each object near the
link's traffic with a location hint would shorten it.
