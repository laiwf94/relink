# Changelog

Notable changes to relink, newest first. Each roadmap week is one entry; its
issue has the details of every task.

## Unreleased

### Week 10 (2027-01-04 to 2027-01-10): API v2, SDKs for TypeScript, Python and Go, and a command line (#31)

Added:

- **API v2** at `/v2`, served by v1's handlers through a layer that
  rewrites the path, so there is one validation and one OpenAPI operation
  per resource; the edge's routes stay v1 only.
  - **Idempotency keys.** A write sent with `Idempotency-Key` is claimed
    in the new `idempotency_keys` table (migration 0035, row-level
    security, per caller and workspace) with a fingerprint of the method,
    path, query, `If-Match` and body. A retry gets the stored answer with
    `Idempotent-Replayed: true`, at any instance; another request with the
    same key is 422 `idempotency_key_reused`, and one still running is
    409 `idempotency_in_progress` with `Retry-After: 1`. Server errors,
    401, 408, 429, abandoned requests and answers over 1 MiB release the
    key. Keys last 24 hours and an unanswered claim is taken over after 5
    minutes. Imports refuse keys.
  - **ETags and `If-Match`** on links (creation time and version),
    domains, templates and webhooks (`updated_at`; domains gained the
    column). The store checks `If-Match` against the locked row in the
    transaction that makes the change; a mismatch is 412
    `precondition_failed`. `If-None-Match` answers 304.
  - **The end of v1.** Every v1 management answer carries `Deprecation:
    @1799020800`, `Sunset: Mon, 05 Jul 2027 00:00:00 GMT` (RFC 8594) and
    a `Link` to its v2 successor.
- **`cargo xtask openapi-gen`** (the new `xtask/` crate, `serde_json`
  only) writes typed models for TypeScript, Python and Go from
  `src/openapi.json`, keeping a field left out apart from one set to
  null; `--check` fails CI when the committed models differ.
- **SDKs**, each on its language's own HTTP client alone, with one method
  per API v2 operation, retries on 429, 503 and `idempotency_in_progress`
  that honour `Retry-After`, an idempotency key per write kept across its
  retries, ETags for `If-Match`, cursor iterators, and typed errors for
  every error code; redirects are not followed.
  - `sdk/typescript`: `fetch` only, no runtime dependencies, 12.6 KB of
    JavaScript (budget 15 KB), Node 20.3 and later, Deno, Bun and
    browsers.
  - `sdk/python`: `urllib` only, dataclasses, Python 3.10 and later,
    mypy `--strict` clean.
  - `sdk/go`: `net/http` only, Go 1.24 and later, context cancellation,
    `iter.Seq2` iterators and `errors.Is` for every code; `go vet` and
    staticcheck clean.
- **Device sign-in** (RFC 8628): `POST /v1/auth/device` and
  `/v1/auth/device/token`, and a console page, `/console/device`, where a
  person checks the code and approves a program for a workspace. The
  first poll after approval gets a 90-day API key with the scopes asked
  for that the person's role grants, read again then and audited as
  `key.create` by their session (migration 0036).
- **`relink-cli`** (`crates/relink-cli`): `login` with the device flow,
  the key stored with mode 0600 and sent only to its own server, then
  `links list|get|create|update|delete` (with `--all` and `--if-match`),
  `domains list|get|add|verify|delete`, `imports create|get` (with
  `--wait`), `stats`, and bash, zsh and fish completions, as tables or
  the API's JSON. Parsing, help and completions come from one command
  table, and the crate adds nothing to `Cargo.lock`.
- **One contract suite** (`sdk/contract/cases.json`): twelve cases run
  by the three SDKs and the command line against a live server in CI,
  with 24 shared checks of the matching rules themselves.
- **End to end.** `tests/clients_walk.rs` runs a team from the command
  line on two instances sharing one database.
  - `relink-cli login` against one instance is approved on the other's
    console page for the team's workspace
  - the command line verifies a domain with its TXT record and creates a
    link on it
  - Grace's edit in the console makes the command line's ETag stale, so
    its change is refused with 412 until it reads the link again
  - a create retried with its idempotency key at the other instance is
    replayed and made once; another body with the same key is 422
  - v1 says when it ends and names its v2 successor, with the same body
    as v2
  - an NDJSON import names its bad line
  - visits at both instances are counted, and the command line prints the
    API's own stats
  - the audit chain holds every change by the key or the session, and
    verifies
  - signing out keeps the key; revoked in the console, it stops working

  `examples/demo.sh` has a new step 14: Ada approves `relink-cli login`
  on the console, the command line changes a link under an ETag and is
  refused with a stale one, imports a CSV with a bad row and reads stats,
  and curl shows a retried create replayed and v1's deprecation headers.

Fixed:

- `tests/api_v2.rs` and `tests/device.rs` could race the server's first
  housekeeping pass, which purged the rows they had aged before their
  own checks (#112).

### Week 9 (2026-12-28 to 2027-01-03): the web console (#30)

Added:

- **The console** (`crates/relink-console`). Served at `/console` by the
  same binary: pages rendered on the server from askama templates checked
  at compile time, plain HTML forms with no script and no JavaScript
  framework, every value escaped. It holds no data and opens no database
  connection; everything goes through a `Backend` trait that
  `relink-server` implements over the API's own session cache, store and
  checks, with the person's role read when each change is made. People
  sign in with the OpenID Connect provider and come back to the page they
  asked for; the session cookie is set for `/console` as well as `/v1`,
  every form carries the session's CSRF token, pages are `no-store` under
  a content security policy that runs no script and cannot be framed, and
  `console` is a reserved alias. A regional origin forwards the console's
  form posts to the primary region like API writes.
- **Links.** List newest first, search by code or URL, filter by tag and
  folder, create (on a custom domain too), change settings from a form of
  the current version (an older form is refused, not applied over someone
  else's change), edit targeting rules in a form or as JSON, and download
  QR codes as SVG or PNG.
- **Dashboards.** Clicks over a chosen period as a server-drawn SVG time
  series, and the top countries, devices and referrers, for the workspace
  or one link, compared with the period before or a year earlier, each
  with its numbers in a table too; bots are left out unless asked for.
- **Workspace pages.** Members with role changes, removal and leaving;
  invitations by email or member name whose link opens a page where the
  person invited joins; API keys created with chosen scopes and a
  lifetime, the secret shown once, and revoked; custom domains with their
  TXT record, verification, certificate state, a check now and deletion;
  webhooks with their events, secret shown once, rotation and a delivery
  log with every try and a retry; and the audit log, newest first,
  narrowed by action, member and target, with the chain's head as an
  anchor for `relink audit-verify`.
- **Import and export pages** on the job queue: a file uploaded as
  `multipart/form-data` is streamed to the import as it arrives under the
  upload limit, and jobs show progress, the rows that failed and why,
  cancel and download.
- **Browser and accessibility tests** (`crates/relink-console/browser/`,
  development only, in a CI job of their own). Playwright drives all 22
  pages in Chromium over the console's in-memory backend
  (`examples/console_demo.rs`) through axe-core's WCAG 2.2 A and AA rules
  in light and dark schemes and at 320 CSS pixels, the keyboard with a
  visible focus on every stop, and each form as a person would use it.
- **End to end.** `tests/console_walk.rs` runs a team from the console
  alone, on a real server and Postgres, with people signed in through a
  fake OpenID Connect provider.
  - the owner is sent to sign in and back to the page she asked for, and
    switches to the team's workspace
  - a domain added and verified with its TXT record; a link on it created,
    given a country rule, edited and its QR code downloaded, equal to the
    API's
  - seven real visits, one a crawler, answered by the rule and drawn by the
    dashboard as the analytics API counts them, six people and the bot
  - a person invited by email signs in from the invitation's link and
    joins; a webhook's delivery of her new link is signed with the secret
    shown once and in its log
  - a read-only key made in the console reads the dashboard's numbers and
    cannot write
  - a CSV import and an export of every link on the job queue
  - the audit chain holds every change, each by its person's session, and
    the head the viewer shows verifies
  - a member moved to viewer is refused a forged form, and signing out
    ends the session

  `examples/demo.sh` has a new step 13: Ada signs in through
  `examples/demo-idp.py`, a one-person provider for loopback, creates a
  link with the console's form, watches its dashboard, makes an API key
  that works at once and reads her audit log.
- `relink kv-republish` queues every published link and verified domain's
  host record to be written to KV again, for after a restore (#108).

Fixed:

- Pages at 320 CSS pixels scrolled sideways: the navigation, tables, long
  URLs, fact lists and form fields could not wrap or shrink. Every page
  now fits down to 280.

### Week 8 (2026-12-21 to 2026-12-27): read replicas, the code filter, regional origins, poolers, point-in-time recovery and failover (#29)

Added:

- **Read replicas** (`src/store.rs`). `RELINK_DATABASE_REPLICA_URLS`
  lists streaming replicas that cache misses are read from, and with
  `RELINK_REPLICA_API_READS=true` API reads too. Every such read carries a
  floor in the primary's WAL: a link's is set when it is invalidated, a
  caller's after each request that may have written, and a replica that
  has not replayed it is not believed. A write is answered with
  `Relink-Read-After`, which a caller sends back to keep read-your-writes
  on another instance. A failing replica is passed over for a second.
- **Code filter** (`src/codefilter.rs`). A cuckoo filter of every link key,
  2.5 to 5 bytes a link, built when the change listener connects and kept
  current from the change feed, answers made-up codes 404 without a lookup
  (about one in 8,000 is a false positive and is looked up). A per-instance
  notify round trip makes sure a code just created elsewhere is never
  answered "not found"; nothing is answered from the filter while the feed
  is down. `RELINK_CODE_FILTER=false` turns it off.
- **Regional origins** (`src/region.rs`). With `RELINK_PRIMARY_ORIGIN`, an
  origin sends every API write, as it came and streamed both ways, to an
  origin in the primary's region, and serves redirects and reads from its
  own region's replica, holding the caller's reads to what the write wrote.
  Unreachable is 503 (nothing written); a timeout 504 and a dropped
  connection 502 (may have been applied); writes are never retried.
- **Transaction-mode poolers.** `RELINK_DATABASE_POOLER=transaction` runs
  behind PgBouncer 1.21+: no startup options, the statement timeout as the
  role's default, the redirect role per lookup with `SET LOCAL`, and
  migrations and `LISTEN` through `RELINK_DATABASE_DIRECT_URL`. CI runs
  `tests/pooler.rs` through PgBouncer with four server connections.
- **Point-in-time recovery** (`examples/pitr/`). WAL archiving, verified
  base backups, seven-day pruning and restore to any second with stock
  Postgres tools; `check-restore.sh` runs nightly in
  `.github/workflows/restore-check.yml`.
- **Failover test** (`tests/failover.rs`). A synchronous standby promoted
  while redirects and writes run on two instances: every cached redirect
  answered, no acknowledged write lost, writes back about 50 ms after the
  promotion.
- **End to end.** `tests/scaleout_walk.rs` walks the week on a real primary
  with a synchronous standby, archived with `examples/pitr`: an origin
  behind a transaction-mode PgBouncer and a regional origin reading from
  the standby.
  - with the standby's replay paused, links created through the regional
    origin are read back and redirect there, from the primary, while a
    caller who wrote nothing is answered by the standby
  - 300 made-up codes at each origin answered by the code filter with at
    most two lookups; codes created through the regional origin redirect
    at once at both
  - a delete and a change undone by restoring the archive to the second
    before them, checked through an instance on the restore
  - the primary killed under writes through the regional origin and the
    standby promoted: cached links keep redirecting, every acknowledged
    link is on the new primary and redirects at both origins, writes are
    back within about a second, and refusals are 503, never 500

  `examples/demo.sh` has a new step 12: a regional origin beside the
  demo's origin, forwarding a write, reading it back, and answering 50
  made-up codes from its code filter with no lookup.

Fixed:

- A pooler's connection errors (SQLSTATE class 08, such as PgBouncer's
  "server conn crashed?" during a failover) were answered 500; they are
  now `unavailable` (503), like any lost connection.
- A regional origin in front of a primary origin that does not read from
  replicas itself got no `Relink-Read-After` and so did not hold the
  caller's reads; it now holds them to the primary's position after the
  write, and does so too after a 502 or 504.
- KV sync: a re-queued outbox entry kept by one instance could be claimed
  and written by another first, leaving an older record in KV (#106).

### Week 7 (2026-12-14 to 2026-12-20): every link feature at the edge, with exact limits and fast invalidation (#28)

Added:

- **Click limits at the edge** (`relink-edge/src/counter.rs`). One
  Durable Object per click-limited link (`ClickCounterObject`, binding
  `COUNTERS`) reserves click leases from the origin's store through new
  `POST /v1/edge/leases` and `POST /v1/edge/leases/release`, with the
  grant rule the origin's limiter uses, now shared as
  `relink_core::lease`. Origin and edge together never serve more than
  `max_clicks`. The balance is saved before each admitted click, so it
  survives eviction, and unspent clicks go back after 10 idle minutes or
  when the limit changes. At the limit the edge answers with the origin's
  410 page; a counter that cannot answer sends the visit to the origin.
- **Protected links, rules and app targets at the edge**
  (`relink-edge/src/logic.rs`). Protected links are published without
  their password hash, with a tag their grants are signed over; the edge
  shows the password or consent page itself and redirects a visitor whose
  grant verifies, while the form goes to the origin. Rules, app targets
  and previews run on the same `relink-core` code as at the origin.
- **Edge clicks through a queue** (`relink-edge/src/ingest.rs`, migration
  0033). Each edge click is one message on the `CLICKS` queue, so it
  survives the isolate; the same Worker consumes the queue and posts each
  group to `POST /v1/edge/clicks` under a batch id derived from its
  message ids, which the origin counts once (a repeat is answered 202
  with `duplicate`). A refused click is split out rather than holding
  back its batch.
- **Versioned records and push invalidation**
  (`relink-edge/src/invalidate.rs`, migration 0034). Every KV record
  leads with a version from the `kv_record_version` sequence, and with
  `RELINK_EDGE_INVALIDATE_URL` each sync round pushes the keys and
  versions it wrote to the Worker's `POST /.relink/invalidate`. One
  Durable Object hub (`InvalidationHubObject`, binding `INVALIDATIONS`)
  numbers and keeps them for five minutes; each isolate asks it once a
  second, and before serving when its view is over 3 s old, and sends a
  request for a record older than what it heard of to the origin. A
  delete or takedown stops being served at the edge in about a second,
  however stale KV is.
- **Differential test** (`relink-edge/tests/differential.rs`). One
  fixed-seed corpus of 10,000 links and 10,000 requests across four
  domains, answered by the origin and the edge, which must agree on every
  answer up to their own random draws; every outcome and status appears
  at least 10 times, and at least 80% of requests (9,059 when it landed)
  are answered at the edge.
- **Bundle size budget** (`relink-edge/check-bundle.sh`). The Worker is
  built with the `edge` profile (`opt-level = "s"`) and wasm-opt `-Oz`:
  305,683 bytes of gzipped wasm, from 329,395. CI fails past 310,000
  bytes gzipped, 935,000 raw or 9,000 of gzipped JavaScript glue.
- **End to end.** `tests/edge_walk.rs` walks the week on two instances
  and an edge built from the Worker's own parts: a lagging colo copy of
  KV, the hub the instances push to over HTTP, a counter per limited link
  leasing over HTTP, and the click queue:
  - rules, app targets, a protected link's page and its grant answered at
    the edge exactly as at either instance
  - a link limited to 40 clicks, spent in turn at the edge and at both
    instances with its counter and isolate evicted on the way: exactly 40
    served, then the origin's limit page at the edge
  - a delete and a takedown at the instances refused at the edge in about
    1.0 s while the colo still held the old records, and by a new isolate
    before it served anything; the tombstone served at the edge once KV
    caught up
  - the queue from isolates since evicted delivered with answers lost:
    every click counted once, each link's total what visitors were given

  `examples/demo.sh` has a new step 11 showing a counter's lease and its
  hand-back sharing a limit exactly with the origin, and a queued click
  batch delivered twice and counted once.

Changed:

- `serde_json` 1.0.157, for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (#105).

Fixed:

- Flaky test: the schedule outage test could leave two schedules pending
  while its connection opened (#104).

Not yet done (the issue says what is left):

- The gzipped Worker is 306 KB, over the 250 KB target in ROADMAP.md;
  week 47 (#47) owns that target.

### Week 6 (2026-12-07 to 2026-12-13): reputation feeds, lookalikes, redirect chains, reports and takedowns, probation and click fraud (#27)

Added:

- **Blocklist feeds** (`src/reputation.rs`, migration 0027).
  `RELINK_REPUTATION_FEEDS` names up to 32 plain-text feeds of URLs,
  hosts, hosts-file lines or `||host^` rules. Fetching instances refresh
  them every `RELINK_REPUTATION_REFRESH_S` with their validators, stream
  them into Postgres as SHA-256 hashes of Safe Browsing style expressions
  and apply only the difference; a failed, oversized or suddenly empty
  fetch keeps the old entries. Every instance holds the first 4 bytes of
  each hash in a sorted array (4 MB a million), so a URL no feed lists
  costs no query. Creating, importing, patching and scheduling a link
  screen every URL a visitor can be sent to, and a listed one is refused
  with 422 `destination_blocked`, naming the field, feed and expression.
- **Lookalike domains** (`relink-core/src/lookalike.rs`).
  `RELINK_LOOKALIKE_BRANDS` lists up to 256 brand domains. Hosts are
  compared with them as TR39-style skeletons (258 confusable characters,
  fullwidth forms, invisible characters, `0`/`o`, `1`/`l`, `rn`/`m`) and
  by bounded edit distance, and scored from 55 (mixed scripts) to 95 (a
  non-ASCII homograph). A flagged host is counted in
  `relink_lookalike_flagged_total` and logged; the link is still written.
  Scoring costs 47 µs a host against 256 brand domains, once per URL
  written.
- **Redirect chains** (`src/resolver.rs`). Every URL of a link is followed
  five hops deep and 32 URLs wide, through this deployment's links via the
  redirect cache and through other sites' redirects with one `GET` each
  over the health checker's SSRF-safe client, within
  `RELINK_CHAIN_TIMEOUT_MS`. Every hop is checked against the feeds and
  scored for lookalikes, and a chain stops at its first listed URL, which
  is never requested. `RELINK_CHAIN_FOLLOW` is `all`, `links` or `off`.
- **Reports and takedowns** (`src/abuse.rs`, migration 0028). Anyone can
  report a short link with `POST /v1/abuse/reports` after solving a signed
  proof-of-work challenge (`RELINK_ABUSE_POW_BITS`, 18 bits), spent once,
  within `RELINK_ABUSE_REPORTS_PER_HOUR` per address, which is kept only as
  a keyed hash. Reports gather in one case per link. Moderators holding
  `RELINK_MODERATION_TOKEN` list the queue, take links down, dismiss cases
  and restore links, or take down a link nobody reported. A report on a
  link whose URL a feed now lists takes it down at once. A takedown
  answers every visit with a 410 warning page that does not name the
  destination, publishes a tombstone to KV that the edge answers with the
  same page, and cannot be lifted from a tenant transaction.
- **Daily recheck of stored links** (`src/reputation.rs`, migration 0031).
  Every `RELINK_REPUTATION_RECHECK_S` (a day) the instances share one
  sweep of every link that is not down, in leased batches of
  `RELINK_REPUTATION_RECHECK_BATCH` consecutive IDs, re-screening each
  link's URLs and redirect chains as a write would. A link a feed now
  lists is taken down through its open case as `blocklist:<feed>`, for
  the reason its reports give most or `RELINK_REPUTATION_RECHECK_REASON`,
  with the URL, hop and expression in the note. A link a moderator
  restored is left up until it is changed. A crashed instance's batch
  is taken up when its lease runs out, and no sweep runs while no feed
  lists anything. Counted in `relink_reputation_rechecked_total`,
  `relink_reputation_recheck_takedowns_total` and
  `relink_reputation_recheck_sweeps_total`.
- **Holding links for review** (`src/abuse.rs`, migration 0032). A link
  written, imported, patched or scheduled with a URL that looks like a
  protected brand, or whose redirect chain reaches one, stays written and
  is held: its open moderation case, opened if it has none, lists each
  such URL with its field, hop, signal, brand, label and score, and keeps
  the highest score. A URL is held once per link, so a dismissed case is
  not reopened by the same URL. Counted in `relink_lookalike_held_total`
  and `relink_lookalike_hold_failed_total`.
- **Velocity limits and probation** (`src/velocity.rs`, migration 0029).
  `RELINK_VELOCITY_LINKS_PER_HOUR` caps any workspace's links an hour and
  `RELINK_PROBATION_LINKS_PER_HOUR` a workspace younger than
  `RELINK_PROBATION_DAYS`, exactly across instances and imports, refused
  with 429 `velocity_exceeded` and `Retry-After`. Links made on probation
  answer with a page naming the site they go to, at the origin and the
  edge, until the probation ends or `relink workspace-trust` lifts it.
- **Click anomalies** (`src/clicks.rs`, migration 0030). The flusher scores
  each link's clicks per minute against its own baseline with a
  quasi-Poisson tail bound, and finds a visitor clicking again and again
  with Misra–Gries counters, in 64 bytes a link. Flagged minutes are kept
  per link and hour, and `GET /v1/analytics` lists the period's flagged
  hours and marks the points they fall in. Scoring adds about 53 ns a
  click on the flusher, never on the redirect path.
- **End to end.** `tests/trust.rs` walks the week on two instances and the
  edge's request logic reading what they publish:
  - a fetched feed refusing a destination at both instances, and after a
    feed change, chains of one and two links here to a newly listed URL
  - a lookalike written and counted
  - a new workspace's link on the probation page at both instances and the
    edge, its hourly limit shared by both, then trusted
  - a report taking down a link a feed now lists at once
  - two reports on a clean link moderated at the other instance, reaching
    every instance and the KV tombstone in about 70 ms, warned at the edge
    with the origin's page and without the origin, then restored
  - a late edge batch of one visitor's 25 clicks in a minute flagged in
    the owner's analytics, and nothing of it visible to another workspace

  `examples/demo.sh` has a new step 10 showing the feed, a chain, a
  lookalike, a report taken down at once and a moderated takedown and
  restore from the command line.

Changed:

- An import validates and screens 16 rows of a chunk at a time and writes
  them in row order (#100).
- CI's Postgres logs slow statements, lock waits and autovacuum runs, and
  prints the log when the job ends (#90).

Fixed:

- Bulk imports waited one remote round trip per row once redirect chains
  were followed (#100).
- Deleting a link while its clicks were being flushed could deadlock and
  answer 500; a flush now locks its links before their rollup rows (#101).
- On the 1st of a month a fresh database had no `click_events` partition
  for yesterday, so late clicks failed to flush (#91).
- A request cancelled while its transaction began could put a connection
  back in the pool still acting as the tenant role (#93).
- Float settings accepted `NaN` (#98).
- An automatic takedown of a link whose listed URL was close to 2 KB long
  failed, because its note was longer than a case keeps (#103).
- Flaky tests: the large-backlog flush (#90), the feed 304 counter (#92),
  feed seeding racing the prefix reload (#94), a second origin compared
  before it heard of a domain change (#95), an outage test's first
  connection (#96), the cancelled-begin test (#97) and the lease outage
  test's first connection (#102).

Not yet done (the issue says what is left):

- A lookalike or a suspicious chain is counted and logged, not yet held
  for review in the moderation queue.

### Week 5 (2026-11-30 to 2026-12-06): webhooks, conversions, bulk jobs, QR codes, templates and search (#26)

Added:

- **Webhooks** (`src/webhooks.rs`, migration 0022). Workspace admins
  register up to 50 endpoints under `/v1/webhooks` for `link.created`,
  `link.updated` (with `changed` and `previous`), `link.expired` (once per
  expiry) and `health.changed`. Each event is queued in the transaction
  that makes the change and delivered at least once by workers that claim
  rows with `SKIP LOCKED`. Requests are signed
  `Relink-Signature: t=<unix>,v1=<HMAC-SHA256>` under a `whsec_` secret
  shown only at creation and rotation, and `webhooks::verify` is the
  receiver's check. Anything but a 2xx is retried after
  `base * 2^(n-1)`, capped and jittered (7 to 15 hours over 12 tries by
  default). Every try is logged; `GET /v1/webhooks/{id}/deliveries` reads
  the log and `POST .../retry` retries a failed delivery. URLs must be
  https on a public host, behind the health checker's SSRF defences.
- **Conversions** (`src/conversions.rs`, migration 0023). A link with
  `conversion_window_days` appends a signed 48-character `rl_cid` to each
  redirect, minted alike at the origin and the edge with nothing written
  per click. `POST /v1/conversions`, with a key that holds only the new
  `conversions:write` scope, attributes a conversion to the click, its URL
  and its A/B variant or rule, once per `external_id` or per click.
  `GET /v1/links/{code}/conversions` adds them up per destination with
  value totals per currency. Minting an id costs 0.32 µs, and a cached
  redirect with one takes 1.59 µs against 1.03 µs.
- **Bulk jobs** (`src/jobs.rs`, migration 0024). `POST /v1/jobs/import`
  takes CSV or NDJSON of up to 256 MB, chunked as it arrives; each row is
  created like `POST /v1/links` and failed rows are named with their
  reason. `POST /v1/jobs/export` writes CSV or NDJSON to download, and
  `POST /v1/jobs/patch` applies one change to up to 1,000 codes or every
  link. `GET /v1/jobs/{id}` shows progress. Workers share jobs under
  leases, take turns, and commit each step with its cursor, so a lost
  worker's job finishes elsewhere with every row done once. A million-row
  CSV imports in 775 s (about 1,290 links/s) and exports in 8 s, under
  24 MB RSS.
- **QR codes.** `relink_core::qr` is an ISO/IEC 18004 encoder: byte mode,
  versions 1 to 40, levels L, M, Q and H, and mask scoring. It has an SVG
  writer and a PNG writer with stored deflate and no dependencies, and is
  checked module for module against an independent encoder. A short
  link's code encodes in 52 µs, its SVG in 14 µs and its PNG in 32 µs.
  `GET /v1/links/{code}/qr` serves a link's short URL as SVG or PNG, with
  the level, quiet zone, scale and colours as options.
- **Link templates** (`src/templates.rs`, migration 0025). Admins write up
  to 100 templates under `/v1/templates`. A template declares parameters
  (required or with a default, allowed values, a maximum length), UTM and
  other query values made from them, and defaults for the redirect type,
  health checks and conversion window. `POST /v1/links` and imports take
  `template` and `params`; a missing or bad parameter is a 400 naming it,
  and the values go on every URL the link can send a visitor to.
- **Tags, folders and search** (migration 0026). Links take up to 20 tags
  and a folder. `GET /v1/links` filters by `tag`, `folder` and `q`, a
  case-insensitive substring of the code or a destination URL, from a
  `pg_trgm` index. `GET /v1/tags` and `/v1/folders` count what is in use.
  A security-definer function lets those filters use their indexes under
  row-level security: 2 to 77 ms for search at 500,000 links per
  workspace.
- **End to end.** `tests/integrations.rs` walks the week on two instances:
  - a template and an import of 200 links through it, with one bad row
    named and the progress read at the other instance
  - a signed `link.created` for every link, a refused try delivered again
    unchanged, and a delivery log with every delivery
  - the filters and counts, alike at both instances
  - conversions for forty A/B clicks attributed to each variant, counted
    once
  - a bulk patch and an expiry announced as webhooks
  - QR codes byte for byte the encoder's own
  - an export with tags and folders
  - another workspace seeing none of it

  `examples/demo.sh` has a new step 9 showing the same from the command
  line.

Changed:

- Inserting a link is `ON CONFLICT DO NOTHING`, so an import step needs no
  savepoint per row.
- The health checker's literal and blocked-host checks are shared helpers,
  used by webhooks too.
- CI's Postgres no longer checkpoints during the test and coverage runs
  (#86).

Fixed:

- url 2.5.9 is pinned for RUSTSEC-2026-0592 (#87).
- A destination host with several final dots passed the non-public host
  check, and `.alt` is now refused (#88).
- A hostname's final dots are counted after IDNA mapping, so an ignored
  character cannot hide a second one (#85).
- Destination hosts under `.lan`, `.home`, `.corp`, `.intranet` and
  `.private` are refused like other names that cannot be public (#99).

### Week 4 (2026-11-23 to 2026-11-29): raw events, HyperLogLog++, the query API, bots and live clicks (#25)

Added:

- **Raw click events.** Every click is one row of `click_events`: time,
  workspace, link, domain, country, device class, referrer host, the
  day-salted visitor hash and a bot flag. No column holds an address. The
  table is partitioned by UTC calendar month (`click_events_pYYYYMM`,
  migration 0020). The partition manager in `src/partitions.rs` keeps the
  current month and the two after it created and drops months past
  `RELINK_CLICK_EVENTS_RETENTION_MONTHS` (default 13) whole. It runs once a
  minute on one instance at a time and gives way after a second to a long
  query.
- **HyperLogLog++ sketches** in `relink_core::hll`: a sparse form that is
  exact but for 25-bit collisions, a dense form of 16,384 six-bit
  registers, Ertl's improved estimator, and a canonical stored form. Merged
  sketches are byte for byte the sketch of the union. Dense sketches from
  3,500 to 1,000,000 items are off by 0.65% RMS (the target is 1%).
- **Rollups fed from one replay-safe flush.** Each batch writes the daily
  and new hourly counts, the quota meter, visitor hashes, hourly and daily
  visitor sketches and raw events in one transaction, keyed so that a
  retried batch whose commit landed writes nothing again (migration 0021).
  Raw events have their own memory bound (`RELINK_CLICK_EVENT_BACKLOG`),
  and hourly rows are kept for `RELINK_CLICK_HOURLY_RETENTION_DAYS`
  (default 92).
- **`GET /v1/analytics`.** Series by hour, day, ISO week, month or `all`,
  the top N groups by up to three of link, country, device and referrer,
  filters on each, and `compare=previous` or `year`, over at most 366 days.
  Unique visitors are the merged sketches, given when grouping and
  filtering by link only. `RELINK_ANALYTICS_MAX_ROWS` (default 1,000,000)
  caps the rows one query reads, past which it gets 422
  `query_too_expensive`. Answers come from one read-only snapshot. 30 days
  by day grouped by country reads 60,000 rows in 60 ms.
- **Bots and link previews.** `relink_core::classify::bot_kind` tells
  crawlers, link-preview fetchers, monitors and tools from people by a
  versioned list of 91 tokens (`BOT_LIST_VERSION` 1). In-app browsers count
  as people. A bot's click is counted under device class `bot` but never
  feeds a visitor hash or a sketch. The analytics API leaves bots out
  unless asked for with `include_bots=true`, and reports the list version.
- **Live clicks.** `GET /v1/links/{code}/live` is a server-sent events
  stream of a link's clicks: time, country, device, referrer and the bot
  flag, never the address. Clicks reach it from redirects at any instance
  (relayed over `pg_notify`) and from edge batches. Each workspace's
  channel is a ring of 256 clicks, so a slow stream falls behind alone and
  is told how many it missed. Streams are capped at 50 per workspace and
  10,000 per instance, and each ends after an hour.
- **End to end.** `tests/click_analytics.rs` walks the whole week on two
  instances:
  - two days of edge batches for two links that share 300 people
  - live streams on one instance that get each click within a second,
    from either instance and from the edge
  - people, a crawler and two link previews over HTTP
  - the query API answering alike at both instances, with unique visitors
    within 1% of the exact count per link, per day and over both
  - raw events in their month's partition with no address in any value
  - an old month dropped while the rollups keep their counts
  - another workspace seeing none of it

  `examples/demo.sh` has a new step 8 showing the same from the command
  line.

Changed:

- Edge clicks carry only a day, so the origin places each at the time it
  arrived, kept within the reported day. `ClickEvent` has `at_ms` instead
  of `day`.
- Targeting rules on `device: ["bot"]` use the new classification, at the
  origin and the edge. `device_class` on a browser User-Agent went from
  153 ns to 222 ns, and the Worker bundle from 247,017 to 249,111 bytes
  gzipped.
- 100,000 worst-case clicks now drain in 7.9 s instead of 3.5 s, mostly
  for the raw events.
- `futures-util` is a direct dependency. It was already in the tree.

Fixed:

- The outage test's set-up could fail while its first database connection
  was still opening; it now retries (#82).
- The session clean-up test raced the instance's own housekeeping (#80).
- Dropping each test database forced a checkpoint that stalled other tests
  under CI (#83).
- `rustix` was updated to 1.1.6 for RUSTSEC-2026-0486, and the chrono
  "unmaintained" advisory is listed in `deny.toml` so other advisories
  still fail the build (#81).
- The demo's visits sent curl's own User-Agent, which is now a bot, so its
  stats showed no visitors (#84).
- A hostname ending in two dots and a character IDNA ignores, such as
  `kk26kkk26k.0X0..` with U+034F after it, was stored in a form that adding
  it again refused. Final dots are now counted on the parsed host, and the
  stored form must parse back to itself (#85).

### Week 3 (2026-11-16 to 2026-11-22): targeting rules, deep links, versions, schedules and protected links (#24)

Added:

- **Targeting rules.** Links take `rules`: an ordered list of
  `{"if": condition, "url": ...}`. Conditions combine `all`, `any` and
  `not` over country, ISO 3166-2 region, device, OS, browser, preferred
  language, referrer host, time window (instants, weekdays and hours at a
  UTC offset) and query parameters. `relink_core::rules_v2` compiles a list
  to a flat decision list with forward jumps only. A list may hold at most
  64 leaf conditions, so no visit tests more than 64. The API refuses a bad
  list with the JSON path of the part at fault (migration 0016).
- **Rules on the redirect path, at the origin and the edge.** The origin
  compiles a link's rules once, when the row enters its cache. KV records
  carry the compiled decision list, which the Worker checks but never
  compiles. Both read the same facts: region (`RELINK_REGION_HEADER`,
  trusted only from `RELINK_TRUSTED_PROXIES`), User-Agent,
  Accept-Language, Referer and the query string, which the Worker now
  forwards. Answers from links with rules are `no-store`. A one-leaf list
  takes about 26 ns; the worst case, 64 leaves with every fact read, takes
  about 0.8 µs.
- **Mobile deep links.** Custom domains take `apps` and serve
  `apple-app-site-association` (at both paths) and `assetlinks.json` for
  them. Links take `app` targets: iPhones and iPads go to the App Store, and
  Android browsers get an intent URL that opens the app or falls back to
  the store. The origin and the edge both do this, and the Worker reads
  only the pre-built `Location` values and files (migration 0017).
- **Version history and schedules.** Every change to a link is a version,
  built by the database in the same transaction (the newest 100 are kept).
  New routes: `GET /v1/links/{code}/versions`,
  `POST /v1/links/{code}/rollback`, and `POST/GET/DELETE` on
  `/v1/links/{code}/schedules`, which swap destinations or enable or
  disable a link at a set time. A scheduler on every instance applies each
  change exactly once, using `FOR UPDATE SKIP LOCKED`, and applies changes
  that fell due during a database outage once it is back
  (`RELINK_SCHEDULE_POLL_MS`, migration 0018).
- **Protected links.** `protection` sets a password, a consent text or
  both. Passwords are hashed with argon2id (19 MiB, t=2), with at most two
  hashes at once. Wrong guesses are limited per link per hour across
  instances (`max_attempts`, default 10), after which the link answers 429.
  A signed grant cookie lets the visitor through, and any change of
  password or text revokes it. Protected links are never published to KV,
  so the edge forwards their forms to the origin (migration 0019).
- **Previews.** `/{code}+` shows where a link goes without a click, at the
  origin and rendered from KV at the edge. A protected link's preview says
  only that it is protected.
- **End to end.** `tests/smart_links.rs` walks the whole week on two
  instances, with the edge's own request logic in front of them:
  - association files
  - 16 kinds of visitor routed alike by rules and app targets
  - an edit, a scheduled swap that both schedulers race to apply, and a
    rollback, each followed by the edge
  - a password and consent page, with its attempt limit shared across
    instances and its grant working at both
  - previews and the audit chain

  `examples/demo.sh` has a new step 7 showing the same from the command
  line.
- **Tests.** A property test compares the compiled rules with a naive
  tree-walking interpreter over 100,000 generated requests, in all three
  forms the rules are loaded. Another requires the origin and the edge to
  give equal answers for random rule lists. 31 invalid-rule and 15
  invalid-app cases are tested through the API.

Changed:

- The Worker forwards the visitor's query string, `Accept-Language`, region
  and POSTed forms (at most 4 KiB) to the origin.
- `Link.expires_at` is parsed with chrono's strict RFC 3339 parser, which
  keeps the Worker bundle under 250 KB gzipped (246,885 to 247,272 bytes,
  depending on the toolchain).
- `apple-app-site-association` is a reserved word.

Fixed:

- Adding a redirect outcome or a database operation panicked, because
  their metric counters were fixed-size arrays. They are now sized from the
  enums.
- Newer clippy refused a `Result` with a large error on the redirect path.
  The redirect path now uses an explicit `Routed` enum.

### Week 2 (2026-11-09 to 2026-11-15): custom domains, verification, automatic TLS and per-domain behaviour (#23)

Added:

- **Custom domains.** A workspace adds a hostname and proves it with a DNS
  TXT record at `_relink-challenge.<hostname>` (migration 0010). relink asks
  only its configured resolvers (`RELINK_DNS_SERVERS`, or
  `/etc/resolv.conf`) with its own small RFC 1035 client and never connects
  to the domain. The first workspace to prove a hostname gets it. Codes are
  unique per domain, and a verified host routes codes on that domain only,
  on every instance. New routes: `POST/GET /v1/domains`,
  `GET/PATCH/DELETE /v1/domains/{hostname}` and
  `POST /v1/domains/{hostname}/verify`. Links take `domain` on create and
  `?domain=` on the per-link routes. Plans limit domains (`max_domains`,
  `relink plan-set --domains`), and `/v1/usage` reports them.
- **Certificates from relink's own ACME client.** An RFC 8555 client in
  `src/acme.rs` signs with `ring`, answers HTTP-01 on every instance, and
  renews at two thirds of a certificate's lifetime, with back-off after
  failures (migration 0011). Domains show their certificate state. New
  settings: `RELINK_ACME_DIRECTORY`, `RELINK_ACME_EMAIL`,
  `RELINK_ACME_INTERVAL_MS` and `RELINK_ACME_ORDER_TIMEOUT_S`.
- **TLS termination.** `RELINK_TLS_ADDR` serves the public routes over
  rustls, with each domain's certificate chosen by SNI and renewals swapped
  in without a restart. An optional default certificate comes from
  `RELINK_TLS_CERT_FILE` and `RELINK_TLS_KEY_FILE`. Certificate and ACME
  account keys are sealed with AES-256-GCM under
  `RELINK_KEY_ENCRYPTION_KEY`, and Postgres refuses unsealed keys
  (migration 0012).
- **Custom domains at the edge.** The KV sync publishes `host:<hostname>`
  and `link:<hostname>/<code>` records (migration 0013). With
  `RELINK_KV_ZONE_ID` set, it also registers each verified domain as a
  Cloudflare custom hostname. The Worker routes by `Host` the way the
  origin does and forwards the host it routed by in `x-forwarded-host`,
  which the origin trusts only from `RELINK_TRUSTED_PROXIES`.
- **Per-domain settings.** Each domain can have a root redirect, its own
  404 and 410 pages, path prefixes such as `/campaign/<code>` and
  case-insensitive codes (migration 0015). `relink_core::site` decides what
  a path means, for the origin and the Worker alike.
- **End to end.** `tests/custom_domains.rs` walks the whole week on two
  instances: the plan limit, the TXT proof, a certificate from a local ACME
  CA served over TLS and renewed live, the domain's settings over TLS, the
  edge's own logic in front of the origin giving the same answers, and
  deletion. `examples/demo.sh` has a new step for a domain proved against a
  one-record DNS server (`examples/txt-dns.py`), with its own codes and
  pages.
- **Tests and fuzzing.** A property test requires the origin and the edge
  to give the same response to random hosts and paths over random domains,
  settings and links. The new fuzz target `host` checks Host and hostname
  parsing.

Changed:

- The KV outbox holds whole KV keys rather than codes (migration 0013).
- Reserving click leases locks the row before updating it
  (migration 0014).

Fixed:

- Origin and edge disagreed on three requests the property test found. The
  Worker forwarded a listed `Host` raw. `host_part` and `parse_hostname`
  accepted names ending in two dots.
- Concurrent click lease reservations could deadlock against click flushes
  and answer 503 (#76).
- A forwarded hop that did not parse was skipped. relink then trusted the
  client-written entries to its left, when it should stop at that hop (#77).
- The DNS fallback test could fail with `AddrInUse` (#75).
- `cargo audit` flagged `libsqlite3-sys`, which is only in Cargo.lock. The
  advisory is ignored with its reason, and CI now fails if SQLite is ever
  built (#78).

### Week 1 (2026-11-02 to 2026-11-08): workspaces, roles, console sign-in, audit and quotas (#22)

Added:

- **Workspaces.** Every link, API key and statistic belongs to one workspace
  (migration 0003; existing rows moved into one personal workspace per
  owner). Postgres row-level security, keyed on a transaction-local
  `relink.workspace_id`, keeps tenants apart: a query run as `relink_tenant`
  without a workspace sees no rows. Every management query runs in a tenant
  transaction (`src/tenant.rs`), and redirects look links up through
  `relink_redirect`, a role that can only call the code lookup (migration
  0004).
- **Roles and scoped keys.** Members are owners, admins, editors or viewers.
  API keys carry the scopes `links:read`, `links:write` and `stats:read`,
  bounded by their owner's current role, plus an optional expiry. They are
  rotated with an overlap window (migration 0005). New commands:
  `create-key ... --workspace --scopes --expires-in` and
  `rotate-key ID --overlap`.
- **Console sign-in.** Sign-in works with any OpenID Connect provider:
  authorization code with PKCE, and RS256 or ES256 ID tokens checked with
  `ring`. Sessions are stored in Postgres, HttpOnly, with CSRF tokens
  (migration 0006). New routes: `/v1/auth/login`, `/v1/auth/callback`,
  `/v1/auth/session` and `/v1/auth/logout`.
- **Audit log.** One hash-chained, append-only chain per workspace
  (migration 0007). The chain is kept by a database trigger. It records link,
  key, workspace, user, session, plan and invitation changes with before and
  after states. `relink audit-verify [--workspace] [--anchors]` recomputes
  every hash.
- **Plans and quotas.** Plans limit links and monthly clicks (migration
  0008). Clicks are metered in the same transaction that writes the
  statistics. A workspace over a limit gets the stable error
  `quota_exceeded`; redirects are never refused. New: `GET /v1/usage` and
  the commands `plan-set`, `plan-assign` and `plan-list`.
- **Invitations.** Admins and owners invite people by email or member name
  with a role (migration 0009). Each invitation is a one-time link that only
  the person invited can accept, before it expires. Invitations can be
  revoked, every step is audited, and a workspace has at most 100 pending.
- **End to end.** `tests/workspaces.rs` walks the whole week through the
  real sign-in flow, the HTTP API and the binary. `examples/demo.sh` has a
  new step for scoped and rotated keys, workspace isolation, a plan limit and
  audit verification.

Changed:

- Links belong to their workspace rather than to the key owner who created
  them; `links.owner` still records the creator.
- The plan's domain limit moved to week 2 (#23), where domains are created.

Fixed:

- The limiter property test now allows the escrow undershoot the design
  permits across instances (#74).
