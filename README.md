# relink

A URL shortener for teams. You create short links through an API; visitors
who open `/{code}` get redirected. The redirect is answered from memory on
the origin and can also run as a Cloudflare Worker reading from Workers KV,
and it keeps working while Postgres is down.

Links, API keys and statistics belong to workspaces, kept apart by Postgres
row-level security. People sign in with any OpenID Connect provider and act
as owner, admin, editor or viewer; they join a workspace by a one-time
invitation link. API keys carry scopes and an expiry and rotate with an
overlap. Each workspace is on a plan that limits its links and monthly
clicks, and every change is written to a hash-chained audit log that
`relink audit-verify` checks.

Links can live on a workspace's own branded domains. A domain is proved
with a DNS TXT record, keeps its own codes, gets its certificate from
relink's own ACME client (renewed and swapped in without a restart, served
by rustls with SNI), and has its own root redirect, 404 and 410 pages,
path prefixes and optionally case-free codes, decided the same way at the
origin and at the edge.

A link can route each visitor by ordered targeting rules on country,
region, device, OS, browser, language, referrer, time window and query
parameters, compiled to a decision list that tests at most 64 conditions.
It can also send iPhones to the App Store and Android browsers into the
app, while each domain serves its apps' universal link and app link files.
Every change is kept as a version you can roll back to, and destination
swaps or switching a link on or off can be scheduled. A link can ask for a
password or a consent click first, and `/{code}+` previews where it goes.

Every click is kept as a raw event in a monthly partition, without the
visitor's address, and rolled up by hour and by day. `GET /v1/analytics`
answers series from hours to months, group-bys, filters, top N and compared
periods, with unique visitors from HyperLogLog++ sketches that merge across
links and days within 1%. Crawlers and link-preview fetchers are told apart
from people by a versioned list and left out unless asked for, and
`GET /v1/links/{code}/live` streams a link's clicks within a second of each,
from any instance.

Everything above can also be done from the web console at `/console`,
served by the same binary: sign in with the provider, then list, search,
create and edit links and their targeting rules, download QR codes, read
dashboards drawn as SVG on the server (time series, countries, devices and
referrers, compared with the period before), manage members, invitations,
API keys, domains and webhooks, read the audit log, and import and export
links on the job queue. Pages are plain HTML forms with no script that go
through the API's checks with the person's role, and every page passes the
WCAG 2.2 AA rules axe-core checks.

Programs use API v2 at `/v2`, the same API with two promises added: a
write sent with an `Idempotency-Key` is made once and its answer replayed
to a retry for 24 hours, at any instance, and every link, domain, template
and webhook carries an `ETag` that `If-Match` holds a change or deletion
to, so one client cannot overwrite another's edit. v1 keeps working and
says when it ends (`Deprecation`, `Sunset` and a `Link` to its v2
successor). SDKs for TypeScript, Python and Go use only their language's
own HTTP client, share models generated from the OpenAPI document, and
pass one contract suite against a live server in CI. The `relink-cli`
command line signs in with the device flow (a code approved on the
console's `/console/device` page) and manages links, domains, imports and
stats as tables or JSON.

Workspace admins register webhook endpoints for `link.created`,
`link.updated`, `link.expired` and `health.changed`. Each event is queued in
the transaction that makes the change and delivered at least once, signed
with HMAC-SHA256 under the endpoint's secret, retried with exponential
backoff, and kept with every try in a delivery log the API reads
(`/v1/webhooks`).

A link with `conversion_window_days` set sends every click on with a signed
click id, `rl_cid`, minted alike at the origin and the edge with nothing
written per click. The destination's server posts it back with the event to
`POST /v1/conversions`, using a key that holds only `conversions:write`; the
conversion is attributed to the click, the URL it went to and its A/B
variant, counted once per event, and `GET /v1/links/{code}/conversions`
adds them up per destination with value totals per currency. With
`optimize_conversions` as well, a split stops keeping its weights and moves
new visitors towards whichever destination converts best (Thompson
sampling, 5% of new visitors still spread evenly), from each destination's
new visitors and converted clicks, which the origin counts and republishes
to its caches and the edge every `RELINK_BANDIT_PUBLISH_MS`.

Links come in and go out in bulk as background jobs. `POST /v1/jobs/import`
takes a CSV or NDJSON file of up to 256 MB, stored in chunks as it arrives;
each row is checked and created like a `POST /v1/links`, and rows that fail
are listed by number with the reason while the rest go in. Exports write
every link as CSV or NDJSON for download, and one change can be applied to
a list of codes or to every link. `GET /v1/jobs/{id}` shows the progress.
Workers share the jobs through Postgres with `SKIP LOCKED` and leases, take
turns between jobs, and commit each step with its progress, so a crashed
worker's job carries on elsewhere with every row done exactly once.

```console
$ curl -s localhost:8080/v1/jobs/import -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: text/csv' --data-binary @links.csv
{"id":7,"kind":"import","format":"csv","state":"queued","total":1000000,"processed":0,...}
$ curl -s localhost:8080/v1/jobs/7 -H "Authorization: Bearer $KEY"
{"id":7,"state":"running","total":1000000,"processed":412500,"succeeded":412497,"failed":3,"progress":0.4125,
 "errors":[{"row":1873,"code":"already_exists","message":"this alias is already taken"},...],...}
```

Links take tags and a folder, and the list filters by them and by text in
the code or any destination URL, from a trigram index; `GET /v1/tags` and
`/v1/folders` count what is in use.

```console
$ curl -s localhost:8080/v1/links -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d '{"url":"https://example.com/sale","tags":["Launch","q4"],"folder":"Clients/Acme"}'
{"code":"Pq3vT8s",...,"tags":["launch","q4"],"folder":"Clients/Acme",...}
$ curl -s 'localhost:8080/v1/links?tag=launch&folder=Clients%2FAcme&q=example.com/sale' -H "Authorization: Bearer $KEY"
{"links":[{"code":"Pq3vT8s",...}],"next_cursor":null}
```

Admins write link templates (`/v1/templates`) that name the parameters a
link must give, with their allowed values and defaults, and the UTM and
other query parameters those values fill in. A link made from a template
is refused unless its parameters pass, and gets the parameters on every
URL it can send a visitor to, plus the template's defaults; imports name
templates too.

```console
$ curl -s localhost:8080/v1/links -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d '{"url":"https://example.com/sale","template":"newsletter","params":{"campaign":"Black Friday"}}'
{"code":"Xk2c9Qa","destinations":[{"url":"https://example.com/sale?utm_source=newsletter&utm_medium=email&utm_campaign=black+friday&ref=nl",...}],...}
```

`GET /v1/links/{code}/qr` draws a link's short URL as a QR code, as SVG or
PNG, at any of the four error-correction levels and in any two colours,
from an encoder in `relink-core` with no dependencies. A scan is an
ordinary click, so the printed code keeps working when the link changes.

```console
$ curl -s -o launch.png 'localhost:8080/v1/links/launch/qr?format=png&ec=H&scale=10' -H "Authorization: Bearer $KEY"
```

```console
$ curl -si localhost:8080/pricing | grep -i '^location'
location: https://example.com/a?rl_cid=AQAAAAAAAAAHaUQx...
$ curl -s localhost:8080/v1/conversions -H "Authorization: Bearer $POSTBACK_KEY" \
    -H 'Content-Type: application/json' \
    -d '{"click_id":"AQAAAAAAAAAHaUQx...","event":"purchase","value":4999,"currency":"EUR","external_id":"order-1"}'
{"event":"purchase","link":"pricing","target":"destination","variant":0,"destination":"https://example.com/a",...,"duplicate":false}
```

```console
$ curl -s localhost:8080/v1/links -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d '{"alias":"pricing","destinations":[{"url":"https://example.com/a","weight":3},
                                          {"url":"https://example.com/b","weight":1}]}'
{"code":"pricing","short_url":"http://localhost:8080/pricing","destinations":[...],...}

$ curl -si localhost:8080/pricing | grep -iE '^(HTTP|location|set-cookie)'
HTTP/1.1 302 Found
location: https://example.com/a
set-cookie: rl_pricing=0.8f1c...; Path=/pricing; Max-Age=2592000; HttpOnly; SameSite=Lax; Secure
```

## How a redirect is served

A link is a short code plus one or more destinations. Codes are random base62
from the OS CSPRNG, or custom aliases checked for charset, length and reserved
words. Destinations must be http or https, carry no credentials and point at
public hosts; they are normalised before storage. On top of that a link can
have an expiry, a click limit, an A/B split across weighted destinations
(sticky per visitor through an HMAC-signed cookie), a country allow or deny
list with a fallback URL, health checks that take failing destinations out
of rotation, targeting rules, and app targets for phones: iPhones go to the
App Store page and Android browsers get an `intent:` URL that opens the app or
its store. A custom domain can name the iOS and Android apps it belongs to and
then serves their `apple-app-site-association` and `assetlinks.json`, so an
installed app opens its links directly. A link can also ask for a password
(argon2id-hashed, with a per-link limit on wrong guesses) or for consent before
it redirects, and `/{code}+` previews where any link goes without following it.

The origin answers `/{code}` from a bounded in-process cache with
stale-while-revalidate, stale-if-error, negative caching and one coalesced
database lookup per code. A short circuit breaker stops requests from queueing
behind a dead database. Click limits are enforced with per-instance leases
taken from Postgres, so a limit is never exceeded and no click costs a
database write.

The edge is a Cloudflare Worker that reads the link from Workers KV and applies
the same `relink-core` rules, so a visitor's A/B variant survives moving
between edge and origin. A link with a click limit is served at the edge too:
one Durable Object per link spends click leases it reserves from the origin's
store by the origin's own rule, so the edge and every origin instance together
never exceed the limit, and its balance is stored before each click it admits,
so it survives eviction. Links KV does not have yet, KV errors, and limited
links whose counter cannot answer go to the origin. Links on custom domains are
served at the edge too, keyed by host and code, with the same routing by `Host`
as the origin. Targeting rules, app targets for phones and protected links run
at the edge with the same code: a protected link reaches KV without its
password hash, and the edge shows its password or consent page and redirects a
visitor holding the origin's grant cookie itself; only the form goes to the
origin.
Every record in KV carries a version, and after each round of KV writes the
origin pushes the keys and versions to the Worker, where one Durable Object
holds them for five minutes; each isolate asks it what changed about once a
second and sends requests for a record older than the newest version it has
heard of to the origin, so a delete or a takedown stops being served at the
edge within seconds rather than when KV has caught up.
Each click served at the edge is sent to a Cloudflare Queue before the
request finishes, so it survives the isolate being evicted; the Worker
consumes the queue and posts each group to the origin as one batch, whose id
the origin counts once however often the queue delivers it.

On the origin, clicks go through a bounded queue into daily aggregates. Client
addresses are never stored, and unique visitors are counted with a keyed hash
whose salt is destroyed after two days.

## Running it

```console
$ docker run -d --name pg -e POSTGRES_PASSWORD=pg -p 5432:5432 postgres:16-alpine
$ export RELINK_DATABASE_URL=postgres://postgres:pg@localhost:5432/postgres
$ cargo run --release -p relink-server -- create-key alice   # prints id=1 owner=alice ... key=rlk_...
$ cargo run --release -p relink-server                       # :8080, metrics on 127.0.0.1:9090
$ ./examples/demo.sh          # the tour: links, workspaces, keys, a plan, the audit chain, a custom domain, targeting rules, app links, versions, a schedule and a password, live clicks and the analytics API, a webhook, a template, a bulk import, search, conversions and QR codes, a blocklist feed, a lookalike, abuse reports, the moderation queue and takedowns, the edge's click leases and a queued click batch counted once, a regional origin forwarding its writes and answering made-up codes from its code filter, the web console signed in to with a one-person provider (a link made in a form, its dashboard, a key and the audit log), the command line signed in with the device flow (links changed under ETags, an import, stats) and a create retried with its idempotency key, then Postgres stopped mid-way
$ ./examples/edge-local.sh    # the Worker under wrangler dev, in front of a local origin
```

The Docker image is a multi-stage build onto distroless, running as non-root:

```console
$ docker build -t relink .
$ docker run -p 8080:8080 -e RELINK_DATABASE_URL=... relink
```

Configuration is by environment variable, listed with defaults at the top of
[crates/relink-server/src/main.rs](crates/relink-server/src/main.rs). Two
deserve a mention here. `RELINK_TRUSTED_PROXIES` lists the addresses of your
CDN or load balancer; the country, region and client-address headers are
read only from those peers, so a visitor cannot pick their own country or
region for a targeting rule (and so is
`x-forwarded-host`, which the edge uses to name a custom domain). `RELINK_KV_*`
turns on publishing to Workers KV; without it the origin works alone. With
`RELINK_KV_ZONE_ID` as well, each verified domain is registered as a custom
hostname of that Cloudflare zone, so its traffic reaches the Worker.
`RELINK_EDGE_INVALIDATE_URL` (with `RELINK_EDGE_TOKEN`) names the Worker's
`/.relink/invalidate`, where each round of KV writes is pushed.
`RELINK_ACME_DIRECTORY` turns on certificates for custom domains, and
`RELINK_TLS_ADDR` serves them. `RELINK_REPUTATION_FEEDS` names blocklist
feeds (`name=https://...` pairs) of URLs, host names, hosts-file lines or
`||host^` rules; they are fetched every `RELINK_REPUTATION_REFRESH_S`
(an hour) with their validators, kept as SHA-256 hashes in Postgres and as
4-byte prefixes in memory, and a link whose destinations, fallback, rule
or app store URLs any feed lists is refused with 422
`destination_blocked` (see
[docs/DESIGN.md](docs/DESIGN.md#reputation-feeds)). So is a link whose
redirect chain reaches a listed URL: through links on this deployment
and other sites' redirects, five hops deep and 32 URLs wide, with remote
servers asked for at most `RELINK_CHAIN_TIMEOUT_MS` (3 s) through the
health checker's SSRF-safe client. `RELINK_CHAIN_FOLLOW=links` follows
only this deployment's links, `off` none (see
[docs/DESIGN.md](docs/DESIGN.md#redirect-chains)).
`RELINK_LOOKALIKE_BRANDS` lists the domains of brands to protect; a link
URL whose host reads like one of them (`pаypal.com` with a Cyrillic `а`,
`paypa1.com`, `paypal.co`, `paypall.com`, `paypal-login.example`) or mixes
Latin with Cyrillic, Greek or Armenian in one label, at any hop of its
redirect chain, is scored, counted in
`relink_lookalike_flagged_total` and logged, and the link is written but
held for review: its moderation case shows each such URL with its signal
and score (see
[docs/DESIGN.md](docs/DESIGN.md#reports-and-takedowns)).
Anyone can report a short link with `POST /v1/abuse/reports`, after
solving a proof-of-work challenge from `GET /v1/abuse/challenge`
(`RELINK_ABUSE_POW_BITS`, 18 bits by default) and within
`RELINK_ABUSE_REPORTS_PER_HOUR` per address. Reports gather in one
moderation case per link; moderators holding `RELINK_MODERATION_TOKEN`
take the link down, dismiss the case or restore a link. A taken-down link
answers every visit with a warning page (410) that does not name its
destination, the edge is sent a tombstone in its place, and the
workspace sees the takedown but cannot lift it. A reported link whose
URL a blocklist feed now lists is taken down at once (see
[docs/DESIGN.md](docs/DESIGN.md#reports-and-takedowns)), and so, without
a report, is any link whose URLs or redirect chains a feed has come to
list since it was written: the instances share a sweep that re-screens
every stored link every `RELINK_REPUTATION_RECHECK_S` (a day) (see
[docs/DESIGN.md](docs/DESIGN.md#rechecking-links)).
New accounts are where throwaway phishing comes from, so a public
instance can hold them back. `RELINK_VELOCITY_LINKS_PER_HOUR` caps the
links any workspace creates in an hour, and while a workspace is younger
than `RELINK_PROBATION_DAYS` it gets the stricter
`RELINK_PROBATION_LINKS_PER_HOUR` (100 by default); the count is shared by
every instance and every way of creating links, imports included, and a
refusal is `velocity_exceeded` (429) with `Retry-After`. Links created on
probation answer each visit, at the origin and at the edge, with a page
that names the site they go to and a Continue link instead of the
redirect, until the probation ends or the operator runs `relink
workspace-trust WORKSPACE`. Both are off until configured (see
[docs/DESIGN.md](docs/DESIGN.md#velocity-and-probation)).
Click fraud is scored as clicks arrive: each link's clicks per minute are
compared with its own baseline, and a minute far busier than it, or one in
which a single visitor clicks again and again, is flagged.
`GET /v1/analytics` lists the flagged link-hours of the period with their
scores and marks the points of the series they fall in (see
[docs/DESIGN.md](docs/DESIGN.md#click-anomalies)).

### Scaling out

One primary holds every write; the rest scales around it (see
[docs/DESIGN.md](docs/DESIGN.md#read-replicas)).
`RELINK_DATABASE_REPLICA_URLS` lists streaming replicas that cache misses
are read from, and with `RELINK_REPLICA_API_READS=true` API reads too. Each
read carries a floor in the primary's log that the replica must have
replayed, so a link just changed and a caller's own writes are never read
back stale; a caller whose next request lands elsewhere sends back the
`Relink-Read-After` header its write was answered with. Made-up codes are
answered 404 from a cuckoo filter of every link key, about 4 MiB per
million links, without a lookup (`RELINK_CODE_FILTER=false` turns it off).
`RELINK_PRIMARY_ORIGIN` makes an origin regional: its API writes go, in one
request, to an origin next to the primary, while redirects and reads stay
in its region. `RELINK_DATABASE_POOLER=transaction` runs behind PgBouncer
1.21 or later in transaction mode, with `RELINK_DATABASE_DIRECT_URL` for
migrations and the change listener. A standby promoted by whatever manages
Postgres is followed with nothing restarted, as long as the address in
`RELINK_DATABASE_URL` moves to it: cached links keep redirecting, writes get
503 until it answers, and with a synchronous standby no acknowledged write
is lost (see [docs/DESIGN.md](docs/DESIGN.md#failover)).

### Backups and point-in-time recovery

[examples/pitr/](examples/pitr/) keeps a database restorable to any second
of the last seven days with stock Postgres tools. Point `archive_command`
at `archive-wal.sh`, which copies each finished WAL file into an archive
directory, gzipped, flushed and renamed into place, and refuses to replace
a file with different contents. Take a nightly `base-backup.sh`
(`pg_basebackup`, checked by `pg_verifybackup`, stamped with the server's
clock before and after) and then `prune.sh ARCHIVE 7`, which keeps every
backup that ended inside the window, the newest one before it, and the
WAL from there on. `restore.sh ARCHIVE PGDATA "2026-12-20 04:31:07 UTC"
--start` picks the newest backup that ended by then, replays the archive
to the last commit at or before that time, promotes, and fails with
Postgres's reason when it cannot get there:

```console
$ psql -c "ALTER SYSTEM SET archive_mode = on" \
       -c "ALTER SYSTEM SET archive_command = '$PWD/examples/pitr/archive-wal.sh /backups/relink %p %f'"
$ ./examples/pitr/base-backup.sh /backups/relink "host=db user=backup"   # nightly, then:
$ ./examples/pitr/prune.sh /backups/relink 7
$ ./examples/pitr/restore.sh /backups/relink /var/lib/postgresql/restored "10 minutes ago" --start --port 5433
```

Links the restore changed back keep serving their newer copy from Workers KV
until written again; `relink kv-republish` queues every published link and
verified domain for that, once the restored database is serving.

`examples/pitr/check-restore.sh` runs all of it against a throwaway
cluster: relink writes links, an accident deletes and changes some, the
primary is lost, and restores to chosen seconds and to the archive's end
are each served by relink and checked link by link. CI runs it every night
([.github/workflows/restore-check.yml](.github/workflows/restore-check.yml))
and whenever the scripts change. See
[docs/DESIGN.md](docs/DESIGN.md#point-in-time-recovery).

## Endpoints

The management API uses hashed API keys checked in constant time, per-key rate
limits, workspace scoping, cursor pagination, strict JSON with body limits, stable
error codes and request IDs. `/v1/links` endpoints take
`Authorization: Bearer <key>` and JSON bodies; the full schema is at
`/openapi.json`, an OpenAPI 3.1 document that a test checks against the router.

Keys carry scopes (`links:read`, `links:write`, `stats:read`,
`conversions:write`) and act within their owner's role in the workspace:
viewers read links and statistics, editors, admins and owners also write. Keys can expire, and rotation keeps the
old key working for an overlap window so deployments switch without downtime:

People sign in with any OpenID Connect provider instead of holding keys:
set `RELINK_OIDC_ISSUER` and `RELINK_OIDC_CLIENT_ID` (and
`RELINK_OIDC_CLIENT_SECRET` for a confidential client), register
`<RELINK_PUBLIC_BASE_URL>/v1/auth/callback` with the provider, and open
`/v1/auth/login`. The session cookie then works on every `/v1/links` endpoint
with the rights of the person's role in the workspace named by
`Relink-Workspace` (their own by default); requests that change anything also
send the session's CSRF token in `X-CSRF-Token`.

```console
$ relink create-key alice dashboard --scopes stats:read --expires-in 90d
$ relink create-key carol ci --workspace 3 --scopes links:read,links:write
$ relink rotate-key 7 --overlap 1h   # prints the new key and when key 7 stops working
```

A signed-in admin or owner brings people into a workspace with a one-time
invitation link, by email address or member name and with a role (admins
invite editors and viewers, owners anyone). Only the person invited can use
it: someone signed in with that verified address, or with that member name.
It works once, until it expires (7 days by default, at most 30), and can be
revoked before then:

```console
$ curl -s localhost:8080/v1/invitations -H "Cookie: relink_session=$S" \
    -H "X-CSRF-Token: $CSRF" -H "Relink-Workspace: 3" -H "Content-Type: application/json" \
    -d '{"email": "carol@example.com", "role": "editor"}'
{"id":5,"workspace_id":3,"email":"carol@example.com","role":"editor","status":"pending",
 ...,"url":"http://localhost:8080/v1/invites/rli_6f1c...e2"}
```

Every change (links, keys, workspaces, invitations, sign-ins and sign-outs) is appended to
the workspace's audit log in the same transaction, with who made it, how,
and the state before and after. Each workspace's log is a hash chain that
the database keeps append-only; `relink audit-verify` recomputes every hash,
stops at the first altered, missing or reordered entry, and prints each
chain's head so it can be kept elsewhere and checked later with `--anchors`:

```console
$ relink audit-verify
3:418:5c0e...a91f
verified 1 audit chain(s)
$ relink audit-verify --anchors 3:418:5c0e...a91f
```

Each workspace is on a plan that can limit how many links it holds and how
many clicks it receives per calendar month (UTC). The default plan,
`unlimited`, has no limits; operators define others and move workspaces
between them. Clicks are metered as the click pipeline writes them. A
workspace at a limit gets `quota_exceeded` when it creates a link; its
existing links keep redirecting and counting:

```console
$ relink plan-set free --links 1000 --monthly-clicks 50000 --domains 1
plan=free links=1000 monthly_clicks=50000 domains=1
$ relink plan-assign 3 free
workspace=3 plan=free links=1000 monthly_clicks=50000 domains=1 previous=unlimited
$ relink workspace-trust 3
workspace=3 trusted_at=2026-12-05T09:12:44Z newly_trusted=true links_released=4
$ curl -s localhost:8080/v1/usage -H "Authorization: Bearer $KEY"
{"workspace_id":3,"plan":"free","period_start":"2026-11-01","period_end":"2026-12-01",
 "links":{"used":12,"limit":1000},"clicks":{"used":4210,"limit":50000},
 "domains":{"used":1,"limit":1}}
```

A workspace can serve links on its own domain. An admin or owner adds the
hostname, publishes the TXT record relink gives back, and asks relink to
check it; the first workspace to prove a hostname gets it. Links created
with `"domain"` live on it, where codes need only be unique on that domain,
and visitors are routed by the `Host` header (point the domain's DNS at
relink or at the proxy in front of it). Any other host serves the default
domain from `RELINK_PUBLIC_BASE_URL`:

```console
$ curl -s localhost:8080/v1/domains -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: application/json' -d '{"hostname": "go.example.com"}'
{"hostname":"go.example.com","verified":false,"verification":{"type":"TXT",
 "name":"_relink-challenge.go.example.com","value":"relink-domain-verification=4be1..."},...}
$ curl -s -X POST localhost:8080/v1/domains/go.example.com/verify -H "Authorization: Bearer $KEY"
{"hostname":"go.example.com","verified":true,"verified_at":"2026-11-07T09:12:44Z",...}
$ curl -s localhost:8080/v1/links -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d '{"url": "https://example.com/spring", "alias": "spring", "domain": "go.example.com"}'
{"code":"spring","domain":"go.example.com","short_url":"http://go.example.com/spring",...}
$ curl -si localhost:8080/spring -H 'Host: go.example.com' | grep -i ^location
location: https://example.com/spring
```

With edge publishing on, the domain is published to KV as `host:go.example.com`
and its links as `link:go.example.com/<code>`; set the Worker's `DEFAULT_HOST`
to the host of `RELINK_PUBLIC_BASE_URL`.

With `RELINK_ACME_DIRECTORY` set (for example
`https://acme-v02.api.letsencrypt.org/directory`, which accepts that CA's
terms of service), relink orders a certificate for each domain as soon as
it is verified, from its own ACME client. The CA checks the domain over
HTTP-01, so port 80 of the domain must reach relink, and any instance can
answer it. Certificates are renewed after two thirds of their lifetime;
failed attempts are retried with back-off. Certificate keys are stored
encrypted under `RELINK_KEY_ENCRYPTION_KEY`, which ACME requires. With
`RELINK_TLS_ADDR` set, relink terminates TLS itself and serves each domain
its certificate by SNI, picking up renewals from any instance without a
restart; `RELINK_TLS_CERT_FILE` and `RELINK_TLS_KEY_FILE` give the default
certificate for the server's own host. The domain shows where its
certificate stands:

```console
$ curl -s localhost:8080/v1/domains/go.example.com -H "Authorization: Bearer $KEY"
{"hostname":"go.example.com","verified":true,...,"certificate":{"status":"issued",
 "not_after":"2027-02-05T09:12:47Z","renew_at":"2027-01-06T09:12:47Z","error":null,...}}
```

| Endpoint | Purpose |
|---|---|
| `GET /{code}` | Redirect, on the domain named by `Host`. 404 unknown or disabled, 410 expired or over its limit, 451 geo-blocked without a fallback, 503 when not cached and the database is down. A protected link answers 200 with its password or consent page until the visitor holds a grant. |
| `POST /{code}` | A protected link's form (`password`, `consent=yes`): 303 back to the link with a grant cookie, 401 for a wrong password, 429 once the link's wrong guesses for the hour are used up. See [docs/DESIGN.md](docs/DESIGN.md#protected-links). |
| `GET /{code}+` | The link's preview page: where this visit would go, or only that the link is protected. No click is counted. |
| `POST /v1/links` | Create: `url` or `destinations`, optional `alias`, `redirect_type`, `expires_at`, `max_clicks`, `geo`, `fallback_url`, `enabled`, `health_check`, `domain`, `rules` (targeting rules; see [docs/DESIGN.md](docs/DESIGN.md#targeting-rules)), `app` (app targets; see [docs/DESIGN.md](docs/DESIGN.md#deep-links)), `protection` (`password`, `max_attempts`, `consent`; see [docs/DESIGN.md](docs/DESIGN.md#protected-links)). |
| `GET /v1/links?limit=&cursor=` | Your links, newest first. |
| `GET /v1/links/{code}?domain=` | One link, with per-destination health; `domain` for a link on a custom domain. |
| `PATCH /v1/links/{code}?domain=` | Change fields; `null` clears optional ones. `rules` and `app` replace the whole list or object; `protection` changes field by field, and `null` removes it. |
| `DELETE /v1/links/{code}?domain=` | Delete the link and its statistics. |
| `GET /v1/links/{code}/stats?from=&to=&domain=` | Clicks per UTC day with unique visitors, top countries, devices and referrers. |
| `GET /v1/links/{code}/versions?domain=&limit=&cursor=` | The link's versions, newest first: its settings after each change that altered them, who made it and how. The newest 100 are kept. |
| `POST /v1/links/{code}/rollback?domain=` | `{"version": n}`: give the link version `n`'s settings again, as a new version. |
| `GET /v1/links/{code}/schedules?domain=&limit=&cursor=` | Scheduled changes, newest first, with their state (`pending`, `applied`, `failed`, `canceled`). |
| `POST /v1/links/{code}/schedules?domain=` | `{"run_at": ..., "url" or "destinations": ..., "enabled": ...}`: change the destinations or enable or disable the link at `run_at`, applied once across all instances. At most 20 pending per link. |
| `DELETE /v1/links/{code}/schedules/{id}?domain=` | Cancel a pending schedule. |
| `GET /v1/analytics?from=&to=&granularity=&group_by=&link=&country=&device=&referrer=&limit=&compare=` | Clicks and unique visitors over any period of whole hours: a series by hour, day, week, month or `all`, the top `limit` groups by up to three of `link`, `country`, `device` and `referrer`, filters on each, and `compare=previous` or `year`. Visitors come from merged HyperLogLog++ sketches and are given when grouping and filtering by link only. Link-hours flagged by click-fraud scoring are listed in `anomalies` and marked on the points they fall in. Over `RELINK_ANALYTICS_MAX_ROWS` rows read, 422 `query_too_expensive`. See [docs/DESIGN.md](docs/DESIGN.md#querying-analytics). |
| `GET /v1/links/{code}/qr?format=&ec=&border=&scale=&dark=&light=&domain=` | The link's short URL as a QR code: `svg` (default) or `png`, level `L`, `M` (default), `Q` or `H`, a quiet zone of 0 to 16 modules, 1 to 32 pixels per module and `#rgb` or `#rrggbb` colours. |
| `GET /v1/links/{code}/live?domain=&include_bots=` | A server-sent events stream of the link's clicks as they happen, from any instance, within a second: time, country, device and referrer, never the visitor's address. Bots only with `include_bots=true`. A stream that falls behind gets a `lag` event with the number it missed. See [docs/DESIGN.md](docs/DESIGN.md#live-clicks). |
| `GET /v1/usage` | The workspace's plan, link and domain counts and clicks this month, with their limits. |
| `POST /v1/domains` | Add a custom domain by `hostname`; answers with the TXT record that proves it. Admins and owners. |
| `GET /v1/domains`, `GET /v1/domains/{hostname}` | The workspace's domains, their verification state and, once verified, their certificate's. |
| `POST /v1/domains/{hostname}/verify` | Look the TXT record up now; verified, or `check_error` says what was found. |
| `DELETE /v1/domains/{hostname}` | Delete a domain that has no links left. |
| `GET /.well-known/apple-app-site-association`, `GET /.well-known/assetlinks.json` | On a custom domain whose settings name `apps`: the iOS universal link and Android app link association files (also `/apple-app-site-association`). |
| `GET /.well-known/acme-challenge/{token}` | The ACME HTTP-01 answer, on the host being validated, while its certificate is being ordered. |
| `GET /v1/auth/login?return_to=` | Sign in with the OpenID Connect provider (authorization code with PKCE). Absent unless `RELINK_OIDC_ISSUER` is set. |
| `GET /v1/auth/callback` | The provider's redirect back; starts a session cookie. |
| `GET /v1/auth/session` | Who is signed in, the session's CSRF token, and their workspaces and roles. |
| `POST /v1/auth/logout` | Sign out (with `X-CSRF-Token`). |
| `GET /console/` | The web console: sign in with the provider, see your workspaces and your role in each, switch between them and sign out. Server-rendered HTML with no script. |
| `GET /console/links` | The console's links: list, search by code or URL, filter by tag and folder, create, change settings, edit targeting rules (in a form or as JSON) and download QR codes as SVG or PNG. Every change goes through the API's checks with your role in the workspace, and a form from an older version of a link is refused rather than undoing someone else's change. |
| `GET /console/analytics` | The console's dashboards: clicks over a chosen period as a server-drawn SVG time series, and the top countries, devices and referrers, for the workspace or one link, compared with the period before or a year earlier, each with the same numbers in a table. Answered by the API's analytics with your `stats:read` role. |
| `GET /console/members` | The console's members page: everyone in the workspace with their role, a role change or removal for each person your role manages (owners everyone, admins editors and viewers), leaving, and for admins and owners inviting by email or member name and revoking invitations. An invitation's link (`/console/invites/rli_...`) is shown once and opens a page where the person invited, signed in, joins. A workspace always keeps an owner, and a personal one its own; each change is in the audit log as `member.role` or `member.remove`. |
| `GET /console/keys` | The console's API keys page: your active keys in the workspace (everyone's for admins and owners), creating a key for yourself with the scopes your role grants and a lifetime (its secret shown once, only its hash kept) and revoking your own keys or, for admins and owners, those of the people your role manages. The role is re-read when the change is made, and each change is in the audit log as `key.create` or `key.revoke` with your session as the actor. |
| `GET /console/jobs` | The console's import and export page: the workspace's jobs newest first with their progress, exporting every link (or those on one custom domain) as CSV or NDJSON, and for every role but viewer importing a CSV or NDJSON file chosen in the browser, streamed to the job queue as it uploads (up to `RELINK_JOB_MAX_UPLOAD_MB`). Each job (`/console/jobs/{id}`) shows its counts, why it failed, the rows that failed with the API's error for each, a Cancel button while it runs, and a finished export's file to download. The same checks and limits as `/v1/jobs`. |
| `GET /console/domains` | The console's domains page: the workspace's custom domains with where each stands (verified, or the TXT record to publish and what the last check found) and, once verified, its certificate. Admins and owners add a domain, check its record now and delete one without links, through the same checks as `/v1/domains`; each change is in the audit log as `domain.create`, `domain.verify` or `domain.delete` with your session as the actor. |
| `GET /console/webhooks` | The console's webhooks page, for admins and owners: the workspace's endpoints, registering one for chosen events (its signing secret shown once), and for each endpoint (`/console/webhooks/{id}`) changing its URL, events and description, disabling it, rotating its secret, deleting it, and its delivery log by state with every try, the payload sent and a retry. The same checks as `/v1/webhooks`; each change is in the audit log as `webhook.create`, `webhook.update` or `webhook.delete` with your session as the actor. |
| `GET /console/audit` | The console's audit log viewer, for admins and owners: the workspace's hash-chained log newest first, narrowed by action (`link.create`, or `link` for the family), member and target, a page at a time, with who acted and how, each change's before and after, and the chain's head as an anchor for `relink audit-verify --anchors`. |
| `POST /v1/invitations` | Invite by `email` or `member` with a `role` and optional `expires_in`; answers with the one-time `url`, shown only then. Signed-in admins and owners only. |
| `GET /v1/invitations` | The workspace's invitations, pending first. |
| `DELETE /v1/invitations/{id}` | Revoke a pending invitation. |
| `GET /v1/invites/{token}` | The invitation link: what accepting would give, for a signed-in person. |
| `POST /v1/invites/{token}/accept` | Join the workspace, if you are the person invited. |
| `POST /v1/edge/clicks` | Click batches from the Worker, authenticated with `RELINK_EDGE_TOKEN`. A batch with an `id` is counted once; sent again it answers `{"accepted":0,"duplicate":true}`. Absent unless the token is set. |
| `POST /v1/edge/leases`, `POST /v1/edge/leases/release` | Click leases for the Worker's per-link counters, reserved and returned by the same rule and store as the origin's own; same token. |
| `GET /v1/abuse/challenge` | Public: a proof-of-work challenge for one report, valid ten minutes. |
| `POST /v1/abuse/reports` | Public: report a short `url` as `phishing`, `malware`, `spam` or `other`, with an optional `comment` and `contact`, and the `challenge` and a `nonce` such that SHA-256 of `challenge:nonce` starts with the challenge's `bits` zero bits. |
| `GET /v1/moderation/cases?status=` | The moderation queue (`open` by default, or `taken_down`, `dismissed`, `restored`), oldest first, with each link's URLs and the reports by category. Needs `RELINK_MODERATION_TOKEN`; absent unless that is set. |
| `GET /v1/moderation/cases/{id}` | One case and its newest 100 reports. |
| `POST /v1/moderation/cases/{id}/takedown`, `/dismiss`, `/restore` | Decide a case, as `moderator` with an optional `note`; a takedown names its `reason`. |
| `POST /v1/moderation/takedowns` | Take down the link at `url` without a report. |
| `GET /healthz`, `/readyz`, `/openapi.json` | Liveness, readiness (stays ready with the database down, and says so), the API document. |
| `GET /metrics` (admin listener) | Prometheus metrics. |

Errors are `{"error":{"code":"invalid_argument","message":"...","request_id":"..."}}`.
The codes are `invalid_argument` 400, `unauthenticated` 401, `permission_denied`
403, `quota_exceeded` 403, `not_found` 404,
`method_not_allowed` 405, `already_exists` 409, `failed_precondition` 409,
`challenge_failed` 403 (an abuse report's proof of work was refused),
`payload_too_large` 413, `destination_blocked` 422 (a URL a blocklist feed
lists, or a redirect chain leading to one),
`unsupported_media_type` 415, `velocity_exceeded` 429 (the workspace
created as many links this hour as it may), `resource_exhausted` 429,
`internal` 500 and
`unavailable` 503. Another owner's link answers `not_found`.

## Testing

| What | How |
|---|---|
| Click limits | A property test runs several limiter instances against a model store under random interleavings, store failures and invalidations, and checks that clicks served never exceed the limit and every reserved click is accounted for. Breaking the counter, the grant rule or the hand-back on invalidation makes it fail. Three origin instances serving 960 concurrent requests for a 500-click link must serve exactly 500. |
| Targeting rules | 100,000 generated requests per run against 1,000 generated rule lists (about a fifth at the 64-leaf bound) over every leaf type under `all`, `any` and `not`: the compiled decision list, as the API, the origin and the edge each load it, must choose the same rule and test the same number of leaves as a naive interpreter that walks the written tree. Moving the query byte limit by one, dropping the dot check from referrer subdomains or misreading a clock time makes it fail. A second property test answers random rule lists at the origin and at the edge and requires equal, `no-store` responses. Protected links with rules and app targets give the same page and the same headers at both, and, to a visitor holding the origin's grant, the same redirect, from the edge itself; an expired grant or one from before the protection changed asks again. |
| URL validation | Generated URLs (schemes, credentials, domains, reserved suffixes, IPv4 and IPv6 from every blocked range) are checked against a model built on plain CIDR arithmetic. |
| A/B | Shares over 20,000 draws match random weights within five standard deviations; unhealthy variants are never picked; cookies verify only for the same link, version and key. A cookie set by the origin keeps its variant at the edge and the other way round. |
| Database outage | A TCP proxy in front of Postgres cuts every connection: cached redirects keep working, uncached codes and writes get 503 within the query timeout, clicks are written after recovery, shutdown still finishes within its one deadline. |
| Failover | A primary and a synchronous standby started by the test: while redirects and writes run on two instances, the primary is killed and the standby promoted. Every cached redirect is answered throughout, no writer's read-back of its own link is ever 404, every link acknowledged with 201 is on the new primary and redirects at both instances, and changes after the failover reach both. Needs the Postgres server binaries (`RELINK_TEST_PG_BIN`) and a user other than root. |
| Scale-out end to end | One test walks week 8 on a real primary with a synchronous standby, archiving its WAL with `examples/pitr`: an origin in the primary's region behind a transaction-mode PgBouncer, and a regional origin that forwards its writes there and reads from the standby. With the standby's replay paused, links created through the regional origin are read back and redirect there, from the primary, while a caller who wrote nothing is answered by the standby; 300 made-up codes at each origin are answered by the code filter with at most two lookups, and new codes redirect at once at both; a delete and a change are undone by restoring the archive to the second before them; the primary is killed while writers create links through the regional origin, the standby is promoted, cached links keep redirecting, every acknowledged link is on the new primary and redirects at both origins, and refused writes are 503, never 500. Needs the Postgres server binaries and a user other than root, and PgBouncer under CI. |
| Analytics | Against real Postgres: 100,000 count rows plus 100,000 visitor rows drain in 5,000-row transactions; a referrer spelled like the "no referrer" marker does not collide with it; clicks for a day whose salt is gone keep their counts and drop their visitor hashes. Raw events land in their UTC month's partition whatever the session time zone; retention drops whole old months and never an operator's own partition; eight instances at once create each month once; a run blocked by a long query gives up after a second and rolls back; tenants read only their own events and never a partition directly. One flush feeds the daily and hourly counts, the quota meter, visitor hashes, hourly and daily visitor sketches and raw events, which agree per dimension; a batch committed but reported as failed is retried with its key and changes nothing; eight flushers merging into the same sketches lose no visitor; hourly rows expire after their retention while daily rows stay. The query API's series, group-bys, filters, top N and compared periods equal sums of the rows they come from, from the daily and the hourly rollups alike; its unique visitors are exactly the merge of the sketches of the links and periods asked for (within 2.5% of exact counts); a query over the cost limit is refused; a workspace never sees, or can name, another's links; real redirects show up in it within a flush. Click-fraud scoring: three days of ordinary traffic are never flagged, bursts are flagged and do not hide the next one, a lasting rise becomes the baseline, busy links are not flagged while the tracker learns them, a repeat visitor is flagged at once; flagged hours from two instances merge into one row, a replayed batch adds nothing, retention removes them, tenants read only their own, and the query API lists them by score and marks their points. |
| Unique-count sketches | HyperLogLog++ estimates against exact counts from fixed seeds: sparse sketches up to 3,000 items within 0.1% every time; 384 dense sketches from 3,500 to 1,000,000 items at 0.65% RMS error (the target is 1%) and −0.03% bias. Sketches of 40 links over 30 days, merged in any order, are byte for byte the sketch of the union. A property test checks that merging is commutative, associative and idempotent across the sparse and dense forms; decoding refuses every malformed form and never panics on random bytes. |
| QR codes | Every symbol, module for module and with the same mask, against an independent encoder (Nayuki's `qrcodegen`): both ends of every version 1 to 40 at each of the four levels, every mask forced, and 200 random inputs. Capacities, format and version codes and Reed-Solomon codewords against the standard's tables and worked example. PNGs read back by a separate reader that checks every CRC and the Adler-32, and SVG paths parsed back, pixel for pixel. |
| API | Every endpoint and error code over real HTTP: 26 invalid bodies, auth and revocation, per-address throttling of key guessing, owner isolation, pagination, rate and body limits, and the OpenAPI document compared with the router and real responses. |
| Roles and keys | Each route's documented scope is enforced (403 without it, success with only it, before the body is read); viewers cannot write even with an old all-scopes key; removed members' keys stop working; expiry is exact for cached keys; rotation keeps both keys for the overlap and no longer, cannot fork, and narrows scopes to the current role. |
| Quotas | Against real Postgres: 20 concurrent creations racing for a workspace's last 3 link slots create exactly 3 (and 4 or 5 without the row lock); clicks are metered into the month of their own day and equal the statistics month by month; at the click allowance creation is refused while redirects continue; tenants cannot change their plan or read another workspace's usage; plan moves are audited. |
| Invitations | Against real Postgres over HTTP: only the person invited joins (a verified address, or the member name); an unverified address, another person or an API key is refused; 20 concurrent acceptances of one link make one member; revoked, expired and used links are refused; admins cannot invite or revoke above their own role; 5 requests racing for the last 2 of 100 pending slots create exactly 2; tenants see only their own invitations and cannot delete any; each step is in the audit chain, which still verifies, and tokens are in neither the log nor the chain. |
| Workspaces end to end | One test walks week 1 as a team would: three people sign in through a fake OpenID Connect provider; the owner invites one by email as an editor and one by member name as a viewer, and each accepts only their own link, once; the editor creates links in the team workspace, the viewer only reads, and a stranger is refused; scoped, rotated and expiring keys are made with the binary; a plan's link and click limits refuse new links while redirects continue; the tenant role sees no rows in any tenant table without a workspace; every change is attributed in the team's audit chain, which the binary verifies with and without an anchor; signing out ends the session. |
| Custom domains end to end | One test walks week 2 as a customer would, on two instances: a workspace on a one-domain plan adds a domain and a second is refused; the domain verifies only once its TXT record is published (a local resolver), and nothing reaches the edge before; `promo` on the domain and `promo` on the default domain are two links and a third is refused; the ACME client gets a certificate from a local CA, both instances serve it by SNI to a client that checks it, and a renewal is served by both without a restart; the domain's root redirect, path prefix, case-free codes and its 404 and 410 pages are served over TLS, and the edge's own request logic, reading the KV records the sync published to a fake of the KV API and forwarding to the origin as the Worker does, gives the same responses, answering the root, codes, prefixes and pages without the origin; the domain is registered as a custom hostname; deleting it, refused while it has links, takes it off TLS, KV and the zone and gives its hostname back to the default domain; the steps are in the audit chain, which the binary verifies. |
| Routed links end to end | One test walks week 3 on two instances, with the edge's own request logic in front of them reading the KV records the sync published: a verified domain serves its iOS and Android association files alike at both instances and the edge; a link with targeting rules over country, region, device, OS, browser, language, referrer, time and query, and with app targets, sends 16 kinds of visitor to the same place from either instance and from the edge, which answers every one itself with `no-store`; an edit, a scheduled swap both instances' schedulers race to apply (it is applied once) and a rollback each reach the edge, and the history reads rollback, schedule, update, create; a link behind a password and consent page reaches KV without its password hash and the edge shows its page itself, identical to the origin's, the edge forwards its form to the origin, wrong guesses at either instance count toward one limit that locks out the right password too, and a grant works at both instances and at the edge, which then redirects without asking the origin; previews match at the origin and the edge, and a protected one hides its destination; every change is in the audit chain, which the binary verifies. |
| Analytics end to end | One test walks week 4 on two instances: two days of edge batches for two links that share 300 people, then live streams on one instance that get every click within a second, from either instance and from an edge batch, with bots only on the stream that asks for them and no address in any click; the query API answers alike at both instances, by day and by hour, by link, country, device and referrer, filtered, top N and against the day before, with bots left out by default; unique visitors are within 1% of the exact count of people per link, per day and over both, and people who opened both links count once; every click is one raw event in its month's partition, bots without a visitor hash, and no column or value holds an address or a User-Agent; the partition manager drops a month past retention whole and the rollups keep their counts; another workspace sees none of it and cannot name the links. |
| Integrations end to end | One test walks week 5 on two instances sharing one database: a template with a required parameter; an NDJSON import of 200 links and an A/B link through it, with tags and a folder, at one instance, whose progress is read at the other and which names the row missing the parameter; a signed `link.created` for every link, the refused first try delivered again with the same body and event id, and a delivery log with all 201 delivered and the refused one at two tries; tag, folder and text filters across pages and the tag and folder counts, alike at both instances; forty clicks on the A/B link with purchases posted at the other instance, attributed to each click's URL and variant, a repeated order counted once, and per-destination totals that equal what was posted; a bulk patch whose ten moves are ten `link.updated` events, and an expiry announced once; QR codes byte for byte the encoder's own; an NDJSON export with tags and folders; another workspace sees none of it. |
| Trust end to end | One test walks week 6 on two instances sharing one database, with the edge's own request logic reading the KV records they publish and never allowed to call the origin: a blocklist feed served on loopback, fetched by one instance and loaded by the other, refuses a destination at either; a feed change reaches both, after which links through a link here (one hop) or through two (two hops) to a newly listed URL are refused; a lookalike of a protected brand is written, counted and held for review in a case that shows its signal and score, while it still redirects; a new workspace's link answers with the probation page at both instances and at the edge, the workspace's limit of three links an hour holds across both instances with `Retry-After`, and once the operator trusts it the edge redirects; one report on a link whose destination the feed now lists takes it down at once as `blocklist:phish`; two people's reports on a clean link at one instance make one case in the moderation queue, which neither workspace's key can read, and a moderator's takedown at the other instance reaches the first instance's cache and the KV tombstone within seconds, where the edge serves the warning page, identical to the origin's, without the destination; the owner cannot lift it, a restore brings the redirect back at both instances and the edge; a late edge batch in which one visitor clicked a link 25 times in a minute is flagged in its owner's analytics as one hour with one repeat minute, and no other workspace sees it. |
| Edge end to end | One test walks week 7 on two instances sharing one database, with an edge built from the Worker's own parts: a colo copy of KV that lags until told, the invalidation hub the instances push to over HTTP, an isolate's view of it, one click counter per limited link leasing from the instances over HTTP, and the click queue. Rules, app targets, a protected link's page and its grant are answered at the edge exactly as at either instance; a link limited to 40 clicks, spent in turn at the edge and both instances with its counter and isolate evicted on the way, serves exactly 40, then the origin's limit page at the edge; a delete and a takedown at the instances stop being served at the edge in about a second while the colo still holds the old records, a new isolate refuses them before serving, and the tombstone is served at the edge once KV catches up; the queue from isolates since evicted is delivered with answers lost and every click counted once, so each link's total is what visitors were given. |
| Console end to end | One test walks week 9 from the console alone, on a real server and Postgres with people signed in through a fake OpenID Connect provider: the owner is sent to sign in and back to the page she asked for, adds and verifies a domain with its TXT record, creates a link on it, adds a country rule, edits it from the current version and downloads a QR code equal to the API's; seven real visits (one a crawler) are answered by the rule and drawn by the dashboard as the analytics API counts them; a person invited by email signs in from the invitation link and joins; a webhook's signed delivery of her new link is in its log; a read-only key made in the console reads the dashboard's numbers and cannot write; a CSV import and an export run on the job queue; the audit chain holds every change by its person's session and its head verifies; a member moved to viewer is refused a forged form; signing out ends the session. |
| Clients end to end | One test walks week 10 on two instances sharing one database, with Grace signed in through a fake OpenID Connect provider: `relink-cli login` against one instance is approved on the other's `/console/device` page for the team's workspace, and gets a key that is never printed; the command line adds and verifies a domain with its TXT record and creates a link on it; Grace changes the link in the console, so the command line's `--if-match` with the ETag it held is refused with 412 until it reads the link again; a create sent with an idempotency key at one instance and retried at the other is replayed from storage with `Idempotent-Replayed: true` and made once, the same key with another body is 422 and `If-None-Match` is 304; v1 answers carry `Deprecation`, `Sunset` and a `Link` to their v2 successor and the same body as v2, which carries none of them; an NDJSON import names its bad line; five visits at both instances are counted and the command line prints the API's own stats; the audit chain holds every change by the command line's key or Grace's session and verifies; signing out keeps the key, and revoking it on the console of the instance the command line uses stops it there at once. |
| Rechecking links | Against real Postgres, two instances share a sweep of eight links written before a feed listed anything: each link is rechecked exactly once across the two, and the four that now reach a listed host (by a destination, by the fallback, through a link here one hop on, and one with two malware reports in its open case) go down through one case each, as `blocklist:<feed>`, for `phishing` or for the reason reported, with the URL, hop and expression in the note, while the clean four keep redirecting. A link listed after a sweep waits for the next one, which begins an interval after the last began; a link a moderator restored is left up until its owner changes it, and then goes down again through a new case; a batch left behind by a stopped instance is taken up once its lease runs out; no sweep runs while no feed lists anything, and without the database a round claims nothing. |
| Bots and live clicks | A corpus of crawler, preview, monitor and tool User-Agents and of in-app browsers, every listed token, look-alike words such as phone brands, and the word-start scan checked exhaustively against a byte loop; the list's version is pinned to a digest of it. Over HTTP, bots are clicks but never visitors, and the analytics API leaves them out unless `include_bots=true`. Live streams against real Postgres: a click reaches a stream within a second on the same instance and from another one, a 50-click burst arrives whole and in order, streams are capped per workspace, another workspace gets 404, and streams end at their age limit and at shutdown. |
| Lookalike domains | Skeletons of homographs in Cyrillic, Greek, accented, fullwidth and zero-width forms; the bounded edit distance checked against the full table on all 14,641 pairs of strings of up to four letters over three characters; brand lists and their limits; every signal's score on example hosts, brands' own domains never scored against them, and short names spared edit distances. Over HTTP against real Postgres: homographs, typos and names inside labels in created, multi-destination and patched links are counted once per URL and still written. |
| Holding for review | Against real Postgres with the moderation API: a lookalike link is written, redirects and opens one case with no reports showing its field, URL, hop, signal, brand, label and score; writing the same URL adds nothing, a new suspicious fallback joins the case, which keeps its highest score, and a report joins it too; a clean link whose chain leads through a link here to the lookalikes is held with both at hop 1; after a dismissal the same URLs never hold the link again while a new one opens a new case; an import, a bulk patch and a schedule hold what they write; a taken-down link is not held; and no tenant transaction can read the signals. The flag list keeps each URL once and at most 32. |
| Custom domains | Against real Postgres over HTTP with a local DNS resolver: a domain verifies only with its own token published, and only the first workspace to prove a hostname gets it; the same code on the default and a custom domain are two links, routed by `Host` on two instances, including after an update; unknown hosts keep the default domain; a domain with links cannot be deleted, and once deleted both instances stop routing it; 12 concurrent adds against a 3-domain plan with one domain taken create exactly 2; editors and viewers cannot manage domains; the database refuses a link on another workspace's domain. The DNS client is tested against crafted answers (compression, CNAME chains, truncation, NXDOMAIN, forged IDs, random bytes) and a resolver that answers over UDP and TCP. |
| Certificates | The ACME client against a local CA that checks what a real one does (JWS signatures over its own nonces and the requested URL, HTTP-01 fetched with the domain as `Host`, a certificate request signed by its key and naming exactly the order's identifiers) and signs real X.509 certificates: issuance, a stale nonce retried but not forever, why validation failed, a rate limit's `Retry-After`, a certificate for another key refused, an order that never finishes, URLs that leave https, a lost account. In two running servers on Postgres: a domain gets a certificate once verified, with the CA's request answered by the other instance, and is renewed at two thirds of its lifetime with a fresh key; the instances never order the same domain at once and keep one account; failures back off (5 then 10 minutes) and show in the domain until an attempt succeeds; the challenge answer is per host, reaches every instance by notification or a database lookup, and is withdrawn after use. Tenants cannot read certificate keys. TLS: both instances serve the domain's certificate by SNI (any case, a final dot) to a client that checks it against the CA, redirect on it and count the click; a renewal on either instance is served by both on the next connection; a name without a certificate gets no handshake; keys are sealed for their row and Postgres refuses one that is not; an instance with another encryption key counts the certificate it cannot open and serves its default certificate from files to clients without SNI, picks up new files and keeps the old ones when the new key does not match; a stalled handshake is cut off; a default certificate that cannot be read stops the start. The sealing rejects every flipped byte, another row and another key. The DER reader and base64 are property-tested on random bytes, and the request was checked with `openssl req -verify`. |
| Edge | Handler logic against an in-memory KV and a fake origin, including custom domains: a domain's own code in one read whatever the case, port or final dot; unknown hosts fall back to the default domain; a verified domain never serves a default-domain code; limited, broken and unreadable records go to the origin with the host forwarded. A property test sends random hosts and paths to the origin and to the edge in front of it, over random domains, settings and links, and requires the same response from both; it found a listed `Host` routed differently, now fixed. A local end-to-end run through `wrangler dev` (`examples/edge-local.sh`). KV publishing runs against a local fake of the Cloudflare KV and custom hostname APIs, including retries while either fails, domain records and links on a domain published once it is verified and removed with it, an operator's own hostnames left alone, and reconciliation of drift in links, domain records and hostnames. The origin routes by `x-forwarded-host` from trusted proxies only. |
| Edge invalidation | The hub numbers, stores and serves pushes, refuses keys relink never writes, keeps its numbering through a restore (a new epoch when its storage is gone), forgets after five minutes and, past 100,000 entries, tells isolates that missed some to distrust older records. An isolate asks once a second, and before serving when new or idle for 3 seconds; in a simulated colo whose KV keeps the old copies, a deleted and a taken-down link stop being served at the edge under a second after the push while an unrelated link stays at the edge, and the tombstone is served again once KV has it. Against Postgres, every change publishes a larger version and pushes it, and a refused push keeps the entry queued until a retry pushes the same version. |
| Edge clicks | The queue consumer against a fake origin that counts by batch id: a lost answer is recognised on the next attempt under the same id; answers lost every time are retried by the queue and counted once when redelivered in another order; one refused click does not hold back the rest. End to end, 1,500 queued clicks reach two instances on one database through a queue that regroups its retries, with every fourth answer lost and the database cut for four deliveries: every link's clicks and unique visitors are counted exactly once. |
| Health checks | Local HTTP servers flip between healthy and failing; private, loopback and metadata addresses are refused; redirects are not followed; probes to one host are paced. |
| The binary | Admin commands, config errors, and a real process stopped with SIGTERM whose log never contains the API key or database URL. |
| Console in a browser | Playwright drives the console in Chromium over its in-memory backend (`crates/relink-console/browser/`, development only): all 22 pages pass axe-core's WCAG 2.2 A and AA rules in light and dark schemes and at 320 CSS pixels, where none scrolls sideways; the skip link and a visible focus indicator on every Tab stop; and every form used as a person would, from creating and editing a link to an import of a file chosen in the browser. |
| TypeScript client | `sdk/typescript`: built with no runtime dependencies, its JavaScript under 15 KB (`npm run size`), and tested on Node 20.3 and 22 against the built bundle. Each request is checked: method, path, query, headers and body. Retries on 429, 503 and `idempotency_in_progress` wait as `Retry-After` says (seconds or an HTTP date), or back off with jitter when it says nothing. A `Retry-After` longer than the limit is thrown rather than waited out. Every write gets a fresh idempotency key that is kept across its retries, and imports get none and are not retried. ETags reach `If-Match`, iterators follow cursors, and errors keep their code, request ID and `Retry-After`. Cancellation and per-attempt time limits are tested too, and so are retries against a real HTTP server with the platform's fetch. |
| Python client | `sdk/python`: the standard library alone, Python 3.10 and later, mypy `--strict` clean. The same cases as the TypeScript client, over the generated dataclasses: each request's method, path, query, headers and body; retries on 429, 503 and `idempotency_in_progress` that wait as `Retry-After` says (seconds or any of the three HTTP date formats) or back off with jitter; a wait over the limit raised rather than taken; one idempotency key per write across its retries, none on imports, which are never retried; failed connections retried only when safe; ETags for `if_match`, forgotten with their object; generators that fetch the next page only when needed; errors that keep their code, request ID and `Retry-After`, and answers that are not their model refused. Against a real HTTP server: a retried 429 with the same key and body, per-attempt time limits, a refused connection, and a redirect that is not followed, so the key is not sent elsewhere. |
| Go client | `sdk/go`: `net/http` alone, Go 1.24 and later, `go vet` and staticcheck clean, tested under the race detector against `httptest` servers. Each request's method, path, query, headers and body; retries on 429, 503 and `idempotency_in_progress` that wait as `Retry-After` says (seconds or any of the three HTTP date formats) or back off with jitter; a wait over the limit returned rather than taken; one idempotency key per write across its retries, none on imports, which are streamed and never retried; failed connections and timed-out attempts retried only when safe; a cancelled context that stops the request or the wait at once; ETags for `WithIfMatch`, forgotten once their value is garbage; `iter.Seq2` iterators that fetch the next page only when needed and stop at the first error; `errors.Is` matching every error code the OpenAPI document names, and answers that are not their model refused; a redirect that is not followed, so the key is not sent elsewhere. |
| Command line | `relink-cli` against a scripted HTTP server: each command's method, path, query, headers and body, its table and JSON output, retries with one idempotency key, imports unkeyed and unretried, the stored key sent only to its own server, a credentials file only its owner can read, every usage mistake named, and bash completion run in bash. Against a real server and Postgres: device sign-in approved on the console page, then links with a stale `--if-match` refused, paging with `--all`, stats, an import whose bad row fails `--wait`, domains, and a narrower sign-in that cannot write. |
| SDK models | The generated TypeScript, Python and Go models must be what the OpenAPI document generates, and pass `tsc --strict`, mypy `--strict`, gofmt and `go vet`. In Python and Go a link as the server writes it (with nested targeting rules and a property a newer server added) decodes and encodes back to the same JSON, an error body decodes to its code, and a PATCH body leaves out what was not set and writes null for what was set to null; values of the wrong type, unknown enum values and missing required properties are refused with where they were found. |
| Parsers | cargo-fuzz targets for URLs, aliases, request headers and proxy lists, `Host` headers and hostnames, request bodies, edge click batches, KV records, cursors, change notifications, blocklist feeds, and lookalike skeletons, edit distances, brand lists and host scores. |

```console
$ docker run -d -e POSTGRES_PASSWORD=postgres -p 5439:5432 postgres:16-alpine
$ export RELINK_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5439/postgres
$ cargo test                         # 1065 tests; database tests skip if the variable is unset
$ cargo llvm-cov --summary-only      # CI requires 90% of lines
$ cargo xtask openapi-gen --check    # the SDKs' generated models are current
$ (cd sdk/typescript && npm run build && npm run size && npm test)   # the TypeScript client
$ (cd sdk/python && mypy --strict relink tests && python -m unittest discover -s tests)   # the Python client
$ (cd sdk/go && go vet ./... && staticcheck ./... && go test -race ./...)   # the Go client
$ cargo build -p relink-core --target wasm32-unknown-unknown
$ cargo +nightly fuzz run destination -- -max_total_time=60
$ cargo bench -p relink-server
$ cd crates/relink-console/browser && npm ci && npx playwright install chromium && npx playwright test
```

## Load test results

Apple M4 Max. In-process with criterion:

| Case | Time |
|---|---|
| Origin redirect handler, cache hit, including click recording | 0.46 µs |
| The same for a new A/B visitor (weighted choice, signed cookie) | 0.92 µs |
| Full router: axum routing, request-ID middleware, handler | 1.43 µs |
| Unknown code, negative cache hit | 0.14 µs |

Over HTTP with [oha](https://github.com/hatoo/oha), 64 connections, client and
server on the same machine (`examples/loadtest.sh`):

| Case | Throughput | p50 | p99 |
|---|---|---|---|
| Origin, cached hit | 161,000 req/s | 0.39 ms | 0.90 ms |
| Origin, unknown code | 159,000 req/s | 0.40 ms | 0.64 ms |
| Origin, every request a Postgres lookup (Postgres in Docker Desktop) | 11,400 req/s | 5.4 ms | 9.7 ms |
| Edge under `wrangler dev`, KV hit, 32 connections | 1,540 req/s | 19 ms | 47 ms |

The edge row measures the local simulator (workerd behind wrangler's dev
proxy, simulated KV), not Cloudflare's network; it shows the Worker runs, not
how fast it is in production. The Worker bundle, built size-optimised with
wasm-opt, is 921,541 bytes of wasm, 305,683 gzipped; CI fails a change that
takes it past its budget (`crates/relink-edge/check-bundle.sh`, docs/DESIGN.md
"Bundle size").

Click limits under concurrency: three origin instances, 180,000 requests for
a 100,000-click link, served exactly 100,000. With one instance killed by
SIGKILL mid-run, 99,996 were served: the dead instance's unspent lease is
lost, at most `RELINK_LEASE_MAX` (100) clicks. Numbers move by about 20%
between runs on a busy machine.

## Crates

The workspace has five crates and `xtask`, plus the SDKs, fuzz targets and example scripts:

| Path | What it is |
|---|---|
| `crates/relink-core/` | The redirect rules with no I/O: code and URL validation, expiry, geo rules, A/B assignment and its signed cookie, Thompson sampling over a split's destinations, the KV record format, unique-count sketches, and the QR encoder with its SVG and PNG writers. Builds for `wasm32-unknown-unknown`. |
| `crates/relink-server/` | The origin: management API, Postgres, the in-memory redirect path, click analytics, health checks, and publishing link records to KV. Holds `src/`, `migrations/`, `tests/` and `benches/`. |
| `crates/relink-edge/` | A Cloudflare Worker (workers-rs) that answers redirects from KV with the same rules and sends everything else to the origin. `src/logic.rs` is tested natively, `src/worker.rs` is the wasm glue, next to `wrangler.toml`. |
| `crates/relink-console/` | The web console the origin serves at `/console`: askama templates checked at compile time, plain HTML forms with no script, and the console's cookies and CSRF checks, written against a `Backend` trait that `relink-server` implements. |
| `crates/relink-cli/` | The `relink-cli` command line: device sign-in, links, domains, imports and stats over API v2, as tables or JSON, with bash, zsh and fish completions. |
| `xtask/` | Repository tasks: `cargo xtask openapi-gen` writes the SDKs' typed models from the OpenAPI document, and `--check` fails if the committed ones differ. |
| `sdk/` | The TypeScript, Python and Go SDKs; `models.ts`, `models.py` and `models.go` are generated. |
| `fuzz/` | cargo-fuzz targets. |
| `examples/` | `demo.sh`, `edge-local.sh`, `loadtest.sh`, `txt-dns.py` (the one-record DNS server the demo proves its domain against) and `demo-idp.py` (the one-person OpenID Connect provider the demo signs in to the console with, for loopback only). |

[docs/DESIGN.md](docs/DESIGN.md) explains why the crates split where they do,
the cache and its consistency, the click-lease algorithm and its bounds, what
the edge can and cannot enforce given KV's propagation delay, the analytics
pipeline, SSRF defences, failure modes and limits.

## License

MIT
