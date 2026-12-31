#!/usr/bin/env bash
# Walks through relink end to end: starts Postgres in Docker and a release
# build of relink, creates links of every kind, follows them with curl, shows
# stats, then workspace isolation, scoped and rotated API keys, a plan limit
# and the audit chain, then a custom domain proved by a DNS TXT record (from
# a one-record DNS server, examples/txt-dns.py) with its own codes, root
# redirect, path prefix, case-free codes and 404 and 410 pages, then a link
# on that domain with targeting rules, app links for iPhones and Android, a
# version history with a scheduled swap and a rollback, a password and
# consent page and a preview, then clicks from people, a crawler and a link
# preview watched live over server-sent events and counted by the analytics
# query API (bots left out unless asked for) and in the raw events'
# monthly partition, then a campaign through the integrations: a webhook
# with its delivery log, a link template, a bulk import of a thousand
# links with tags and a folder, search, conversions attributed to an A/B
# link's variants, a bulk patch and QR codes, then trust and safety: a
# blocklist feed served from loopback refusing a destination and a redirect
# chain, a lookalike of a protected brand counted, and abuse reports behind
# a proof of work, one taking a listed link down at once and one going to
# the moderation queue for a takedown and a restore, then the origin's side
# of the edge: a click-limited link whose clicks the edge's counter leases
# from the origin and hands back, served exactly to its limit between them,
# and a queued click batch delivered twice and counted once, then a
# regional origin beside the first one, forwarding its writes to it, reading
# its own writes back and answering made-up codes from its code filter
# without a lookup, then the web console: Ada signs in through a one-person
# OpenID Connect provider (examples/demo-idp.py), creates a link with its
# form, watches the dashboard draw its clicks, makes an API key that works
# at once and reads her audit log, then API v2 and the command line:
# relink-cli signs in with the device flow, approved on the console's page,
# creates, changes and imports links with ETags, reads their stats, a
# create retried with its idempotency key is made once, and v1 says when it
# ends, then stops Postgres to show redirects
# still being served from memory while writes fail cleanly, and finally
# restarts Postgres to show recovery. The Worker itself runs in examples/edge-local.sh; restores
# to a chosen second in examples/pitr/check-restore.sh.
#
# Needs: docker, cargo, curl, python3. Uses ports 18080, 19090 and 55432 by
# default (RELINK_DEMO_PORT, RELINK_DEMO_ADMIN_PORT, RELINK_DEMO_PG_PORT),
# UDP port 15353 for DNS (RELINK_DEMO_DNS_PORT), port 18181 for the
# blocklist feed (RELINK_DEMO_FEED_PORT), ports 18082 and 19092 for the
# regional origin (RELINK_DEMO_REGION_PORT, RELINK_DEMO_REGION_ADMIN_PORT)
# and port 18383 for the sign-in provider (RELINK_DEMO_IDP_PORT); openssl
# for its signing key.
set -euo pipefail

PORT="${RELINK_DEMO_PORT:-18080}"
ADMIN_PORT="${RELINK_DEMO_ADMIN_PORT:-19090}"
PG_PORT="${RELINK_DEMO_PG_PORT:-55432}"
DNS_PORT="${RELINK_DEMO_DNS_PORT:-15353}"
FEED_PORT="${RELINK_DEMO_FEED_PORT:-18181}"
REGION_PORT="${RELINK_DEMO_REGION_PORT:-18082}"
REGION_ADMIN_PORT="${RELINK_DEMO_REGION_ADMIN_PORT:-19092}"
REGION_URL="http://127.0.0.1:$REGION_PORT"
IDP_PORT="${RELINK_DEMO_IDP_PORT:-18383}"
IDP_URL="http://127.0.0.1:$IDP_PORT"
DOMAIN="go.relink-demo.net"
PG_NAME="relink-demo-pg"
URL="http://127.0.0.1:$PORT"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/release/relink"
LOG="$(mktemp -t relink-demo.XXXXXX)"
RELINK_PID=""
REGION_PID=""
DNS_PID=""
FEED_PID=""
IDP_PID=""
JAR="$(mktemp -t relink-demo-console.XXXXXX)"
CLI_DIR="$(mktemp -d -t relink-demo-cli.XXXXXX)"
CLI="$ROOT/target/release/relink-cli"
FEED_DIR="$(mktemp -d -t relink-demo-feed.XXXXXX)"

export RELINK_DATABASE_URL="postgres://postgres:demo@127.0.0.1:$PG_PORT/postgres"
export RELINK_ADDR="127.0.0.1:$PORT"
export RELINK_ADMIN_ADDR="127.0.0.1:$ADMIN_PORT"
export RELINK_PUBLIC_BASE_URL="$URL"
export RELINK_COOKIE_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export RELINK_COOKIE_SECURE=false
export RELINK_DB_TIMEOUT_MS=1000
# curl plays the CDN here, so loopback is the trusted proxy.
export RELINK_TRUSTED_PROXIES="127.0.0.1,::1"
export RELINK_COUNTRY_HEADER=cf-ipcountry
export RELINK_REGION_HEADER=cf-region-code
# Each visitor in step 8 says who they are in X-Forwarded-For.
export RELINK_CLIENT_IP_HEADER=x-forwarded-for
# Custom domains are proved against the demo's own DNS server.
export RELINK_DNS_SERVERS="127.0.0.1:$DNS_PORT"
# Step 9's webhook endpoint does not exist, so its deliveries fail; retry
# them within seconds rather than the default half a minute.
export RELINK_WEBHOOK_POLL_MS=200
export RELINK_WEBHOOK_RETRY_BASE_MS=500
export RELINK_WEBHOOK_RETRY_MAX_MS=2000
export RELINK_WEBHOOK_TIMEOUT_MS=2000
export RELINK_JOB_POLL_MS=100
# Step 10's blocklist, served from loopback and fetched every 2 seconds, a
# protected brand, and the moderators' token. Reports need 16 bits of work
# here, a few hundred milliseconds in Python, rather than the default 18.
export RELINK_REPUTATION_FEEDS="demo=http://127.0.0.1:$FEED_PORT/phish.txt"
export RELINK_REPUTATION_REFRESH_S=2
export RELINK_LOOKALIKE_BRANDS=paypal.com
export RELINK_MODERATION_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export RELINK_ABUSE_POW_BITS=16
# Step 11 plays the Worker's counter object and queue consumer, which reach
# the origin with this token.
export RELINK_EDGE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
# Step 13 signs in to the console with the demo's own provider, which
# approves Ada as soon as it is asked.
export RELINK_OIDC_ISSUER="$IDP_URL"
export RELINK_OIDC_CLIENT_ID=relink-demo

cleanup() {
  [ -n "$RELINK_PID" ] && kill "$RELINK_PID" 2>/dev/null && wait "$RELINK_PID" 2>/dev/null || true
  [ -n "$REGION_PID" ] && kill "$REGION_PID" 2>/dev/null && wait "$REGION_PID" 2>/dev/null || true
  [ -n "$DNS_PID" ] && kill "$DNS_PID" 2>/dev/null || true
  [ -n "$FEED_PID" ] && kill "$FEED_PID" 2>/dev/null || true
  [ -n "$IDP_PID" ] && kill "$IDP_PID" 2>/dev/null && wait "$IDP_PID" 2>/dev/null || true
  rm -f "$JAR"
  rm -rf "$FEED_DIR" "$CLI_DIR"
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
  echo "(server log: $LOG)"
}
trap cleanup EXIT

field() { python3 -c "import sys, json; print(json.load(sys.stdin)$1)"; }
api() { # method path [json]
  curl -sS -X "$1" "$URL$2" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
status() { # method path [json] -> HTTP status only
  curl -sS -o /dev/null -w '%{http_code}' -X "$1" "$URL$2" -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: application/json' ${3:+-d "$3"}
}
on_domain() { # path -> "status location-or-body" as seen on $DOMAIN
  curl -sS -w ' %{http_code} %{redirect_url}' -H "Host: $DOMAIN" "$URL/$1" | python3 -c '
import sys
out = sys.stdin.read().rsplit(" ", 2)
print(out[1], out[2] or out[0])'
}
as_visitor() { # path [curl args...] -> "status location" on $DOMAIN
  local path="$1"; shift
  curl -sS -o /dev/null -w '%{http_code} %header{location}' -H "Host: $DOMAIN" "$@" "$URL/$path"
}
# curl's own User-Agent is classified as a bot, so the demo's visitors use a
# browser's; a caller's own -A comes later and wins.
BROWSER='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36'
follow() { # code [curl args...] -> "status location"
  local code="$1"; shift
  curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -A "$BROWSER" "$@" "$URL/$code"
}
moderate() { # method path [json]
  curl -sS -X "$1" "$URL$2" -H "Authorization: Bearer $RELINK_MODERATION_TOKEN" \
    -H 'Content-Type: application/json' ${3:+-d "$3"}
}
report() { # url category [address] -> HTTP status of an abuse report, its proof of work solved
  curl -sS "$URL/v1/abuse/challenge" | python3 -c 'import hashlib, itertools, json, sys
c = json.load(sys.stdin)
for n in itertools.count():
    d = hashlib.sha256(("%s:%d" % (c["challenge"], n)).encode()).digest()
    if int.from_bytes(d, "big") >> (256 - c["bits"]) == 0:
        break
print(json.dumps({"url": sys.argv[1], "category": sys.argv[2], "challenge": c["challenge"], "nonce": str(n)}))' "$1" "$2" |
    curl -sS -o /dev/null -w '%{http_code}' "$URL/v1/abuse/reports" -H 'Content-Type: application/json' \
      -H "X-Forwarded-For: ${3:-198.51.100.1}" --data-binary @-
}
as_edge() { # path json -> the origin's answer to the Worker
  curl -sS "$URL$1" -H "Authorization: Bearer $RELINK_EDGE_TOKEN" -H 'Content-Type: application/json' \
    -d "$2" -w ' (HTTP %{http_code})'
}
wait_for() { # url
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done
  echo "timed out waiting for $1" >&2; return 1
}

echo "== 1. Start Postgres, a blocklist feed, a sign-in provider and relink"
echo "kit.phish-demo.net" >"$FEED_DIR/phish.txt"
python3 -m http.server "$FEED_PORT" --bind 127.0.0.1 --directory "$FEED_DIR" >/dev/null 2>&1 &
FEED_PID=$!
python3 "$ROOT/examples/demo-idp.py" "$IDP_PORT" ada ada@relink-demo.net "Ada Lovelace" &
IDP_PID=$!
docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
docker run -d --name "$PG_NAME" -e POSTGRES_PASSWORD=demo -p "127.0.0.1:$PG_PORT:5432" postgres:16-alpine >/dev/null
for _ in $(seq 1 60); do docker exec "$PG_NAME" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 0.5; done
(cd "$ROOT" && cargo build --release --quiet -p relink-server -p relink-cli)
"$BIN" migrate
KEY=$("$BIN" create-key alice demo | sed -n 's/.*key=\(rlk_[0-9a-f]*\).*/\1/p')
echo "   API key for alice: ${KEY:0:12}..."
"$BIN" >"$LOG" 2>&1 &
RELINK_PID=$!
wait_for "$URL/healthz"
kill -0 "$RELINK_PID" 2>/dev/null || { echo "relink exited; see $LOG" >&2; exit 1; }

echo "== 2. Create links"
RANDOM_CODE=$(api POST /v1/links '{"url":"https://example.com/docs/getting-started"}' | field "['code']")
echo "   random code:  $RANDOM_CODE"
api POST /v1/links '{"url":"https://example.com/sale","alias":"summer-sale","redirect_type":301}' >/dev/null
echo "   alias:        summer-sale (301)"
api POST /v1/links '{"alias":"pricing-test","destinations":[
  {"url":"https://example.com/pricing-a","weight":3},
  {"url":"https://example.com/pricing-b","weight":1}]}' >/dev/null
echo "   A/B 3:1:      pricing-test"
api POST /v1/links '{"url":"https://example.com/launch","alias":"first-three","max_clicks":3}' >/dev/null
echo "   max clicks 3: first-three"
api POST /v1/links '{"url":"https://example.com/us-store","alias":"us-only",
  "geo":{"mode":"allow","countries":["US"]},"fallback_url":"https://example.com/intl"}' >/dev/null
echo "   US only:      us-only (others go to the fallback)"
echo "   invalid destination -> $(status POST /v1/links '{"url":"http://169.254.169.254/latest/meta-data"}')"

echo "== 3. Follow them"
echo "   $RANDOM_CODE          -> $(follow "$RANDOM_CODE")"
echo "   summer-sale      -> $(follow summer-sale)"
A=0; B=0
for _ in $(seq 1 40); do
  case "$(follow pricing-test)" in *pricing-a) A=$((A+1));; *pricing-b) B=$((B+1));; esac
done
echo "   pricing-test x40 -> a=$A b=$B (new visitors, weights 3:1)"
COOKIE=$(curl -sS -o /dev/null -D - -A "$BROWSER" "$URL/pricing-test" | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip')
FIRST=$(follow pricing-test -H "Cookie: $COOKIE")
SAME=1; for _ in $(seq 1 10); do [ "$(follow pricing-test -H "Cookie: $COOKIE")" = "$FIRST" ] || SAME=0; done
echo "   with its cookie  -> $FIRST (same 10/10: $([ $SAME = 1 ] && echo yes || echo no))"
for i in 1 2 3 4; do echo "   first-three #$i   -> $(follow first-three)"; done
echo "   us-only from US  -> $(follow us-only -H 'CF-IPCountry: US')"
echo "   us-only from DE  -> $(follow us-only -H 'CF-IPCountry: DE')"
echo "   unknown code     -> $(follow does-not-exist)"

echo "== 4. Stats (clicks are batched; wait for one flush)"
sleep 1.5
api GET /v1/links/pricing-test/stats | python3 -c '
import sys, json
s = json.load(sys.stdin)
print("   pricing-test total_clicks=%d unique_visitors=%d devices=%s" % (
    s["total_clicks"], s["days"][0]["unique_visitors"] if s["days"] else 0,
    {b["value"]: b["clicks"] for b in s["devices"]}))'

echo "== 5. Workspaces: scoped keys, isolation, a plan and the audit log"
WS=$(api GET /v1/usage | field "['workspace_id']")
echo "   alice's workspace: $WS"
LINE=$("$BIN" create-key alice dashboard --scopes links:read,stats:read --expires-in 1h)
RO_ID=$(echo "$LINE" | sed -n 's/^id=\([0-9]*\).*/\1/p')
RO=$(echo "$LINE" | sed -n 's/.*key=\(rlk_[0-9a-f]*\).*/\1/p')
ro() { curl -sS -o /dev/null -w '%{http_code}' -X "$1" "$URL$2" -H "Authorization: Bearer $RO" \
  -H 'Content-Type: application/json' ${3:+-d "$3"}; }
echo "   read-only key: list links -> HTTP $(ro GET /v1/links), create -> HTTP $(ro POST /v1/links '{"url":"https://example.com/x"}')"
NEW=$("$BIN" rotate-key "$RO_ID" --overlap 1h | sed -n 's/.*key=\(rlk_[0-9a-f]*\).*/\1/p')
echo "   rotated: old key -> HTTP $(ro GET /v1/usage), new key -> HTTP $(RO=$NEW ro GET /v1/usage) (1 h overlap)"
BOB=$("$BIN" create-key bob demo | sed -n 's/.*key=\(rlk_[0-9a-f]*\).*/\1/p')
echo "   bob's key sees $(curl -sS "$URL/v1/links" -H "Authorization: Bearer $BOB" | field "['links'].__len__()") of alice's links; summer-sale for bob -> HTTP $(KEY=$BOB status GET /v1/links/summer-sale)"
"$BIN" plan-set demo --links 5 --monthly-clicks 100000 | sed 's/^/   /'
"$BIN" plan-assign "$WS" demo | sed 's/^/   /'
echo "   6th link on a 5-link plan -> $(api POST /v1/links '{"url":"https://example.com/six"}' | field "['error']['code']")"
echo "   usage: $(api GET /v1/usage | python3 -c 'import sys, json; u = json.load(sys.stdin); print("links %d/%s, clicks this month %d" % (u["links"]["used"], u["links"]["limit"], u["clicks"]["used"]))')"
"$BIN" plan-assign "$WS" unlimited >/dev/null
echo "   back on the unlimited plan"
"$BIN" audit-verify --workspace "$WS" | sed 's/^/   audit chain /'

echo "== 6. A custom domain: DNS proof, its own codes and its own pages"
api POST /v1/domains "{\"hostname\":\"$DOMAIN\"}" >/dev/null
api POST "/v1/domains/$DOMAIN/verify" | field "['check_error']" | sed 's/^/   verify before the TXT record is served: /'
PROOF=$(api GET "/v1/domains/$DOMAIN" | field "['verification']['value']")
python3 "$ROOT/examples/txt-dns.py" "$DNS_PORT" "_relink-challenge.$DOMAIN" "$PROOF" &
DNS_PID=$!
sleep 0.5
echo "   TXT _relink-challenge.$DOMAIN = ${PROOF:0:40}..."
echo "   verify now: verified=$(api POST "/v1/domains/$DOMAIN/verify" | field "['verified']" | tr 'TF' 'tf')"
api POST /v1/links "{\"url\":\"https://example.com/brand-sale\",\"alias\":\"summer-sale\",\"domain\":\"$DOMAIN\"}" | field "['short_url']" | sed 's/^/   same code, its own link: /'
api PATCH "/v1/domains/$DOMAIN" '{"root_url":"https://example.com/","prefixes":["campaign"],
  "case_insensitive":true,"not_found_page":"<h1>{{code}} is not on {{host}}</h1>",
  "gone_page":"<p>{{code}} has ended</p>"}' >/dev/null
api POST /v1/links "{\"url\":\"https://example.com/flash\",\"alias\":\"flash\",\"domain\":\"$DOMAIN\",\"max_clicks\":1}" >/dev/null
echo "   /                      -> $(on_domain '')   (root redirect)"
echo "   /summer-sale           -> $(on_domain summer-sale)"
echo "   /campaign/SUMMER-SALE  -> $(on_domain campaign/SUMMER-SALE)   (prefix, any case)"
echo "   default /summer-sale   -> $(follow summer-sale)"
echo "   /nope                  -> $(on_domain nope)"
on_domain flash >/dev/null
echo "   /flash after its click -> $(on_domain flash)"
echo "   certificate: $(api GET "/v1/domains/$DOMAIN" | field "['certificate']['status']") (set RELINK_ACME_DIRECTORY to have one issued)"

echo "== 7. Targeting rules, app links, versions, a schedule and a protected link"
api PATCH "/v1/domains/$DOMAIN" '{"apps":{
  "ios":[{"team_id":"ABCDE12345","bundle_id":"net.relinkdemo.app"}],
  "android":[{"package":"net.relinkdemo.app","sha256_cert_fingerprints":
    ["14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"]}]}}' >/dev/null
echo "   /.well-known/apple-app-site-association -> appIDs $(curl -sS -H "Host: $DOMAIN" \
  "$URL/.well-known/apple-app-site-association" | field "['applinks']['details'][0]['appIDs']")"
echo "   /.well-known/assetlinks.json            -> package $(curl -sS -H "Host: $DOMAIN" \
  "$URL/.well-known/assetlinks.json" | field "[0]['target']['package_name']")"
api POST /v1/links "{\"url\":\"https://example.com/launch\",\"alias\":\"launch\",\"domain\":\"$DOMAIN\",
  \"rules\":[
    {\"if\":{\"all\":[{\"country\":[\"DE\",\"AT\"]},{\"language\":[\"de\"]}]},\"url\":\"https://example.com/de/launch\"},
    {\"if\":{\"region\":[\"US-CA\"]},\"url\":\"https://example.com/launch-party-sf\"},
    {\"if\":{\"query\":{\"name\":\"utm_source\",\"values\":[\"newsletter\"]}},\"url\":\"https://example.com/subscribers\"}],
  \"app\":{\"ios\":{\"store_url\":\"https://apps.apple.com/app/id6400000001\"},
         \"android\":{\"package\":\"net.relinkdemo.app\",\"url\":\"relinkdemo://launch\"}}}" >/dev/null
IPHONE='Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1'
PIXEL='Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36'
echo "   launch, German in Germany    -> $(as_visitor launch -H 'cf-ipcountry: DE' -H 'Accept-Language: de-DE,de;q=0.9')"
echo "   launch, English in Germany   -> $(as_visitor launch -H 'cf-ipcountry: DE' -H 'Accept-Language: en-GB')"
echo "   launch, from California      -> $(as_visitor launch -H 'cf-ipcountry: US' -H 'cf-region-code: CA')"
echo "   launch?utm_source=newsletter -> $(as_visitor 'launch?utm_source=newsletter')"
echo "   launch, iPhone               -> $(as_visitor launch -A "$IPHONE")"
echo "   launch, Android              -> $(as_visitor launch -A "$PIXEL" | cut -c1-80)..."
echo "   cache-control: $(curl -sS -o /dev/null -D - -H "Host: $DOMAIN" "$URL/launch" | tr -d '\r' | sed -n 's/^cache-control: //Ip') (answers that depend on the visitor are never cached)"
api PATCH "/v1/links/launch?domain=$DOMAIN" '{"url":"https://example.com/launch-v2"}' >/dev/null
RUN_AT=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) + d.timedelta(seconds=2)).isoformat())')
api POST "/v1/links/launch/schedules?domain=$DOMAIN" \
  "{\"run_at\":\"$RUN_AT\",\"destinations\":[{\"url\":\"https://example.com/launch-live\"}]}" >/dev/null
echo "   edited, then a swap scheduled in 2 s: now -> $(as_visitor launch)"
for _ in $(seq 1 40); do case "$(as_visitor launch)" in *launch-live) break;; esac; sleep 0.25; done
echo "   after the schedule ran                   -> $(as_visitor launch)"
api POST "/v1/links/launch/rollback?domain=$DOMAIN" '{"version":1}' >/dev/null
echo "   rolled back to version 1                 -> $(as_visitor launch)"
echo "   versions: $(api GET "/v1/links/launch/versions?domain=$DOMAIN" | python3 -c 'import sys, json
print(", ".join("%d %s" % (v["version"], v["source"]) for v in json.load(sys.stdin)["versions"]))')"
echo "   preview /launch+ -> $(curl -sS -H "Host: $DOMAIN" "$URL/launch+" | grep -o 'https://example.com/launch' | head -1) (no click counted)"
api POST /v1/links "{\"url\":\"https://example.com/press-kit\",\"alias\":\"press-kit\",\"domain\":\"$DOMAIN\",
  \"protection\":{\"password\":\"embargo\",\"max_attempts\":3,\"consent\":\"Under embargo until launch.\"}}" >/dev/null
echo "   press-kit                    -> $(as_visitor press-kit) (the password and consent page)"
echo "   wrong password               -> $(as_visitor press-kit -d 'password=guess&consent=yes')"
JAR="$(mktemp -t relink-demo-jar.XXXXXX)"
echo "   right password and consent   -> $(as_visitor press-kit -c "$JAR" -d 'password=embargo&consent=yes')"
echo "   press-kit with the grant     -> $(as_visitor press-kit -b "$JAR")"
rm -f "$JAR"

echo "== 8. Analytics: a live stream, people and bots, the query API and raw events"
api POST /v1/links '{"url":"https://example.com/webinar","alias":"webinar"}' >/dev/null
LIVE="$(mktemp -t relink-demo-live.XXXXXX)"
curl -sSN -H "Authorization: Bearer $KEY" "$URL/v1/links/webinar/live?include_bots=true" >"$LIVE" &
LIVE_PID=$!
for _ in $(seq 1 40); do grep -q '^event: open' "$LIVE" && break; sleep 0.1; done
MAC='Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15'
# Six people (one of them twice), a crawler and a chat app's link preview.
while read -r ip country agent referer; do
  case "$agent" in iphone) agent="$IPHONE";; mac) agent="$MAC";; android) agent="$PIXEL";;
    googlebot) agent='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';;
    slackbot) agent='Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)';; esac
  follow webinar -H "X-Forwarded-For: $ip" -H "cf-ipcountry: $country" -A "$agent" \
    ${referer:+-H "Referer: $referer"} >/dev/null
done <<'VISITS'
203.0.113.1 DE iphone https://news.example.org/story
203.0.113.2 DE mac
203.0.113.3 NZ android https://news.example.org/story
203.0.113.4 US iphone
203.0.113.5 US mac https://social.example.net/post
203.0.113.6 US android
203.0.113.1 DE iphone
66.249.66.1 US googlebot
54.209.60.63 US slackbot
VISITS
sleep 1
kill "$LIVE_PID" 2>/dev/null; wait "$LIVE_PID" 2>/dev/null || true
echo "   live stream (opened before the visits, within a second of each):"
python3 - "$LIVE" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    if line.startswith("data: ") and '"bot"' in line:
        c = json.loads(line[6:])
        print("     %s %-8s %-18s%s" % (c["country"], c["device"], c["referrer"] or "(direct)",
                                    "  bot" if c["bot"] else ""))
PY
rm -f "$LIVE"
for _ in $(seq 1 40); do
  [ "$(api GET '/v1/analytics?link=webinar&granularity=all&include_bots=true' | field "['total']['clicks']")" = 9 ] && break
  sleep 0.25
done
echo "   people only (the default): $(api GET '/v1/analytics?link=webinar&granularity=all&group_by=link' |
  field "['total']")"
echo "   with include_bots=true:    $(api GET '/v1/analytics?link=webinar&granularity=all&group_by=link&include_bots=true' |
  field "['total']") (bots are never visitors)"
echo "   by country: $(api GET '/v1/analytics?link=webinar&granularity=all&group_by=country' | python3 -c 'import sys, json
print(", ".join("%s %d" % (g["key"]["country"], g["clicks"]) for g in json.load(sys.stdin)["groups"]))')"
echo "   by referrer, top 2: $(api GET '/v1/analytics?link=webinar&granularity=all&group_by=referrer&limit=2' | python3 -c 'import sys, json
print(", ".join("%s %d" % (g["key"]["referrer"], g["clicks"]) for g in json.load(sys.stdin)["groups"]))')"
echo "   today against yesterday: $(api GET "/v1/analytics?link=webinar&from=$(date -u +%F)&to=$(date -u +%F)&compare=previous" |
  field "['total']")"
echo "   raw events (partition, events, bots, with a visitor hash):"
docker exec "$PG_NAME" psql -U postgres -tAF ' ' -c "SELECT tableoid::regclass, count(*),
  count(*) FILTER (WHERE bot), count(visitor) FROM click_events GROUP BY 1" | sed 's/^/     /'

echo "== 9. Integrations: a webhook, a template, a bulk import, search, conversions and QR codes"
HOOK=$(api POST /v1/webhooks '{"url":"https://hooks.relink-demo.net/in","events":["link.updated"]}')
HOOK_ID=$(echo "$HOOK" | field "['id']")
echo "   webhook $HOOK_ID for link.updated, signing secret $(echo "$HOOK" | field "['secret']" | cut -c1-14)... (shown once)"
api POST /v1/templates '{"name":"spring","parameters":[{"name":"campaign"},
  {"name":"channel","required":false,"default":"email"}],
  "utm":{"source":"newsletter","medium":"{channel}","campaign":"{campaign}"},
  "lowercase":true,"defaults":{"conversion_window_days":7}}' >/dev/null
echo "   template spring: campaign required, UTM parameters, a 7-day conversion window"
IMPORT="$(mktemp -t relink-demo-import.XXXXXX)"
python3 - "$IMPORT" <<'PY'
import json, sys
with open(sys.argv[1], "w") as f:
    for i in range(1000):
        f.write(json.dumps({"alias": "sp-%03d" % i, "url": "https://shop.example.com/p/%d" % i,
            "template": "spring", "params": {"campaign": "Spring-Sale"},
            "tags": ["spring", "odd" if i % 2 else "even"], "folder": "campaigns/spring"}) + "\n")
    f.write(json.dumps({"alias": "sp-ab", "template": "spring",
        "params": {"campaign": "Spring-Sale", "channel": "social"},
        "destinations": [{"url": "https://shop.example.com/a"}, {"url": "https://shop.example.com/b"}],
        "tags": ["spring", "ab"], "folder": "campaigns/spring"}) + "\n")
    f.write(json.dumps({"alias": "sp-bad", "url": "https://shop.example.com/x", "template": "spring"}) + "\n")
PY
JOB=$(curl -sS "$URL/v1/jobs/import" -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/x-ndjson' --data-binary "@$IMPORT" | field "['id']")
rm -f "$IMPORT"
for _ in $(seq 1 300); do
  [ "$(api GET "/v1/jobs/$JOB" | field "['state']")" = succeeded ] && break; sleep 0.1
done
api GET "/v1/jobs/$JOB" | python3 -c 'import sys, json
j = json.load(sys.stdin)
print("   import job %d: %s, %d of %d rows, %d failed (row %d: %s)" % (j["id"], j["state"],
      j["succeeded"], j["total"], j["failed"], j["errors"][0]["row"], j["errors"][0]["message"]))'
echo "   sp-007 -> $(follow sp-007)"
echo "   tags:    $(api GET /v1/tags | python3 -c 'import sys, json
print(", ".join("%s %d" % (t["name"], t["links"]) for t in json.load(sys.stdin)["tags"]))')"
echo "   tag=odd&q=/p/77 -> $(api GET '/v1/links?tag=odd&q=%2Fp%2F77' | python3 -c 'import sys, json
print(" ".join(l["code"] for l in json.load(sys.stdin)["links"]))')"
CIDS=""
for i in $(seq 1 12); do
  TO=$(follow sp-ab -H "X-Forwarded-For: 198.51.100.$i" | cut -d' ' -f2)
  CIDS="$CIDS $(python3 -c 'import sys, urllib.parse as u
print(u.parse_qs(u.urlsplit(sys.argv[1]).query)["rl_cid"][0])' "$TO")"
done
echo "   12 clicks on the A/B link sp-ab, each with an rl_cid: ${TO:0:60}..."
N=0
for CID in $CIDS; do
  N=$((N+1))
  [ $((N % 2)) = 0 ] && continue
  api POST /v1/conversions "{\"click_id\":\"$CID\",\"event\":\"purchase\",\"value\":2500,\"currency\":\"EUR\",\"external_id\":\"order-$N\"}" >/dev/null
done
echo "   the same order posted again -> duplicate=$(api POST /v1/conversions \
  "{\"click_id\":\"$(echo $CIDS | cut -d' ' -f1)\",\"event\":\"purchase\",\"external_id\":\"order-1\"}" | field "['duplicate']" | tr 'TF' 'tf')"
echo "   conversions from every other click, by variant:"
api GET /v1/links/sp-ab/conversions | python3 -c 'import sys, json
s = json.load(sys.stdin)
for d in s["destinations"]:
    v = d["values"][0] if d["values"] else {"total": 0, "currency": "EUR"}
    print("     variant %d %s: %d purchases, %.2f %s" % (d["variant"], d["destination"].split("?")[0],
          d["conversions"], v["total"] / 100, v["currency"]))
print("     total: %d conversions from %d clicks" % (s["conversions"], s["converted_clicks"]))'
PATCH=$(api POST /v1/jobs/patch '{"filter":{"codes":["sp-000","sp-001","sp-002","sp-003","sp-004"]},
  "patch":{"folder":"campaigns/archive"}}' | field "['id']")
for _ in $(seq 1 100); do
  [ "$(api GET "/v1/jobs/$PATCH" | field "['state']")" = succeeded ] && break; sleep 0.1
done
echo "   bulk patch moved 5 links; folders: $(api GET /v1/folders | python3 -c 'import sys, json
print(", ".join("%s %d" % (f["name"], f["links"]) for f in json.load(sys.stdin)["folders"]))')"
QR="$(mktemp -d -t relink-demo-qr.XXXXXX)"
curl -sS -o "$QR/sp-ab.svg" -H "Authorization: Bearer $KEY" "$URL/v1/links/sp-ab/qr"
curl -sS -o "$QR/sp-ab.png" -H "Authorization: Bearer $KEY" "$URL/v1/links/sp-ab/qr?format=png&ec=H&scale=4&dark=%23224466"
python3 - "$QR" <<'PY'
import os, struct, sys
d = sys.argv[1]
svg = open(os.path.join(d, "sp-ab.svg")).read()
png = open(os.path.join(d, "sp-ab.png"), "rb").read()
w, h = struct.unpack(">II", png[16:24])
print("   QR codes in %s: sp-ab.svg (%d bytes, %s), sp-ab.png (%d bytes, %dx%d, level H)" % (
    d, len(svg), svg[:4] == "<svg" and "SVG" or "?", len(png), w, h))
PY
for _ in $(seq 1 40); do
  [ "$(api GET "/v1/webhooks/$HOOK_ID/deliveries?limit=1" | field "['deliveries'][0]['attempts']")" -ge 2 ] && break
  sleep 0.25
done
echo "   webhook delivery log (the endpoint does not exist, so each try fails and is retried):"
api GET "/v1/webhooks/$HOOK_ID/deliveries" | python3 -c 'import sys, json
ds = json.load(sys.stdin)["deliveries"]
print("     %d link.updated deliveries; the newest: %s after %d tries, next try %s" % (len(ds),
      ds[0]["state"], ds[0]["attempts"], ds[0]["next_attempt_at"]))
print("     last error: %s" % (ds[0]["last_error"] or "")[:100])'

echo "== 10. Trust: a blocklist, a lookalike, reports, moderation and takedowns"
until [ "$(curl -sS "http://127.0.0.1:$ADMIN_PORT/metrics" | sed -n 's/^relink_reputation_prefixes \([0-9]*\).*/\1/p')" = 1 ]; do sleep 0.2; done
echo "   feed demo lists kit.phish-demo.net; a link to it:"
api POST /v1/links '{"url":"https://login.kit.phish-demo.net/verify"}' | field "['error']['message']" | sed 's/^/     /'
LOOKS=$(curl -sS "http://127.0.0.1:$ADMIN_PORT/metrics" | sed -n 's/^relink_lookalike_flagged_total \([0-9]*\).*/\1/p')
echo "   https://paypa1.com/ with paypal.com protected -> HTTP $(status POST /v1/links '{"url":"https://paypa1.com/signin"}'), lookalikes flagged $LOOKS -> $(curl -sS "http://127.0.0.1:$ADMIN_PORT/metrics" | sed -n 's/^relink_lookalike_flagged_total \([0-9]*\).*/\1/p')"
api POST /v1/links "{\"url\":\"https://pay.later-phish.example.org/checkout\",\"alias\":\"stage\",\"domain\":\"$DOMAIN\"}" >/dev/null
api POST /v1/links '{"url":"https://example.com/winter","alias":"winter"}' >/dev/null
echo "   $DOMAIN/stage goes to later-phish.example.org, which the feed now adds"
printf 'kit.phish-demo.net\nlater-phish.example.org\n' >"$FEED_DIR/phish.txt"
until [ "$(curl -sS "http://127.0.0.1:$ADMIN_PORT/metrics" | sed -n 's/^relink_reputation_prefixes \([0-9]*\).*/\1/p')" = 2 ]; do sleep 0.2; done
echo "   a new link through it:"
api POST /v1/links "{\"url\":\"https://$DOMAIN/stage\"}" | field "['error']['message']" | sed 's/^/     /'
echo "   stage still redirects until someone reports it -> $(on_domain stage)"
echo "   a report on https://$DOMAIN/stage (proof of work solved) -> HTTP $(report "https://$DOMAIN/stage" phishing)"
moderate GET '/v1/moderation/cases?status=taken_down' | python3 -c 'import sys, json
c = json.load(sys.stdin)["cases"][0]
print("   taken down at once by %s: %s" % (c["decided_by"], c["note"]))'
echo "   stage now -> $(curl -sS -H "Host: $DOMAIN" "$URL/stage" -w ' %{http_code}' | sed -n 's/.*<h1>\(.*\)<\/h1>.* \([0-9]*\)$/\2 \1/p')"
for i in 2 3; do report "$URL/winter" spam "198.51.100.$i" >/dev/null; done
# The queue also holds the paypa1.com lookalike, held for review above
# with no reports; winter's case is the one for its link.
CASE=$(moderate GET /v1/moderation/cases | python3 -c 'import sys, json
c = next(c for c in json.load(sys.stdin)["cases"] if c["link"]["code"] == "winter")
print(c["id"])
print("   two reports on winter wait in the moderation queue: case %d, %d reporters, %s" % (
      c["id"], c["reporters"], c["reports"]), file=sys.stderr)')
moderate POST "/v1/moderation/cases/$CASE/takedown" '{"reason":"spam","moderator":"ana"}' >/dev/null
echo "   ana takes winter down -> $(follow winter); alice sees takedown=$(api GET /v1/links/winter | field "['takedown']['reason']") and cannot lift it"
moderate POST "/v1/moderation/cases/$CASE/restore" '{"moderator":"ben","note":"a misunderstanding"}' >/dev/null
sleep 0.2
echo "   ben restores it -> $(follow winter)"
echo "   bob's key on the queue -> HTTP $(KEY=$BOB status GET /v1/moderation/cases)"

echo "== 11. The edge: click leases and queued clicks"
api POST /v1/links '{"url":"https://example.com/drop","alias":"drop","max_clicks":24}' >/dev/null
DROP_ID=$("$BIN" kv-record drop | field "['id']")
echo "   drop (link $DROP_ID) takes 24 clicks; the edge's counter object for it leases some:"
echo "     $(as_edge /v1/edge/leases "{\"link_id\":$DROP_ID,\"max_lease\":100}")"
echo "   it spends 2 at the edge, goes idle and hands the rest back:"
echo "     $(as_edge /v1/edge/leases/release "{\"link_id\":$DROP_ID,\"clicks\":1}" | sed "s/^ *//")"
SERVED=0
while [ "$SERVED" -lt 30 ] && [ "$(follow drop | cut -d' ' -f1)" = 302 ]; do SERVED=$((SERVED + 1)); done
echo "   the origin serves the other $SERVED, then -> $(follow drop)"
DAY=$(( $(date +%s) / 86400 ))
BATCH=$(python3 -c 'import json, sys
click = lambda fp: {"link_id": int(sys.argv[1]), "day": int(sys.argv[2]), "country": "NZ",
                    "device": "mobile", "referrer": None, "fingerprint": fp * 32}
print(json.dumps({"id": "7" * 32, "clicks": [click("a"), click("b")]}))' "$DROP_ID" "$DAY")
echo "   the queue consumer delivers the edge's 2 clicks as batch 777...7:"
echo "     $(as_edge /v1/edge/clicks "$BATCH")"
echo "   the queue delivers it again (at least once) -> $(as_edge /v1/edge/clicks "$BATCH")"
for _ in $(seq 1 40); do [ "$(api GET /v1/links/drop/stats | field "['total_clicks']")" = 24 ] && break; sleep 0.1; done
echo "   drop total_clicks: $(api GET /v1/links/drop/stats | field "['total_clicks']") (2 at the edge, $SERVED at the origin)"

echo "== 12. A second region"
# A regional origin: its API writes go to the origin above, as it would be
# next to the primary database, and its misses and reads go to its region's
# replica, played here by the primary itself.
RELINK_ADDR="127.0.0.1:$REGION_PORT" RELINK_ADMIN_ADDR="127.0.0.1:$REGION_ADMIN_PORT" \
  RELINK_PUBLIC_BASE_URL="$REGION_URL" RELINK_PRIMARY_ORIGIN="$URL" \
  RELINK_DATABASE_REPLICA_URLS="$RELINK_DATABASE_URL" RELINK_REPLICA_API_READS=true \
  "$BIN" >"$LOG.region" 2>&1 &
REGION_PID=$!
wait_for "$REGION_URL/healthz"
region_metric() { # name{labels} -> value at the regional origin
  curl -sS "http://127.0.0.1:$REGION_ADMIN_PORT/metrics" | awk -v m="$1" '$1 == m { print $2 }'
}
CREATED=$(curl -sS -o /dev/null -w '%{http_code}' "$REGION_URL/v1/links" -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"url":"https://example.com/tokyo","alias":"tokyo"}')
echo "   POST $REGION_URL/v1/links -> HTTP $CREATED, written by the origin next to the primary" \
  "($(region_metric 'relink_region_forwards_total{outcome="answered"}') forwarded)"
echo "   alice reads it back in the region -> $(curl -sS "$REGION_URL/v1/links/tokyo" -H "Authorization: Bearer $KEY" | field "['destinations'][0]['url']")"
echo "   tokyo in the region -> $(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$REGION_URL/tokyo")"
for _ in $(seq 1 100); do [ "$(region_metric relink_code_filter_ready)" = 1 ] && break; sleep 0.1; done
MISSES=$(region_metric 'relink_cache_requests_total{result="miss"}')
FILTERED=$(region_metric 'relink_cache_requests_total{result="filtered"}')
for i in $(seq 1 50); do curl -sS -o /dev/null "$REGION_URL/madeup$i"; done
echo "   50 made-up codes: $(( $(region_metric 'relink_cache_requests_total{result="filtered"}') - FILTERED ))" \
  "answered 404 by the code filter, $(( $(region_metric 'relink_cache_requests_total{result="miss"}') - MISSES )) looked up"
echo "   (a restore to a chosen second: examples/pitr/check-restore.sh; a standby promoted"
echo "    under traffic: tests/failover.rs and tests/scaleout_walk.rs)"
kill "$REGION_PID"; wait "$REGION_PID" 2>/dev/null || true
REGION_PID=""

echo "== 13. The web console"
# curl keeps Ada's cookies in a jar, as her browser would.
console() { curl -sS -b "$JAR" -c "$JAR" "$@"; }
csrf_of() { sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -n 1; }
echo "   /console/links without a session -> $(console -o /dev/null -w '%{http_code} %{redirect_url}' "$URL/console/links")"
LANDED=$(console -L -o /dev/null -w '%{url_effective}' "$URL/v1/auth/login?return_to=/console/links")
echo "   signed in at $IDP_URL and back on $LANDED"
echo "   $(console "$URL/console/" | sed -n 's/.*<dt>Member name<\/dt><dd>\([^<]*\)<.*/member \1/p'), in her own workspace"
CSRF=$(console "$URL/console/links/new" | csrf_of)
echo "   New link form -> $(console -o /dev/null -w '%{http_code} %{redirect_url}' "$URL/console/links" \
  --data-urlencode "csrf=$CSRF" -d alias=ada-launch --data-urlencode destinations=https://example.com/ada \
  -d redirect_type=302 -d tags=console -d enabled=on)"
while read -r ip country agent; do
  case "$agent" in iphone) agent="$IPHONE";; *) agent="$BROWSER";; esac
  follow ada-launch -H "X-Forwarded-For: $ip" -H "cf-ipcountry: $country" -A "$agent" >/dev/null
done <<'VISITS'
198.51.100.21 GB iphone
198.51.100.22 GB desktop
198.51.100.23 JP iphone
198.51.100.24 GB desktop
VISITS
for _ in $(seq 1 40); do
  console "$URL/console/analytics?link=ada-launch" | grep -q '<dd class="big">4</dd>' && break
  sleep 0.25
done
DASH=$(console "$URL/console/analytics?link=ada-launch")
echo "   dashboard: $(echo "$DASH" | grep -c "<svg") SVG charts drawn on the server;" \
  "$(echo "$DASH" | python3 -c 'import re, sys
html = sys.stdin.read()
total = re.search(r"<dt>Clicks</dt>\s*<dd class=\"big\">(\d+)</dd>", html).group(1)
rows = re.findall(r"<th scope=\"row\" class=\"url\">([A-Z]{2})</th><td class=\"num\">(\d+)</td>", html)
print("%s clicks, by country %s" % (total, ", ".join("%s %s" % r for r in rows)))')"
KEYPAGE=$(console "$URL/console/keys" --data-urlencode "csrf=$CSRF" -d name=reporting \
  -d scope=links:read -d scope=stats:read -d days=7)
ADA_KEY=$(echo "$KEYPAGE" | sed -n 's/.*id="key-secret" type="text" value="\(rlk_[0-9a-f]*\)".*/\1/p')
echo "   key made in the console: ${ADA_KEY:0:12}... (shown once) reads ada-launch -> HTTP" \
  "$(curl -sS -o /dev/null -w '%{http_code}' "$URL/v1/links/ada-launch" -H "Authorization: Bearer $ADA_KEY"), creates a link -> HTTP" \
  "$(curl -sS -o /dev/null -w '%{http_code}' "$URL/v1/links" -H "Authorization: Bearer $ADA_KEY" \
    -H 'Content-Type: application/json' -d '{"url":"https://example.com/"}')"
echo "   audit log: $(console "$URL/console/audit" | sed -n 's/.*<code>\([a-z]*\.[a-z_]*\)<\/code>.*/\1/p' | tr '\n' ' ')(newest first)"
echo "   sign out -> $(console -o /dev/null -w '%{http_code} %{redirect_url}' "$URL/console/signout" --data-urlencode "csrf=$CSRF")," \
  "then /console/links -> $(console -o /dev/null -w '%{http_code}' "$URL/console/links")"

echo "== 14. API v2, its SDKs and the command line"
# relink-cli signs in with the device flow: it prints a code, Ada approves
# it on the console page it names, and its next poll gets a key, stored in
# a private configuration directory.
export RELINK_CONFIG_DIR="$CLI_DIR"
console -L -o /dev/null "$URL/v1/auth/login?return_to=/console/device"
"$CLI" login --server "$URL" >"$CLI_DIR/login.out" 2>"$CLI_DIR/login.err" &
LOGIN_PID=$!
for _ in $(seq 1 100); do grep -q 'shows the code' "$CLI_DIR/login.err" && break; sleep 0.1; done
CODE=$(sed -n 's/.*shows the code \([A-Z-]*\)\..*/\1/p' "$CLI_DIR/login.err")
DEVICE=$(console "$URL/console/device?code=$CODE")
echo "   relink-cli login shows $CODE; /console/device asks: $(echo "$DEVICE" |
  sed -n 's/.*<p><strong>\([^<]*\)<\/strong> is asking to sign in as you.*/\1 is asking to sign in as you/p')"
WS=$(echo "$DEVICE" | sed -n 's/.*<option value="\([0-9]*\)" selected>.*/\1/p')
echo "   Approve -> HTTP $(console -o /dev/null -w '%{http_code}' "$URL/console/device" \
  --data-urlencode "csrf=$(echo "$DEVICE" | csrf_of)" -d "code=$CODE" -d "workspace=$WS" -d decision=approve)"
wait "$LOGIN_PID"
echo "   $(sed 's/ (scopes.*//' "$CLI_DIR/login.out")"
"$CLI" links create https://example.com/cli --code ada-cli --tag cli >/dev/null
ETAG=$("$CLI" links get ada-cli | sed -n 's/^etag *//p')
echo "   links create ada-cli; links get shows etag $ETAG"
"$CLI" links update ada-cli --url https://example.com/cli/v2 --if-match "$ETAG" >/dev/null
echo "   links update --if-match $ETAG -> version $("$CLI" links get ada-cli --json | field "['version']")"
echo "   the same again (stale) -> $("$CLI" links update ada-cli --enable --if-match "$ETAG" 2>&1 >/dev/null | sed 's/, request .*/)/')"
printf 'url,code,tags\nhttps://example.com/cli/1,ada-cli-1,cli\nnot a url,ada-cli-2,cli\n' >"$CLI_DIR/links.csv"
echo "   imports create links.csv --wait: $("$CLI" imports create "$CLI_DIR/links.csv" --wait |
  sed -n 's/^\(succeeded\|failed\) *\([0-9]*\)$/\2 \1/p' | paste -sd, - | sed 's/,/, /'), the bad row named"
"$CLI" links list --tag cli | sed 's/^/     /'
for i in 1 2 3; do follow ada-cli -H "X-Forwarded-For: 198.51.100.3$i" >/dev/null; done
for _ in $(seq 1 40); do [ "$("$CLI" stats ada-cli --json | field "['total_clicks']")" = 3 ] && break; sleep 0.25; done
echo "   stats ada-cli -> $("$CLI" stats ada-cli | head -n 1)"
echo "   (the same calls through the TypeScript, Python and Go SDKs: sdk/contract/run.sh)"
CLI_KEY=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["api_key"])' "$CLI_DIR/credentials.json")
v2_create() { # base -> "status replayed-header"
  curl -sS -o /dev/null -w '%{http_code} %header{idempotent-replayed}' "$1/v2/links" \
    -H "Authorization: Bearer $CLI_KEY" -H 'Idempotency-Key: demo-retry-1' \
    -H 'Content-Type: application/json' -d '{"url":"https://example.com/retry","alias":"ada-retry"}'
}
FIRST=$(v2_create "$URL"); RETRY=$(v2_create "$URL")
echo "   POST /v2/links with Idempotency-Key -> HTTP ${FIRST% *}; retried -> HTTP ${RETRY% *}," \
  "Idempotent-Replayed: ${RETRY#* } (links named ada-retry: $("$CLI" links list --json |
  python3 -c 'import json, sys; print(sum(l["code"] == "ada-retry" for l in json.load(sys.stdin)["links"]))'))"
echo "   GET /v1/links answers with:"
curl -sS -o /dev/null -D - "$URL/v1/links" -H "Authorization: Bearer $CLI_KEY" |
  grep -iE '^(deprecation|sunset|link):' | tr -d '\r' | sed 's/^/     /'
echo "   $("$CLI" logout | sed "s/\. .*//")"

echo "== 15. Stop Postgres"
docker stop "$PG_NAME" >/dev/null
echo "   $RANDOM_CODE          -> $(follow "$RANDOM_CODE")   (served from memory)"
echo "   summer-sale      -> $(follow summer-sale)"
echo "   pricing-test     -> $(follow pricing-test -H "Cookie: $COOKIE")"
echo "   create link      -> HTTP $(status POST /v1/links '{"url":"https://example.com/new"}') (fails cleanly)"
echo "   not cached       -> $(follow never-seen)"
echo "   readyz           -> $(curl -sS "$URL/readyz")"

echo "== 16. Start Postgres again"
docker start "$PG_NAME" >/dev/null
for _ in $(seq 1 60); do docker exec "$PG_NAME" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 0.5; done
for _ in $(seq 1 40); do [ "$(status POST /v1/links '{"url":"https://example.com/new"}')" = 201 ] && break; sleep 0.5; done
echo "   create link      -> HTTP 201"
sleep 2
echo "   $RANDOM_CODE total_clicks (includes clicks during the outage): $(api GET "/v1/links/$RANDOM_CODE/stats" | field "['total_clicks']")"
echo "   metrics:"
curl -sS "http://127.0.0.1:$ADMIN_PORT/metrics" | grep -E '^relink_(cache_requests_total|clicks_dropped_total|redirects_total)' | sed 's/^/     /'
