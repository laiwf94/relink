#!/usr/bin/env bash
# The restore check CI runs every night: proves that the scripts here bring
# a relink database back to a chosen second, from end to end.
#
#  1. Starts a throwaway Postgres cluster archiving its WAL through
#     archive-wal.sh, and relink on it, and takes base backup B1.
#  2. Through relink's API: creates link one, marks the time (T1), creates
#     link two, takes base backup B2, marks T2, then the accident: link one
#     deleted, link two pointed elsewhere, link three created.
#  3. Loses the primary (immediate stop, data directory deleted).
#  4. Restores to T1 (from B1), to T2 (from B2) and to the latest archived
#     WAL, and for each starts relink on the restored database and follows
#     the links: exactly the writes committed by then are there.
#     A target past the archive's end fails with Postgres's reason, and
#     the archive refuses a different file under a name it already holds.
#  5. Prunes with the clock eight days on and a seven-day window: B1 and the
#     WAL before B2 go, a restore to T1 is refused with the earliest time
#     still possible, and the latest state still restores.
#
# Needs Postgres 13+ server binaries (PG_BIN, or found as in common.sh),
# curl and python3, and must not run as root (initdb refuses). Builds relink
# unless RELINK_BIN names a binary. Ports 55441 to 55442 and 18091 to 18092
# by default (RELINK_PITR_PG_PORT, RELINK_PITR_PORT, each and the next).
set -euo pipefail
export LC_ALL=C
. "$(dirname "$0")/common.sh"

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BIN_DIR=$(pitr_pg_bin)
PG_PORT="${RELINK_PITR_PG_PORT:-55441}"
RESTORE_PG_PORT=$((PG_PORT + 1))
PORT="${RELINK_PITR_PORT:-18091}"
ADMIN_PORT=$((PORT + 1))
WORK=$(mktemp -d -t relink-pitr.XXXXXX)
ARCHIVE="$WORK/archive"
PRIMARY="$WORK/primary"
SOCK="$WORK/sock"
RELINK_PID=""
URL="http://127.0.0.1:$PORT"

echo "== Postgres $("$BIN_DIR/pg_ctl" --version | awk '{print $3}') from $BIN_DIR, working in $WORK"

stop_relink() {
  if [ -n "$RELINK_PID" ]; then kill "$RELINK_PID" 2>/dev/null || true; wait "$RELINK_PID" 2>/dev/null || true; fi
  RELINK_PID=""
}
stop_pg() { # pgdata
  [ -e "$1/postmaster.pid" ] && "$BIN_DIR/pg_ctl" -D "$1" -m immediate stop >/dev/null 2>&1 || true
}
cleanup() {
  status=$?
  stop_relink
  for d in "$PRIMARY" "$WORK"/restore-*; do [ -d "$d" ] && stop_pg "$d"; done
  if [ $status -ne 0 ]; then
    for f in "$WORK"/*.log "$WORK"/restore-*/restore.log; do
      [ -e "$f" ] || continue
      echo "--- $f (last 15 lines)"; tail -n 15 "$f"
    done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
field() { python3 -c "import sys, json; print(json.load(sys.stdin)$1)"; }
psql_at() { # port sql
  "$BIN_DIR/psql" -X -h "$SOCK" -p "$1" -U postgres -d postgres -Atqc "$2"
}
mark() { # the primary's clock, after the last commit and before the next
  psql_at "$PG_PORT" "SELECT extract(epoch FROM clock_timestamp())::numeric(20,6)"
}
api() { # method path [json]
  curl -fsS -X "$1" "$URL$2" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
follow() { # code -> "status location"
  curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$URL/$1"
}
start_relink() { # data directory (unused), port, log
  export RELINK_DATABASE_URL="postgres://postgres@127.0.0.1:$2/postgres"
  "$RELINK" >"$3" 2>&1 &
  RELINK_PID=$!
  for _ in $(seq 1 150); do
    curl -fsS -o /dev/null "$URL/healthz" 2>/dev/null && return 0
    kill -0 "$RELINK_PID" 2>/dev/null || fail "relink exited; see $3"
    sleep 0.2
  done
  fail "relink did not become healthy"
}
expect() { # code want-status want-location
  local got
  got=$(follow "$1")
  [ "$got" = "$2 $3" ] || fail "$1: wanted '$2 $3', got '$got'"
  printf '   %-6s -> %s\n' "$1" "$got"
}
wait_archived() { # makes the current segment the last archived one
  local seg
  seg=$(psql_at "$PG_PORT" "SELECT pg_walfile_name(pg_switch_wal())")
  for _ in $(seq 1 200); do
    [ "$(psql_at "$PG_PORT" "SELECT coalesce(last_archived_wal >= '$seg', false) FROM pg_stat_archiver")" = t ] && return 0
    sleep 0.1
  done
  fail "segment $seg was not archived: $(psql_at "$PG_PORT" "SELECT failed_count, last_failed_wal FROM pg_stat_archiver")"
}

export RELINK_ADDR="127.0.0.1:$PORT"
export RELINK_ADMIN_ADDR="127.0.0.1:$ADMIN_PORT"
export RELINK_PUBLIC_BASE_URL="$URL"
export RELINK_COOKIE_SECURE=false
# Nothing here may depend on the network: no redirect chains, no probes.
export RELINK_CHAIN_FOLLOW=off
export RELINK_HEALTH_ENABLED=false

if [ -n "${RELINK_BIN:-}" ]; then
  RELINK="$RELINK_BIN"
else
  (cd "$ROOT" && cargo build --release --quiet -p relink-server)
  RELINK="$ROOT/target/release/relink"
fi

echo "== 1. A primary archiving its WAL, relink on it, base backup B1"
mkdir -p "$SOCK"
"$BIN_DIR/initdb" -D "$PRIMARY" -U postgres -A trust --no-instructions >"$WORK/initdb.out"
cat >>"$PRIMARY/postgresql.conf" <<CONF
port = $PG_PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '$SOCK'
wal_level = replica
archive_mode = on
archive_command = '$HERE/archive-wal.sh $ARCHIVE %p %f'
CONF
"$BIN_DIR/pg_ctl" -D "$PRIMARY" -l "$WORK/primary.log" -w start >/dev/null
export RELINK_DATABASE_URL="postgres://postgres@127.0.0.1:$PG_PORT/postgres"
"$RELINK" migrate >/dev/null
KEY=$("$RELINK" create-key pitr check | sed -n 's/.*key=\(rlk_[0-9a-f]*\).*/\1/p')
[ -n "$KEY" ] || fail "no API key"
start_relink "$PRIMARY" "$PG_PORT" "$WORK/relink-primary.log"
"$HERE/base-backup.sh" "$ARCHIVE" "host=$SOCK port=$PG_PORT user=postgres dbname=postgres"
sleep 1.1

echo "== 2. Writes, base backup B2, and an accident"
api POST /v1/links '{"url":"https://example.com/one","alias":"one"}' >/dev/null
T1=$(mark)
sleep 1.1
api POST /v1/links '{"url":"https://example.com/two","alias":"two"}' >/dev/null
sleep 1.1
"$HERE/base-backup.sh" "$ARCHIVE" "host=$SOCK port=$PG_PORT user=postgres dbname=postgres"
T2=$(mark)
sleep 1.1
curl -fsS -o /dev/null -X DELETE "$URL/v1/links/one" -H "Authorization: Bearer $KEY"
api PATCH /v1/links/two '{"url":"https://example.com/two-changed"}' >/dev/null
api POST /v1/links '{"url":"https://example.com/three","alias":"three"}' >/dev/null
expect one 404 ""
expect two 302 https://example.com/two-changed
expect three 302 https://example.com/three
wait_archived
echo "   T1=$(date -u -d "@$T1" '+%H:%M:%S.%N') T2=$(date -u -d "@$T2" '+%H:%M:%S.%N'), $(ls "$ARCHIVE/wal" | wc -l) WAL files archived"

echo "== 3. The primary is lost"
stop_relink
"$BIN_DIR/pg_ctl" -D "$PRIMARY" -m immediate stop >/dev/null
rm -rf "$PRIMARY"

restore_and_check() { # name target backup-label-wanted, then "code status location" triples
  local name="$1" target="$2" want="$3" out
  shift 3
  local dir="$WORK/restore-$name"
  out=$("$HERE/restore.sh" "$ARCHIVE" "$dir" "$target" --start --port "$RESTORE_PG_PORT" --socket-dir "$SOCK")
  echo "$out" | sed 's/^/   /'
  grep -q "from base backup $want\$" <<<"$out" || fail "restore to $name did not start from $want"
  start_relink "$dir" "$RESTORE_PG_PORT" "$WORK/relink-$name.log"
  while [ $# -gt 0 ]; do expect "$1" "$2" "$3"; shift 3; done
  stop_relink
  "$BIN_DIR/pg_ctl" -D "$dir" -m fast stop >/dev/null
  rm -rf "$dir"
}
mapfile -t LABELS < <(pitr_backups "$ARCHIVE" | cut -d' ' -f2)
[ ${#LABELS[@]} -eq 2 ] || fail "expected two base backups, found ${#LABELS[@]}"
B1="${LABELS[0]}" B2="${LABELS[1]}"

echo "== 4a. Restore to T1: link one only"
restore_and_check t1 "@$T1" "$B1" one 302 https://example.com/one two 404 "" three 404 ""
echo "== 4b. Restore to T2, just before the accident"
restore_and_check t2 "@$T2" "$B2" one 302 https://example.com/one two 302 https://example.com/two three 404 ""
echo "== 4c. Restore to the latest archived WAL"
restore_and_check latest latest "$B2" one 404 "" two 302 https://example.com/two-changed three 302 https://example.com/three

echo "== 4d. A target past the end of the archive fails, and says so"
if err=$("$HERE/restore.sh" "$ARCHIVE" "$WORK/restore-future" "@$(awk -v t="$T2" 'BEGIN { printf "%d", t + 3600 }')" \
  --start --port "$RESTORE_PG_PORT" --socket-dir "$SOCK" 2>&1); then
  fail "a restore past the end of the archive succeeded"
fi
grep -q 'recovery ended before configured recovery target was reached' <<<"$err" || fail "unexpected failure: $err"
echo "$err" | grep 'FATAL' | sed 's/^/   /'
stop_pg "$WORK/restore-future"
rm -rf "$WORK/restore-future"

echo "== 4e. The archive takes a file again only if it is the same file"
seg=""
for f in "$ARCHIVE"/wal/????????????????????????.gz; do seg=$(basename "$f" .gz); break; done
[ -n "$seg" ] || fail "no WAL segment in the archive"
gzip -dc "$ARCHIVE/wal/$seg.gz" >"$WORK/$seg"
"$HERE/archive-wal.sh" "$ARCHIVE" "$WORK/$seg" "$seg" || fail "archiving the same file again failed"
printf 'x' | dd of="$WORK/$seg" bs=1 seek=100 conv=notrunc status=none
if "$HERE/archive-wal.sh" "$ARCHIVE" "$WORK/$seg" "$seg" 2>/dev/null; then fail "a different $seg overwrote the archived one"; fi
gzip -dc "$ARCHIVE/wal/$seg.gz" | cmp -s - "$WORK/$seg" && fail "the archived $seg changed"
echo "   $seg: the same contents again accepted, different contents refused"
rm -f "$WORK/$seg"

echo "== 5. Prune with a seven-day window, eight days on"
# Files a restore could still read: timeline histories and everything
# from the oldest kept backup's start on.
needed() { # start_wal
  for f in "$ARCHIVE"/wal/*.gz; do
    n=$(basename "$f")
    case "$n" in *.history.gz) echo "$n"; continue ;; esac
    [[ "${n:0:24}" < "$1" ]] || echo "$n"
  done
}
b1_wal=$(pitr_info "$ARCHIVE/base/$B1/backup.info" start_wal)
b2_wal=$(pitr_info "$ARCHIVE/base/$B2/backup.info" start_wal)
before=$(ls "$ARCHIVE/wal" | wc -l)
want=$(needed "$b1_wal")
"$HERE/prune.sh" "$ARCHIVE" 7 | sed 's/^/   /'
[ -d "$ARCHIVE/base/$B1" ] && [ -d "$ARCHIVE/base/$B2" ] || fail "a prune inside the window removed a base backup"
[ "$(ls "$ARCHIVE/wal")" = "$want" ] || fail "a prune inside the window left $(ls "$ARCHIVE/wal" | tr '\n' ' '), wanted ${want//$'\n'/ }"
want=$(needed "$b2_wal")
"$HERE/prune.sh" "$ARCHIVE" 7 "$(awk -v t="$T2" 'BEGIN { printf "%d", t + 8 * 86400 }')" | sed 's/^/   /'
[ ! -e "$ARCHIVE/base/$B1" ] && [ -d "$ARCHIVE/base/$B2" ] || fail "prune did not keep exactly B2"
[ "$(ls "$ARCHIVE/wal")" = "$want" ] || fail "prune left $(ls "$ARCHIVE/wal" | tr '\n' ' '), wanted ${want//$'\n'/ }"
echo "   $(ls "$ARCHIVE/wal" | wc -l) of $before WAL files left"
if err=$("$HERE/restore.sh" "$ARCHIVE" "$WORK/restore-gone" "@$T1" 2>&1); then
  fail "a restore to T1 after pruning succeeded"
fi
grep -q 'the earliest time this archive restores to is' <<<"$err" || fail "unexpected refusal: $err"
[ ! -e "$WORK/restore-gone" ] || [ -z "$(ls -A "$WORK/restore-gone")" ] || fail "a refused restore wrote files"
echo "   T1 refused: ${err#restore: }"
restore_and_check pruned latest "$B2" one 404 "" two 302 https://example.com/two-changed three 302 https://example.com/three

echo "== Every restore matched"
