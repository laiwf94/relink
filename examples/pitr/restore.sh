#!/usr/bin/env bash
# Restores an archive made by base-backup.sh and archive-wal.sh into a new
# data directory, as it was at TARGET: a time GNU date reads ("2026-12-20
# 04:31:07 UTC", "@1797654667.25", "2 hours ago"), or "latest" for
# everything archived.
#
#   restore.sh ARCHIVE_DIR PGDATA TARGET [--start] [--port N] [--socket-dir DIR] [--log FILE]
#
# It takes the newest base backup that ended at or before TARGET, checks
# it against its manifest, and sets up recovery: WAL from the archive
# through fetch-wal.sh, replayed up to the last transaction that committed
# at or before TARGET, then promotion to a new timeline. Archiving is off in
# the restored cluster, so a trial restore never writes into the archive
# it came from; turn it back on to make the restore the new primary.
#
# With --start it starts the server (on port N, with its socket in DIR), waits
# for recovery to end, and prints where it stopped. It exits non-zero if
# recovery fails, for example when the archive does not reach TARGET. A
# data directory from a cluster whose configuration lived outside it (the
# Debian layout) gets an empty postgresql.conf and a pg_hba.conf for local
# connections only.
set -euo pipefail
. "$(dirname "$0")/common.sh"

usage() { echo "usage: restore.sh ARCHIVE_DIR PGDATA TARGET|latest [--start] [--port N] [--socket-dir DIR] [--log FILE]" >&2; exit 2; }
[ $# -ge 3 ] || usage
archive="$1" pgdata="$2" target="$3"
shift 3
start=0 port="" sockdir="" log=""
while [ $# -gt 0 ]; do
  case "$1" in
    --start) start=1 ;;
    --port) port="${2:?}"; shift ;;
    --socket-dir) sockdir="${2:?}"; shift ;;
    --log) log="${2:?}"; shift ;;
    *) usage ;;
  esac
  shift
done
bin=$(pitr_pg_bin)
here=$(cd "$(dirname "$0")" && pwd)
archive=$(cd "$archive" && pwd)
# These paths go into restore_command, a shell command in a quoted setting.
for p in "$here" "$archive"; do
  case "$p" in *[!A-Za-z0-9/._+-]*) echo "restore: path '$p' has characters restore_command cannot carry" >&2; exit 2 ;; esac
done

case "$sockdir" in *"'"*) echo "restore: the socket directory cannot contain a quote" >&2; exit 2 ;; esac

if [ -e "$pgdata" ] && [ -n "$(ls -A "$pgdata")" ]; then
  echo "restore: $pgdata is not empty" >&2
  exit 1
fi

if [ "$target" = latest ]; then
  choice=$(pitr_backups "$archive" | tail -n 1)
  [ -n "$choice" ] || { echo "restore: no base backups in $archive" >&2; exit 1; }
else
  target_epoch=$(pitr_epoch "$target") || { echo "restore: cannot read the time '$target'" >&2; exit 2; }
  choice=""
  while read -r end label; do
    if pitr_le "$end" "$target_epoch"; then choice="$end $label"; fi
  done < <(pitr_backups "$archive")
  if [ -z "$choice" ]; then
    oldest=$(pitr_backups "$archive" | head -n 1)
    if [ -z "$oldest" ]; then
      echo "restore: no base backups in $archive" >&2
    else
      echo "restore: no base backup ended by $(date -u -d "@$target_epoch" '+%Y-%m-%d %H:%M:%S.%N UTC');" \
        "the earliest time this archive restores to is $(date -u -d "@${oldest%% *}" '+%Y-%m-%d %H:%M:%S.%N UTC')" >&2
    fi
    exit 1
  fi
fi
label="${choice#* }"
backup="$archive/base/$label"
echo "restore: from base backup $label"

mkdir -p "$pgdata"
chmod 700 "$pgdata"
tar -C "$pgdata" -xzf "$backup/base.tar.gz"
"$bin/pg_verifybackup" -q -m "$backup/backup_manifest" "$pgdata"

[ -e "$pgdata/postgresql.conf" ] || : >"$pgdata/postgresql.conf"
if [ ! -e "$pgdata/pg_hba.conf" ]; then
  cat >"$pgdata/pg_hba.conf" <<'HBA'
local   all   all                  peer
host    all   all   127.0.0.1/32   scram-sha-256
host    all   all   ::1/128        scram-sha-256
HBA
fi
{
  echo
  echo "# Written by examples/pitr/restore.sh from base backup $label"
  echo "restore_command = '$here/fetch-wal.sh $archive %f %p'"
  if [ "$target" != latest ]; then
    echo "recovery_target_time = '$(date -u -d "@$target_epoch" '+%Y-%m-%d %H:%M:%S.%6N+00')'"
    echo "recovery_target_inclusive = on"
  fi
  echo "recovery_target_timeline = 'latest'"
  echo "recovery_target_action = 'promote'"
  echo "archive_mode = off"
  [ -z "$port" ] || echo "port = $port"
  [ -z "$sockdir" ] || echo "unix_socket_directories = '$sockdir'"
} >>"$pgdata/postgresql.auto.conf"
: >"$pgdata/recovery.signal"
rm -f "$pgdata/postmaster.pid" "$pgdata/postmaster.opts"

[ "$start" = 1 ] || { echo "restore: $pgdata is ready; start it to replay the WAL"; exit 0; }

log="${log:-$pgdata/restore.log}"
"$bin/pg_ctl" -D "$pgdata" -l "$log" -W start >/dev/null
# Recovery ends by removing recovery.signal and promoting, or by the server
# stopping with the reason in its log.
for _ in $(seq 1 1200); do
  if [ ! -e "$pgdata/recovery.signal" ] &&
    grep -q '^Database cluster state: *in production' <<<"$("$bin/pg_controldata" "$pgdata")"; then
    grep -E 'recovery stopping|last completed transaction|selected new timeline|archive recovery complete|redo done' "$log" | sed 's/^/restore:   /' || true
    echo "restore: recovery finished; the server is running"
    exit 0
  fi
  if ! "$bin/pg_ctl" -D "$pgdata" status >/dev/null 2>&1 && [ -e "$log" ] && grep -q 'shut down\|FATAL' "$log"; then
    echo "restore: recovery failed:" >&2
    grep -E 'FATAL|PANIC|ERROR|HINT|DETAIL' "$log" | tail -n 8 | sed 's/^/restore:   /' >&2
    exit 1
  fi
  sleep 0.25
done
echo "restore: recovery did not finish within 5 minutes; see $log" >&2
exit 1
