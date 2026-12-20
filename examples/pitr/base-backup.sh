#!/usr/bin/env bash
# Takes a base backup of a running cluster into ARCHIVE/base/<label>/:
# the data directory as base.tar.gz (with the WAL it needs to be
# consistent, so it restores without the WAL archive), its manifest, and
# backup.info, which restore.sh and prune.sh read:
#
#   start_epoch, end_epoch  the server's clock before and after; a restore
#                           to any time from end_epoch on can start here
#   start_wal               the first WAL file a restore from it reads
#
# The backup is checked against its manifest (pg_verifybackup) before it is
# kept, built under a temporary name, and renamed into place only when
# whole. Run it nightly, then prune.sh.
#
#   base-backup.sh ARCHIVE_DIR [CONNINFO]
#
# CONNINFO (or the PG* variables) names a role with REPLICATION and the
# right to read the server's clock. Tablespaces other than the default two
# are not handled; relink creates none.
set -euo pipefail
. "$(dirname "$0")/common.sh"

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: base-backup.sh ARCHIVE_DIR [CONNINFO]" >&2
  exit 2
fi
archive="$1"
conn="${2:-}"
bin=$(pitr_pg_bin)

clock() {
  "$bin/psql" ${conn:+-d "$conn"} -XAtqc "SELECT extract(epoch FROM clock_timestamp())::numeric(20,6)"
}

mkdir -p "$archive/base"
label=$(date -u +%Y%m%dT%H%M%SZ)
dest="$archive/base/$label"
[ ! -e "$dest" ] || { echo "base-backup: $dest already exists" >&2; exit 1; }
tmp="$archive/base/.tmp-$label"
rm -rf "$tmp"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"

start_epoch=$(clock)
"$bin/pg_basebackup" ${conn:+-d "$conn"} -D "$tmp/data" -Fp -X stream -c fast \
  --label "relink $label" --no-password
"$bin/pg_verifybackup" -q "$tmp/data"
end_epoch=$(clock)

start_wal=$(sed -n 's/^START WAL LOCATION: .* (file \([0-9A-F]\{24\}\))$/\1/p' "$tmp/data/backup_label")
timeline=$(sed -n 's/^START TIMELINE: //p' "$tmp/data/backup_label")
[ -n "$start_wal" ] || { echo "base-backup: no start WAL file in backup_label" >&2; exit 1; }

cp "$tmp/data/backup_manifest" "$tmp/backup_manifest"
tar -C "$tmp/data" -czf "$tmp/base.tar.gz" .
rm -rf "$tmp/data"
cat >"$tmp/backup.info" <<INFO
label=$label
start_epoch=$start_epoch
end_epoch=$end_epoch
start_wal=$start_wal
timeline=$timeline
INFO
sync "$tmp"/*
mv "$tmp" "$dest"
sync "$archive/base"
trap - EXIT
echo "base backup $label: start_wal=$start_wal, restores to any time from $(date -u -d "@$end_epoch" '+%Y-%m-%d %H:%M:%S') UTC on ($(du -sh "$dest/base.tar.gz" | cut -f1))"
