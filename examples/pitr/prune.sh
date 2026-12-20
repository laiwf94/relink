#!/usr/bin/env bash
# Keeps an archive able to restore to any moment of the last KEEP_DAYS days
# and no more: every base backup that ended inside the window, the newest
# one that ended before it (a restore to the window's first second starts
# there), and the WAL from the oldest kept backup's start on. Everything
# older is removed. With no base backup at all nothing is removed.
#
#   prune.sh ARCHIVE_DIR KEEP_DAYS [NOW]
#
# NOW (seconds since the epoch, default the current time) is there for
# tests.
set -euo pipefail
. "$(dirname "$0")/common.sh"

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: prune.sh ARCHIVE_DIR KEEP_DAYS [NOW]" >&2
  exit 2
fi
archive="$1" days="$2" now="${3:-$(date -u +%s)}"
case "$days" in '' | *[!0-9]*) echo "prune: KEEP_DAYS must be a whole number of days" >&2; exit 2 ;; esac
bin=$(pitr_pg_bin)
cutoff=$(awk -v n="$now" -v d="$days" 'BEGIN { printf "%.6f", n - d * 86400 }')

mapfile -t backups < <(pitr_backups "$archive")
if [ ${#backups[@]} -eq 0 ]; then
  echo "prune: no base backups in $archive; nothing removed"
  exit 0
fi

# Oldest first: the first one to keep is the last that ended before the
# cutoff, or the oldest of all if none did.
first=0
for i in "${!backups[@]}"; do
  if pitr_le "${backups[$i]%% *}" "$cutoff"; then first=$i; fi
done
for i in "${!backups[@]}"; do
  label="${backups[$i]#* }"
  if [ "$i" -lt "$first" ]; then
    rm -rf "${archive:?}/base/$label"
    echo "prune: removed base backup $label"
  fi
done

oldest="${backups[$first]#* }"
start_wal=$(pitr_info "$archive/base/$oldest/backup.info" start_wal)
# pg_archivecleanup removes segments named before start_wal; backup history
# files before it go too. Timeline history files stay: they are small, and
# recovery needs them to follow a timeline switch.
"$bin/pg_archivecleanup" -x .gz "$archive/wal" "$start_wal"
for f in "$archive"/wal/*.backup.gz; do
  [ -e "$f" ] || continue
  name=$(basename "$f")
  if [[ "${name:0:24}" < "$start_wal" ]]; then rm -f "$f"; fi
done
echo "prune: kept $(( ${#backups[@]} - first )) base backup(s) from $oldest on, and WAL from $start_wal on"
