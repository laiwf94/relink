#!/usr/bin/env bash
# Postgres's archive_command: copies one finished WAL file (a segment, a
# timeline history file or a backup history file) into ARCHIVE/wal,
# gzipped, and returns only once the copy is on disk.
#
#   archive_mode = on
#   archive_command = '/path/to/examples/pitr/archive-wal.sh /path/to/archive %p %f'
#
# A file already in the archive with the same contents is success: Postgres
# archives a file again when it crashed between the copy and its own note
# that the copy succeeded. Different contents are refused, so that a second
# cluster pointed at the same archive by mistake cannot overwrite the
# first one's history; Postgres keeps the file and retries, and
# pg_stat_archiver counts the failures.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: archive-wal.sh ARCHIVE_DIR WAL_PATH WAL_NAME   (archive_command: ... ARCHIVE_DIR %p %f)" >&2
  exit 2
fi
archive="$1" path="$2" name="$3"
case "$name" in
  */* | .* | "") echo "archive-wal: refusing file name '$name'" >&2; exit 2 ;;
esac

dir="$archive/wal"
dest="$dir/$name.gz"
mkdir -p "$dir"

if [ -e "$dest" ]; then
  if gzip -dc "$dest" | cmp -s - "$path"; then
    exit 0
  fi
  echo "archive-wal: $dest already exists with different contents; not overwriting it" >&2
  exit 1
fi

# Written under a temporary name, flushed, then renamed: a crash leaves
# either no file or a whole one, never a short segment that a restore
# would take for the real thing.
tmp="$dir/.$name.$$.tmp"
trap 'rm -f "$tmp"' EXIT
gzip -1 -c "$path" >"$tmp"
sync "$tmp"
mv "$tmp" "$dest"
sync "$dir"
