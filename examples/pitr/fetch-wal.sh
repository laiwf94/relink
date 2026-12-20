#!/usr/bin/env bash
# Postgres's restore_command, the other half of archive-wal.sh: unpacks
# ARCHIVE/wal/NAME.gz to the path recovery asks for.
#
#   restore_command = '/path/to/examples/pitr/fetch-wal.sh /path/to/archive %f %p'
#
# A file that is not in the archive is a quiet failure: recovery asks for
# timeline history files that never existed and for the segment after the
# last one archived, and takes "not found" as the end of the archive.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: fetch-wal.sh ARCHIVE_DIR WAL_NAME DEST_PATH   (restore_command: ... ARCHIVE_DIR %f %p)" >&2
  exit 2
fi
archive="$1" name="$2" path="$3"
src="$archive/wal/$name.gz"
[ -e "$src" ] || exit 1

tmp="$path.fetch.$$"
trap 'rm -f "$tmp"' EXIT
gzip -dc "$src" >"$tmp"
mv "$tmp" "$path"
