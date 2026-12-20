# shellcheck shell=bash
# Shared by the scripts in examples/pitr; sourced, not run.

# The directory holding pg_basebackup, pg_ctl and the rest: $PG_BIN, or what
# pg_config reports, or the newest /usr/lib/postgresql/*/bin.
pitr_pg_bin() {
  if [ -n "${PG_BIN:-}" ]; then
    echo "$PG_BIN"
  elif command -v pg_config >/dev/null 2>&1 && [ -x "$(pg_config --bindir)/pg_ctl" ]; then
    pg_config --bindir
  else
    local d
    d=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n 1)
    [ -n "$d" ] || { echo "no Postgres binaries found; set PG_BIN" >&2; return 1; }
    echo "$d"
  fi
}

# One key from a backup's backup.info.
pitr_info() { # file key
  sed -n "s/^$2=//p" "$1"
}

# Seconds since the epoch, with a fraction, for anything GNU date reads.
pitr_epoch() { # time
  date -u -d "$1" +%s.%N
}

# a <= b for decimal numbers.
pitr_le() { # a b
  awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 <= b + 0) }'
}

# The finished base backups, one "end_epoch label" per line, oldest first.
pitr_backups() { # archive
  local info
  for info in "$1"/base/*/backup.info; do
    [ -e "$info" ] || continue
    echo "$(pitr_info "$info" end_epoch) $(basename "$(dirname "$info")")"
  done | sort -g
}
