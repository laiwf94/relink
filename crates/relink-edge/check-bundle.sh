#!/usr/bin/env bash
# Holds the built Worker to its size budget. Run after
# `worker-build --profile edge`, from anywhere:
#
#   crates/relink-edge/check-bundle.sh [build-dir]
#
# Sizes are bytes. Gzipped sizes use gzip -9, the way the bundle numbers in
# docs/DESIGN.md and CHANGELOG.md are measured. A budget is a ceiling just
# above the current bundle, not a target: a change that grows the bundle
# past it raises the number here in the same commit and says why. The
# roadmap's target is 250 KB of gzipped wasm (ROADMAP.md, week 47).
#
# The environment variables override a budget; the tests use them.
set -euo pipefail

WASM_GZ_BUDGET="${RELINK_EDGE_WASM_GZ_BUDGET:-310000}"
WASM_BUDGET="${RELINK_EDGE_WASM_BUDGET:-935000}"
JS_GZ_BUDGET="${RELINK_EDGE_JS_GZ_BUDGET:-9000}"

DIR="${1:-$(cd "$(dirname "$0")" && pwd)/build}"
WASM="$DIR/index_bg.wasm"
JS="$DIR/index.js"

for f in "$WASM" "$JS"; do
  if [ ! -s "$f" ]; then
    echo "missing or empty: $f (run worker-build --profile edge first)" >&2
    exit 2
  fi
done

# wasm-opt leaves no mark in the module, so the budget is also what catches
# a build that skipped it: without wasm-opt the gzipped wasm is about 11%
# larger, well past the budget.
wasm=$(wc -c < "$WASM" | tr -d ' ')
wasm_gz=$(gzip -9 -c "$WASM" | wc -c | tr -d ' ')
js_gz=$(gzip -9 -c "$JS" | wc -c | tr -d ' ')

failed=0
check() {
  local name=$1 size=$2 budget=$3
  local pct=$((size * 1000 / budget))
  local verdict=ok
  if [ "$size" -gt "$budget" ]; then
    verdict="OVER BUDGET by $((size - budget)) bytes"
    failed=1
  fi
  printf '%-14s %9d of %9d (%d.%d%%)  %s\n' "$name" "$size" "$budget" \
    $((pct / 10)) $((pct % 10)) "$verdict"
}

check "wasm gzipped" "$wasm_gz" "$WASM_GZ_BUDGET"
check "wasm" "$wasm" "$WASM_BUDGET"
check "js gzipped" "$js_gz" "$JS_GZ_BUDGET"

if [ "$failed" -ne 0 ]; then
  echo "The Worker bundle is over budget. Shrink it, or raise the budget in" >&2
  echo "crates/relink-edge/check-bundle.sh and say why in the commit." >&2
  exit 1
fi
