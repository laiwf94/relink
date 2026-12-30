#!/usr/bin/env bash
# Runs cases.json through the TypeScript, Python and Go SDKs against the
# relink server at RELINK_CONTRACT_URL, with the API key in
# RELINK_CONTRACT_KEY. Build the TypeScript SDK first (npm run build in
# sdk/typescript); needs Node 20.3+, Python 3.10+ and Go 1.24+. The command
# line runs the same cases in crates/relink-server/tests/contract.rs.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
: "${RELINK_CONTRACT_URL:?set RELINK_CONTRACT_URL to the server}"
: "${RELINK_CONTRACT_KEY:?set RELINK_CONTRACT_KEY to an API key}"
python="$(command -v python3 || command -v python)"

failed=()
node "$here/typescript.mjs" || failed+=(typescript)
"$python" "$here/python_runner.py" || failed+=(python)
(cd "$here/go" && go run .) || failed+=(go)

if [ ${#failed[@]} -gt 0 ]; then
  echo "contract cases failed through: ${failed[*]}" >&2
  exit 1
fi
echo "contract cases passed through typescript, python and go"
