#!/bin/bash
# Check the entire diagnostic report with synthetic states.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
(cd "$ROOT/core" && cargo build --release --quiet)
python3 "$ROOT/core/scripts/diagnostics-export-test.py" --root "$ROOT" "$@"
