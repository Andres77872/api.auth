#!/usr/bin/env bash
# The src package loads dotenv as data. Never evaluate the file as shell code.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY=".venv/bin/python"
[[ -x "$PY" ]] || PY="python"
exec "$PY" -m src.workers.patreon_sync_worker --worker-id "${PATREON_WORKER_ID:-host-$(hostname)-patreon}" "$@"
