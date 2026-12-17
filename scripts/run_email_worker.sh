#!/usr/bin/env bash
# The src package loads dotenv as data, with process variables taking precedence.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec .venv/bin/python -m src.workers.email_worker "$@"
