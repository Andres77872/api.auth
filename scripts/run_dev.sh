#!/usr/bin/env bash
# Run the whole api.auth stack on this machine: the same processes and server
# flags as the production container (scripts/docker-entrypoint.sh), plus what
# local development needs. Replaces the PyCharm "run" configuration.
#
#   scripts/run_dev.sh            # API on :5000 (+ HTTPS :8443), workers, Mailpit
#   scripts/run_dev.sh --check    # print the resolved configuration and exit
#   scripts/run_dev.sh --help
#
# Configuration is the project .env, loaded by the application itself
# (src/Util/env_loader.py). The file is data and is never evaluated as shell
# code. Variables exported in your shell win over .env, as in production.
#
# Same as production:
#   - API, email outbox worker, Patreon sync worker, billing sync worker
#   - FORWARDED_ALLOW_IPS validated by src.Util.proxy_config, proxy headers,
#     --timeout-keep-alive 130, the PATREON_/BILLING_SYNC_WORKER_ENABLED toggles
#
# Different for local development:
#   - uvicorn --reload on src/, bound to 127.0.0.1:5000, access log on
#   - a second HTTPS listener on https://auth-dev.localhost:8443 when the local
#     certificate in .dev/mcp-local exists (dashboard, MCP OAuth)
#   - email goes to a local Mailpit container instead of Resend, which the app
#     refuses under APP_ENV=development. Outbox rows are claimed per provider,
#     so the local worker never takes the deployment's Resend rows.
#   - when DB_HOST is not a loopback address the database is shared with a
#     deployment, so the Patreon and billing workers (and an email worker that
#     would use the .env provider) stay off: the deployment's workers drain
#     those queues. --shared-workers starts them anyway.
#
# Ctrl+C stops everything. If the API exits, everything stops; if a worker
# exits, the API keeps running. Workers do not reload: restart the script to
# pick up worker code changes.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
  cat <<'EOF'
Usage: scripts/run_dev.sh [options]

  --port N            HTTP port of the API (default: $PORT or 5000)
  --host ADDR         HTTP bind address (default: $HOST or 127.0.0.1)
  --https-port N      HTTPS listener port (default: 8443)
  --no-https          do not start the HTTPS listener
  --no-reload         run uvicorn without --reload
  --api-only          start the API only, no workers
  --shared-workers    start every worker even when DB_HOST is not loopback
  --no-mailpit        keep the .env email provider, do not start Mailpit
  --check             print the resolved configuration and exit
  -h, --help          show this help

Environment:
  PYTHON                          interpreter (default: .venv/bin/python)
  EMAIL_WORKER_ENABLED=0          skip the email worker
  PATREON_SYNC_WORKER_ENABLED=0   skip the Patreon worker (as in production)
  BILLING_SYNC_WORKER_ENABLED=0   skip the billing worker (as in production)
  RUN_DEV_MAILPIT_SMTP_PORT       Mailpit SMTP port on 127.0.0.1 (default: 1025)
  RUN_DEV_MAILPIT_UI_PORT         Mailpit web inbox port on 127.0.0.1 (default: 8025)
EOF
}

HTTP_PORT="${PORT:-5000}"
HTTP_HOST="${HOST:-127.0.0.1}"
HTTPS_PORT=8443
HTTPS=1
RELOAD=1
WORKERS=1
SHARED_WORKERS=0
MAILPIT=1
CHECK_ONLY=0

while (($#)); do
  case "$1" in
    --port) HTTP_PORT="${2:?--port needs a value}"; shift ;;
    --host) HTTP_HOST="${2:?--host needs a value}"; shift ;;
    --https-port) HTTPS_PORT="${2:?--https-port needs a value}"; shift ;;
    --no-https) HTTPS=0 ;;
    --no-reload) RELOAD=0 ;;
    --api-only) WORKERS=0 ;;
    --shared-workers) SHARED_WORKERS=1 ;;
    --no-mailpit) MAILPIT=0 ;;
    --check) CHECK_ONLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [[ -t 1 ]]; then
  C_RESET=$'\e[0m' C_BOLD=$'\e[1m' C_DIM=$'\e[2m' C_WARN=$'\e[33m' C_ERR=$'\e[31m'
else
  C_RESET='' C_BOLD='' C_DIM='' C_WARN='' C_ERR=''
fi
log()  { printf '%s[run_dev]%s %s\n' "$C_BOLD" "$C_RESET" "$*"; }
warn() { printf '%s[run_dev] %s%s\n' "$C_WARN" "$*" "$C_RESET" >&2; }
die()  { printf '%s[run_dev] %s%s\n' "$C_ERR" "$*" "$C_RESET" >&2; exit 1; }

PY="${PYTHON:-.venv/bin/python}"
[[ -x "$PY" ]] || die "No interpreter at $PY. Create it: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
"$PY" -c 'import uvicorn' 2>/dev/null || die "uvicorn is not installed in $PY. Run: $PY -m pip install -r requirements.txt"
[[ -f .env ]] || warn "No .env in $(pwd): only exported variables will be used (see .env.example)."

export PYTHONUNBUFFERED=1

port_in_use() { # host port
  local host="$1"
  [[ "$host" == 0.0.0.0 || "$host" == "::" ]] && host=127.0.0.1
  (exec 3<>"/dev/tcp/$host/$2") 2>/dev/null
}

# --- Facts from the configuration. Importing src loads .env with exported
# --- variables taking precedence, exactly like the API and the workers do.
read_facts() {
  "$PY" - <<'PY'
import ipaddress
import os
import sys

import src  # noqa: F401  (loads .env)
from src.Util.proxy_config import validate_forwarded_allow_ips


def loopback(host: str) -> bool:
    host = host.strip().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


try:
    forwarded = validate_forwarded_allow_ips()
except ValueError as exc:
    print(f"FORWARDED_ALLOW_IPS: {exc}", file=sys.stderr)
    sys.exit(2)
db_host = os.environ.get("DB_HOST", "").strip()
if not db_host:
    print("DB_HOST is not set: create .env from .env.example", file=sys.stderr)
    sys.exit(2)
enabled = os.environ.get("EMAIL_DELIVERY_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
print(f"forwarded={forwarded}")
print(f"app_env={os.environ.get('APP_ENV', '').strip().lower()}")
print(f"db_local={int(loopback(db_host))}")
print(f"email_enabled={int(enabled)}")
print(f"email_provider={os.environ.get('EMAIL_PROVIDER', '').strip().lower()}")
PY
}

FORWARDED_ALLOW_IPS="" APP_ENV_VALUE="" DB_LOCAL=0 EMAIL_ENABLED=0 EMAIL_PROVIDER_VALUE=""
facts="$(read_facts)" || die "Configuration check failed (see above)."
while IFS='=' read -r key value; do
  case "$key" in
    forwarded) FORWARDED_ALLOW_IPS="$value" ;;
    app_env) APP_ENV_VALUE="$value" ;;
    db_local) DB_LOCAL="$value" ;;
    email_enabled) EMAIL_ENABLED="$value" ;;
    email_provider) EMAIL_PROVIDER_VALUE="$value" ;;
  esac
done <<<"$facts"
export FORWARDED_ALLOW_IPS

# --- Email: route delivery to a local Mailpit (development only).
MAILPIT_IMAGE="axllent/mailpit:v1.30.5"
MAILPIT_NAME="api-auth-dev-mailpit"
MAILPIT_SMTP_PORT_HOST="${RUN_DEV_MAILPIT_SMTP_PORT:-1025}"
MAILPIT_UI_PORT_HOST="${RUN_DEV_MAILPIT_UI_PORT:-8025}"
MAILPIT_STARTED=0
USE_MAILPIT=0

# --- Process supervision. Set up before anything starts, so any exit cleans up.
declare -a PIDS=()
declare -A NAME_OF=() IS_API=()
STOPPING=0

start() { # name is-api command...
  local name="$1" api="$2" tag
  shift 2
  tag="$(printf '%s%-8s%s' "$C_DIM" "[$name]" "$C_RESET")"
  # The prefixer ignores Ctrl+C so it can print the shutdown logs.
  "$@" > >(trap '' INT TERM; exec sed -u "s/^/$tag /") 2>&1 &
  PIDS+=("$!")
  NAME_OF[$!]="$name"
  IS_API[$!]="$api"
}

alive_pids() {
  local pid
  for pid in "${PIDS[@]}"; do kill -0 "$pid" 2>/dev/null && printf '%s ' "$pid"; done
}

shutdown() {
  ((STOPPING)) && return
  STOPPING=1
  trap - INT TERM
  local remaining
  remaining="$(alive_pids)"
  if [[ -n "$remaining" ]]; then
    # shellcheck disable=SC2086
    kill -TERM $remaining 2>/dev/null
    for _ in $(seq 50); do
      remaining="$(alive_pids)"
      [[ -z "$remaining" ]] && break
      sleep 0.2
    done
    # shellcheck disable=SC2086
    [[ -n "$remaining" ]] && kill -KILL $remaining 2>/dev/null
  fi
  wait 2>/dev/null
  if ((MAILPIT_STARTED)); then
    docker stop "$MAILPIT_NAME" >/dev/null 2>&1 && log "Mailpit stopped."
  fi
}
trap 'echo; log "Stopping..."; shutdown; exit 130' INT TERM
trap shutdown EXIT

if ((MAILPIT && EMAIL_ENABLED)); then
  case "$APP_ENV_VALUE" in
    prod|production) warn "APP_ENV=$APP_ENV_VALUE forbids Mailpit: email keeps the .env provider." ;;
    *) USE_MAILPIT=1 ;;
  esac
fi

mailpit_port() { # container-port -> host port of the running container
  docker port "$MAILPIT_NAME" "$1/tcp" 2>/dev/null | head -n1 | sed 's/.*://'
}

start_mailpit() {
  command -v docker >/dev/null 2>&1 || { warn "docker not found: Mailpit not started."; return 1; }
  if [[ "$(docker inspect -f '{{.State.Running}}' "$MAILPIT_NAME" 2>/dev/null)" == true ]]; then
    MAILPIT_SMTP_PORT_HOST="$(mailpit_port 1025)"
    MAILPIT_UI_PORT_HOST="$(mailpit_port 8025)"
    log "Reusing the running $MAILPIT_NAME container."
    return 0
  fi
  docker rm -f "$MAILPIT_NAME" >/dev/null 2>&1 || true
  local port
  for port in "$MAILPIT_SMTP_PORT_HOST" "$MAILPIT_UI_PORT_HOST"; do
    if port_in_use 127.0.0.1 "$port"; then
      warn "Port $port is in use: set RUN_DEV_MAILPIT_SMTP_PORT / RUN_DEV_MAILPIT_UI_PORT to free ports."
      return 1
    fi
  done
  docker run -d --rm --name "$MAILPIT_NAME" \
    -p "127.0.0.1:$MAILPIT_SMTP_PORT_HOST:1025" -p "127.0.0.1:$MAILPIT_UI_PORT_HOST:8025" \
    -e MP_MAX_MESSAGES=500 "$MAILPIT_IMAGE" >/dev/null || { warn "Mailpit failed to start."; return 1; }
  MAILPIT_STARTED=1
  for _ in $(seq 50); do
    port_in_use 127.0.0.1 "$MAILPIT_SMTP_PORT_HOST" && return 0
    sleep 0.2
  done
  warn "Mailpit did not open its SMTP port."
  return 1
}

if ((USE_MAILPIT && !CHECK_ONLY)); then
  start_mailpit || USE_MAILPIT=0
fi
if ((USE_MAILPIT)); then
  export EMAIL_PROVIDER=mailpit MAILPIT_SMTP_HOST=127.0.0.1 MAILPIT_SMTP_PORT="$MAILPIT_SMTP_PORT_HOST"
  export MAILPIT_API_BASE_URL="http://127.0.0.1:$MAILPIT_UI_PORT_HOST"
  EMAIL_PROVIDER_VALUE=mailpit
fi

# --- Resolved configuration, with feature readiness from the app's own checks.
print_summary() {
  "$PY" - <<'PY'
import os
import socket

import src  # noqa: F401  (loads .env)

env = os.environ.get


def reach(host, port):
    try:
        with socket.create_connection((host, int(port)), timeout=2):
            return "reachable"
    except (OSError, ValueError):
        return "UNREACHABLE"


def readiness(check):
    try:
        result = check()
    except Exception as exc:  # report, never crash the launcher
        return f"error: {type(exc).__name__}: {str(exc)[:160]}"
    if result.status == "ready":
        return "ready"
    detail = ", ".join(list(getattr(result, "missing", []) or []) + list(getattr(result, "degraded", []) or []))
    return result.status + (f" (missing {detail})" if detail else "")


def email():
    from src.Util.email.config import load_email_config, validate_email_readiness
    return validate_email_readiness(load_email_config(validate_real_send_guard=False))


def patreon():
    from src.Util.patreon.config import load_patreon_config, validate_patreon_readiness
    return validate_patreon_readiness(load_patreon_config())


def billing():
    from src.Util.billing.config import load_billing_config, validate_billing_readiness
    return validate_billing_readiness(load_billing_config())


db_host, db_port = env("DB_HOST", ""), env("DB_PORT", "3306")
redis_host, redis_port = env("REDIS_HOST", "127.0.0.1"), env("REDIS_PORT", "6379")
provider = env("EMAIL_PROVIDER", "")
email_target = provider
if provider == "mailpit":
    email_target += f" -> smtp {env('MAILPIT_SMTP_HOST')}:{env('MAILPIT_SMTP_PORT')}, inbox {env('MAILPIT_API_BASE_URL')}"
rows = [
    ("app env", f"APP_ENV={env('APP_ENV', '')} DEBUG_MODE={env('DEBUG_MODE', 'false')}"),
    ("database", f"{db_host}:{db_port}/{env('DB_NAME', '')} {reach(db_host, db_port)}"),
    ("redis", f"{redis_host}:{redis_port}/{env('REDIS_DB', '0')} {reach(redis_host, redis_port)}"),
    ("email", f"{email_target}: {readiness(email)}"),
    ("patreon", readiness(patreon)),
    ("billing", readiness(billing)),
    ("mcp", f"issuer {env('PUBLIC_API_BASE_URL') or '(unset: MCP OAuth off)'}, tools {env('MCP_INTERNAL_ENABLED', 'true')}"),
    ("proxy trust", env("FORWARDED_ALLOW_IPS") or "none"),
]
for name, value in rows:
    print(f"  {name:<12} {value}")
PY
}

log "Configuration (.env, exported variables win):"
print_summary
if ((!DB_LOCAL)); then
  warn "DB_HOST is not loopback: this database is shared with a deployment."
fi

# --- Decide which processes run.
HOSTNAME_SHORT="$(hostname -s 2>/dev/null || echo local)"
CERT=.dev/mcp-local/server.pem
KEY=.dev/mcp-local/server.key
RUN_HTTPS=0
if ((HTTPS)); then
  if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
    log "HTTPS listener off: no certificate in .dev/mcp-local."
  elif port_in_use 127.0.0.1 "$HTTPS_PORT"; then
    warn "Port $HTTPS_PORT is in use (api-auth-mcp-dev.service?): HTTPS listener not started."
  else
    RUN_HTTPS=1
  fi
fi

worker_allowed() { # name toggle-value queue-is-partitioned
  if ((!WORKERS)); then
    log "$1 worker: off (--api-only)"; return 1
  fi
  if [[ "$2" == 0 ]]; then
    log "$1 worker: off (toggle set to 0)"; return 1
  fi
  if ((!DB_LOCAL && !SHARED_WORKERS && !$3)); then
    log "$1 worker: off (shared database, the deployment drains it; --shared-workers to run)"; return 1
  fi
  return 0
}

RUN_EMAIL=0 RUN_PATREON=0 RUN_BILLING=0
email_partitioned=0
[[ "$EMAIL_PROVIDER_VALUE" == mailpit ]] && email_partitioned=1
worker_allowed email "${EMAIL_WORKER_ENABLED:-1}" "$email_partitioned" && RUN_EMAIL=1
worker_allowed patreon "${PATREON_SYNC_WORKER_ENABLED:-1}" 0 && RUN_PATREON=1
worker_allowed billing "${BILLING_SYNC_WORKER_ENABLED:-1}" 0 && RUN_BILLING=1

if ((CHECK_ONLY)); then
  ((USE_MAILPIT)) && log "Mailpit would start on 127.0.0.1:$MAILPIT_SMTP_PORT_HOST (inbox :$MAILPIT_UI_PORT_HOST)."
  log "Check only: nothing started."
  exit 0
fi

if port_in_use "$HTTP_HOST" "$HTTP_PORT"; then
  die "Port $HTTP_PORT is already in use (PyCharm run still open?). Stop it or pass --port."
fi

RELOAD_ARGS=()
((RELOAD)) && RELOAD_ARGS=(--reload --reload-dir src)

if ((RUN_EMAIL)); then
  start email 0 "$PY" -m src.workers.email_worker --worker-id "${EMAIL_WORKER_ID:-dev-$HOSTNAME_SHORT-email}"
fi
if ((RUN_PATREON)); then
  start patreon 0 "$PY" -m src.workers.patreon_sync_worker --worker-id "${PATREON_WORKER_ID:-dev-$HOSTNAME_SHORT-patreon}"
fi
if ((RUN_BILLING)); then
  start billing 0 "$PY" -m src.workers.billing_sync_worker --worker-id "${BILLING_WORKER_ID:-dev-$HOSTNAME_SHORT-billing}"
fi

# Production server flags; --reload, the bind address and the access log are the dev part.
start api 1 "$PY" -m uvicorn src.main:app "${RELOAD_ARGS[@]}" \
  --host "$HTTP_HOST" --port "$HTTP_PORT" \
  --proxy-headers --forwarded-allow-ips "$FORWARDED_ALLOW_IPS" --timeout-keep-alive 130
if ((RUN_HTTPS)); then
  # Same flags as .dev/mcp-local/api-auth-mcp-dev.service.
  start api-tls 1 "$PY" -m uvicorn src.main:app "${RELOAD_ARGS[@]}" \
    --host 127.0.0.1 --port "$HTTPS_PORT" --ssl-certfile "$CERT" --ssl-keyfile "$KEY" \
    --no-proxy-headers --timeout-keep-alive 130
fi

log "API      http://$HTTP_HOST:$HTTP_PORT  (docs: /docs, ping: /system/ping)"
((RUN_HTTPS)) && log "API TLS  https://auth-dev.localhost:$HTTPS_PORT"
((USE_MAILPIT)) && log "Inbox    http://127.0.0.1:$MAILPIT_UI_PORT_HOST  (Mailpit)"
log "Ctrl+C stops everything."

while ((${#PIDS[@]})); do
  done_pid=""
  wait -n -p done_pid "${PIDS[@]}"
  status=$?
  [[ -z "$done_pid" ]] && continue
  remaining_pids=()
  for pid in "${PIDS[@]}"; do [[ "$pid" != "$done_pid" ]] && remaining_pids+=("$pid"); done
  PIDS=("${remaining_pids[@]}")
  if [[ "${IS_API[$done_pid]}" == 1 ]]; then
    warn "${NAME_OF[$done_pid]} exited with status $status: stopping everything."
    shutdown
    exit "$status"
  fi
  warn "${NAME_OF[$done_pid]} worker exited with status $status; the API keeps running. Restart the script to start it again."
done
