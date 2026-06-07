#!/usr/bin/env bash
# run_machine2.sh — run MÁY 2's four processes directly on the host (no Docker).
# Handy for development/debugging. Production: prefer docker-compose.yml.
#
#   dlp-service   :8000   (detection brain)
#   litellm       :4111   (gateway brain, internal)
#   gateway-front :4000   (client-facing chokepoint + proxy)
#   dashboard     :9000   (admin)
#
# Usage:  ./run_machine2.sh        (Ctrl-C stops all four)
set -euo pipefail
cd "$(dirname "$0")"

export PYTHONPATH="$PWD:${PYTHONPATH:-}"

# Load .env (OPENAI_API_KEY, ANTHROPIC_API_KEY, DLP_* …) if present.
if [ -f .env ]; then
  set -a; . ./.env; set +a
fi

mkdir -p logs

# Defaults for host-mode (override in .env if you like).
export DLP_SCAN_URL="${DLP_SCAN_URL:-http://localhost:8000/scan}"
export LITELLM_URL="${LITELLM_URL:-http://localhost:4111}"
export DLP_FAIL_MODE="${DLP_FAIL_MODE:-closed}"

# The Admin UI's Postgres host ('litellm-db') only resolves inside docker-compose.
# In host mode, drop a compose-only DATABASE_URL so LiteLLM boots in no-DB mode
# (master_key is still enforced; the DB-backed Admin UI needs the compose path,
# which installs Prisma). Point DATABASE_URL at a reachable Postgres to keep it.
case "${DATABASE_URL:-}" in
  *litellm-db*) echo "  (host mode) ignoring compose-only DATABASE_URL → LiteLLM no-DB mode"; unset DATABASE_URL ;;
esac

PIDS=()
cleanup() { echo; echo "Stopping…"; kill "${PIDS[@]}" 2>/dev/null || true; }
trap cleanup INT TERM EXIT

echo "▶ DLP Service  → http://0.0.0.0:8000"
DLP_SERVICE_HOST=0.0.0.0 DLP_SERVICE_PORT=8000 python3 -m dlp_service.app &
PIDS+=($!)

# Wait until /scan is up before starting the things that depend on it.
echo -n "  waiting for DLP /health "
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then echo "✓"; break; fi
  echo -n "."; sleep 1
done

echo "▶ LiteLLM      → http://0.0.0.0:4111 (internal)"
litellm --config config.yaml --host 0.0.0.0 --port 4111 &
PIDS+=($!)

echo "▶ Gateway front→ http://0.0.0.0:4000 (client points here)"
GATEWAY_HOST=0.0.0.0 GATEWAY_PORT=4000 python3 -m gateway.front &
PIDS+=($!)

echo "▶ Dashboard    → http://0.0.0.0:9000"
DLP_DASHBOARD_HOST=0.0.0.0 python3 -m dashboard.app &
PIDS+=($!)

echo "All four started. Ctrl-C to stop."
wait
