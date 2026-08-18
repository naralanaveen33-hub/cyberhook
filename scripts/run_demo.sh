#!/usr/bin/env bash
# One command for the controlled demo. Brings up the stack, starts the loopback
# decoy, and drives the full scenario.
#
# Everything is synthetic: no real network is observed and no real host is contacted.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
  echo "No .env found. Copy .env.example and fill it in first:"
  echo "    cp .env.example .env"
  exit 1
fi

# shellcheck disable=SC1091
set -a; . ./.env; set +a

echo "==> Starting the stack"
docker compose -f docker-compose.yml -f docker-compose.demo.yml \
  up -d --build postgres backend frontend

echo "==> Starting the loopback decoy page"
python3 scripts/decoy_server.py --port 8099 &
DECOY_PID=$!
trap 'kill "$DECOY_PID" 2>/dev/null || true' EXIT
sleep 1

echo "==> Running the scenario"
python3 scripts/demo.py \
  --base "http://localhost:${BACKEND_PORT:-8000}" \
  --email "${BOOTSTRAP_ADMIN_EMAIL:-admin@example.com}" \
  --password "${BOOTSTRAP_ADMIN_PASSWORD:-Demo-Passw0rd!2026}" \
  --service-token "${SERVICE_TOKEN}" \
  --decoy "http://host.docker.internal:8099"

echo
echo "Dashboard: http://localhost:${FRONTEND_PORT:-8080}"
echo "Reset with: python3 scripts/reset_demo.py --database-url \"\$DATABASE_URL\""
