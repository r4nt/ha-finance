#!/usr/bin/env bash
set -euo pipefail

cd /srv/ha-finance

echo "[ha-finance] Running database migrations..."
python -m app.db.migrate

echo "[ha-finance] Starting Ingress UI (:8099) and internal Agent API/MCP (:8080)..."
exec python -m app.runner
