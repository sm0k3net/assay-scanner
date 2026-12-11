#!/usr/bin/env bash
# Start Assay. Usage: ./run.sh [--reload]
set -euo pipefail
cd "$(dirname "$0")"

# Assay requires Python 3.10+ (PEP 604 unions, sqlite3 features).
PICK=""
for candidate in ${ASSAY_PYTHON:-${AEGIS_PYTHON:-}} python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PICK="$candidate"
    break
  fi
done
if [ -z "$PICK" ]; then
  echo "[assay] error: Python 3.10+ is required (set ASSAY_PYTHON (AEGIS_PYTHON also accepted) to a specific binary)." >&2
  exit 1
fi

if [ ! -d .venv ]; then
  echo "[assay] creating virtualenv with $PICK"
  "$PICK" -m venv .venv
  .venv/bin/pip install --quiet --upgrade pip
  .venv/bin/pip install --quiet -r requirements.txt
fi

if ! .venv/bin/python -c "import fastapi, uvicorn, jinja2" >/dev/null 2>&1; then
  echo "[assay] installing dependencies"
  .venv/bin/pip install --quiet -r requirements.txt
fi

HOST="${ASSAY_HOST:-${AEGIS_HOST:-127.0.0.1}}"
PORT="${ASSAY_PORT:-${AEGIS_PORT:-8686}}"
RELOAD=""
if [ "${1:-}" = "--reload" ]; then RELOAD="--reload"; fi

echo "[assay] starting on http://${HOST}:${PORT}"
exec .venv/bin/uvicorn app.main:app --host "$HOST" --port "$PORT" ${RELOAD:+$RELOAD}
