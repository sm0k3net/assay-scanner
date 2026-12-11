#!/usr/bin/env bash
# Start (or stop) the deliberately vulnerable local lab used by Aegis QA.
#
#   ./scripts/dev_lab.sh          # start on 127.0.0.1:9090 (idempotent)
#   ./scripts/dev_lab.sh stop     # stop the lab this script started
#
# The lab is the ONLY target the QA scripts touch. It is bound to loopback.
set -euo pipefail

PORT="${AEGIS_LAB_PORT:-9090}"
HOST="127.0.0.1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
PID_FILE="/tmp/aegis-vuln-lab-${PORT}.pid"
LOG_FILE="/tmp/aegis-vuln-lab-${PORT}.log"
URL="http://${HOST}:${PORT}/"

listening() {
  "$PY" - "$PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.5)
    sys.exit(0 if s.connect_ex(("127.0.0.1", port)) == 0 else 1)
PY
}

wait_ready() {
  local tries="${1:-50}"
  for _ in $(seq 1 "$tries"); do
    if "$PY" - "$URL" <<'PY' >/dev/null 2>&1
import sys, urllib.request
urllib.request.urlopen(sys.argv[1], timeout=1).read(64)
PY
    then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

case "${1:-start}" in
  stop)
    stopped=0
    if [ -f "$PID_FILE" ]; then
      pid="$(cat "$PID_FILE" 2>/dev/null || true)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null \
         && ps -p "$pid" -o command= | grep -q "vuln_site.py"; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 25); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.1
        done
        kill -9 "$pid" 2>/dev/null || true
        stopped=1
        echo "[dev_lab] stopped pid $pid"
      fi
      rm -f "$PID_FILE"
    fi
    if listening; then
      if [ "$stopped" -eq 0 ]; then
        echo "[dev_lab] port $PORT is still in use by a process this script did not start;" \
             "refusing to kill it." >&2
        echo "[dev_lab] inspect with: lsof -nP -iTCP:$PORT -sTCP:LISTEN" >&2
        exit 1
      fi
      echo "[dev_lab] port $PORT still listening (owned by another process); left untouched."
    else
      echo "[dev_lab] lab is not running."
    fi
    ;;
  start)
    if listening; then
      echo "[dev_lab] lab already listening at $URL (reusing it; no duplicate started)"
      echo "$URL"
      exit 0
    fi
    "$PY" "$ROOT/tests/fixtures/vuln_site.py" "$PORT" >"$LOG_FILE" 2>&1 &
    echo $! >"$PID_FILE"
    if ! wait_ready 50; then
      echo "[dev_lab] lab failed to start; see $LOG_FILE" >&2
      tail -20 "$LOG_FILE" >&2 || true
      kill "$(cat "$PID_FILE")" 2>/dev/null || true
      rm -f "$PID_FILE"
      exit 1
    fi
    echo "[dev_lab] started pid $(cat "$PID_FILE") — log: $LOG_FILE"
    echo "$URL"
    ;;
  *)
    echo "usage: $0 [start|stop]" >&2
    exit 2
    ;;
esac
