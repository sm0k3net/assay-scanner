#!/usr/bin/env bash
# Start the locally authorized Alpine 3.16 SSH lab used by the credentialed demo.
# LAB ONLY: known root password, loopback port 2224, EOL software.
set -euo pipefail
cd "$(dirname "$0")/.."
NAME="${ASSAY_SSH_LAB_CONTAINER:-${AEGIS_SSH_LAB_CONTAINER:-assay-ssh-alpine}}"
PORT="${ASSAY_SSH_LAB_PORT:-${AEGIS_SSH_LAB_PORT:-2224}}"
SSH_LAB_PASSWORD="${SSH_LAB_PASSWORD:-$(openssl rand -hex 12)}"
docker build -q --build-arg SSH_LAB_PASSWORD="$SSH_LAB_PASSWORD" \
  -t assay-sshlab-alpine:3.16 -f docker/ssh-lab.Dockerfile .
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --restart unless-stopped -p "${PORT}:22" assay-sshlab-alpine:3.16 >/dev/null
echo "[assay] SSH lab running on 127.0.0.1:${PORT} (user root)"
echo "[assay] Generated lab password: ${SSH_LAB_PASSWORD}"
echo "[assay] Add it as a project credential and select the Credentialed SSH tool."
