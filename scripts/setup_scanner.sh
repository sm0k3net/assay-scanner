#!/usr/bin/env bash
# Build and start the dedicated Aegis tool container.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="${AEGIS_TOOLS_IMAGE:-aegis-tools:latest}"
NAME="${AEGIS_TOOLS_CONTAINER:-aegis-tools}"

echo "[aegis] building $IMAGE (first build takes a while)"
docker build -f docker/aegis-tools.Dockerfile -t "$IMAGE" .

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  echo "[aegis] recreating container $NAME"
  docker rm -f "$NAME" >/dev/null
fi

docker run -d --init --pids-limit 512 --memory 4g --cpus 2 --name "$NAME" \
  --add-host=host.docker.internal:host-gateway \
  --restart unless-stopped \
  "$IMAGE" >/dev/null

echo "[aegis] $NAME is running."
echo "[aegis] start the app with:"
echo "        AEGIS_DOCKER_CONTAINER=$NAME ./run.sh"
