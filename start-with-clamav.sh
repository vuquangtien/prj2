#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_PYTHON="$ROOT_DIR/.venv/bin/python"

if [ ! -x "$PROJECT_PYTHON" ]; then
  echo "Main project environment is missing. Run:" >&2
  echo "  python3 -m venv .venv" >&2
  echo "  .venv/bin/python -m pip install -r requirements.txt" >&2
  exit 1
fi

if ! command -v podman >/dev/null 2>&1; then
  echo "Podman is required for the ClamAV service." >&2
  exit 1
fi

if podman container exists sentinel-clamav; then
  podman start sentinel-clamav >/dev/null
else
  podman run -d \
    --name sentinel-clamav \
    --restart unless-stopped \
    -p 127.0.0.1:3310:3310 \
    -v sentinel-clamav-db:/var/lib/clamav \
    docker.io/clamav/clamav:stable >/dev/null
fi

for _ in $(seq 1 120); do
  response=$(printf 'zPING\0' | nc -w 2 127.0.0.1 3310 2>/dev/null | tr -d '\0' || true)
  if [ "$response" = "PONG" ]; then
    export SENTINEL_CLAMD_HOST=127.0.0.1
    export SENTINEL_CLAMD_PORT=3310
    cd "$ROOT_DIR"
    exec "$PROJECT_PYTHON" server.py "$@"
  fi
  sleep 1
done

echo "ClamAV did not become ready within 120 seconds." >&2
podman logs --tail 50 sentinel-clamav >&2 || true
exit 1
