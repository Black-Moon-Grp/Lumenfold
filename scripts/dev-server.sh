#!/usr/bin/env bash
# Start the API on 127.0.0.1. Generates .env on first run and prints the admin password once.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="${ROOT}/server"
export LUMENFOLD_DATA_DIR="${LUMENFOLD_DATA_DIR:-$ROOT/data}"
export LUMENFOLD_PORT="${LUMENFOLD_PORT:-8741}"
export LUMENFOLD_HOST="${LUMENFOLD_HOST:-127.0.0.1}"
if [[ ! -f .env ]]; then
  JWT="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  FERNET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
  cat > .env <<EOF
LUMENFOLD_HOST=${LUMENFOLD_HOST}
LUMENFOLD_PORT=${LUMENFOLD_PORT}
LUMENFOLD_DATA_DIR=${LUMENFOLD_DATA_DIR}
LUMENFOLD_JWT_SECRET=${JWT}
LUMENFOLD_FERNET_KEY=${FERNET}
LUMENFOLD_ADMIN_USER=admin
LUMENFOLD_ADMIN_PASSWORD=${PASS}
LUMENFOLD_PROBE_LIVE=1
EOF
  chmod 600 .env
  echo "Wrote .env. Admin password (shown once): ${PASS}"
fi
exec python3 -m lumenfold
