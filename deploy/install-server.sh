#!/usr/bin/env bash
# Install the Lumenfold relay on Debian or Ubuntu.
# Repository: https://github.com/Black-Moon-Grp/Lumenfold
#   git clone https://github.com/Black-Moon-Grp/Lumenfold.git && cd Lumenfold && sudo bash deploy/install-server.sh
# Script: https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-server.sh
# Usage: sudo bash deploy/install-server.sh [--api-bind 127.0.0.1] [--domain example.com --email you@example.com]
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this installer as root." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_BIND="127.0.0.1"
DOMAIN=""
EMAIL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --api-bind) API_BIND="${2:?}"; shift 2 ;;
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --email) EMAIL="${2:?}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done
if [[ -n "$DOMAIN" && -z "$EMAIL" ]]; then
  echo "--domain requires --email for ACME." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip curl ca-certificates unzip openssl

install -d -m 0755 /opt/lumenfold /var/lib/lumenfold /etc/lumenfold /usr/local/share/lumenfold
if ! id lumenfold >/dev/null 2>&1; then
  useradd --system --home /var/lib/lumenfold --shell /usr/sbin/nologin lumenfold
fi
cp -a "$ROOT/server" "$ROOT/requirements.txt" "$ROOT/requirements.lock" "$ROOT/assets" /opt/lumenfold/
chown -R lumenfold:lumenfold /var/lib/lumenfold

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ASSET="Xray-linux-64.zip" ;;
  aarch64|arm64) ASSET="Xray-linux-arm64-v8a.zip" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
# shellcheck disable=SC1091
source "$ROOT/deploy/fetch-xray.sh"
fetch_xray "$ASSET" /usr/local/bin/xray
fetch_geo /usr/local/share/lumenfold

JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
FERNET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
CERT=/var/lib/lumenfold/cert.pem
KEY=/var/lib/lumenfold/key.pem
if [[ -n "$DOMAIN" ]]; then
  apt-get install -y certbot
  certbot certonly --standalone --non-interactive --agree-tos --email "$EMAIL" -d "$DOMAIN"
  CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
  KEY="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
else
  openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
    -keyout "$KEY" \
    -out "$CERT" \
    -subj "/CN=Lumenfold"
  chown lumenfold:lumenfold "$KEY" "$CERT"
  chmod 0600 "$KEY"
fi

cat > /etc/lumenfold/lumenfold.env <<EOF
LUMENFOLD_HOST=${API_BIND}
LUMENFOLD_PORT=8741
LUMENFOLD_DATA_DIR=/var/lib/lumenfold
LUMENFOLD_JWT_SECRET=${JWT_SECRET}
LUMENFOLD_FERNET_KEY=${FERNET_KEY}
LUMENFOLD_ADMIN_USER=admin
LUMENFOLD_ADMIN_PASSWORD=${ADMIN_PASSWORD}
LUMENFOLD_COOKIE_SECURE=0
LUMENFOLD_RELAY_PORT=4430
LUMENFOLD_RELAY_TLS=1
LUMENFOLD_RELAY_CERT=${CERT}
LUMENFOLD_RELAY_KEY=${KEY}
LUMENFOLD_XRAY_BIN=/usr/local/bin/xray
LUMENFOLD_XRAY_ASSETS_DIR=/usr/local/share/lumenfold
LUMENFOLD_PROBE_LIVE=1
EOF
chmod 0600 /etc/lumenfold/lumenfold.env

python3 -m venv /opt/lumenfold/.venv
/opt/lumenfold/.venv/bin/pip install --upgrade pip
/opt/lumenfold/.venv/bin/pip install --require-hashes -r /opt/lumenfold/requirements.lock
install -m 0644 "$ROOT/deploy/lumenfold-server.service" /etc/systemd/system/lumenfold.service
systemctl daemon-reload
systemctl enable --now lumenfold.service

echo
echo "Lumenfold is installed."
echo "Admin panel: http://${API_BIND}:8741/admin"
echo "Username: admin"
echo "Password: ${ADMIN_PASSWORD}"
echo "This password is shown once. It is also stored in /etc/lumenfold/lumenfold.env (mode 0600)."
if [[ -n "$DOMAIN" ]]; then
  echo "Relay certificate: ACME certificate for ${DOMAIN}."
else
  echo "Relay certificate: self-signed ${CERT}."
  echo "Clients pin that certificate automatically. There is no allowInsecure default."
fi
