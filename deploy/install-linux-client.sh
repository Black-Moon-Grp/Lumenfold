#!/usr/bin/env bash
# Install the headless Lumenfold client on Linux.
# Repository: https://github.com/Black-Moon-Grp/Lumenfold
#   git clone https://github.com/Black-Moon-Grp/Lumenfold.git && bash Lumenfold/deploy/install-linux-client.sh
# Script: https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-linux-client.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${HOME}/.local/share/lumenfold"
BIN_DIR="${HOME}/.local/bin"
mkdir -p "$DEST" "$BIN_DIR" "${HOME}/.config/lumenfold"
cp -a "$ROOT/cli" "$ROOT/server/lumenfold" "$DEST/"
# The CLI imports lumenfold.xraycfg from a server package path.
mkdir -p "$DEST/server"
cp -a "$ROOT/server/lumenfold" "$DEST/server/lumenfold"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ASSET="Xray-linux-64.zip" ;;
  aarch64|arm64) ASSET="Xray-linux-arm64-v8a.zip" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
# shellcheck disable=SC1091
source "$ROOT/deploy/fetch-xray.sh"
fetch_xray "$ASSET" "$DEST/xray"
fetch_geo "$DEST"
cat > "$BIN_DIR/lumenfold" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${DEST}/server"
export XRAY_BIN="${DEST}/xray"
export XRAY_LOCATION_ASSET="${DEST}"
exec python3 "${DEST}/cli/lumenfold_cli.py" "\$@"
EOF
chmod 0755 "$BIN_DIR/lumenfold"
echo "Installed lumenfold to ${BIN_DIR}/lumenfold"
echo "Add ${BIN_DIR} to PATH if it is not already there."
echo "Then: lumenfold login --server http://RELAY:8741 --token lf_..."
