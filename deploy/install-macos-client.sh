#!/usr/bin/env bash
# Install the headless Lumenfold client on macOS (Apple Silicon or Intel).
# Repository: https://github.com/Black-Moon-Grp/Lumenfold
#   git clone https://github.com/Black-Moon-Grp/Lumenfold.git && bash Lumenfold/deploy/install-macos-client.sh
# Script: https://raw.githubusercontent.com/Black-Moon-Grp/Lumenfold/main/deploy/install-macos-client.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${HOME}/.local/share/lumenfold"
BIN_DIR="${HOME}/.local/bin"
mkdir -p "$DEST/server" "$BIN_DIR" "${HOME}/.config/lumenfold"
cp -a "$ROOT/cli" "$DEST/"
cp -a "$ROOT/server/lumenfold" "$DEST/server/lumenfold"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64) ASSET="Xray-macos-arm64-v8a.zip" ;;
  x86_64) ASSET="Xray-macos-64.zip" ;;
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
exec /usr/bin/python3 "${DEST}/cli/lumenfold_cli.py" "\$@"
EOF
chmod 0755 "$BIN_DIR/lumenfold"
echo "Installed ${BIN_DIR}/lumenfold"
echo "The graphical app is built with Flutter. See docs/PLATFORMS.md."
