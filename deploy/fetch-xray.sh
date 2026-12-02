#!/usr/bin/env bash
# Download the pinned Xray release and geo files. Checksums come from deploy/pins.json.
# Fail closed: a missing pin, a mismatch, or a missing geo digest aborts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="${ROOT}/deploy/pins.json"

_pin() {
  python3 - "$PINS" "$1" "$2" <<'PY'
import json, sys
pins = json.load(open(sys.argv[1], encoding="utf-8"))
section, name = sys.argv[2], sys.argv[3]
value = pins.get(section, {}).get(name, "")
if not value:
    sys.exit(1)
print(value)
PY
}

xray_version() {
  python3 - "$PINS" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["xray_version"])
PY
}

fetch_xray() {
  local asset="${1:?asset name required}"
  local dest="${2:?destination required}"
  local version expected tmp actual
  version="$(xray_version)"
  expected="$(_pin xray_sha256 "$asset")" || {
    echo "No pinned SHA-256 for ${asset}" >&2
    return 1
  }
  tmp="$(mktemp -d)"
  curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/${version}/${asset}" -o "$tmp/xray.zip"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/xray.zip" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$tmp/xray.zip" | awk '{print $1}')"
  fi
  if [[ "$actual" != "$expected" ]]; then
    echo "Xray checksum mismatch for ${asset}" >&2
    echo "expected ${expected}" >&2
    echo "actual   ${actual}" >&2
    rm -rf "$tmp"
    return 1
  fi
  mkdir -p "$tmp/out"
  unzip -qo "$tmp/xray.zip" -d "$tmp/out"
  local binary="$tmp/out/xray"
  if [[ "$asset" == Xray-windows-* && -f "$tmp/out/xray.exe" ]]; then
    binary="$tmp/out/xray.exe"
  fi
  install -m 0755 "$binary" "$dest"
  rm -rf "$tmp"
}

fetch_geo() {
  local dir="${1:?directory required}"
  local base name expected actual
  mkdir -p "$dir"
  base="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
  for name in geoip.dat geosite.dat; do
    expected="$(_pin geo_sha256 "$name")" || {
      echo "No pinned SHA-256 for ${name}; refusing to install it." >&2
      return 1
    }
    curl -fsSL "${base}/${name}" -o "${dir}/${name}.partial"
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "${dir}/${name}.partial" | awk '{print $1}')"
    else
      actual="$(shasum -a 256 "${dir}/${name}.partial" | awk '{print $1}')"
    fi
    if [[ "$actual" != "$expected" ]]; then
      echo "Checksum mismatch for ${name}; refusing to install it." >&2
      rm -f "${dir}/${name}.partial"
      return 1
    fi
    mv "${dir}/${name}.partial" "${dir}/${name}"
  done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  fetch_xray "$@"
fi
