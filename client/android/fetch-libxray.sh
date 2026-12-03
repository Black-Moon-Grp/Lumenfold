#!/usr/bin/env bash
# Fetch the pinned Xray core for Android (AndroidLibXrayLite, the binding used
# by v2rayNG) into app/libs, and refuse it unless the SHA-256 matches.
# The Xray-core version matches the server pin in deploy/fetch-xray.sh.
set -euo pipefail

LIBXRAY_VERSION="v26.11.9"
LIBXRAY_SHA256="cdfef146218233a31a8b52c8b1016557730d3b63fc121d4c84cacea50e669155"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="$here/app/libs/libv2ray.aar"
mkdir -p "$(dirname "$dest")"

if [ -f "$dest" ] && echo "$LIBXRAY_SHA256  $dest" | sha256sum -c --status -; then
  echo "libv2ray.aar $LIBXRAY_VERSION already present"
  exit 0
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp" \
  "https://github.com/2dust/AndroidLibXrayLite/releases/download/$LIBXRAY_VERSION/libv2ray.aar"
if ! echo "$LIBXRAY_SHA256  $tmp" | sha256sum -c --status -; then
  echo "Checksum mismatch for libv2ray.aar; refusing to install it." >&2
  exit 1
fi
mv "$tmp" "$dest"
trap - EXIT
echo "Installed libv2ray.aar $LIBXRAY_VERSION"
