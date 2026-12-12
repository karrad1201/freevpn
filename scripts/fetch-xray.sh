#!/usr/bin/env bash
# Install the tested Linux build locally. No root privileges or service changes.
set -euo pipefail

version=v26.3.27
case "$(uname -m)" in
  x86_64)
    arch=64
    digest=23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae ;;
  aarch64|arm64)
    arch=arm64-v8a
    digest=4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c ;;
  *) echo "Unsupported CPU architecture" >&2; exit 1 ;;
esac
dest="${1:-$(cd "$(dirname "$0")/.." && pwd)/bin}"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 180 \
  "https://github.com/XTLS/Xray-core/releases/download/$version/Xray-linux-$arch.zip" \
  -o "$tmp/xray.zip"
(cd "$tmp" && printf '%s  xray.zip\n' "$digest" | sha256sum --check -)
unzip -qo "$tmp/xray.zip" xray geoip.dat geosite.dat LICENSE -d "$tmp"
mkdir -p "$dest"
install -m 0644 "$tmp"/{geoip.dat,geosite.dat,LICENSE} "$dest/"
install -m 0755 "$tmp/xray" "$dest/xray"
"$dest/xray" version | sed -n 1p
