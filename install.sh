#!/usr/bin/env bash
# Install or update from a separate checkout on a Debian/Ubuntu host with systemd.
set -euo pipefail

prefix=/opt/freevpn
src="$(cd "$(dirname "$0")" && pwd -P)"
if (( EUID != 0 )); then
  echo "Run the installer as root." >&2
  exit 1
fi
if [[ "$src" == "$prefix" || "$src" == "$prefix/"* ]]; then
  echo "Run the installer from a checkout outside $prefix." >&2
  exit 1
fi
for tool in systemctl apt-get; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 curl unzip ca-certificates util-linux
python3 -c 'import sys; sys.version_info >= (3, 10) or sys.exit("Python 3.10+ required")'

# Verify the archive before changing an existing installation.
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
"$src/scripts/fetch-xray.sh" "$tmp/bin"
if ! id freevpn >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$prefix" --shell /usr/sbin/nologin freevpn
fi
for dir in "$prefix" "$prefix"/{bin,data,freevpn}; do
  if [[ -L "$dir" ]]; then
    echo "Refusing to install through symlink $dir" >&2
    exit 1
  fi
done
install -d -o root -g root -m 0755 "$prefix" "$prefix"/{bin,freevpn}
install -d -o freevpn -g freevpn -m 0700 "$prefix/data"
install -m 0644 "$src"/freevpn/*.py "$prefix/freevpn/"
install -m 0644 "$tmp"/bin/{geoip.dat,geosite.dat,LICENSE} "$prefix/bin/"
install -m 0755 "$tmp/bin/xray" "$prefix/bin/xray"

cd "$prefix"
runuser -u freevpn -- python3 -B -m freevpn --data "$prefix/data" init "$@"
runuser -u freevpn -- "$prefix/bin/xray" run -test -c "$prefix/data/server.json"
install -m 0644 "$src"/systemd/freevpn{,-xray}.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable freevpn-xray.service freevpn.service
systemctl restart freevpn-xray.service freevpn.service
systemctl is-active --quiet freevpn-xray.service
systemctl is-active --quiet freevpn.service

echo 'First selection in progress. Follow it with journalctl -fu freevpn.'
echo 'Configure HTTPS for the subscription and allow the public VPN port in your firewall.'
echo 'View private URLs locally with cd /opt/freevpn && sudo -u freevpn python3 -m freevpn link'
