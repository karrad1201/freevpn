"""python3 -m freevpn {init|run|once|link} [--data DIR]"""

from __future__ import annotations

import argparse
import logging
import re
import secrets
import subprocess
import urllib.request
import uuid
from pathlib import Path

from .app import App
from .settings import Settings

DEFAULT_DATA = Path(__file__).resolve().parent.parent / "data"


def detect_ip() -> str:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipv4.icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                return r.read().decode().strip()
        except Exception:  # noqa: BLE001
            continue
    raise SystemExit("could not detect public IP, pass --address")


def cmd_init(args) -> None:
    cfg = Settings(args.data)
    if cfg.path.exists() and cfg["uuid"] and not args.force:
        print(f"{cfg.path} already initialised (use --force to regenerate keys)")
    else:
        out = subprocess.run([cfg.xray_bin, "x25519"], capture_output=True, text=True, check=True).stdout
        priv = re.search(r"Private\s*key:\s*(\S+)", out, re.I).group(1)
        pub = re.search(r"(?:Password \(PublicKey\)|Public\s*key|Password):\s*(\S+)", out, re.I).group(1)
        cfg.save_user(uuid=str(uuid.uuid4()), reality_private_key=priv, reality_public_key=pub,
                      reality_short_id=secrets.token_hex(8), sub_token=secrets.token_urlsafe(18))
    updates = {}
    if not cfg["xhttp_path"]:
        updates["xhttp_path"] = "/" + secrets.token_hex(6)
    if args.address or not cfg["server_address"]:
        updates["server_address"] = args.address or detect_ip()
    for key in ("port", "sni", "sub_port"):
        val = getattr(args, key)
        if val:
            updates[{"port": "listen_port", "sni": "reality_sni"}.get(key, key)] = val
    if updates:
        cfg.save_user(**updates)
    app = App(args.data)
    app.write_server_config(app.state.upstream_nodes())
    print("Server configuration ready. Run the link command privately to see the subscription URL.")


def print_link(cfg) -> None:
    if not cfg["sub_token"]:
        raise SystemExit("run init first")
    base = cfg["sub_base_url"].rstrip("/") or f"http://127.0.0.1:{cfg['sub_port']}"
    print(f"subscription: {base}/sub/{cfg['sub_token']}")
    print(f"status:       {base}/status/{cfg['sub_token']}")


def main() -> None:
    p = argparse.ArgumentParser(prog="freevpn")
    p.add_argument("--data", type=Path, default=DEFAULT_DATA)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="generate keys/settings and server.json")
    i.add_argument("--address", help="public IP/domain of this VPS (default: auto-detect)")
    i.add_argument("--port", type=int, help="public VLESS port (default 443)")
    i.add_argument("--sni", help="REALITY camouflage domain (default www.yahoo.com)")
    i.add_argument("--sub-port", type=int, help="subscription HTTP port (default 2096)")
    i.add_argument("--force", action="store_true", help="regenerate uuid/keys/token")
    sub.add_parser("run", help="service: rounds every N minutes + subscription server")
    sub.add_parser("once", help="run a single selection round and apply it")
    sub.add_parser("link", help="print subscription URL")
    args = p.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if args.cmd == "init":
        cmd_init(args)
    elif args.cmd == "run":
        App(args.data).run()
    elif args.cmd == "once":
        App(args.data).run_round()
    elif args.cmd == "link":
        print_link(Settings(args.data))


if __name__ == "__main__":
    main()
