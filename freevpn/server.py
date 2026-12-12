"""The public xray: VLESS+REALITY inbound -> balancer over the current best upstreams.

Upstreams are swapped at runtime through the xray gRPC API (ado/rmo/adrules/bo), so clients
are not disconnected when the upstream set changes. server.json is rewritten each round too,
so an xray restart comes back with the last known good set.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote, urlencode
from uuid import UUID

from .links import Node

log = logging.getLogger(__name__)

BALANCER = "best"
UP_PREFIX = "up-"
MANUAL_PREFIX = "pick-"


def outbound_tag(node: Node) -> str:
    """Tag from the outbound content, so a re-pinned cert produces a new outbound."""
    canon = json.dumps(node.outbound, sort_keys=True, separators=(",", ":"))
    return UP_PREFIX + hashlib.sha1(canon.encode()).hexdigest()[:12]


def probe_port(cfg, slot: int) -> int:
    """Local socks port wired straight to upstream #slot, used by the health watchdog."""
    return cfg["api_port"] + 1 + slot


def route_plan(cfg, upstreams: list[Node], manual: list[dict] | None = None) -> tuple[dict, dict]:
    """Build the same outbounds and rules for a cold start and an API refresh."""
    wanted = {outbound_tag(node): node for node in upstreams}
    public = PUBLIC_INBOUNDS
    fallback = outbound_tag(upstreams[0]) if upstreams else cfg["fallback"]
    rules: list[dict] = [
        {"inboundTag": [f"probe-{i}"],
         "outboundTag": outbound_tag(upstreams[i]) if i < len(upstreams) else "block"}
        for i in range(cfg["slots"])
    ]
    rules += [
        # client DNS is answered by xray itself (resolved over TCP through the upstream),
        # because many free upstreams don't carry UDP
        {"inboundTag": public, "port": "53", "outboundTag": "dns-out"},
        {"inboundTag": ["dns-internal"], "balancerTag": BALANCER},
        # no QUIC: apps fall back to TCP immediately instead of timing out over a UDP-less upstream
        {"inboundTag": public, "network": "udp", "port": "443", "outboundTag": "block"},
        {"ip": ["geoip:private"], "outboundTag": "block"},
    ]
    if cfg["direct_ru"]:
        rules += [
            {"domain": ["geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"],
             "outboundTag": "direct"},
            {"ip": ["geoip:ru"], "outboundTag": "direct"},
        ]
    if manual:
        # Manual-only exits stay outside the automatic balancer and its observatory.
        for entry in manual:
            node = Node.from_dict(entry["node"])
            tag = outbound_tag(node)
            if tag not in wanted:
                tag = MANUAL_PREFIX + tag[len(UP_PREFIX):]
                wanted[tag] = node
            rules.append({"inboundTag": public, "vlessRoute": entry["route"], "outboundTag": tag})
        rules.append({"inboundTag": public, "vlessRoute": UUID(cfg["uuid"]).time_hi_version,
                      "balancerTag": BALANCER})
        # A stale country selection must not silently go out through another country.
        rules.append({"inboundTag": public, "outboundTag": "block"})
    else:
        rules.append({"inboundTag": public, "balancerTag": BALANCER})
    return wanted, {
        "domainStrategy": "AsIs",
        "rules": rules,
        "balancers": [{"tag": BALANCER, "selector": [UP_PREFIX],
                       "strategy": {"type": "leastPing"}, "fallbackTag": fallback}],
    }


XHTTP_SOCKET = "@freevpn-xhttp"  # abstract unix socket: the Vision inbound falls back to it
PUBLIC_INBOUNDS = ["in", "in-sni", "in-self", "in-xhttp"]


def _inbounds(cfg) -> list[dict]:
    """VLESS+REALITY+Vision; whatever isn't Vision (XHTTP's HTTP/2) falls back into a plain XHTTP
    inbound behind it, still inside the same REALITY session. Served directly on listen_port and,
    optionally, behind nginx's SNI router on 127.0.0.1:sni_proxy_port (PROXY protocol)."""
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}

    foreign = sorted({v["sni"] for v in variants(cfg)} - {cfg["self_sni"]})

    def vision(tag: str, listen: str, port: int, proxy_protocol: bool,
               target: str = f"{cfg['reality_sni']}:443", names: list = foreign, xver: int = 0) -> dict:
        reality = {"target": target, "serverNames": names,
                   "privateKey": cfg["reality_private_key"], "shortIds": [cfg["reality_short_id"]]}
        if xver:
            reality["xver"] = xver
        stream = {"network": "raw", "security": "reality", "realitySettings": reality}
        if proxy_protocol:
            stream["sockopt"] = {"acceptProxyProtocol": True}
        return {"tag": tag, "listen": listen, "port": port, "protocol": "vless",
                "settings": {"clients": [{"id": cfg["uuid"], "flow": "xtls-rprx-vision"}],
                             "decryption": "none", "fallbacks": [{"dest": XHTTP_SOCKET}]},
                "streamSettings": stream, "sniffing": sniff}

    inbounds = []
    if foreign:  # with self_sni only the self inbound is needed
        inbounds.append(vision("in", "0.0.0.0", cfg["listen_port"], False))
        if cfg["sni_proxy_port"]:
            inbounds.append(vision("in-sni", "127.0.0.1", cfg["sni_proxy_port"], True))
    if cfg["self_sni"]:
        inbounds.append(vision("in-self", "127.0.0.1", cfg["self_proxy_port"], True,
                               target=cfg["self_target"], names=[cfg["self_sni"]], xver=1))
    inbounds.append(
        {"tag": "in-xhttp", "listen": XHTTP_SOCKET, "protocol": "vless",
         "settings": {"clients": [{"id": cfg["uuid"]}], "decryption": "none"},
         "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": cfg["xhttp_path"]}},
         "sniffing": sniff})
    return inbounds


def build_config(cfg, upstreams: list[Node], manual: list[dict] | None = None) -> dict:
    wanted, routing = route_plan(cfg, upstreams, manual)
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "api": {"tag": "api", "listen": f"127.0.0.1:{cfg['api_port']}",
                "services": ["HandlerService", "RoutingService"]},
        "inbounds": _inbounds(cfg) + [
            {"tag": f"probe-{i}", "listen": "127.0.0.1", "port": probe_port(cfg, i), "protocol": "socks"}
            for i in range(cfg["slots"])
        ],
        "dns": {"tag": "dns-internal", "queryStrategy": "UseIPv4",
                "servers": ["tcp://1.1.1.1:53", "tcp://8.8.8.8:53"]},
        "outbounds": [n.as_outbound(tag) for tag, n in wanted.items()] + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns-out", "protocol": "dns", "settings": {"nonIPQuery": "skip"}},
        ],
        "observatory": {"subjectSelector": [UP_PREFIX], "probeUrl": cfg["observatory_probe_url"],
                        "probeInterval": cfg["observatory_interval"], "enableConcurrency": True},
        "routing": routing,
    }


def write_json_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def variants(cfg) -> list[dict]:
    """Subscription entries, all on the one public port. RU mobile DPI freezes some
    (transport, fingerprint, SNI) combos and not others, differently per carrier, so the
    subscription offers several to pick from."""
    if cfg["variants"]:
        return cfg["variants"]
    sni = cfg["reality_sni"]
    # Fingerprints without the post-quantum X25519MLKEM768 key share only: with it the ClientHello
    # is ~1.5-1.9 KB, spans two TCP segments, and RU mobile DPI drops the second one (seen in
    # tcpdump: only the first 1348 bytes ever arrive). edge/ios hellos are 517 B (android/360 break XHTTP).
    own = cfg["self_sni"]
    if own:
        # On RU mobile only this survived: foreign SNIs (ya.ru, vk.com) on this IP got every packet
        # after the TCP handshake dropped, while the server's own domain passes like normal HTTPS.
        return [
            {"name": "xhttp", "network": "xhttp", "fp": "edge", "sni": own},
            {"name": "xhttp-ios", "network": "xhttp", "fp": "ios", "sni": own},
            {"name": "tcp", "network": "raw", "fp": "edge", "sni": own},
        ]
    return [
        {"name": "xhttp-edge", "network": "xhttp", "fp": "edge", "sni": sni},
        {"name": "xhttp-ios", "network": "xhttp", "fp": "ios", "sni": sni},
        {"name": "xhttp-vk", "network": "xhttp", "fp": "edge", "sni": "vk.com"},
        {"name": "tcp-edge", "network": "raw", "fp": "edge", "sni": sni},
    ]


def subscription_link(cfg, remark: str, v: dict, route: int | None = None) -> str:
    q = {"encryption": "none", "security": "reality", "sni": v["sni"], "fp": v["fp"],
         "pbk": cfg["reality_public_key"], "sid": cfg["reality_short_id"]}
    if v["network"] == "raw":
        q.update(type="tcp", headerType="none", flow="xtls-rprx-vision")
    elif v["network"] == "xhttp":
        q.update(type="xhttp", path=cfg["xhttp_path"], mode="auto")
    host = cfg["server_address"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    uid = cfg["uuid"]
    if route is not None:
        # Xray reads bytes 7–8 as a big-endian vlessRoute. Other bytes authenticate
        # the same user. Keep the UUID version nibble unchanged for strict clients.
        raw = bytearray(UUID(uid).bytes)
        raw[6:8] = route.to_bytes(2, "big")
        uid = str(UUID(bytes=bytes(raw)))
    return f"vless://{uid}@{host}:{cfg['public_port'] or cfg['listen_port']}?{urlencode(q, quote_via=quote)}#{quote(remark)}"


class XrayApi:
    def __init__(self, cfg, workdir: Path):
        self.cfg = cfg
        self.workdir = workdir
        self.server = f"127.0.0.1:{cfg['api_port']}"

    def _run(self, *args: str) -> str:
        p = subprocess.run([self.cfg.xray_bin, "api", args[0], f"--server={self.server}", *args[1:]],
                           capture_output=True, text=True, timeout=15)
        if p.returncode != 0:
            raise RuntimeError(f"xray api {args[0]}: {(p.stderr or p.stdout).strip()[-300:]}")
        return p.stdout

    def _with_file(self, cmd: str, data: dict, *extra: str) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)
        path = self.workdir / f"api-{cmd}.json"
        path.write_text(json.dumps(data))
        self._run(cmd, *extra, str(path))

    def upstream_tags(self) -> set[str]:
        out = json.loads(self._run("lso") or "{}")
        return {o["tag"] for o in out.get("outbounds", [])
                if o.get("tag", "").startswith((UP_PREFIX, MANUAL_PREFIX))}

    def current_override(self) -> str | None:
        out = self._run("bi", BALANCER)
        head = out.partition("- Selects:")[0].partition("- Selecting Override:")[2]
        over = re.findall(r"^\s+\d+\s+(\S+)", head, re.M)
        return over[0] if over else None

    def override(self, tag: str | None) -> None:
        if tag:
            self._run("bo", "-b", BALANCER, tag)
        else:
            self._run("bo", "-b", BALANCER, "-r")

    def apply(self, upstreams: list[Node], manual: list[dict] | None = None) -> None:
        current = self.upstream_tags()
        wanted, routing = route_plan(self.cfg, upstreams, manual)
        additions = [node.as_outbound(tag) for tag, node in wanted.items() if tag not in current]
        if additions:
            self._with_file("ado", {"outbounds": additions})
            if wanted.keys() - self.upstream_tags():
                raise RuntimeError("xray did not accept all new outbounds")
        self._with_file("adrules", {"routing": routing})
        stale = sorted(current - wanted.keys())
        if stale:
            self._run("rmo", *stale)
        log.info("server upstreams: +%d -%d, now %d", len(wanted.keys() - current), len(stale), len(wanted))
