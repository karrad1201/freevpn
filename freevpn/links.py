"""Parse share links (vless://, vmess://, trojan://, ss://) into Xray outbound dicts.

Public lists are full of garbage: HTML-escaped '&amp;', wrong schemes, broken base64,
private addresses. Everything that can't be mapped cleanly is dropped (returns None).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import html
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote

SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm",
    "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
    "random", "randomized", "randomizednoalpn", "unsafe",
}
NETWORK_ALIASES = {
    "tcp": "raw", "raw": "raw", "": "raw", "none": "raw",
    "ws": "ws", "websocket": "ws",
    "grpc": "grpc", "gun": "grpc",
    "xhttp": "xhttp", "splithttp": "xhttp",
    "httpupgrade": "httpupgrade",
}
REALITY_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")


@dataclass
class Node:
    protocol: str
    address: str
    port: int
    outbound: dict  # xray outbound without "tag"
    name: str = ""
    key: str = field(default="", init=False)
    # Xray dropped allowInsecure: such nodes get their cert pinned at test time instead.
    insecure_tls: bool = field(default=False, init=False)
    peer: str = field(default="", init=False)

    def __post_init__(self) -> None:
        # Only the certificate pin changes after parsing. Do not retain a second full
        # copy of tens of thousands of immutable outbounds when sampling a large list.
        self.source = self.outbound
        canon = json.dumps(self.outbound, sort_keys=True, separators=(",", ":"))
        self.key = hashlib.sha1(canon.encode()).hexdigest()[:12]
        tls = self.outbound.get("streamSettings", {}).get("tlsSettings")
        if tls and tls.get("allowInsecure"):
            self.insecure_tls = True
            self.outbound = copy.deepcopy(self.source)
            self.outbound["streamSettings"]["tlsSettings"].pop("allowInsecure")

    @property
    def tls_server_name(self) -> str:
        return self.outbound.get("streamSettings", {}).get("tlsSettings", {}).get("serverName", "")

    def pin_cert(self, sha256_hex: str) -> None:
        self.outbound["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = sha256_hex

    def bind_peer(self, address: str) -> None:
        """Use the verified public address for Xray too, preserving the original host and SNI."""
        if address == self.address:
            return
        if self.outbound is self.source:
            self.outbound = copy.deepcopy(self.source)
        settings = self.outbound["settings"]
        (settings.get("vnext") or settings["servers"])[0]["address"] = address
        stream = self.outbound.get("streamSettings", {})
        for key in ("wsSettings", "httpupgradeSettings", "xhttpSettings"):
            if key in stream:
                stream[key].setdefault("host", self.address)
        self.peer = address

    def as_outbound(self, tag: str) -> dict:
        return {"tag": tag, **self.outbound}

    def to_dict(self) -> dict:
        pin = self.outbound.get("streamSettings", {}).get("tlsSettings", {}).get("pinnedPeerCertSha256")
        return {"protocol": self.protocol, "address": self.address, "port": self.port,
                "name": self.name, "outbound": self.source,
                **({"peer": self.peer} if self.peer else {}),
                **({"pin": pin} if self.insecure_tls and pin else {})}

    @classmethod
    def from_dict(cls, d: dict) -> "Node":
        node = cls(d["protocol"], d["address"], d["port"], d["outbound"], d.get("name", ""))
        if node.insecure_tls and d.get("pin"):
            node.pin_cert(d["pin"])
        if d.get("peer"):
            node.bind_peer(d["peer"])
        return node

    @property
    def kind(self) -> str:
        """e.g. vless/raw/reality — pass rates are tracked per kind."""
        ss = self.outbound.get("streamSettings", {})
        return f"{self.protocol}/{ss.get('network', 'raw')}/{ss.get('security', 'none')}"

    def label(self) -> str:
        return f"{self.kind} {self.address}:{self.port}"


# ---------------------------------------------------------------- helpers

def _b64decode(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def _valid_host(host: str) -> bool:
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Reject abbreviated / octal IPv4 and local resolver aliases.
        return (bool(re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z][A-Za-z0-9-]*", host))
                and not host.endswith((".local", ".localhost", ".internal", ".lan")))
    return ip.is_global and not ip.is_multicast


def _split_hostport(s: str) -> tuple[str, int] | None:
    s = s.strip().rstrip("/")
    if s.startswith("["):
        m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\]:(\d+)", s)
    else:
        m = re.fullmatch(r"([^:/\[\]]+):(\d+)", s)
    if not m:
        return None
    port = int(m.group(2))
    if not 0 < port < 65536:
        return None
    return m.group(1).lower(), port


def _split_link(link: str) -> tuple[str, str, dict[str, str], str] | None:
    """scheme://userinfo@host:port[/][?query][#name] -> (userinfo, hostport, params, name)."""
    body = link.split("://", 1)[1]
    body, _, name = body.partition("#")
    body, _, query = body.partition("?")
    if "@" not in body:
        return None
    userinfo, hostport = body.rsplit("@", 1)
    params: dict[str, str] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        params.setdefault(k.strip().lower(), v.strip())
    return userinfo, hostport.split("/", 1)[0], params, unquote(name).strip()


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes")


def _stream(p: dict[str, str], address: str, default_security: str = "none") -> dict | None:
    """Build streamSettings from v2rayN-style params (type, security, sni, host, path, ...)."""
    network = NETWORK_ALIASES.get(p.get("type", "").lower())
    if network is None:
        return None
    security = (p.get("security") or default_security).lower()
    if security in ("", "none", "false", "0"):
        security = "none"
    elif security == "xtls":
        security = "tls"
    if security not in ("none", "tls", "reality"):
        return None

    host = p.get("host", "").split(",")[0].strip()
    path = p.get("path", "") or "/"
    ss: dict = {"network": network, "security": security}

    if network == "raw":
        if p.get("headertype", "").lower() == "http":
            ss["rawSettings"] = {"header": {
                "type": "http",
                "request": {"path": [path], "headers": {"Host": [host or address]}},
            }}
    elif network == "ws":
        ss["wsSettings"] = {"path": path, **({"host": host} if host else {})}
    elif network == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": path, **({"host": host} if host else {})}
    elif network == "grpc":
        g = {"serviceName": p.get("servicename") or p.get("path", "").lstrip("/")}
        if p.get("mode", "").lower() == "multi":
            g["multiMode"] = True
        if p.get("authority"):
            g["authority"] = p["authority"]
        ss["grpcSettings"] = g
    elif network == "xhttp":
        x = {"path": path, "mode": p.get("mode") or "auto"}
        if host:
            x["host"] = host
        if p.get("extra"):
            try:
                extra = json.loads(p["extra"])
            except ValueError:
                return None
            if not isinstance(extra, dict):
                return None
            x["extra"] = extra
        ss["xhttpSettings"] = x

    fp = p.get("fp", "").lower()
    sni = p.get("sni") or p.get("peer") or ""
    if security == "tls":
        t: dict = {"serverName": sni or host or address}
        if _truthy(p.get("allowinsecure", "")) or _truthy(p.get("insecure", "")):
            t["allowInsecure"] = True
        if fp in FINGERPRINTS:
            t["fingerprint"] = fp
        alpn = [a.strip() for a in p.get("alpn", "").split(",") if a.strip()]
        if alpn:
            t["alpn"] = alpn
        ss["tlsSettings"] = t
    elif security == "reality":
        if network not in ("raw", "xhttp", "grpc"):
            return None
        pbk = p.get("pbk", "")
        sid = p.get("sid", "")
        if not REALITY_KEY_RE.match(pbk) or not SHORT_ID_RE.match(sid) or len(sid) % 2:
            return None
        if not sni:
            return None
        r = {"serverName": sni, "fingerprint": fp if fp in FINGERPRINTS else "chrome",
             "password": pbk, "shortId": sid}
        if p.get("spx"):
            r["spiderX"] = p["spx"]
        ss["realitySettings"] = r
    return ss


def _flow(p: dict[str, str], stream: dict) -> str:
    flow = p.get("flow", "")
    if flow.startswith("xtls-rprx-vision") and stream["network"] == "raw" and stream["security"] != "none":
        return "xtls-rprx-vision"
    return ""


# ---------------------------------------------------------------- protocols

def _parse_vless(link: str) -> Node | None:
    parts = _split_link(link)
    if not parts:
        return None
    userinfo, hostport, p, name = parts
    hp = _split_hostport(hostport)
    uid = unquote(userinfo).strip()
    if not hp or not _valid_host(hp[0]) or not (0 < len(uid.encode()) <= 36) or any(c.isspace() for c in uid):
        return None
    encryption = p.get("encryption", "") or "none"
    if encryption != "none" and not encryption.startswith("mlkem768x25519plus."):
        return None
    stream = _stream(p, hp[0])
    if not stream:
        return None
    user = {"id": uid, "encryption": encryption}
    if flow := _flow(p, stream):
        user["flow"] = flow
    ob = {"protocol": "vless",
          "settings": {"vnext": [{"address": hp[0], "port": hp[1], "users": [user]}]},
          "streamSettings": stream}
    return Node("vless", hp[0], hp[1], ob, name)


def _parse_trojan(link: str) -> Node | None:
    parts = _split_link(link)
    if not parts:
        return None
    userinfo, hostport, p, name = parts
    hp = _split_hostport(hostport)
    pwd = unquote(userinfo)
    if not hp or not _valid_host(hp[0]) or not pwd:
        return None
    stream = _stream(p, hp[0], default_security="tls")
    if not stream:
        return None
    server = {"address": hp[0], "port": hp[1], "password": pwd}
    ob = {"protocol": "trojan", "settings": {"servers": [server]}, "streamSettings": stream}
    return Node("trojan", hp[0], hp[1], ob, name)


def _parse_vmess(link: str) -> Node | None:
    raw = link.split("://", 1)[1].split("#", 1)[0]
    try:
        text = _b64decode(raw).decode("utf-8", "replace")
        if not text.lstrip().startswith("{"):  # some lists base64 the link twice
            text = _b64decode(text).decode("utf-8", "replace")
        cfg = json.loads(text)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(cfg, dict):
        return None
    address = str(cfg.get("add", "")).strip().lower()
    try:
        port = int(str(cfg.get("port", "")).strip())
        aid = int(str(cfg.get("aid", "0") or "0"))
    except ValueError:
        return None
    uid = str(cfg.get("id", "")).strip()
    if not _valid_host(address) or not 0 < port < 65536 or aid != 0 or not uid:
        return None
    net = str(cfg.get("net", "tcp")).lower()
    p = {
        "type": net,
        "security": "tls" if str(cfg.get("tls", "")).lower() == "tls" else "none",
        "headertype": str(cfg.get("type", "")),
        "host": str(cfg.get("host", "")),
        "path": str(cfg.get("path", "")),
        "sni": str(cfg.get("sni", "")),
        "alpn": str(cfg.get("alpn", "")),
        "fp": str(cfg.get("fp", "")),
        "allowinsecure": str(cfg.get("allowInsecure", cfg.get("insecure", ""))),
    }
    if net == "grpc":
        p["servicename"] = p["path"]
        p["mode"] = "multi" if p["headertype"] == "multi" else ""
    stream = _stream(p, address)
    if not stream:
        return None
    scy = str(cfg.get("scy", "auto") or "auto").lower()
    if scy not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
        scy = "auto"
    ob = {"protocol": "vmess",
          "settings": {"vnext": [{"address": address, "port": port,
                                  "users": [{"id": uid, "security": scy}]}]},
          "streamSettings": stream}
    return Node("vmess", address, port, ob, str(cfg.get("ps", "")))


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}@")


def _parse_ss(link: str) -> Node | None:
    body = link.split("://", 1)[1]
    if UUID_RE.match(body):  # scraped VLESS links mislabeled as ss://
        return _parse_vless("vless://" + body)
    body, _, name = body.partition("#")
    body, _, query = body.partition("?")
    body = body.rstrip("/")
    params = dict(parse_qsl(query))
    if params.get("plugin"):
        return None  # obfs/v2ray-plugin not supported by xray
    if "@" not in body:  # legacy: base64(method:pass@host:port)
        try:
            body = _b64decode(body).decode()
        except (ValueError, UnicodeError):
            return None
        if "@" not in body:
            return None
    userinfo, hostport = body.rsplit("@", 1)
    userinfo = unquote(userinfo)
    if ":" not in userinfo:
        try:
            userinfo = _b64decode(userinfo).decode()
        except (ValueError, UnicodeError):
            return None
    method, _, password = userinfo.partition(":")
    method = method.lower().strip()
    hp = _split_hostport(hostport)
    if method not in SS_METHODS or not password or not hp or not _valid_host(hp[0]):
        return None
    if method.startswith("2022-"):
        try:  # 2022 keys must be valid base64 of 16/32 bytes (possibly "key1:key2")
            if any(len(_b64decode(k)) not in (16, 32) for k in password.split(":")):
                return None
        except ValueError:
            return None
    ob = {"protocol": "shadowsocks",
          "settings": {"servers": [{"address": hp[0], "port": hp[1],
                                    "method": method, "password": password}]}}
    return Node("ss", hp[0], hp[1], ob, unquote(name))


PARSERS = {"vless": _parse_vless, "trojan": _parse_trojan, "vmess": _parse_vmess, "ss": _parse_ss}


def parse_link(line: str) -> Node | None:
    line = html.unescape(line.strip())
    scheme = line.split("://", 1)[0].lower() if "://" in line else ""
    parser = PARSERS.get(scheme)
    if not parser:
        return None
    try:
        return parser(line)
    except Exception:  # noqa: BLE001 - garbage input must never kill the round
        return None


def parse_many(lines) -> list[Node]:
    seen: dict[str, Node] = {}
    for line in lines:
        node = parse_link(line)
        if node and node.key not in seen:
            seen[node.key] = node
    return list(seen.values())
