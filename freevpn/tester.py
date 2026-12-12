"""Find the best upstreams: TCP pre-filter -> real requests through each node via a throwaway xray."""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import ipaddress
import math
import socket
import json
import logging
import random
import re
import ssl
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path

from .links import Node, parse_link
from .sources import UA

log = logging.getLogger(__name__)


@dataclass
class Result:
    node: Node
    tcp_ms: float = 0.0
    peer_ip: str = ""
    latencies: dict[str, list[float]] = field(default_factory=dict)  # target -> seconds
    speed_bps: float = 0.0
    exit_ip: str = ""
    country: str = ""
    error: str = ""

    @property
    def latency(self) -> float:
        vals = [v for vs in self.latencies.values() for v in vs]
        return statistics.median(vals) if vals else float("inf")

    @property
    def score(self) -> float:
        """~ seconds to open a page: median request time + time to pull 1 MB. Lower is better."""
        if self.speed_bps <= 0:
            return self.latency + 10.0
        return self.latency + 1_000_000 / self.speed_bps

    def summary(self) -> dict:
        return {
            "key": self.node.key, "label": self.node.label(), "country": self.country,
            "exit_ip": self.exit_ip, "latency_ms": round(self.latency * 1000),
            "speed_mbps": round(self.speed_bps * 8 / 1e6, 2), "score": round(self.score, 3),
            "tcp_ms": round(self.tcp_ms),
        }


# ---------------------------------------------------------------- stage 0: TCP / TLS

async def _tcp_probe(host: str, port: int, timeout: float, sni: str | None):
    """Return (latency_ms, peer_ip, cert_sha256|None). With sni, also does an unverified TLS
    handshake so the peer cert can be pinned (replacement for removed allowInsecure)."""
    t0 = time.monotonic()
    ctx = None
    if sni is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni if ctx else None),
        timeout)
    try:
        ms = (time.monotonic() - t0) * 1000
        peer = writer.get_extra_info("peername")
        cert_hash = None
        if ctx:
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            cert_hash = hashlib.sha256(der).hexdigest() if der else None
        return ms, (peer[0] if peer else ""), cert_hash
    finally:
        writer.close()


async def tcp_filter(nodes: list[Node], timeout: float, concurrency: int) -> list[Result]:
    # Bound tasks as well as sockets: one worker per concurrency slot, one check per endpoint.
    groups: dict[tuple, list[Node]] = {}
    for node in nodes:
        sni = (node.tls_server_name or node.address) if node.insecure_tls else None
        groups.setdefault((node.address, node.port, sni), []).append(node)
    pending = iter(groups.items())
    alive = []

    async def resolve_and_probe(host, port, sni):
        try:
            addresses = [ipaddress.ip_address(host)]
        except ValueError:
            records = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = [ipaddress.ip_address(record[4][0]) for record in records]
            addresses.sort(key=lambda ip: ip.version)
        target = next((str(ip) for ip in addresses if ip.is_global and not ip.is_multicast), None)
        if target:
            return await _tcp_probe(target, port, timeout, sni)

    async def worker():
        for (host, port, sni), entries in pending:
            try:
                reply = await asyncio.wait_for(resolve_and_probe(host, port, sni), timeout)
            except (OSError, ValueError, UnicodeError, asyncio.TimeoutError):
                continue
            if not reply or (sni and not reply[2]):
                continue
            ms, peer, cert = reply
            for node in entries:
                if cert:
                    node.pin_cert(cert)
                node.bind_peer(peer)
                alive.append(Result(node=node, tcp_ms=ms, peer_ip=peer))

    await asyncio.gather(*(worker() for _ in range(min(len(groups), concurrency))))
    return alive


def pick_candidates(alive: list[Result], priority_keys: list[str], limit: int, max_per_ip: int,
                    rate) -> list[Result]:
    """Known-good first; then fast TCP of kinds that tend to work from here (jitter = exploration)."""
    by_key = {r.node.key: r for r in alive}
    out = [by_key[k] for k in priority_keys if k in by_key]
    taken = {r.node.key for r in out}
    per_ip: dict[str, int] = {}
    for r in out:
        ip = r.peer_ip or r.node.address
        per_ip[ip] = per_ip.get(ip, 0) + 1
    order = sorted(alive, key=lambda r: (r.tcp_ms + 50) / max(0.005, rate(r.node.kind)) * random.uniform(0.5, 1.5))
    for r in order:
        if len(out) >= limit:
            break
        if r.node.key in taken:
            continue
        ip = r.peer_ip or r.node.address
        if per_ip.get(ip, 0) >= max_per_ip:
            continue
        per_ip[ip] = per_ip.get(ip, 0) + 1
        out.append(r)
    return out[:limit]


# ---------------------------------------------------------------- tester xray process

class TesterXray:
    """One xray with a socks inbound per node: 127.0.0.1:<base+i> -> node i."""

    def __init__(self, xray_bin: str, workdir: Path, base_port: int):
        self.xray_bin = xray_bin
        self.workdir = workdir
        self.base_port = base_port
        self.proc: asyncio.subprocess.Process | None = None
        self.ports: dict[str, int] = {}

    def _config(self, nodes: list[Node]) -> dict:
        inbounds, outbounds, rules = [], [], []
        for i, n in enumerate(nodes):
            tag = f"t{i}"
            inbounds.append({"tag": f"in-{tag}", "listen": "127.0.0.1", "port": self.base_port + i,
                             "protocol": "socks", "settings": {"udp": False}})
            outbounds.append(n.as_outbound(tag))
            rules.append({"inboundTag": [f"in-{tag}"], "outboundTag": tag})
        return {"log": {"loglevel": "error", "access": "none"},
                "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}

    async def _test_config(self, nodes: list[Node]) -> str | None:
        """None if xray accepts the config, else the error text."""
        path = self.workdir / "tester-check.json"
        path.write_text(json.dumps(self._config(nodes)))
        p = await asyncio.create_subprocess_exec(
            self.xray_bin, "run", "-test", "-c", str(path),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await p.communicate()
        return None if p.returncode == 0 else out.decode(errors="replace")

    async def _valid(self, nodes: list[Node]) -> list[Node]:
        """Drop nodes xray refuses. Error text names the failing outbound; bisect if it doesn't."""
        nodes = list(nodes)
        for _ in range(200):
            if not nodes:
                return nodes
            err = await self._test_config(nodes)
            if err is None:
                return nodes
            m = re.search(r"outbound config with tag t(\d+)", err)
            if not m:
                if len(nodes) == 1:
                    return []
                mid = len(nodes) // 2
                return await self._valid(nodes[:mid]) + await self._valid(nodes[mid:])
            bad = nodes.pop(int(m.group(1)))
            log.debug("xray rejected %s: %s", bad.label(), err.strip().splitlines()[-1][-160:])
        return []

    async def start(self, nodes: list[Node]) -> list[Node]:
        self.workdir.mkdir(parents=True, exist_ok=True)
        nodes = await self._valid(nodes)
        if not nodes:
            return []
        path = self.workdir / "tester.json"
        path.write_text(json.dumps(self._config(nodes)))
        self.proc = await asyncio.create_subprocess_exec(
            self.xray_bin, "run", "-c", str(path),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        self.ports = {n.key: self.base_port + i for i, n in enumerate(nodes)}
        if nodes:  # wait until the last inbound listens
            last = self.base_port + len(nodes) - 1
            for _ in range(100):
                if self.proc.returncode is not None:
                    raise RuntimeError("tester xray exited (port busy?)")
                try:
                    _, w = await asyncio.open_connection("127.0.0.1", last)
                    w.close()
                    break
                except OSError:
                    await asyncio.sleep(0.1)
        return nodes

    async def stop(self) -> None:
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()


# ---------------------------------------------------------------- curl through a socks port

@dataclass
class Fetch:
    ok: bool
    code: int = 0
    seconds: float = 0.0
    speed: float = 0.0
    redirect: str = ""
    body: str = ""


async def curl(port: int, url: str, timeout: float, keep_body: bool = False) -> Fetch:
    args = ["curl", "-q", "--noproxy", "", "-sS", "--max-time", str(timeout), "--connect-timeout", str(timeout),
            "-x", f"socks5h://127.0.0.1:{port}", "-A", UA, "-H", "Accept-Language: en-US,en;q=0.9",
            "-o", "-" if keep_body else "/dev/null",
            "-w", "\n@@%{http_code} %{time_total} %{speed_download} %{redirect_url}", url]
    p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout + 5)
    except asyncio.TimeoutError:
        p.kill()
        await p.wait()
        return Fetch(False)
    text = out.decode(errors="replace")
    body, _, meta = text.rpartition("\n@@")
    parts = meta.strip().split(" ", 3)
    try:
        code, secs, speed = int(parts[0]), float(parts[1]), float(parts[2])
    except (ValueError, IndexError):
        return Fetch(False)
    return Fetch(p.returncode == 0 and code > 0, code, secs, speed,
                 parts[3] if len(parts) > 3 else "", body)


async def check_targets(r: Result, port: int, cfg) -> str:
    """All targets in order, fail-fast; appends timings to r.latencies. Returns error or ''."""
    for t in cfg["targets"]:
        f = await curl(port, t["url"], cfg["test_timeout"], keep_body=bool(t.get("trace")))
        if not f.ok or f.code not in t.get("ok", [200]):
            return f"{t['name']}: {f.code or 'timeout'}"
        if t.get("trace"):  # Cloudflare /cdn-cgi/trace: ip=..., loc=XX
            kv = dict(line.split("=", 1) for line in f.body.splitlines() if "=" in line)
            cc = kv.get("loc", "").upper()
            try:
                ip = ipaddress.ip_address(kv.get("ip", ""))
            except ValueError:
                return f"{t['name']}: invalid trace"
            if not ip.is_global or ip.is_multicast or not re.fullmatch(r"[A-Z]{2}", cc):
                return f"{t['name']}: invalid trace"
            if cc in cfg["exclude_countries"]:
                return f"{t['name']}: exit country {cc}"
            if r.exit_ip and (r.exit_ip != str(ip) or r.country != cc):
                return f"{t['name']}: exit changed"
            r.exit_ip, r.country = str(ip), cc
        r.latencies.setdefault(t["name"], []).append(f.seconds)
    return ""


# ---------------------------------------------------------------- the round

def sample_nodes(sources, known: list[Node], limit: int, rate) -> tuple[list[Node], dict]:
    """Stream distinct configs into a bounded weighted sample instead of retaining every node."""
    known_by_key = {n.key: n for n in known}
    keep = list(known_by_key.values())[:limit]
    seen = set(known_by_key)
    reserved = min(limit, len(keep) + limit // 5)
    sample = []
    counts = []
    for index, lines in enumerate(sources):
        parsed = 0
        for line in lines:
            node = parse_link(line)
            if not node:
                continue
            parsed += 1
            if node.key in seen:
                continue
            seen.add(node.key)
            if index < 2 and len(keep) < reserved:
                keep.append(node)
                continue
            if limit <= len(keep):
                continue
            # Exponential race in log space. A floor gives previously poor protocols a chance.
            weight = max(0.005, rate(node.kind))
            entry = (math.log(max(random.random(), 1e-300)) / weight, node.key, node)
            if len(sample) < limit - len(keep):
                heapq.heappush(sample, entry)
            elif entry[0] > sample[0][0]:
                heapq.heapreplace(sample, entry)
        counts.append(parsed)
    keep.extend(n for _, _, n in sorted(sample, reverse=True))
    return keep, {"parsed": len(seen), "sources_available": sum(n > 0 for n in counts),
                  "source_counts": counts}


async def find_best(nodes: list[Node], cfg, workdir: Path, priority_keys: list[str], rate
                    ) -> tuple[list[Result], list[Result], dict]:
    """Test candidates in bounded batches. Only speed-test distinct exits."""
    t0 = time.monotonic()
    alive = await tcp_filter(nodes, cfg["tcp_timeout"], cfg["tcp_concurrency"])
    stats = {"tcp_probed": len(nodes), "tcp_alive": len(alive)}
    candidates = pick_candidates(alive, priority_keys, cfg["max_candidates"], cfg["max_per_ip"], rate)
    log.info("tcp: %d/%d alive (%.0fs), testing %d", len(alive), len(nodes), time.monotonic() - t0,
             len(candidates))
    del alive
    t1 = time.monotonic()
    tested = []
    sem = asyncio.Semaphore(cfg["test_concurrency"])

    async def stage_a(r: Result, port: int):
        async with sem:
            r.error = await check_targets(r, port, cfg)

    batch_size = max(1, cfg["test_batch_size"])
    for start in range(0, len(candidates), batch_size):
        if start and time.monotonic() - t0 > cfg["interval_minutes"] * 45:
            log.info("leaving time for speed tests after %d candidates", start)
            break
        batch = candidates[start:start + batch_size]
        tester = TesterXray(cfg.xray_bin, workdir, cfg["tester_base_port"])
        try:
            await tester.start([r.node for r in batch])
            valid = [r for r in batch if r.node.key in tester.ports]
            await asyncio.gather(*(stage_a(r, tester.ports[r.node.key]) for r in valid))
            tested.extend(valid)
        finally:
            await tester.stop()

    passed = sorted((r for r in tested if not r.error), key=lambda r: r.latency)
    stats.update(xray_valid=len(tested), stage_a_passed=len(passed))
    log.info("stage A: %d/%d passed all targets (%.0fs)", len(passed), len(tested), time.monotonic() - t1)

    by_exit = {}
    for r in passed:
        by_exit.setdefault(r.exit_ip or r.node.key, r)
    stats["distinct_exits"] = len(by_exit)
    finalists = list(by_exit.values())[:cfg["finalists"]]
    sem_b = asyncio.Semaphore(4)
    speed_lock = asyncio.Lock()

    async def stage_b(r: Result, port: int):
        async with sem_b:
            errors = [e for e in [await check_targets(r, port, cfg) for _ in range(2)] if e]
            if len(errors) == 2 or any("exit changed" in err for err in errors):
                r.error = f"unstable ({errors[0]})"
                return
            if errors:
                r.latencies.setdefault("_penalty", []).append(cfg["test_timeout"])
        async with speed_lock:
            f = await curl(port, cfg["speed_url"], 15)
            r.speed_bps = f.speed if f.ok and f.code == 200 else 0

    if finalists:
        tester = TesterXray(cfg.xray_bin, workdir, cfg["tester_base_port"])
        try:
            await tester.start([r.node for r in finalists])
            finalists = [r for r in finalists if r.node.key in tester.ports]
            await asyncio.gather(*(stage_b(r, tester.ports[r.node.key]) for r in finalists))
        finally:
            await tester.stop()
    # Stage A can take several minutes. Before publishing, verify that each proposed
    # exit still answers from the same IP, including nodes outside the speed shortlist.
    traces = [t for t in cfg["targets"] if t.get("trace")]
    if traces and cfg["manual_slots"]:
        recheck_cfg = {**cfg, "targets": traces}

        async def confirm(r: Result, port: int):
            async with sem:
                r.error = await check_targets(r, port, recheck_cfg)

        candidates = [r for r in passed if not r.error]
        for start in range(0, len(candidates), batch_size):
            batch = candidates[start:start + batch_size]
            tester = TesterXray(cfg.xray_bin, workdir, cfg["tester_base_port"])
            try:
                await tester.start([r.node for r in batch])
                for r in batch:
                    if r.node.key not in tester.ports:
                        r.error = "recheck rejected"
                await asyncio.gather(*(confirm(r, tester.ports[r.node.key]) for r in batch if not r.error))
            finally:
                await tester.stop()
    stats["confirmed_exits"] = len({r.exit_ip for r in passed if r.exit_ip and not r.error})
    final = sorted((r for r in finalists if not r.error), key=lambda r: r.score)
    stats.update(finalists_passed=len(final), duration_s=round(time.monotonic() - t0))
    return final, tested, stats
