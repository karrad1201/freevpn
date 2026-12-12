"""Orchestration: periodic rounds, failover watchdog, subscription HTTP server."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import resource
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID

from . import server, tester
from .links import Node
from .settings import Settings
from .sources import fetch_lines

log = logging.getLogger(__name__)

POOL_MAX = 300       # remembered nodes that passed recently; re-tested first every round
POOL_MAX_FAILS = 3   # forget a pool node after this many consecutive failed rounds


def flag(cc: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc.upper()) if len(cc) == 2 and cc.isalpha() else ""


class State:
    """<data>/state.json: current upstreams, known-good pool, last round report."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.data = json.loads(path.read_text()) if path.exists() else {}
        self.data.setdefault("upstreams", [])  # [{node, result}] best first
        self.data.setdefault("manual", [])     # [{node, result, route, number}]
        self.data.setdefault("country_slots", {})  # permanent slot numbers by country
        self.data.setdefault("pool", {})       # key -> {node, fails, last_ok}
        self.data.setdefault("last_round", {})
        self.data.setdefault("kinds", {})      # kind -> [tested, passed], decayed every round

    def save(self) -> None:
        with self.lock:
            server.write_json_atomic(self.path, self.data)

    def upstream_nodes(self) -> list[Node]:
        return [Node.from_dict(u["node"]) for u in self.data["upstreams"]]

    def best(self) -> dict:
        return self.data["upstreams"][0]["result"] if self.data["upstreams"] else {}


class App:
    def __init__(self, data_dir: Path):
        self.cfg = Settings(data_dir)
        self.data_dir = Path(data_dir)
        self.state = State(self.data_dir / "state.json")
        self.api = server.XrayApi(self.cfg, self.data_dir / "work")
        self.api_lock = threading.Lock()
        self.server_json = self.data_dir / "server.json"

    # ------------------------------------------------------------ one round

    def run_round(self) -> None:
        cfg, st = self.cfg, self.state.data
        sources = fetch_lines(cfg["sources"], self.data_dir / "cache",
                              ttl=cfg["source_refresh_minutes"] * 60)

        # current upstreams + pool go first, even if they already dropped out of the lists
        current = self.state.upstream_nodes()
        pool = sorted(st["pool"].values(), key=lambda p: -p.get("last_ok", 0))
        known = current + [Node.from_dict(row["node"]) for row in st["manual"] + pool]
        priority = list(dict.fromkeys(n.key for n in known))
        kinds = st["kinds"]

        def rate(kind: str) -> float:  # Laplace-smoothed, optimistic prior for unseen kinds
            tested, passed = kinds.get(kind, (0, 0))
            return (passed + 0.5) / (tested + 5)

        nodes, inventory = tester.sample_nodes(sources, known, cfg["tcp_probe_limit"], rate)
        log.info("round: %d unique nodes (%d known-good, %d sources)", inventory["parsed"],
                 len(priority), inventory["sources_available"])
        final, tested, stats = asyncio.run(
            tester.find_best(nodes, cfg, self.data_dir / "work", priority, rate))
        stats.update(inventory)

        for k in kinds:
            kinds[k] = [v * 0.9 for v in kinds[k]]
        for r in tested:
            k = kinds.setdefault(r.node.kind, [0.0, 0.0])
            k[0] += 1
            k[1] += 0 if r.error else 1

        # pool bookkeeping
        now = time.time()
        ok = {r.node.key: r for r in tested if not r.error}
        for r in ok.values():
            st["pool"][r.node.key] = {"node": r.node.to_dict(), "fails": 0, "last_ok": now}
        for key in list(st["pool"]):
            if key not in ok:
                st["pool"][key]["fails"] = st["pool"][key].get("fails", 0) + 1
                if st["pool"][key]["fails"] >= POOL_MAX_FAILS:
                    del st["pool"][key]
        if len(st["pool"]) > POOL_MAX:
            keep = sorted(st["pool"].items(), key=lambda kv: -kv[1]["last_ok"])[:POOL_MAX]
            st["pool"] = dict(keep)

        passed = sorted(ok.values(), key=lambda r: r.latency)
        chosen = self.choose(final, passed)
        stats["applied"] = False
        if chosen:
            manual = self.select_manual(chosen + final + passed)
            stats["applied"] = self.apply(chosen, manual)
        else:
            log.warning("no working upstream found this round, keeping the previous set")

        stats["manual_count"] = len(st["manual"])
        stats["countries"] = len({entry["result"]["country"] for entry in st["manual"]})
        st["last_round"] = {"ts": now, "stats": stats,
                            "finalists": [r.summary() for r in final],
                            "errors": self._error_histogram(tested)}
        self.state.save()
        for i, r in enumerate(chosen if stats["applied"] else []):
            s = r.summary()
            log.info("  #%d %s %s  %d ms  %.1f Mbit/s  score %.2f", i + 1, s["country"], s["label"],
                     s["latency_ms"], s["speed_mbps"], s["score"])

    @staticmethod
    def _error_histogram(tested: list[tester.Result]) -> dict:
        hist: dict[str, int] = {}
        for r in tested:
            k = r.error.split(" (")[0] if r.error else "ok"
            k = "exit country" if "exit country" in k else k
            hist[k] = hist.get(k, 0) + 1
        return dict(sorted(hist.items(), key=lambda kv: -kv[1]))

    def choose(self, final: list[tester.Result], passed: list[tester.Result]) -> list[tester.Result]:
        """Top `slots`, but keep the current #1 unless the newcomer is clearly better (stable exit IP)."""
        ranked = list(final)
        ranked.extend(sorted(passed, key=lambda r: r.latency))
        if not ranked:
            return []
        cur_key = self.state.best().get("key")
        cur = next((r for r in ranked if r.node.key == cur_key), None)
        if cur and cur is not ranked[0] and cur.score <= ranked[0].score * (1 + self.cfg["switch_threshold"]):
            ranked = [cur] + [r for r in ranked if r is not cur]
        unique = {}
        for r in ranked:
            if not r.error:
                unique.setdefault(r.exit_ip or r.node.key, r)
        return list(unique.values())[: self.cfg["slots"]]

    def select_manual(self, ranked: list[tester.Result]) -> list[dict]:
        """Prefer country diversity, then keep the same exit in a given country slot."""
        limit = self.cfg["manual_slots"]
        if not limit or not ranked:
            return []
        seen = set()
        groups: dict[str, list] = {}
        for r in ranked:
            cc = r.country
            if (r.error or len(cc) != 2 or not cc.isascii() or not cc.isalpha()
                    or not cc.isupper() or cc in self.cfg["exclude_countries"]):
                continue
            try:
                ip = ipaddress.ip_address(r.exit_ip)
            except ValueError:
                continue
            if not ip.is_global or ip.is_multicast or ip in seen:
                continue
            seen.add(ip)
            groups.setdefault(cc, []).append(r)

        previous = {(m["result"]["country"], m["result"]["exit_ip"]): m["number"]
                    for m in self.state.data["manual"]}
        if self.cfg["sticky"]:
            # Keep healthy exits within each country's quota. A change in the speed
            # ranking should not change an explicitly selected IP every ten minutes.
            for group in groups.values():
                group.sort(key=lambda r: previous.get((r.country, r.exit_ip), float("inf")))
        # Select one per country before offering seconds, and so on.
        chosen = sorted(((i, r) for group in groups.values() for i, r in enumerate(group)),
                        key=lambda pair: pair[0])[:limit]
        slots = self.state.data["country_slots"]
        used = {(r.country, previous[r.country, r.exit_ip]) for _, r in chosen
                if (r.country, r.exit_ip) in previous}
        base = UUID(self.cfg["uuid"]).time_hi_version
        entries = []
        for _, r in chosen:
            cc = r.country
            ids = slots.setdefault(cc, [])
            number = previous.get((cc, r.exit_ip))
            if not number:
                number = 1
                while (cc, number) in used:
                    number += 1
                used.add((cc, number))
            if number > len(ids):
                # Never reuse a slot for another country, even after a restart.
                index = sum(map(len, slots.values())) + 1
                if index > 4095:
                    continue
                ids.append(index)
            entries.append({"node": r.node.to_dict(), "result": r.summary(),
                            "route": base ^ ids[number - 1], "number": number})
        return sorted(entries, key=lambda m: (m["result"]["country"], m["number"]))

    # ------------------------------------------------------------ xray

    def write_server_config(self, upstreams: list[Node]) -> None:
        server.write_json_atomic(self.server_json, server.build_config(self.cfg, upstreams,
                                                                      self.state.data["manual"]))

    def apply(self, chosen: list[tester.Result], manual: list[dict]) -> bool:
        """Only advertise a new subscription after the matching routes are installed."""
        upstreams = [r.node for r in chosen]
        rows = [{"node": r.node.to_dict(), "result": r.summary()} for r in chosen]
        config = server.build_config(self.cfg, upstreams, manual)
        with self.api_lock:
            try:
                self.api.apply(upstreams, manual)
                if self.cfg["sticky"]:
                    self.api.override(server.outbound_tag(upstreams[0]))
                server.write_json_atomic(self.server_json, config)
            except Exception as e:  # noqa: BLE001
                log.error("could not update running xray (%s), keeping previous subscription", e)
                previous = self.state.upstream_nodes()
                if previous:
                    try:
                        self.api.apply(previous, self.state.data["manual"])
                        if self.cfg["sticky"]:
                            self.api.override(server.outbound_tag(previous[0]))
                    except Exception as rollback:
                        log.error("could not restore live routes: %s", rollback)
                return False
            with self.state.lock:
                self.state.data.update(upstreams=rows, manual=manual)
        return True

    def probe(self, slot: int) -> bool:
        """One real request through upstream #slot via its dedicated local socks inbound."""
        url = self.cfg["observatory_probe_url"]
        port = server.probe_port(self.cfg, slot)
        # Ignore local curl defaults and NO_PROXY. A successful header is insufficient
        # if the exit drops the response before the transfer finishes.
        p = subprocess.run(["curl", "-q", "--noproxy", "", "-s", "-o", "/dev/null", "-m", "10",
                            "-w", "%{http_code}", "-x", f"socks5h://127.0.0.1:{port}", url],
                           capture_output=True, text=True)
        return p.returncode == 0 and p.stdout.strip() in ("200", "204")

    def watchdog(self) -> None:
        """Every 30s probe each upstream; keep the balancer pinned to the best-ranked healthy one.
        An upstream is unhealthy after 2 failed probes in a row. Reads the real override each time,
        so an xray restart is picked up too."""
        time.sleep(20)
        fails: dict[str, int] = {}
        while True:
            try:
                ranking = [server.outbound_tag(n) for n in self.state.upstream_nodes()]
                with ThreadPoolExecutor(len(ranking) or 1) as ex:
                    ok = list(ex.map(self.probe, range(len(ranking))))
                for tag, good in zip(ranking, ok):
                    fails[tag] = 0 if good else fails.get(tag, 0) + 1
                healthy = [t for t in ranking if fails.get(t, 0) < 2]
                target = healthy[0] if healthy and self.cfg["sticky"] else None
                with self.api_lock:
                    if [server.outbound_tag(n) for n in self.state.upstream_nodes()] != ranking:
                        continue  # a round replaced the upstreams meanwhile
                    current = self.api.current_override()
                    if target != current:
                        self.api.override(target)
                        if current is not None:
                            log.warning("failover: %s -> %s (health %s)", current,
                                        target or "leastPing/fallback", dict(zip(ranking, ok)))
            except Exception as e:  # noqa: BLE001
                log.warning("watchdog: %s", e)
            finally:
                time.sleep(30)

    # ------------------------------------------------------------ subscription

    def subscription_links(self) -> list[str]:
        variants = server.variants(self.cfg)
        primary = variants[0]
        links = [server.subscription_link(self.cfg, "Лучший сервер", primary)]
        for entry in self.state.data["manual"]:
            cc = entry["result"]["country"]
            label = f"{flag(cc)} {cc} · {entry['number']:02d}"
            links.append(server.subscription_link(self.cfg, label, primary, entry["route"]))
        for variant in variants[1:]:
            links.append(server.subscription_link(self.cfg, f"Авто · {variant['name']}", variant))
        return links

    def http_server(self) -> ThreadingHTTPServer:
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # quiet: token is in the path
                pass

            def _send(self, code: int, body: bytes, ctype: str, headers: dict | None = None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                token = app.cfg["sub_token"]
                path = self.path.split("?", 1)[0].rstrip("/")
                if token and path == f"/sub/{token}":
                    link = "\n".join(app.subscription_links())
                    title = base64.b64encode(app.cfg["profile_name"].encode()).decode()
                    self._send(200, base64.b64encode((link + "\n").encode()), "text/plain; charset=utf-8", {
                        "profile-title": f"base64:{title}",
                        "profile-update-interval": "1",
                        "Cache-Control": "private, no-store",
                        "subscription-userinfo": "upload=0; download=0; total=0; expire=0",
                        "Content-Disposition": 'attachment; filename="freevpn.txt"',
                    })
                elif token and path == f"/status/{token}":
                    with app.state.lock:
                        st = app.state.data
                        body = {"upstreams": [u["result"] for u in st["upstreams"]],
                                "manual": [{"country": row["result"]["country"], "number": row["number"],
                                            "latency_ms": row["result"]["latency_ms"]} for row in st["manual"]],
                                "last_round": st["last_round"], "pool_size": len(st["pool"])}
                    self._send(200, json.dumps(body, indent=2, ensure_ascii=False).encode(),
                               "application/json; charset=utf-8", {"Cache-Control": "private, no-store"})
                else:
                    self._send(404, b"not found\n", "text/plain")

        return ThreadingHTTPServer((self.cfg["sub_bind"], self.cfg["sub_port"]), Handler)

    # ------------------------------------------------------------ main loop

    def run(self) -> None:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        if not self.server_json.exists():
            self.write_server_config(self.state.upstream_nodes())
        httpd = self.http_server()
        log.info("subscription server listening on port %d", httpd.server_port)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        threading.Thread(target=self.watchdog, daemon=True).start()
        interval = self.cfg["interval_minutes"] * 60
        while True:
            t0 = time.monotonic()
            try:
                self.run_round()
            except Exception:  # noqa: BLE001
                log.exception("round failed")
            elapsed = time.monotonic() - t0
            log.info("round took %.0fs, next in %.0fs", elapsed, max(30, interval - elapsed))
            time.sleep(max(30, interval - elapsed))
