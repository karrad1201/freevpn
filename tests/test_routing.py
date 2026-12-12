"""Loopback-only Xray checks. All test exits are HTTP servers on this machine."""
import asyncio
import contextlib
import json
import os
import random
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from freevpn import server, tester
from freevpn.links import Node
from tests.test_catalog import make_app, result


def ports(count):
    for _ in range(50):
        # Stay below the usual Linux ephemeral range used by the local clients.
        base = random.randrange(25000, 32768 - count + 1)
        with contextlib.ExitStack() as stack:
            try:
                for port in range(base, base + count):
                    sock = stack.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", port))
                return base
            except OSError:
                continue
    raise RuntimeError("no loopback ports for test")


class RoutingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = make_app(directory.name)
        self.rows = [result(1, "DE"), result(2, "JP"), result(3, "FR")]
        self.app.state.data["manual"] = self.app.select_manual(self.rows)

    def test_manual_uses_matching_tags_without_bypassing_original_rules(self):
        self.app.write_server_config([self.rows[0].node])
        config = json.loads(self.app.server_json.read_text())
        tags = {o["tag"]: o for o in config["outbounds"]}
        rules = config["routing"]["rules"]
        blocked = next(i for i, rule in enumerate(rules) if "geoip:private" in rule.get("ip", []))
        ru = next(i for i, rule in enumerate(rules) if "geoip:ru" in rule.get("ip", []))
        for row in self.app.state.data["manual"]:
            matches = [rule for rule in rules if str(rule.get("vlessRoute")) == str(row["route"])]
            self.assertEqual(len(matches), 1)
            rule = matches[0]
            self.assertGreater(rules.index(rule), max(blocked, ru))
            self.assertIn("in-xhttp", rule["inboundTag"])
            self.assertIn("in-self", rule["inboundTag"])
            tag = rule["outboundTag"]
            self.assertEqual(tags[tag]["settings"], row["node"]["outbound"]["settings"])
        self.assertEqual(sum(o["protocol"] == "vless" for o in tags.values()), 3)
        self.assertEqual(sum(tag.startswith("up-") for tag in tags), 1)

    def test_generated_xray_config_is_valid(self):
        if not Path(self.app.cfg.xray_bin).is_file():
            self.skipTest("local xray not installed")
        self.app.write_server_config([self.rows[0].node])
        p = subprocess.run([self.app.cfg.xray_bin, "run", "-test", "-c", str(self.app.server_json)],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class Echo(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = self.server.label.encode()
        self.send_response(200)
        # A proxy can drop the connection after delivering successful headers.
        self.send_header("Content-Length", str(len(body) + int(self.server.truncate)))
        self.end_headers()
        self.wfile.write(body)


class XrayLoopbackTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = make_app(directory.name)
        self.cfg = self.app.cfg
        if not Path(self.cfg.xray_bin).is_file():
            self.skipTest("local xray not installed")
        self.exits = {}
        self.a = self.exit("DE", 1)
        self.b = self.exit("JP", 2)
        self.c = self.exit("FR", 3)
        # Allocate the API, all health probes and VLESS as a single range.
        # Two independent lookups can return the same port before Xray starts.
        self.cfg.update(api_port=ports(self.cfg["slots"] + 2), direct_ru=False)
        self.listen = self.cfg["api_port"] + self.cfg["slots"] + 1
        self.app.api = server.XrayApi(self.cfg, self.app.data_dir / "work")
        self.app.state.data["manual"] = self.app.select_manual([self.a, self.b])
        self.app.write_server_config([self.a.node, self.b.node])
        self.config = json.loads(self.app.server_json.read_text())
        # Isolate routing from TLS and the VPS's nginx. Use the actual VLESS credential
        # and a loopback-only inbound, leaving the generated routing and API intact.
        self.config["inbounds"] = [i for i in self.config["inbounds"] if i["tag"].startswith("probe-")]
        self.config["inbounds"].append({
            "tag": "in", "listen": "127.0.0.1", "port": self.listen, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": self.cfg["uuid"]}]},
        })
        self.config.pop("dns")
        self.config["observatory"]["probeUrl"] = "http://local.invalid/"
        self.app.server_json.write_text(json.dumps(self.config))
        log_path = self.app.data_dir / "loopback.log"
        with log_path.open("wb") as stream:
            self.proc = subprocess.Popen([self.cfg.xray_bin, "run", "-c", str(self.app.server_json)],
                                         stdout=stream, stderr=subprocess.STDOUT)
        self.addCleanup(self.stop)
        for _ in range(100):
            if self.proc.poll() is not None:
                self.fail("loopback server exited: " + log_path.read_text(errors="replace")[-800:])
            try:
                with socket.create_connection(("127.0.0.1", self.cfg["api_port"]), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.03)
        else:
            self.fail("loopback server did not start: " + log_path.read_text(errors="replace")[-800:])
        self.app.api.override(server.outbound_tag(self.a.node))

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)

    def exit(self, country, num):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        httpd.label = country
        httpd.truncate = False
        self.exits[country] = httpd
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        r = result(num, country)
        r.node = Node("freedom", "127.0.0.1", httpd.server_port, {
            "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{httpd.server_port}"}})
        return r

    def client(self, link):
        uid = urlsplit(link).username
        return Node("vless", "127.0.0.1", self.listen, {
            "protocol": "vless", "settings": {"vnext": [{
                "address": "127.0.0.1", "port": self.listen,
                "users": [{"id": uid, "encryption": "none"}]}]}})

    async def route(self, links):
        client = tester.TesterXray(self.cfg.xray_bin, self.app.data_dir / "client", ports(len(links)))
        nodes = [self.client(link) for link in links]
        try:
            self.assertEqual(len(await client.start(nodes)), len(links))
            responses = [await tester.curl(client.ports[node.key], "http://local.invalid/", 3, True)
                         for node in nodes]
            return [r.body if r.ok else "blocked" for r in responses]
        finally:
            await client.stop()

    def test_switch_auto_without_touching_country_links(self):
        links = self.app.subscription_links()[:3]
        self.assertIn("JP", unquote(links[2]))
        self.assertEqual(asyncio.run(self.route(links)), ["DE", "DE", "JP"])
        self.app.api.override(server.outbound_tag(self.b.node))
        self.assertEqual(asyncio.run(self.route(links)), ["JP", "DE", "JP"])

    def test_watchdog_probes_the_selected_exit_despite_local_proxy_exclusions(self):
        self.cfg["observatory_probe_url"] = "http://local.invalid/"
        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            self.assertTrue(self.app.probe(0))

    def test_watchdog_switches_after_two_incomplete_responses_then_returns(self):
        self.cfg["observatory_probe_url"] = "http://local.invalid/"
        self.app.state.data["upstreams"] = [
            {"node": r.node.to_dict(), "result": r.summary()} for r in (self.a, self.b)
        ]
        primary = server.outbound_tag(self.a.node)
        reserve = server.outbound_tag(self.b.node)
        self.exits["DE"].truncate = True
        observed = []

        class Finished(Exception):
            pass

        def advance(seconds):
            if seconds == 20:  # Initial delay before the first probe
                return
            observed.append(self.app.api.current_override())
            if len(observed) == 2:
                self.exits["DE"].truncate = False
            if len(observed) == 3:
                raise Finished()

        # Only the clock is simulated. Both probes and overrides go through Xray.
        with patch("freevpn.app.time") as clock, self.assertRaises(Finished):
            clock.sleep.side_effect = advance
            self.app.watchdog()
        self.assertEqual(observed, [primary, reserve, primary])

    def test_live_update_retires_stale_country_and_does_not_redirect_it_elsewhere(self):
        stale = self.app.subscription_links()[2]
        self.assertTrue(self.app.apply([self.c], self.app.select_manual([self.a, self.c])))
        links = self.app.subscription_links()[:3]
        self.assertIn("FR", unquote(links[2]))
        self.assertEqual(asyncio.run(self.route(links + [stale])), ["FR", "DE", "FR", "blocked"])
