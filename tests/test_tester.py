import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from freevpn import tester
from freevpn.links import parse_link
from freevpn.settings import Settings
from tests.test_catalog import result


def line(index):
    return f"vless://test-{index}@host-{index}.example.org:443?security=tls"


class SamplingTests(unittest.TestCase):
    def test_limit_known_nodes_dedup_and_new_server_discovery(self):
        known = [parse_link(line(1)), parse_link(line(2))]
        feeds = [[line(1), line(3), line(4)] * 8, [], [line(i) for i in range(3, 104)]]
        for _ in range(3):
            selected, stats = tester.sample_nodes(feeds, known + known, 12, lambda kind: 1e-10)
            self.assertEqual(len(selected), 12)
            self.assertEqual(len(set(n.key for n in selected)), 12)
            self.assertEqual([n.address for n in selected[:2]], ["host-1.example.org", "host-2.example.org"])
            self.assertIn("host-3.example.org", {n.address for n in selected})
            self.assertEqual(stats["parsed"], 103)
            self.assertEqual(stats["sources_available"], 2)

    def test_large_first_feed_cannot_exclude_other_providers(self):
        feeds = [[line(i) for i in range(20)], [], [line(i) for i in range(20, 200)]]
        with patch("freevpn.tester.random.random", side_effect=[0.1] * 20 + [0.9] * 180):
            selected, stats = tester.sample_nodes(feeds, [], 10, lambda _: 0.1)
        self.assertEqual(stats["parsed"], 200)
        self.assertTrue(any(int(n.address.split("-")[1].split(".")[0]) >= 20 for n in selected))

    def test_known_good_stays_first_in_a_truncated_sample(self):
        known = [parse_link(line(i)) for i in range(10)]
        selected, stats = tester.sample_nodes([], known, 3, lambda _: 0.1)
        self.assertEqual(selected, known[:3])
        self.assertEqual(stats["sources_available"], 0)

    def test_protocol_valid_trace_required(self):
        cfg = {"targets": [{"url": "https://trace.invalid", "trace": True, "name": "trace"}],
               "test_timeout": 2, "exclude_countries": ["RU"]}
        for body in ("hello", "loc=JP", "ip=127.0.0.1\nloc=GB", "ip=8.8.8.8\nloc=RU",
                     "ip=8.8.8.8\nloc=--"):
            async def fetch(*args, **kwargs):
                return tester.Fetch(True, 200, 0.1, body=body)
            with self.subTest(body=body), patch("freevpn.tester.curl", fetch):
                self.assertTrue(asyncio.run(tester.check_targets(result(1, "GB"), 1, cfg)))

    def test_dns_answer_on_loopback_is_not_probed(self):
        node = parse_link(line(1))
        async def local_result(*args, **kwargs):
            return [(2, 1, 6, "", ("127.0.0.1", 443))]
        async def network(*args, **kwargs):
            return 20, "127.0.0.1", None
        with patch("asyncio.BaseEventLoop.getaddrinfo", local_result), patch("freevpn.tester._tcp_probe", network):
            self.assertFalse(asyncio.run(tester.tcp_filter([node], 1, 1)))

    def test_bound_address_cannot_change_between_check_and_use(self):
        node = parse_link(line(1))
        async def public_answer(*args, **kwargs):
            return [(2, 1, 6, "", ("8.8.8.8", 443))]
        async def succeed(host, *args):
            return 15, host, None
        with patch("asyncio.BaseEventLoop.getaddrinfo", public_answer), patch("freevpn.tester._tcp_probe", succeed):
            alive = asyncio.run(tester.tcp_filter([node], 1, 1))
        self.assertEqual(alive[0].peer_ip, "8.8.8.8")
        saved = type(node).from_dict(node.to_dict())
        self.assertEqual(saved.address, "host-1.example.org")
        self.assertEqual(saved.outbound["settings"]["vnext"][0]["address"], "8.8.8.8")
        self.assertEqual(saved.tls_server_name, "host-1.example.org")
        self.assertEqual(saved.key, parse_link(line(1)).key)

    def test_finalists_distinct_and_error_response_is_not_a_speed_measurement(self):
        a, b, c = result(1, "NL"), result(2, "NL", ip="8.8.4.1"), result(3, "JP")
        a.latencies, b.latencies, c.latencies = {}, {}, {}
        a.speed_bps = b.speed_bps = c.speed_bps = 0
        with tempfile.TemporaryDirectory() as d:
            cfg = Settings(Path(d))
            cfg.update(max_candidates=3, test_batch_size=2, finalists=2,
                       targets=[{"url": "https://ok.invalid", "name": "test"}])
            async def alive(*args):
                return [a, b, c]
            class LocalTester:
                def __init__(self, *args):
                    self.ports = {}
                async def start(self, nodes):
                    if len(nodes) > 2:
                        raise ValueError("too many test sockets")
                    self.ports = {n.key: i + 1 for i, n in enumerate(nodes)}
                    return nodes
                async def stop(self):
                    pass
            async def fetch(port, url, *args, **kwargs):
                if url == cfg["speed_url"]:
                    return tester.Fetch(True, 403, 0.001, 99999999)
                return tester.Fetch(True, 200, 0.1)
            nodes = [r.node for r in (a, b, c)]
            with patch("freevpn.tester.tcp_filter", alive), patch("freevpn.tester.TesterXray", LocalTester), \
                    patch("freevpn.tester.curl", fetch):
                final, tested, stats = asyncio.run(tester.find_best(
                    nodes, cfg, Path(d), [n.key for n in nodes], lambda _: 0.2))
            self.assertEqual({r.exit_ip for r in final}, {"8.8.4.1", "8.8.4.3"})
            self.assertEqual(len(tested), 3)
            self.assertEqual(stats["xray_valid"], 3)
            self.assertEqual([r.speed_bps for r in final], [0, 0])

    def test_trace_recheck_rejects_rotating_exit_without_changing_original_identity(self):
        r = result(1, "GB", ip="8.8.8.8")
        async def changed(*args, **kwargs):
            return tester.Fetch(True, 200, 0.1, body="ip=8.8.4.4\nloc=GB\n")
        cfg = {"targets": [{"url": "https://trace.invalid", "trace": True, "name": "trace"}],
               "test_timeout": 2, "exclude_countries": []}
        with patch("freevpn.tester.curl", changed):
            self.assertTrue(asyncio.run(tester.check_targets(r, 1, cfg)))
        self.assertEqual(r.exit_ip, "8.8.8.8")

    def test_published_candidates_require_second_success_even_outside_speed_finalists(self):
        a,b = result(1, "IT"), result(2, "GB")
        with tempfile.TemporaryDirectory() as d:
            cfg = Settings(Path(d))
            cfg.update(max_candidates=2, test_batch_size=2, finalists=1,
                       targets=[{"url": "https://trace.invalid", "name": "trace", "trace": True}])
            async def alive(*args):
                return [a,b]
            class LocalTester:
                def __init__(self,*args):
                    self.ports = {}
                async def start(self,nodes):
                    self.ports = {n.key: 1 if n.key==a.node.key else 2 for n in nodes}
                    return nodes
                async def stop(self):
                    pass
            seen=0
            async def fetch(port, url, *args, **kwargs):
                nonlocal seen
                if url == cfg["speed_url"]:
                    return tester.Fetch(True, 200, 0.1, 2000000)
                if port == 2:
                    seen += 1
                    if seen > 1:
                        return tester.Fetch(False)
                    return tester.Fetch(True, 200, 0.5, body="ip=8.8.4.2\nloc=GB\n")
                return tester.Fetch(True, 200, 0.01, body="ip=8.8.4.1\nloc=IT\n")
            with patch("freevpn.tester.tcp_filter", alive), patch("freevpn.tester.TesterXray", LocalTester), \
                    patch("freevpn.tester.curl", fetch):
                final, tested, stats = asyncio.run(tester.find_best(
                    [a.node,b.node],cfg,Path(d),[a.node.key,b.node.key],lambda _: 0.2))
            self.assertEqual([r.country for r in tested if not r.error], ["IT"])
            self.assertEqual([r.country for r in final], ["IT"])
            self.assertEqual(stats["confirmed_exits"], 1)

    def test_recheck_drops_an_exit_that_only_passes_the_trace_endpoint(self):
        node = result(1, "GB")
        with tempfile.TemporaryDirectory() as d:
            cfg = Settings(Path(d))
            cfg.update(max_candidates=1, finalists=0, targets=[
                {"url": "https://trace.invalid", "name": "trace", "trace": True},
                {"url": "https://video.invalid", "name": "video", "ok": [204]},
            ])

            async def alive(*args):
                return [node]

            async def start(instance, nodes):
                instance.ports = {node.node.key: 1}
                return nodes

            checks = 0

            async def fetch(port, url, *args, **kwargs):
                nonlocal checks
                if url == "https://trace.invalid":
                    return tester.Fetch(True, 200, 0.1, body="ip=8.8.4.1\nloc=GB\n")
                checks += 1
                return tester.Fetch(True, 204 if checks == 1 else 503, 0.2)

            with patch("freevpn.tester.tcp_filter", alive), patch.object(tester.TesterXray, "start", start), \
                    patch("freevpn.tester.curl", fetch):
                _, tested, stats = asyncio.run(tester.find_best(
                    [node.node], cfg, Path(d), [node.node.key], lambda _: 0.2))
            self.assertEqual(stats["stage_a_passed"], 1)
            self.assertEqual(tested[0].error, "video: 503")
            self.assertEqual(stats["confirmed_exits"], 0)
