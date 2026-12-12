import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

from freevpn.app import App
from freevpn.links import parse_link
from freevpn.tester import Result


def result(num, country, ip=None, ms=50):
    node = parse_link(f"vless://test-{num}@provider-{num}.example.org:443?security=tls")
    return Result(node, latencies={"target": [ms / 1000]}, speed_bps=1_000_000,
                  exit_ip=ip or f"8.8.4.{num}", country=country)


def make_app(directory):
    app = App(Path(directory))
    app.cfg.update(uuid="8e852dba-0326-4b54-8341-b2a943611aa3",
                   server_address="vpn.example.org", self_sni="vpn.example.org",
                   reality_private_key="B" * 43, reality_public_key="A" * 43, reality_short_id="1234",
                   xhttp_path="/vpn", sub_token="test-token")
    return app


class CatalogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = make_app(directory.name)

    def test_best_is_first_and_retains_existing_client_settings(self):
        links = self.app.subscription_links()
        first = urlsplit(links[0])
        self.assertEqual(unquote(first.fragment), "Лучший сервер")
        self.assertEqual(first.username, "8e852dba-0326-4b54-8341-b2a943611aa3")
        self.assertEqual(first.hostname, "vpn.example.org")
        self.assertIn("type=xhttp", first.query)
        self.assertIn("fp=edge", first.query)
        self.assertTrue(any("fp=ios" in link for link in links))
        self.assertTrue(any("type=tcp" in link for link in links))
        self.assertEqual(len({link.partition("#")[0] for link in links}), len(links))

    def test_automatic_failover_uses_distinct_exit_ips(self):
        fast = result(1, "NL")
        alias = result(2, "NL", ip=fast.exit_ip)
        backup = result(3, "FR")
        alternate = result(4, "ES")
        chosen = self.app.choose([fast, alias, backup], [fast, alias, backup, alternate])
        self.assertEqual([r.exit_ip for r in chosen], ["8.8.4.1", "8.8.4.3", "8.8.4.4"])

    def test_manual_choices_cover_countries_before_repeats_and_reject_bad_exits(self):
        self.app.cfg["manual_slots"] = 4
        failed = result(7, "PL")
        failed.error = "unstable"
        ordered = [failed, result(8, "RU"), result(9, "DE", ip="127.0.0.1"),
                   result(10, "?!"), result(1, "DE"), result(5, "DE", ip="8.8.4.1"),
                   result(2, "DE"), result(3, "DE"), result(4, "FR"), result(6, "JP")]
        catalog = self.app.select_manual(ordered)
        self.assertEqual({row["result"]["exit_ip"] for row in catalog},
                         {"8.8.4.1", "8.8.4.2", "8.8.4.4", "8.8.4.6"})
        self.app.state.data["manual"] = catalog
        links = self.app.subscription_links()
        creds = {urlsplit(link).username for link in links}
        self.assertEqual(len(creds), 5)
        for link in links:
            self.assertEqual(urlsplit(link).hostname, "vpn.example.org")
            self.assertNotIn("provider-", link)
        self.assertTrue(any("🇯🇵" in unquote(link) for link in links))

    def test_manual_selection_stays_with_exit_across_reranking_and_restart(self):
        old = [result(1, "DE"), result(2, "DE"), result(3, "JP")]
        rows = self.app.select_manual(old)
        self.app.state.data["manual"] = rows
        self.app.state.save()
        revived = make_app(self.app.data_dir)
        new = revived.select_manual([old[1], result(4, "FR"), old[0]])
        previous = {r["result"]["exit_ip"]: r["route"] for r in rows}
        routes = {r["result"]["exit_ip"]: r["route"] for r in new}
        self.assertEqual(routes["8.8.4.1"], previous["8.8.4.1"])
        self.assertEqual(routes["8.8.4.2"], previous["8.8.4.2"])
        self.assertNotIn(routes["8.8.4.4"], previous.values())
        self.assertNotIn(0x4b54, routes.values())

    def test_many_real_choices_can_be_published(self):
        self.app.cfg["manual_slots"] = 48
        catalog = self.app.select_manual([result(i, "NL" if i % 2 else "US") for i in range(1, 80)])
        self.app.state.data["manual"] = catalog
        links = self.app.subscription_links()
        self.assertEqual(len(set(urlsplit(link).username for link in links)), 49)
        self.assertEqual(len(set(unquote(urlsplit(link).fragment) for link in links)), len(links))

    def test_healthy_manual_exits_survive_faster_newcomers_with_a_full_catalog(self):
        self.app.cfg["manual_slots"] = 3
        old = [result(1, "DE"), result(2, "DE"), result(3, "JP")]
        current = self.app.select_manual(old)
        self.app.state.data["manual"] = current
        newer = [result(4, "DE", ms=20), result(5, "JP", ms=20)]
        refreshed = self.app.select_manual(newer + old[::-1])
        self.assertEqual(refreshed, current)

        # A failed exit is replaced in the same slot. A newly available country
        # still gets a turn before any country receives a second slot.
        old[0].error = "timeout"
        replaced = self.app.select_manual(newer + old)
        self.assertEqual(replaced[0]["result"]["exit_ip"], newer[0].exit_ip)
        self.assertEqual(replaced[0]["route"], current[0]["route"])
        self.assertEqual(replaced[1:], current[1:])
        expanded = self.app.select_manual(newer + old + [result(6, "FI")])
        self.assertEqual([m["result"]["country"] for m in expanded], ["DE", "FI", "JP"])

    def test_sticky_disabled_selects_the_fastest_valid_exit_for_a_country(self):
        self.app.cfg.update(manual_slots=1, sticky=False)
        old, fast = result(1, "GB"), result(2, "GB", ms=20)
        self.app.state.data["manual"] = self.app.select_manual([old])
        self.assertEqual(self.app.select_manual([fast, old])[0]["result"]["exit_ip"], fast.exit_ip)

    def test_pinned_outbound_survives_state_roundtrip(self):
        node = parse_link("trojan://demo@node.example.net:443?allowInsecure=1")
        node.pin_cert("ab" * 32)
        revived = type(node).from_dict(node.to_dict())
        self.assertEqual(revived.key, node.key)
        self.assertEqual(revived.outbound, node.outbound)
        self.assertTrue(revived.insecure_tls)
