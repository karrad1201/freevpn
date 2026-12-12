import base64
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from tests.test_catalog import make_app, result


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = make_app(directory.name)
        self.app.cfg.update(sources=[], sub_port=0)
        self.a, self.b = result(1, "GB"), result(2, "JP")

    def exchange(self, passed, api_ok=True):
        async def measured(*args):
            return passed[:1], passed, {"stage_a_passed": len(passed)}
        with patch("freevpn.app.tester.find_best", measured), \
                patch.object(self.app.api, "apply", side_effect=None if api_ok else RuntimeError("offline")), \
                patch.object(self.app.api, "override"):
            self.app.run_round()

    def test_round_publishes_all_verified_choices_after_apply(self):
        self.exchange([self.a, self.b])
        st = json.loads(self.app.state.path.read_text())
        self.assertEqual(len(st["manual"]), 2)
        self.assertEqual(st["last_round"]["stats"]["manual_count"], 2)
        self.assertEqual(st["last_round"]["stats"]["countries"], 2)
        self.assertEqual(make_app(self.app.data_dir).subscription_links(), self.app.subscription_links())

    def test_api_failure_keeps_previous_subscription_and_restart_config(self):
        self.exchange([self.a])
        original = self.app.subscription_links()
        cfg = self.app.server_json.read_bytes()
        with self.assertLogs("freevpn.app", level="ERROR"):
            self.exchange([self.b], api_ok=False)
        self.assertEqual(self.app.state.best()["country"], "GB")
        self.assertEqual(self.app.subscription_links(), original)
        self.assertEqual(self.app.server_json.read_bytes(), cfg)
        self.assertFalse(self.app.state.data["last_round"]["stats"]["applied"])

    def test_empty_round_does_not_replace_the_last_working_set(self):
        self.exchange([self.a, self.b])
        saved = self.app.subscription_links()
        with self.assertLogs("freevpn.app", level="WARNING"):
            self.exchange([])
        self.assertEqual(self.app.subscription_links(), saved)
        self.assertEqual(self.app.state.best()["country"], "GB")

    def test_http_delivers_one_best_and_two_manual_routes_behind_token(self):
        self.exchange([self.a, self.b])
        httpd = self.app.http_server()
        self.addCleanup(httpd.server_close)
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(httpd.shutdown)
        origin = f"http://127.0.0.1:{httpd.server_port}"
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with client.open(origin + "/sub/test-token?refresh=1", timeout=2) as res:
            self.assertEqual(res.headers["profile-update-interval"], "1")
            links = base64.b64decode(res.read(), validate=True).decode().splitlines()
            labels = [unquote(urlsplit(link).fragment) for link in links]
            self.assertEqual(labels[0], "Лучший сервер")
            self.assertEqual(labels.count("Лучший сервер"), 1)
            self.assertEqual(len(set(urlsplit(link).username for link in links)), 3)
        with client.open(origin + "/status/test-token", timeout=2) as res:
            status = json.load(res)
            self.assertEqual([x["country"] for x in status["manual"]], ["GB", "JP"])
            self.assertNotIn("test-1", json.dumps(status))
            self.assertNotIn("test-token", json.dumps(status))
        for path in ["/sub/bad", "/status/other", "/sub/test-token/hack"]:
            with self.assertRaises(urllib.error.HTTPError) as err:
                client.open(origin + path, timeout=1)
            self.assertEqual(err.exception.code, 404)
            err.exception.close()
