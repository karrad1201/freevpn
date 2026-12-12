import pathlib
import subprocess
import sys
import tempfile
import unittest

from freevpn.settings import Settings


class CommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        if not pathlib.Path(Settings(self.root).xray_bin).is_file():
            self.skipTest("local Xray binary required")

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "freevpn", "--data", str(self.root), *args],
                              capture_output=True, check=True, text=True, timeout=15).stdout

    def test_init_is_idempotent_and_does_not_log_credentials(self):
        args = ("init", "--address", "vpn.example.org")
        output = self.cli(*args)
        cfg = Settings(self.root)
        self.assertTrue(cfg["sub_token"])
        self.assertNotIn(cfg["sub_token"], output)
        self.assertNotIn(cfg["uuid"], output)
        self.assertEqual(cfg.path.stat().st_mode & 0o077, 0)
        self.cli(*args)
        self.assertEqual(Settings(self.root)["uuid"], cfg["uuid"])
        self.assertEqual(Settings(self.root)["sub_token"], cfg["sub_token"])
        self.assertEqual(Settings(self.root)["sub_bind"], "127.0.0.1")
        proc = subprocess.run([cfg.xray_bin, "run", "-test", "-c", str(self.root / "server.json")],
                              capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0)

    def test_link_uses_public_https_base_instead_of_backend_http_port(self):
        cfg = Settings(self.root)
        cfg.save_user(sub_token="placeholder", server_address="vpn.example.org",
                      sub_base_url="https://web.example.org/")
        output = self.cli("link")
        self.assertIn("https://web.example.org/sub/placeholder", output)
        self.assertIn("https://web.example.org/status/placeholder", output)
        self.assertNotIn("http://", output)

    def test_link_defaults_to_local_subscription_for_a_fresh_install(self):
        self.cli("init", "--address", "vpn.example.org")
        output = self.cli("link")
        self.assertIn("http://127.0.0.1:2096/sub/", output)
        self.assertNotIn("http://vpn.example.org:2096", output)
