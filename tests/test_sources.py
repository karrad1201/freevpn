import base64
import logging
import os
import tempfile
import unittest
from pathlib import Path

from freevpn import sources
from freevpn.links import parse_link
from freevpn.settings import DEFAULTS, Settings

LINK = "vless://test@server.example.com:443?security=tls"


def read_feeds(*args, **kwargs):
    return [list(lines) for lines in sources.fetch_lines(*args, **kwargs)]


class SourcesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.src = self.root / "source.txt"
        self.src.write_text(LINK)
        self.cache = self.root / "cache"

    def test_independent_feeds_replace_single_retired_publisher(self):
        self.assertGreaterEqual(len({url.split("/")[3] for url in DEFAULTS["sources"]}), 4)
        self.assertTrue(all(url.startswith("https://") for url in DEFAULTS["sources"]))

    def test_never_replace_cached_servers_with_empty_garbage_or_oversized_downloads(self):
        urls = [self.src.as_uri()]
        self.assertEqual(read_feeds(urls, self.cache), [[LINK]])
        for data in (b"", b"<html>not a feed</html>", b"vless://bad", b"z" * 2048):
            self.src.write_bytes(data)
            with self.assertLogs("freevpn.sources", level=logging.WARNING):
                lines = read_feeds(urls, self.cache, max_bytes=1024)
            self.assertEqual(lines, [[LINK]])
        self.src.unlink()
        with self.assertLogs("freevpn.sources", level=logging.WARNING):
            lines = read_feeds(urls, self.cache)
        self.assertEqual(lines, [[LINK]])
        caches = list(self.cache.iterdir())
        self.assertEqual(len(caches), 1)
        self.assertEqual(caches[0].stat().st_mode & 0o077, 0)

    def test_cache_ttl_skips_large_redownloads_until_expiration(self):
        urls = [self.src.as_uri()]
        read_feeds(urls, self.cache)
        self.src.write_text(LINK.replace("server", "new"))
        self.assertEqual(read_feeds(urls, self.cache, ttl=300), [[LINK]])
        for path in self.cache.iterdir():
            os.utime(path, (0, 0))
        self.assertEqual(read_feeds(urls, self.cache, ttl=300), [[self.src.read_text()]])

    def test_base64_and_plain_text_lists_can_coexist(self):
        encoded = self.root / "encoded.txt"
        encoded.write_bytes(base64.b64encode((LINK + "\n").encode()).rstrip(b"="))
        self.assertEqual(read_feeds([encoded.as_uri(), self.src.as_uri()], self.cache),
                         [[LINK], [LINK]])

    def test_no_cache_failure_keeps_source_order_and_custom_source_list(self):
        Settings(self.root).save_user(sources=[(self.root / "absent").as_uri(), self.src.as_uri()])
        with self.assertLogs("freevpn.sources", level=logging.WARNING):
            lines = read_feeds(Settings(self.root)["sources"], self.cache)
        self.assertEqual(lines, [[], [LINK]])

    def test_private_address_literals_are_not_candidates(self):
        for addr in ["127.0.0.1", "127.1", "169.254.169.254", "0177.0.0.1", "224.0.0.1",
                     "localhost.local", "[::1]", "[ff02::1]"]:
            with self.subTest(addr=addr):
                self.assertIsNone(parse_link(LINK.replace("server.example.com", addr)))
