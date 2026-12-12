"""Bounded subscription downloads. Keep the last usable copy of each list."""

from __future__ import annotations

import base64
import hashlib
import logging
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Iterator

from .links import parse_link

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
MAX_BYTES = 24 * 1024 * 1024
MAX_LINE = 16 * 1024


def _lines(path: Path) -> Iterator[str]:
    with path.open("rb") as stream:
        for line in stream:
            if len(line) <= MAX_LINE:
                yield line.decode("utf-8", "replace").strip().lstrip("\ufeff")


def _download(url: str, cache: Path, timeout: float, max_bytes: int) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with tempfile.NamedTemporaryFile(dir=cache.parent, delete=False) as out:
        tmp = Path(out.name)
    try:
        size = 0
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as stream:
            while chunk := resp.read(128 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("list too large")
                stream.write(chunk)
            expected = resp.headers.get("Content-Length")
            if expected and size != int(expected):
                raise ValueError("truncated list")
        # A few providers return the entire subscription in a single base64 envelope.
        with tmp.open("rb") as stream:
            prefix = stream.read(MAX_LINE)
        if b"://" not in prefix:
            encoded = b"".join(tmp.read_bytes().split())
            tmp.write_bytes(base64.b64decode(encoded + b"=" * (-len(encoded) % 4),
                                             altchars=b"-_", validate=True))
        if not any(parse_link(line) for line in _lines(tmp)):
            raise ValueError("no usable links")
        tmp.replace(cache)
        log.info("refreshed source %s: %d bytes", cache.stem, size)
    finally:
        tmp.unlink(missing_ok=True)


def fetch_lines(urls: list[str], cache_dir: Path, timeout: float = 20, *, ttl: float = 0,
                max_bytes: int = MAX_BYTES) -> Iterator[Iterator[str]]:
    """One lazy line iterator per source, preserving ordering even on a failed fetch."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    for url in urls:
        cache = cache_dir / (hashlib.sha1(url.encode()).hexdigest()[:16] + ".txt")
        try:
            if not cache.exists() or time.time() - cache.stat().st_mtime >= ttl:
                _download(url, cache, timeout, max_bytes)
        except (OSError, ValueError, TimeoutError) as exc:
            # URLs may contain private subscription tokens. Log only the local cache ID.
            log.warning("source %s: %s (%s), %s", cache.stem, type(exc).__name__,
                        getattr(exc, "code", "-"), "using cache" if cache.exists() else "no cache")
        yield _lines(cache) if cache.exists() and cache.stat().st_size <= max_bytes else iter(())
