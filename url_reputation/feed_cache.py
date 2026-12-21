"""Disk cache for downloadable feeds (OpenPhish, Tranco...).

Independent of cache.sqlite / --cache: a feed should not be fetched on
every CLI run. Atomic writes, conditional HTTP, stale-on-error.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class FeedSnapshot:
    lines: frozenset[str]
    fetched_at: float
    stale: bool
    from_cache: bool


def default_feeds_dir() -> Path:
    base = os.getenv("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "url-reputation" / "feeds"


class FeedCache:
    def __init__(self, cache_dir: Path | None = None) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir else default_feeds_dir()
        self._mem: dict[tuple[str, float], FeedSnapshot] = {}

    def _paths(self, name: str) -> tuple[Path, Path]:
        return self.cache_dir / f"{name}.txt", self.cache_dir / f"{name}.meta.json"

    def _load(self, name: str) -> FeedSnapshot | None:
        data_path, meta_path = self._paths(name)
        try:
            meta: dict[str, Any] = json.loads(meta_path.read_text())
            lines = frozenset(
                line.strip() for line in data_path.read_text().splitlines() if line.strip()
            )
            return FeedSnapshot(lines, float(meta.get("fetched_at", 0)), False, True)
        except Exception:
            return None

    def get_feed(
        self,
        name: str,
        url: str,
        *,
        ttl_seconds: int = 21600,
        timeout: float = 10.0,
        force_refresh: bool = False,
    ) -> FeedSnapshot:
        cached = self._load(name)
        if cached and not force_refresh and time.time() - cached.fetched_at < ttl_seconds:
            return cached
        headers: dict[str, str] = {}
        if cached:
            meta_path = self._paths(name)[1]
            try:
                meta = json.loads(meta_path.read_text())
                if meta.get("etag"):
                    headers["If-None-Match"] = meta["etag"]
                if meta.get("last_modified"):
                    headers["If-Modified-Since"] = meta["last_modified"]
            except Exception:
                pass
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if getattr(resp, "status", 200) == 304 and cached:
                    return cached
                body = resp.read().decode()
                lines = frozenset(
                    line.strip() for line in body.splitlines() if line.strip()
                )
                self._write(name, url, lines, resp)
                return FeedSnapshot(lines, time.time(), False, False)
        except Exception:
            if cached:
                return FeedSnapshot(cached.lines, cached.fetched_at, True, True)
            raise

    def _write(self, name: str, url: str, lines: frozenset[str], resp: Any) -> None:
        data_path, meta_path = self._paths(name)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", dir=self.cache_dir, delete=False
        ) as tmp:
            tmp.write("\n".join(sorted(lines)))
            tmp_path = tmp.name
        os.replace(tmp_path, data_path)
        meta = {
            "url": url,
            "fetched_at": time.time(),
            "etag": resp.headers.get("ETag"),
            "last_modified": resp.headers.get("Last-Modified"),
            "entry_count": len(lines),
        }
        with tempfile.NamedTemporaryFile(
            "w", dir=self.cache_dir, delete=False
        ) as tmp:
            tmp.write(json.dumps(meta))
            tmp_path = tmp.name
        os.replace(tmp_path, meta_path)
