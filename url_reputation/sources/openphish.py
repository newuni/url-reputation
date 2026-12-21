"""OpenPhish community feed. No API key; URL never leaves the machine."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlparse

from ..feed_cache import FeedCache

FEED_URL = "https://openphish.com/feed.txt"


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if path == "/":
        path = ""
    return f"{parsed.scheme.lower()}://{host}{path}"


def check(url: str, domain: str, timeout: int = 30, cache: FeedCache | None = None) -> dict:
    try:
        snapshot = (cache or FeedCache()).get_feed("openphish", FEED_URL, ttl_seconds=21600)
        normalized = {normalize_url(line) for line in snapshot.lines}
        listed = normalize_url(url) in normalized
        host_matches = sum(
            1 for line in normalized if (urlparse(line).hostname or "").lower() == domain.lower()
        )
        return {
            "listed": listed,
            "details": {
                "host_matches_in_feed": host_matches,
                "stale": snapshot.stale,
                "from_cache": snapshot.from_cache,
                "fetched_at": datetime.fromtimestamp(snapshot.fetched_at, UTC).isoformat(),
            },
        }
    except Exception as exc:
        return {"listed": False, "details": {"error": str(exc)}}
