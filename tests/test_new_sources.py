from unittest.mock import MagicMock, patch

from url_reputation.feed_cache import FeedCache
from url_reputation.sources import dns_sinkhole, openphish


def test_openphish_exact_match(tmp_path):
    cache = FeedCache(tmp_path)
    cache._write(
        "openphish",
        openphish.FEED_URL,
        frozenset(["https://evil.test/login"]),
        MagicMock(headers={}),
    )
    result = openphish.check("https://evil.test/login", "evil.test", cache=cache)
    assert result["listed"] is True
    assert openphish.check("https://evil.test/other", "evil.test", cache=cache)["listed"] is False


def test_dns_sinkhole_ip_literal():
    assert dns_sinkhole.check("https://1.2.3.4/", "1.2.3.4")["listed"] is False


def test_dns_sinkhole_blocked():
    with (
        patch.object(dns_sinkhole, "_blocked_by_quad9", return_value=True),
        patch.object(dns_sinkhole, "_blocked_by_cloudflare", return_value=False),
    ):
        assert dns_sinkhole.check("https://x.test/", "x.test")["details"]["blocked_by"] == ["quad9"]


def test_feed_cache_stale_on_error(tmp_path):
    cache = FeedCache(tmp_path)
    cache._write(
        "openphish", openphish.FEED_URL, frozenset(["https://a.test"]), MagicMock(headers={})
    )
    with patch("urllib.request.urlopen", side_effect=RuntimeError("net")):
        snap = cache.get_feed("openphish", openphish.FEED_URL, ttl_seconds=0)
    assert snap.stale is True and "https://a.test" in snap.lines
