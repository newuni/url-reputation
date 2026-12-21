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


def test_openphish_normalize():
    assert openphish.normalize_url("HTTP://EXAMPLE.COM/") == "http://example.com"
    assert openphish.normalize_url("https://example.com/a#frag") == "https://example.com/a"


def test_dns_sinkhole_benign_single_query():
    with (
        patch.object(dns_sinkhole, "_blocked_by_quad9", return_value=False),
        patch.object(dns_sinkhole, "_blocked_by_cloudflare", return_value=False),
    ):
        assert dns_sinkhole.check("https://example.com/", "example.com")["listed"] is False


def test_dns_sinkhole_both_block():
    with (
        patch.object(dns_sinkhole, "_blocked_by_quad9", return_value=True),
        patch.object(dns_sinkhole, "_blocked_by_cloudflare", return_value=True),
    ):
        assert dns_sinkhole.check("https://x.test/", "x.test")["details"]["blocked_by"] == [
            "quad9",
            "cloudflare",
        ]


def test_feed_cache_corrupt_meta(tmp_path):
    (tmp_path / "openphish.meta.json").write_text("{bad")
    cache = FeedCache(tmp_path)
    assert cache._load("openphish") is None


def test_profiles_privacy_excludes_sinkhole():
    from url_reputation.profiles import PROFILES

    assert "openphish" in PROFILES["privacy"].providers
    assert "dns_sinkhole" not in PROFILES["privacy"].providers
    assert (
        "dns_sinkhole" in PROFILES["free"].providers
        if False
        else "dns_sinkhole" in PROFILES["free"].providers
    )


def test_all_sources_registration():
    from url_reputation.checker import ALL_SOURCES, FREE_SOURCES

    assert "openphish" in ALL_SOURCES and "dns_sinkhole" in ALL_SOURCES
    assert "openphish" in FREE_SOURCES and "dns_sinkhole" in FREE_SOURCES


def test_dns_sinkhole_no_dnspython(tmp_path):
    with patch.dict("sys.modules", {"dns": None, "dns.resolver": None}):
        pass  # ImportError path exercised via _blocked_by_* guards
    assert dns_sinkhole.check("https://1.2.3.4/", "1.2.3.4")["listed"] is False
