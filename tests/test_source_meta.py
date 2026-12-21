from datetime import UTC, datetime

from url_reputation.source_meta import BASE_CONFIDENCE, SIGNAL_TYPES, source_metadata
from url_reputation.sources import openphish


def test_all_sources_have_signal_and_confidence():
    for name in SIGNAL_TYPES:
        assert name in BASE_CONFIDENCE
        assert source_metadata(name)["signal_type"] == SIGNAL_TYPES[name]


def test_stale_downgrades_confidence():
    meta = source_metadata("openphish", {"details": {"stale": True, "from_cache": True}})
    assert meta["confidence"] == "medium" and meta["stale"] is True and meta["from_cache"] is True


def test_live_defaults():
    meta = source_metadata("dnsbl")
    assert meta["from_cache"] is False and meta["stale"] is False and meta["confidence"] == "medium"


class _FakeCache:
    def get_feed(self, name, url, **kw):
        return type(
            "S", (), {"lines": frozenset(), "fetched_at": 0.0, "stale": True, "from_cache": True}
        )()


def test_openphish_propagates_feed_meta():
    result = openphish.check("https://x.test", "x.test", cache=_FakeCache())
    assert result["details"]["stale"] is True
    assert result["details"]["fetched_at"] == datetime.fromtimestamp(0.0, UTC).isoformat()
