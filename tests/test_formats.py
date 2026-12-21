import csv
import io

from url_reputation.output import to_csv, to_stix


def _r(**kw):
    base = {
        "url": "https://example.com",
        "indicator": {"canonical": "https://example.com", "type": "url"},
        "risk_score": 10,
        "verdict": "CLEAN",
        "checked_at": "2026-12-21T00:00:00+00:00",
        "sources": [{"name": "openphish", "listed": False}, {"name": "dnsbl", "listed": True}],
        "source_metadata": {"openphish": {"stale": True, "confidence": "medium"}},
    }
    base.update(kw)
    return base


def test_csv_header_and_rows():
    rows = list(csv.DictReader(io.StringIO(to_csv([_r()]))))
    assert rows[0]["indicator"] == "https://example.com"
    assert rows[0]["listed_sources"] == "dnsbl"
    assert rows[0]["stale_sources"] == "openphish"


def test_csv_batch_single_header():
    out = to_csv([_r(), _r()])
    assert out.count("indicator,indicator_type") == 1 and len(out.strip().splitlines()) == 3


def test_stix_bundle():
    bundle = to_stix([_r()])
    assert bundle["type"] == "bundle"
    ind = [o for o in bundle["objects"] if o["type"] == "indicator"][0]
    assert ind["pattern"] == "[url:value = 'https://example.com']"
    assert ind["created"].endswith("Z") and ind["confidence"] == 60
    assert ind["created_by_ref"].startswith("identity--")
