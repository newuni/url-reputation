import sqlite3
from pathlib import Path

from url_reputation.cache import Cache
from url_reputation.diff import compute_diff


def _res(score, verdict, listed):
    return {
        "checked_at": "t",
        "risk_score": score,
        "verdict": verdict,
        "sources": [{"name": n, "listed": True} for n in listed],
    }


def test_compute_diff_first_and_changes():
    assert compute_diff(None, _res(10, "CLEAN", []))["has_previous"] is False
    d = compute_diff(
        {"checked_at": "old", "risk_score": 10, "verdict": "CLEAN", "listed_sources": ["dnsbl"]},
        _res(40, "LOW_RISK", ["openphish"]),
    )
    assert d["score_delta"] == 30 and d["verdict_changed"] is True
    assert d["newly_listed"] == ["openphish"] and d["delisted"] == ["dnsbl"]


def test_history_retention(tmp_path: Path):
    c = Cache(str(tmp_path / "c.sqlite"))
    for i in range(25):
        c.record_snapshot("ex.com", _res(i, "CLEAN", []))
    assert c.get_latest_snapshot("ex.com")["risk_score"] == 24
    with sqlite3.connect(c.path) as con:
        assert con.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0] == 20
