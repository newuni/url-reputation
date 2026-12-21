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


def test_markdown_diff_render():
    from url_reputation.markdown import to_markdown_single

    out = to_markdown_single(
        {
            "indicator": {
                "input": "ex.com",
                "type": "domain",
                "canonical": "ex.com",
                "domain": "ex.com",
            },
            "verdict": "CLEAN",
            "risk_score": 0,
            "checked_at": "t",
            "sources": [{"name": "dnsbl", "status": "ok", "listed": False}],
            "diff": {
                "has_previous": True,
                "previous_checked_at": "old",
                "previous_risk_score": 10,
                "score_delta": -10,
                "previous_verdict": "LOW_RISK",
                "verdict_changed": True,
                "newly_listed": [],
                "delisted": ["dnsbl"],
            },
        }
    )
    assert "## Diff" in out and "delisted" in out.lower()


def test_migration_old_cache(tmp_path: Path):
    import sqlite3

    p = tmp_path / "old.sqlite"
    with sqlite3.connect(p) as con:
        con.execute(
            "CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL)"
        )
        con.commit()
    c = Cache(str(p))
    assert c.get_latest_snapshot("ex.com") is None
