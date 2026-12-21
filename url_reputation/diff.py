"""Historical re-scan diff (pure, no I/O)."""

from __future__ import annotations

from typing import Any


def _listed(result: dict[str, Any]) -> list[str]:
    return sorted(
        s["name"] for s in result.get("sources", []) if isinstance(s, dict) and s.get("listed")
    )


def compute_diff(previous: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any]:
    if not previous:
        return {
            "has_previous": False,
            "previous_checked_at": None,
            "previous_risk_score": None,
            "score_delta": None,
            "previous_verdict": None,
            "verdict_changed": False,
            "newly_listed": [],
            "delisted": [],
        }
    prev_listed = sorted(previous.get("listed_sources") or [])
    cur_listed = _listed(current)
    return {
        "has_previous": True,
        "previous_checked_at": previous.get("checked_at"),
        "previous_risk_score": previous.get("risk_score"),
        "score_delta": int(current.get("risk_score", 0) or 0)
        - int(previous.get("risk_score", 0) or 0),
        "previous_verdict": previous.get("verdict"),
        "verdict_changed": current.get("verdict") != previous.get("verdict"),
        "newly_listed": sorted(set(cur_listed) - set(prev_listed)),
        "delisted": sorted(set(prev_listed) - set(cur_listed)),
    }
