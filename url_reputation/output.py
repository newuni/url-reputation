"""Output helpers (SARIF, verdict severity, exit codes)."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, datetime
from typing import Any

_VERDICT_ORDER = ["CLEAN", "LOW_RISK", "MEDIUM_RISK", "HIGH_RISK", "ERROR"]


def verdict_level(v: str) -> int:
    try:
        return _VERDICT_ORDER.index(v)
    except ValueError:
        return _VERDICT_ORDER.index("ERROR")


def worst_verdict(a: str, b: str) -> str:
    return a if verdict_level(a) >= verdict_level(b) else b


def exit_code_from_verdict(verdict: str, *, fail_on: str | None) -> int:
    # Default: always 0
    if fail_on is None:
        return 0 if verdict != "ERROR" else 2

    if verdict_level(verdict) >= verdict_level(fail_on):
        return 1

    return 0 if verdict != "ERROR" else 2


def exit_code_from_results(results: list[dict[str, Any]], *, fail_on: str | None) -> int:
    worst = "CLEAN"
    for r in results:
        worst = worst_verdict(worst, r.get("verdict", "ERROR"))
    return exit_code_from_verdict(worst, fail_on=fail_on)


def to_sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Minimal SARIF 2.1.0 output."""

    sarif_results = []
    for r in results:
        url = r.get("url") or r.get("indicator", {}).get("input")
        verdict = r.get("verdict", "ERROR")
        score = r.get("risk_score", 0)

        level = "note"
        if verdict in ("LOW_RISK",):
            level = "warning"
        elif verdict in ("MEDIUM_RISK", "HIGH_RISK", "ERROR"):
            level = "error"

        sarif_results.append(
            {
                "ruleId": "url-reputation",
                "level": level,
                "message": {"text": f"{verdict} ({score}/100) for {url}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": url or ""},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "url-reputation",
                        "informationUri": "https://github.com/newuni/url-reputation",
                        "rules": [
                            {
                                "id": "url-reputation",
                                "name": "URL Reputation",
                                "shortDescription": {"text": "Unified URL/domain reputation check"},
                            }
                        ],
                    }
                },
                "results": sarif_results,
            }
        ],
    }


CSV_HEADER = [
    "indicator",
    "indicator_type",
    "risk_score",
    "verdict",
    "listed_sources",
    "checked_at",
    "stale_sources",
]


def _indicator_of(r: dict[str, Any]) -> tuple[str, str]:
    ind = r.get("indicator") or {}
    value = ind.get("canonical") or r.get("url") or r.get("domain") or ""
    itype = ind.get("type") or "domain"
    if itype == "url":
        itype = "url"
    elif itype in ("ipv4", "ipv6"):
        itype = itype
    else:
        itype = "domain"
    return str(value), itype


def to_csv(results: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_HEADER)
    for r in results:
        value, itype = _indicator_of(r)
        listed = sorted(
            s["name"] for s in r.get("sources", []) if isinstance(s, dict) and s.get("listed")
        )
        stale = sorted(
            n
            for n, m in (r.get("source_metadata") or {}).items()
            if isinstance(m, dict) and m.get("stale")
        )
        w.writerow(
            [
                value,
                itype,
                r.get("risk_score", 0),
                r.get("verdict", "ERROR"),
                ";".join(listed),
                r.get("checked_at", ""),
                ";".join(stale),
            ]
        )
    return buf.getvalue()


def _stix_pattern(value: str, itype: str) -> str:
    esc = value.replace("\\", "\\\\").replace("'", "\\'")
    if itype == "url":
        return f"[url:value = '{esc}']"
    if itype in ("ipv4", "ipv6"):
        return f"[{itype}-addr:value = '{esc}']"
    return f"[domain-name:value = '{esc}']"


def to_stix(results: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'url-reputation')}"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "url-reputation",
            "identity_class": "system",
        }
    ]
    for r in results:
        value, itype = _indicator_of(r)
        meta = r.get("source_metadata") or {}
        listed = sorted(
            s["name"] for s in r.get("sources", []) if isinstance(s, dict) and s.get("listed")
        )
        conf = 0
        for m in meta.values():
            if isinstance(m, dict):
                conf = max(
                    conf, {"high": 85, "medium": 60, "low": 30}.get(str(m.get("confidence")), 0)
                )
        verdict = r.get("verdict", "ERROR")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "valid_from": now,
                "created_by_ref": identity_id,
                "pattern_type": "stix",
                "pattern": _stix_pattern(value, itype),
                "indicator_types": ["benign"] if verdict == "CLEAN" else ["malicious-activity"],
                "confidence": conf,
                "labels": [f"verdict:{verdict}", f"risk-score:{r.get('risk_score', 0)}"]
                + [f"source:{n}" for n in listed]
                + (
                    ["stale-feed"]
                    if any(isinstance(m, dict) and m.get("stale") for m in meta.values())
                    else []
                ),
                "description": f"{verdict} ({r.get('risk_score', 0)}/100) for {value}",
            }
        )
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
