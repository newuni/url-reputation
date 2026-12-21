"""Per-source freshness & confidence metadata (additive, keyless)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

SIGNAL_TYPES: dict[str, str] = {
    "openphish": "exact_url",
    "urlhaus": "exact_url",
    "safebrowsing": "exact_url",
    "virustotal": "exact_url",
    "threatfox": "exact_url",
    "phishtank": "exact_url",
    "dns_sinkhole": "dns_sinkhole",
    "dnsbl": "domain_blocklist",
    "urlscan": "search_index",
    "abuseipdb": "ip_reputation",
    "ipqualityscore": "ip_reputation",
    "alienvault_otx": "threat_intel",
}

BASE_CONFIDENCE: dict[str, str] = {
    "openphish": "high",
    "urlhaus": "high",
    "safebrowsing": "high",
    "virustotal": "high",
    "threatfox": "high",
    "dns_sinkhole": "medium",
    "dnsbl": "medium",
    "urlscan": "medium",
    "abuseipdb": "medium",
    "ipqualityscore": "medium",
    "alienvault_otx": "medium",
    "phishtank": "low",
}

_DOWNGRADE = {"high": "medium", "medium": "low", "low": "low"}


def source_metadata(
    name: str, payload: dict[str, Any] | None = None, *, checked_at: str | None = None
) -> dict[str, Any]:
    details = (payload or {}).get("details") or {}
    stale = bool(details.get("stale"))
    from_cache = bool(details.get("from_cache"))
    confidence = BASE_CONFIDENCE.get(name, "medium")
    if stale:
        confidence = _DOWNGRADE[confidence]
    return {
        "fetched_at": details.get("fetched_at") or checked_at or datetime.now(UTC).isoformat(),
        "from_cache": from_cache,
        "stale": stale,
        "signal_type": SIGNAL_TYPES.get(name, "threat_intel"),
        "confidence": confidence,
    }
