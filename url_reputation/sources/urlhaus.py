"""URLhaus (abuse.ch) - POST v1/url/ + v1/host/ with Auth-Key.

Keyless /downloads/* retired 21 Oct 2026 (HTTP 410 Gone).
Key: URLHAUS_API_KEY, fallback ABUSECH_AUTH_KEY, THREATFOX_API_KEY.
"""

from __future__ import annotations

import json
import os
import urllib.request
from urllib.parse import urlparse

API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
API_HOST = "https://urlhaus-api.abuse.ch/v1/host/"


def _api_key() -> str | None:
    return (
        os.getenv("URLHAUS_API_KEY")
        or os.getenv("ABUSECH_AUTH_KEY")
        or os.getenv("THREATFOX_API_KEY")
    )


def _post(endpoint: str, payload: dict, timeout: int) -> dict:
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode(),
        headers={
            "Auth-Key": _api_key() or "",
            "Content-Type": "application/json",
            "User-Agent": "url-reputation-checker/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data: dict = json.loads(response.read().decode())
        return data


def check(url: str, domain: str, timeout: int = 30) -> dict:
    if not _api_key():
        return {"error": "URLHAUS_API_KEY or ABUSECH_AUTH_KEY required", "listed": False}
    try:
        result = _post(API_URL, {"url": url}, timeout)
        if result.get("urls"):
            return {"listed": True, "match_type": "exact_url", "threat_type": "malware_download"}
        host = urlparse(url).hostname or domain
        result = _post(API_HOST, {"host": host}, timeout)
        if result.get("urls"):
            return {"listed": True, "match_type": "domain", "threat_type": "malware_host"}
        return {"listed": False}
    except Exception as exc:
        return {"error": str(exc), "listed": False}
