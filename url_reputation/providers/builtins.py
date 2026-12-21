"""Built-in providers wrapping existing source modules."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from ..sources import (
    abuseipdb,
    alienvault_otx,
    dns_sinkhole,
    dnsbl,
    ipqualityscore,
    openphish,
    phishtank,
    safebrowsing,
    threatfox,
    urlhaus,
    urlscan,
    virustotal,
)
from .base import Provider, ProviderContext


class _FnProvider(Provider):
    def __init__(
        self,
        name: str,
        fn: Callable[[str, str, int], Any],
        available_fn: Callable[[], object] | None = None,
        *,
        max_concurrency: int = 5,
        retry_retries: int = 2,
    ):
        self.name = name
        self._fn = fn
        self._available_fn = available_fn
        self.max_concurrency = max_concurrency
        self.retry_retries = retry_retries

    def is_available(self) -> bool:
        if self._available_fn:
            return bool(self._available_fn())
        return True

    def check(self, indicator: str, domain: str, ctx: ProviderContext) -> dict[str, Any]:
        out = self._fn(indicator, domain, ctx.timeout)
        if isinstance(out, dict):
            return out
        return {"error": "provider returned non-dict result"}


def builtin_providers() -> dict[str, Provider]:
    # Built-ins merged with entrypoint providers
    from .registry import Registry

    providers: dict[str, Provider] = {
        # Free sources
        "urlhaus": _FnProvider(
            "urlhaus",
            urlhaus.check,
            lambda: (
                os.getenv("URLHAUS_API_KEY")
                or os.getenv("ABUSECH_AUTH_KEY")
                or os.getenv("THREATFOX_API_KEY")
            ),
            max_concurrency=10,
        ),
        "phishtank": _FnProvider("phishtank", phishtank.check, max_concurrency=10),
        "dnsbl": _FnProvider("dnsbl", dnsbl.check, max_concurrency=10),
        "openphish": _FnProvider("openphish", openphish.check, max_concurrency=10),
        "dns_sinkhole": _FnProvider(
            "dns_sinkhole",
            dns_sinkhole.check,
            lambda: (
                __import__("importlib.util", fromlist=["x"]).find_spec("dns.resolver") is not None
            ),
            max_concurrency=10,
        ),
        "alienvault_otx": _FnProvider(
            "alienvault_otx",
            alienvault_otx.check,
            lambda: os.getenv("OTX_API_KEY"),
            max_concurrency=5,
        ),
        # API key required
        "virustotal": _FnProvider(
            "virustotal",
            virustotal.check,
            lambda: os.getenv("VIRUSTOTAL_API_KEY"),
            max_concurrency=2,
            retry_retries=2,
        ),
        "urlscan": _FnProvider(
            "urlscan",
            urlscan.check,
            lambda: True,
            max_concurrency=1,
            retry_retries=1,
        ),
        "safebrowsing": _FnProvider(
            "safebrowsing",
            safebrowsing.check,
            lambda: os.getenv("GOOGLE_SAFEBROWSING_API_KEY"),
            max_concurrency=2,
            retry_retries=2,
        ),
        "abuseipdb": _FnProvider(
            "abuseipdb",
            abuseipdb.check,
            lambda: os.getenv("ABUSEIPDB_API_KEY"),
            max_concurrency=2,
            retry_retries=2,
        ),
        "ipqualityscore": _FnProvider(
            "ipqualityscore",
            ipqualityscore.check,
            lambda: os.getenv("IPQUALITYSCORE_API_KEY"),
            max_concurrency=2,
            retry_retries=2,
        ),
        "threatfox": _FnProvider(
            "threatfox",
            threatfox.check,
            lambda: os.getenv("THREATFOX_API_KEY") or os.getenv("ABUSECH_AUTH_KEY"),
            max_concurrency=2,
            retry_retries=2,
        ),
    }

    providers.update(Registry.load_entrypoints())
    return providers
