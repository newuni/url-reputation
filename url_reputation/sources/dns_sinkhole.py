"""Differential DNS sinkhole: Quad9 9.9.9.9 vs 9.9.9.10, Cloudflare 1.1.1.2."""
from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse


def _query(resolver: Any, server: str, name: str, rtype: str) -> list[str]:
    resolver.nameservers = [server]
    try:
        answer = resolver.resolve(name, rtype)
        return [str(r) for r in answer]
    except Exception:
        return []


def _blocked_by_quad9(domain: str) -> bool:
    try:
        import dns.resolver
    except ImportError:
        return False
    r = dns.resolver.Resolver(configure=False)
    r.timeout = 2.0
    r.lifetime = 3.0
    filtered = _query(r, "9.9.9.9", domain, "A")
    if filtered and "0.0.0.0" not in filtered:
        return False
    unfiltered = _query(r, "9.9.9.10", domain, "A")
    return bool(unfiltered) and "0.0.0.0" not in unfiltered


def _blocked_by_cloudflare(domain: str) -> bool:
    try:
        import dns.resolver
    except ImportError:
        return False
    r = dns.resolver.Resolver(configure=False)
    r.timeout = 2.0
    r.lifetime = 3.0
    addrs = _query(r, "1.1.1.2", domain, "A")
    if "0.0.0.0" in addrs:
        return True
    if not addrs:
        aaaa = _query(r, "1.1.1.2", domain, "AAAA")
        return "::" in aaaa
    return False


def check(url: str, domain: str, timeout: int = 30) -> dict:
    try:
        ipaddress.ip_address(domain)
        return {"listed": False, "details": {"skipped": "ip_literal"}}
    except ValueError:
        pass
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        return {"listed": False, "details": {"error": "dnspython not installed"}}
    blocked: list[str] = []
    if _blocked_by_quad9(domain):
        blocked.append("quad9")
    if _blocked_by_cloudflare(domain):
        blocked.append("cloudflare")
    return {"listed": bool(blocked), "details": {"blocked_by": blocked}}
