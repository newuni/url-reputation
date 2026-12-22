---
name: url-reputation
description: Check URL/domain reputation for phishing, malware or spam. Use when a URL/domain's safety or reputation is in doubt.
---

# URL Reputation

Check a URL or domain against keyless reputation sources and report the
verdict and risk score. Default run needs no API keys.

## When to use

- A URL/domain may be malicious, phishing, spam, or have poor reputation.
- Before opening, sharing, or trusting a link.

## How to run

Prefer the keyless default (no install needed):

```bash
uvx --from 'git+https://github.com/newuni/url-reputation' url-reputation "https://example.com"
```

Installed CLI / Python API are equivalent:

```bash
url-reputation "https://example.com" --json
```

```python
from url_reputation import check_url_reputation

result = check_url_reputation("https://example.com")
print(f"{result['verdict']}: {result['risk_score']}/100")
```

## Sources

Default, `--profile free` / `--profile fast` (keyless only):
`openphish`, `dns_sinkhole` (needs `[full]`/dnspython, skipped cleanly
otherwise), `dnsbl`, `urlscan` (keyless read-only search).

`--profile privacy`: `openphish`, `dnsbl` only.
`--profile thorough`: keyless sources plus keyed ones that have an env var
set (`urlhaus`, `alienvault_otx`, `virustotal`, `safebrowsing`,
`abuseipdb`, `ipqualityscore`, `threatfox`); missing keys are skipped.

Explicit `--sources` overrides any profile and surfaces a clear error
when a required key is missing. Never submit a URL without a key.

## Rules

- Report the verdict, risk score, and per-source results; do not invent
  sources that were not run.
- Prefer the default run; add `--profile thorough` or `--sources` only
  when the user asks for keyed coverage.
