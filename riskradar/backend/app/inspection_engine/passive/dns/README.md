# Passive DNS inspection module

This module is intentionally isolated under `New-project/backend/app/inspection_engine/passive/dns/`.

## Implemented

- Strict domain normalization with IDNA conversion; rejects URLs, IP literals and invalid labels.
- Independent asynchronous queries for 17 RR types: A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR, DS, DNSKEY, TLSA, NAPTR, HTTPS, SVCB and RRSIG.
- Recursive resolver comparison across Google DNS, Cloudflare DNS and Quad9.
- Direct DNS queries to one discovered authoritative nameserver, with the AA bit recorded.
- Timestamped record evidence including values, TTL, response code, resolver, AA and AD flags, and query errors.
- SPF validation, including multiple-policy and terminal-all checks.
- DMARC validation, including duplicate tags, tag order, required policy and monitor-only policy handling.
- Optional DKIM selector checks. Selectors are only checked when explicitly supplied; selectors are never guessed.
- Syntax/shape checks across the queried RR types, including CAA, MX, address, SRV, TLSA, DS, DNSKEY, NAPTR, RRSIG, SOA, HTTPS and SVCB, plus nameserver diversity observation.
- Evidence-backed findings and a weighted DNS health score that excludes unknown categories.
- Unit tests for normalization, SPF, DMARC, MX, CAA, SRV, TLSA and DNSSEC evidence semantics.

## DNSSEC status semantics

The engine requests DNSSEC data (DO bit) from recursive resolvers and records the authenticated-data (AD) flag. If at least two DNSSEC-aware recursive resolvers set AD on successful DNSKEY responses, the result is reported as `validated_by_recursive_resolver`. This corroboration means those resolvers report successful validation using their configured trust anchors.

This is **not** a locally reproduced cryptographic proof. If DS evidence exists but no recursive DNSKEY response is authenticated, the engine reports a validation failure/inconsistency. If record evidence is incomplete, it reports indeterminate. Record presence alone never proves validation.

## Scoring methodology

| Category | Weight |
| --- | ---: |
| DNS configuration | 25 |
| Email security | 30 |
| DNSSEC | 25 |
| Recursive resolver consistency | 15 |
| DNS query reliability | 5 |

The score is a DNS health indicator, not an overall cyber-risk score. Unknown/unqueried categories are excluded from the denominator and are never treated as secure. The returned coverage percentage shows how much of the total weighting was assessable.

## Operational boundaries

The module performs passive DNS queries only. It does not attempt AXFR, brute-force subdomain enumeration, port scanning or connections to resolved hosts. Evidence is returned in memory with timestamps; persistent storage, API rate limiting, authentication, frontend integration and deployment wiring belong to later integration work. Only inspect domains you own or are authorized to assess.

## Tests

Run from the DNS module's parent package context with pytest installed:

```bash
pytest -q New-project/backend/app/inspection_engine/passive/dns/test_validators.py
```

The tests are committed but have not yet been executed in a project runtime.
