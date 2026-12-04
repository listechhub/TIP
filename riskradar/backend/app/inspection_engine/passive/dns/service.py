"""Orchestrate passive DNS inspection."""
import asyncio
import dns.asyncresolver

from .dnssec import summarize_dnssec
from .dkim import inspect_dkim
from .findings import build_findings
from .models import DNSInspectionResult, ValidationItem
from .normalization import normalize_domain
from .resolver import RESOLVERS, collect_records
from .scoring import calculate_score
from .validators import validate_dmarc, validate_records, validate_spf


async def _txt_policy(name: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVERS["cloudflare"]]
    resolver.timeout = 3
    resolver.lifetime = 3
    try:
        answer = await resolver.resolve(name, "TXT", search=False)
        return ["".join(part.decode("utf-8", "replace") for part in r.strings) for r in answer]
    except Exception:
        return []


async def inspect_domain(raw_domain: str, dkim_selectors: list[str] | None = None) -> DNSInspectionResult:
    domain = normalize_domain(raw_domain)
    records, comparison = await collect_records(domain)
    spf_values, dmarc_values = await asyncio.gather(
        _txt_policy(domain), _txt_policy(f"_dmarc.{domain}")
    )

    validations = validate_records(records)
    spf_policies = [v for v in spf_values if v.lower().startswith("v=spf1")]
    dmarc_policies = [v for v in dmarc_values if v.lower().startswith("v=dmarc1")]
    validations.extend([
        validate_spf(spf_policies[0] if spf_policies else None, spf_policies),
        validate_dmarc(dmarc_policies[0] if dmarc_policies else None, dmarc_policies),
    ])

    if dkim_selectors:
        validations.extend(await inspect_dkim(domain, dkim_selectors))
    else:
        validations.append(ValidationItem(
            check="dkim", status="unknown",
            message="DKIM selector discovery was not attempted; supply known selectors for targeted checks.",
            evidence={"status": "not_tested"},
        ))

    dnssec = summarize_dnssec(records)
    findings = build_findings(domain, validations, dnssec)
    score = calculate_score(validations, dnssec, comparison)
    return DNSInspectionResult(
        domain=domain, records=records, validations=validations,
        findings=findings, dnssec=dnssec,
        resolver_comparison=comparison, score=score,
    )
