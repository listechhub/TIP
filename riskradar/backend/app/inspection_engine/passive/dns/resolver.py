"""Independent DNS queries against public recursive and authoritative servers."""
import asyncio
from datetime import datetime, timezone
from typing import Iterable

import dns.asyncquery
import dns.asyncresolver
import dns.flags
import dns.message
import dns.rcode
import dns.resolver
import dns.rdatatype

from .models import DNSRecordEvidence

RESOLVERS = {"google": "8.8.8.8", "cloudflare": "1.1.1.1", "quad9": "9.9.9.9"}
RECORD_TYPES = [
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV",
    "PTR", "DS", "DNSKEY", "TLSA", "NAPTR", "HTTPS", "SVCB", "RRSIG",
]


def _render_rdata(rdata) -> str:
    return rdata.to_text()


async def query_record(domain: str, record_type: str, resolver_ip: str,
                       timeout: float = 3.0) -> DNSRecordEvidence:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [resolver_ip]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.use_edns(edns=0, ednsflags=dns.flags.DO)
    queried_at = datetime.now(timezone.utc)
    try:
        answer = await resolver.resolve(domain, record_type, raise_on_no_answer=False,
                                         search=False, lifetime=timeout, tcp=False)
        values = [_render_rdata(item) for item in answer]
        ttl = answer.rrset.ttl if answer.rrset is not None else None
        response = answer.response
        return DNSRecordEvidence(
            record_type=record_type, values=values, ttl=ttl,
            rcode=dns.rcode.to_text(response.rcode()), resolver=resolver_ip,
            queried_at=queried_at, authoritative=bool(response.flags & dns.flags.AA),
            authenticated_data=bool(response.flags & dns.flags.AD),
        )
    except dns.resolver.NXDOMAIN:
        return DNSRecordEvidence(record_type=record_type, rcode="NXDOMAIN",
                                 resolver=resolver_ip, queried_at=queried_at)
    except dns.resolver.NoAnswer:
        return DNSRecordEvidence(record_type=record_type, rcode="NOANSWER",
                                 resolver=resolver_ip, queried_at=queried_at)
    except Exception as exc:
        return DNSRecordEvidence(record_type=record_type, rcode="ERROR",
                                 resolver=resolver_ip, queried_at=queried_at,
                                 error=f"{type(exc).__name__}: {exc}")


async def _find_authoritative_ip(domain: str, timeout: float) -> str | None:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVERS["cloudflare"]]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    labels = domain.split(".")
    # If the requested host is below the zone apex, walk toward the parent
    # until an NS RRset is found (never query the public suffix itself).
    for offset in range(0, max(1, len(labels) - 1)):
        zone_name = ".".join(labels[offset:])
        try:
            ns_answer = await resolver.resolve(zone_name, "NS", search=False)
        except Exception:
            continue
        for ns_record in ns_answer:
            ns_host = str(ns_record.target).rstrip(".")
            for family in ("A", "AAAA"):
                try:
                    answer = await resolver.resolve(ns_host, family, search=False)
                    if answer:
                        return str(next(iter(answer)))
                except Exception:
                    continue
    return None


async def query_authoritative(domain: str, record_type: str, server_ip: str,
                              timeout: float = 3.0) -> DNSRecordEvidence:
    queried_at = datetime.now(timezone.utc)
    try:
        query = dns.message.make_query(domain, record_type, use_edns=0, want_dnssec=True)
        response = await dns.asyncquery.udp(query, server_ip, timeout=timeout)
        if response.flags & dns.flags.TC:
            response = await dns.asyncquery.tcp(query, server_ip, timeout=timeout)
        values, ttls = [], []
        expected_type = dns.rdatatype.from_text(record_type)
        for rrset in response.answer:
            if rrset.rdtype == expected_type:
                values.extend(_render_rdata(item) for item in rrset)
                ttls.append(rrset.ttl)
        return DNSRecordEvidence(
            record_type=record_type, values=values, ttl=min(ttls) if ttls else None,
            rcode=dns.rcode.to_text(response.rcode()), resolver=server_ip,
            queried_at=queried_at, authoritative=bool(response.flags & dns.flags.AA),
            authenticated_data=bool(response.flags & dns.flags.AD),
        )
    except Exception as exc:
        return DNSRecordEvidence(record_type=record_type, rcode="ERROR",
                                 resolver=server_ip, queried_at=queried_at,
                                 error=f"{type(exc).__name__}: {exc}")


async def collect_records(domain: str, record_types: Iterable[str] = RECORD_TYPES,
                          timeout: float = 3.0) -> tuple[list[DNSRecordEvidence], dict[str, dict[str, str]]]:
    kinds = list(record_types)
    jobs = [(name, query_record(domain, kind, ip, timeout))
            for name, ip in RESOLVERS.items() for kind in kinds]
    results = await asyncio.gather(*(job for _, job in jobs))
    records: list[DNSRecordEvidence] = []
    comparison: dict[str, dict[str, str]] = {name: {} for name in RESOLVERS}
    for (name, _), result in zip(jobs, results):
        records.append(result)
        comparison[name][result.record_type] = "|".join(result.values) if result.values else result.rcode

    # Ask one discovered authoritative nameserver directly for a second evidence view.
    auth_ip = await _find_authoritative_ip(domain, timeout)
    comparison["authoritative"] = {}
    if auth_ip:
        auth_results = await asyncio.gather(
            *(query_authoritative(domain, kind, auth_ip, timeout) for kind in kinds)
        )
        records.extend(auth_results)
        for result in auth_results:
            comparison["authoritative"][result.record_type] = (
                "|".join(result.values) if result.values else result.rcode
            )
    return records, comparison
