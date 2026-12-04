"""DNSSEC status using DNSSEC-aware validating recursive resolver evidence."""
from .models import DNSRecordEvidence


def summarize_dnssec(records: list[DNSRecordEvidence]) -> dict:
    relevant = [r for r in records if r.record_type in {"DNSKEY", "DS", "RRSIG"}]
    by_type = {kind: [v for r in relevant if r.record_type == kind for v in r.values]
               for kind in ("DS", "DNSKEY", "RRSIG")}
    recursive = [r for r in relevant if r.resolver in {"8.8.8.8", "1.1.1.1", "9.9.9.9"}]
    dnskey_answers = [r for r in recursive if r.record_type == "DNSKEY" and r.rcode == "NOERROR"]
    authenticated = [r for r in dnskey_answers if r.authenticated_data and r.values]
    ds_present = bool(by_type["DS"])
    dnskey_present = bool(by_type["DNSKEY"])
    rrsig_present = bool(by_type["RRSIG"])

    # AD means the recursive resolver reports that it authenticated the answer
    # using its configured trust anchors. It is not a locally reproduced proof.
    authenticated_resolvers = {r.resolver for r in authenticated}
    if len(authenticated_resolvers) >= 2:
        status, validated, message = "validated_by_recursive_resolver", True, (
            "A DNSSEC-aware recursive resolver set the AD bit on the DNSKEY answer. "
            "This indicates successful validation by that resolver and its trust anchors."
        )
    elif ds_present and len(dnskey_answers) >= 2 and not authenticated_resolvers:
        status, validated, message = "validation_failed_or_inconsistent", False, (
            "A DS record was observed, but no recursive DNSKEY answer was authenticated. "
            "Check for a broken delegation, DNSSEC rollover issue, or resolver disagreement."
        )
    elif not ds_present and not dnskey_present and not rrsig_present:
        status, validated, message = "not_observed", None, (
            "No DNSSEC records were observed in the queried evidence. This does not by itself prove that every delegation is unsigned."
        )
    else:
        status, validated, message = "indeterminate", None, (
            "DNSSEC-related records were observed, but the available resolver evidence does not establish a validated chain."
        )

    return {
        "configured": ds_present or dnskey_present or rrsig_present,
        "dnskey_present": dnskey_present,
        "ds_present": ds_present,
        "rrsig_present": rrsig_present,
        "validated": validated,
        "validation_status": status,
        "validation_method": "Recursive resolver AD-bit signal; local DNSSEC cryptographic chain verification is not yet implemented.",
        "authenticated_resolvers": sorted(authenticated_resolvers),
        "message": message,
        "evidence": by_type,
    }
