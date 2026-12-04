"""Transparent DNS health score. Unknown evidence never earns security points."""
WEIGHTS = {
    "dns_configuration": 25,
    "email_security": 30,
    "dnssec": 25,
    "resolver_consistency": 15,
    "dns_reliability": 5,
}


def calculate_score(validations, dnssec, resolver_comparison):
    earned = 0.0
    possible = 0.0
    known = []

    def award(category, weight, status):
        nonlocal earned, possible
        if status not in ("pass", "warning", "error"):
            return
        possible += weight
        points = weight if status == "pass" else (weight * 0.4 if status == "warning" else 0)
        earned += points
        known.append({"category": category, "status": status, "weight": weight, "earned": points})

    by_check = {v.check: v.status for v in validations}
    config_checks = ("A_presence", "AAAA_presence", "MX_presence", "NS_presence", "SOA_presence")
    if any(by_check.get(k) == "pass" for k in config_checks):
        config_status = "pass"
    elif all(by_check.get(k) == "unknown" for k in config_checks):
        config_status = "unknown"
    else:
        config_status = "warning"
    award("dns_configuration", WEIGHTS["dns_configuration"], config_status)

    email_status = (
        "error" if by_check.get("spf") == "error" or by_check.get("dmarc") == "error"
        else "pass" if by_check.get("spf") == "pass" and by_check.get("dmarc") == "pass"
        else "warning" if "spf" in by_check or "dmarc" in by_check else "unknown"
    )
    award("email_security", WEIGHTS["email_security"], email_status)

    if dnssec.get("validated") is True:
        dnssec_status = "pass"
    elif dnssec.get("validated") is False:
        dnssec_status = "error"
    elif dnssec.get("configured"):
        dnssec_status = "warning"
    else:
        dnssec_status = "unknown"
    award("dnssec", WEIGHTS["dnssec"], dnssec_status)

    recursive = [resolver_comparison.get(name, {}) for name in ("google", "cloudflare", "quad9")]
    recursive = [item for item in recursive if item]
    consistency = len({str(sorted(item.items())) for item in recursive}) <= 1 if len(recursive) >= 2 else None
    award("resolver_consistency", WEIGHTS["resolver_consistency"],
          "pass" if consistency is True else "warning" if consistency is False else "unknown")

    query_checks = [v for v in validations if v.check.startswith("query_")]
    reliability_status = (
        "error" if any(v.status == "error" for v in query_checks)
        else "warning" if query_checks
        else "pass"
    )
    award("dns_reliability", WEIGHTS["dns_reliability"], reliability_status)

    total_weight = sum(WEIGHTS.values())
    return {
        "value": round(earned / possible * 100) if possible else None,
        "label": "DNS health score",
        "known_weight": round(possible, 2),
        "total_weight": total_weight,
        "coverage_percent": round(possible / total_weight * 100),
        "weights": WEIGHTS,
        "components": known,
        "methodology": "Weighted observed-evidence score. Unknown/unqueried categories are excluded from the denominator and are never treated as secure. This is a DNS health indicator, not an overall cyber-risk score.",
    }
