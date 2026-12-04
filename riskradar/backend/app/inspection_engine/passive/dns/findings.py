"""Convert observations into actionable, evidence-backed findings."""
from .models import Finding, ValidationItem


def build_findings(domain: str, validations: list[ValidationItem], dnssec: dict) -> list[Finding]:
    findings: list[Finding] = []
    for item in validations:
        if item.status not in ("warning", "error"):
            continue
        severity = "high" if item.status == "error" else "medium"
        remediation = {
            "spf": "Publish one valid SPF TXT policy and inventory all legitimate senders before changing its ending mechanism.",
            "dmarc": "Publish a DMARC TXT record at _dmarc with a monitored reporting address; move from p=none only after reviewing reports.",
            "ns_diversity": "Use at least two independently operated authoritative nameservers where supported by your DNS provider.",
            "caa_format": "Review CAA flags, property tags and values against RFC 8659.",
            "mx_format": "Correct MX preference and exchange values; confirm mail routing with the mail provider.",
        }.get(item.check, "Review the DNS response and confirm the intended configuration with the domain owner.")
        findings.append(Finding(
            id=f"dns-{item.check}-{domain}", domain=domain, record_type=item.check.upper(),
            title=f"{item.check.upper()} configuration needs review",
            description=item.message, severity=severity, evidence=item.evidence,
            remediation=remediation,
            documentation="https://www.rfc-editor.org/",
        ))

    if dnssec.get("validated") is False:
        findings.append(Finding(
            id=f"dns-dnssec-validation-{domain}", domain=domain, record_type="DNSSEC",
            title="DNSSEC validation failed or disagreed",
            description=dnssec["message"], severity="high",
            evidence=dnssec["evidence"],
            remediation="Check the DS record at the parent zone, DNSKEY set, signatures, key rollover state and authoritative DNS publication. Do not remove DS records without coordinating with the registrar and DNS operator.",
            documentation="https://www.rfc-editor.org/rfc/rfc4033",
        ))
    elif dnssec.get("configured") and dnssec.get("validated") is None:
        findings.append(Finding(
            id=f"dns-dnssec-validation-{domain}", domain=domain, record_type="DNSSEC",
            title="DNSSEC validation is indeterminate",
            description=dnssec["message"], severity="info",
            evidence=dnssec["evidence"],
            remediation="Repeat the check using multiple DNSSEC-validating resolvers and review the delegation and DNSKEY evidence.",
            documentation="https://www.rfc-editor.org/rfc/rfc4033",
        ))
    return findings
