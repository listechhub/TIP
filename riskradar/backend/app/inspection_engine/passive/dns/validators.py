"""DNS record-shape and email-authentication validators."""
import base64
import binascii
import ipaddress
import re
import shlex

from .models import DNSRecordEvidence, ValidationItem


def _values(records: list[DNSRecordEvidence], kind: str) -> list[str]:
    return [value for record in records if record.record_type == kind for value in record.values]


def validate_spf(policy: str | None, policies: list[str] | None = None) -> ValidationItem:
    policies = policies if policies is not None else ([policy] if policy else [])
    policies = [p.strip().strip('"') for p in policies if p and p.strip()]
    if not policies:
        return ValidationItem(check="spf", status="warning", message="No SPF policy was found at the domain apex.", evidence={})
    if len(policies) > 1:
        return ValidationItem(check="spf", status="error", message="Multiple SPF policies were published. A domain must have only one SPF policy.", evidence={"policies": policies})
    policy = policies[0]
    tokens = policy.split()
    if not tokens or tokens[0].lower() != "v=spf1":
        return ValidationItem(check="spf", status="error", message="The TXT value does not begin with v=spf1.", evidence={"policy": policy})
    mechanisms = [t.lower() for t in tokens[1:]]
    all_terms = [t for t in mechanisms if re.fullmatch(r"[-+~?]?all", t)]
    duplicate = len(all_terms) > 1
    if duplicate:
        status, message = "error", "SPF contains more than one all mechanism."
    elif all_terms and mechanisms[-1] != all_terms[0]:
        status, message = "error", "The SPF all mechanism should be the final term."
    elif not all_terms:
        status, message = "warning", "SPF has no terminal all mechanism."
    elif all_terms[0] == "-all":
        status, message = "pass", "SPF ends with -all."
    elif all_terms[0] == "~all":
        status, message = "warning", "SPF uses ~all (soft fail)."
    else:
        status, message = "warning", f"SPF uses {all_terms[0]} rather than -all."
    return ValidationItem(check="spf", status=status, message=message, evidence={"policy": policy})


def validate_dmarc(policy: str | None, policies: list[str] | None = None) -> ValidationItem:
    policies = policies if policies is not None else ([policy] if policy else [])
    policies = [p.strip().strip('"') for p in policies if p and p.strip()]
    if not policies:
        return ValidationItem(check="dmarc", status="warning", message="No DMARC record was found at _dmarc.", evidence={})
    if len(policies) != 1:
        return ValidationItem(check="dmarc", status="error", message="Multiple DMARC TXT records were returned.", evidence={"policies": policies})
    policy = policies[0]
    tags: dict[str, str] = {}
    malformed = []
    first_tag = next((part.strip().split("=", 1)[0].strip().lower()
                      for part in policy.split(";") if part.strip()), "")
    if first_tag != "v":
        malformed.append("The v=DMARC1 tag must be first.")
    for part in policy.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            malformed.append(part)
            continue
        key, value = (piece.strip() for piece in part.split("=", 1))
        key = key.lower()
        if not key or key in tags:
            malformed.append(part)
        else:
            tags[key] = value
    valid = tags.get("v", "").upper() == "DMARC1" and tags.get("p", "").lower() in {"none", "quarantine", "reject"}
    unknown = sorted(set(tags) - {"v", "p", "sp", "pct", "rua", "ruf", "fo", "ri", "aspf", "adkim", "rf"})
    if not valid or malformed:
        status, message = "error", "DMARC record is malformed or is missing a valid v=DMARC1 and p= tag."
    elif unknown:
        status, message = "warning", "DMARC contains unrecognized tags; review the published policy."
    elif tags.get("p", "").lower() == "none":
        status, message = "warning", "DMARC is present with p=none; it monitors but does not request quarantine or rejection."
    else:
        status, message = "pass", f"DMARC enforcement policy p={tags['p'].lower()} is published."
    return ValidationItem(check="dmarc", status=status, message=message,
                          evidence={"policy": policy, "tags": tags, "unknown_tags": unknown, "malformed_parts": malformed})


def validate_records(records: list[DNSRecordEvidence]) -> list[ValidationItem]:
    out: list[ValidationItem] = []
    for kind in ("A", "AAAA", "MX", "NS", "SOA", "CAA", "HTTPS", "SVCB"):
        values = _values(records, kind)
        out.append(ValidationItem(check=f"{kind}_presence", status="pass" if values else "unknown",
            message=f"{kind} records were returned." if values else f"No {kind} answer was observed; this may be valid for this domain.",
            evidence={"answers": values}))

    a_values, aaaa_values = _values(records, "A"), _values(records, "AAAA")
    invalid_addresses = []
    for kind, values in (("A", a_values), ("AAAA", aaaa_values)):
        for value in values:
            try:
                address = ipaddress.ip_address(value)
                if (kind == "A" and address.version != 4) or (kind == "AAAA" and address.version != 6):
                    invalid_addresses.append(value)
            except ValueError:
                invalid_addresses.append(value)
    if invalid_addresses:
        out.append(ValidationItem(check="address_record_format", status="error",
            message="One or more address records contain an invalid address value.",
            evidence={"values": invalid_addresses}))

    mx_values = _values(records, "MX")
    malformed_mx = [v for v in mx_values if not re.match(r"^\d+\s+\S+\.?$", v)]
    if malformed_mx:
        out.append(ValidationItem(check="mx_format", status="error",
            message="One or more MX answers do not match the expected preference and exchange format.",
            evidence={"values": malformed_mx}))

    caa_values = _values(records, "CAA")
    invalid_caa = [v for v in caa_values if not re.match(r"^\d+\s+(?:issue|issuewild|iodef)\s+", v, re.I)]
    if invalid_caa:
        out.append(ValidationItem(check="caa_format", status="warning",
            message="One or more CAA values could not be parsed into a recognized property tag.",
            evidence={"values": invalid_caa}))

    ns_values = _values(records, "NS")
    if ns_values and len({v.lower().rstrip(".") for v in ns_values}) < 2:
        out.append(ValidationItem(check="ns_diversity", status="warning",
            message="Only one distinct NS target was observed. Confirm that this is intentional and resilient.",
            evidence={"nameservers": ns_values}))

    # Shape checks for the remaining RR types. These checks validate syntax,
    # not whether the published policy is operationally correct.
    def hostname_ok(value: str) -> bool:
        candidate = value.rstrip(".")
        if not candidate:
            return value == "."
        if len(candidate) > 253:
            return False
        return all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in candidate.split("."))

    shape_errors = []
    for kind in ("CNAME", "NS", "PTR"):
        for value in _values(records, kind):
            if not hostname_ok(value):
                shape_errors.append({"type": kind, "value": value})
    if shape_errors:
        out.append(ValidationItem(check="hostname_record_format", status="error",
            message="One or more CNAME, NS or PTR targets are not valid DNS hostnames.",
            evidence={"records": shape_errors}))

    srv_errors = []
    for value in _values(records, "SRV"):
        parts = value.split()
        try:
            valid = (len(parts) == 4 and 0 <= int(parts[0]) <= 65535
                     and 0 <= int(parts[1]) <= 65535 and 0 <= int(parts[2]) <= 65535
                     and hostname_ok(parts[3]))
        except (ValueError, IndexError):
            valid = False
        if not valid:
            srv_errors.append(value)
    if srv_errors:
        out.append(ValidationItem(check="srv_format", status="error",
            message="One or more SRV records have invalid priority, weight, port or target fields.",
            evidence={"values": srv_errors}))

    tlsa_errors = []
    for value in _values(records, "TLSA"):
        parts = value.split()
        valid = False
        if len(parts) == 4:
            try:
                valid = (0 <= int(parts[0]) <= 3 and 0 <= int(parts[1]) <= 1
                         and 0 <= int(parts[2]) <= 2
                         and bool(re.fullmatch(r"[0-9A-Fa-f]+", parts[3]))
                         and len(parts[3]) % 2 == 0)
            except ValueError:
                valid = False
        if not valid:
            tlsa_errors.append(value)
    if tlsa_errors:
        out.append(ValidationItem(check="tlsa_format", status="error",
            message="One or more TLSA records have invalid usage, selector, matching type or association data.",
            evidence={"values": tlsa_errors}))

    ds_errors = []
    for value in _values(records, "DS"):
        parts = value.split()
        valid = False
        if len(parts) == 4:
            try:
                valid = (0 <= int(parts[0]) <= 65535 and 0 <= int(parts[1]) <= 255
                         and 0 <= int(parts[2]) <= 255
                         and bool(re.fullmatch(r"[0-9A-Fa-f]+", parts[3]))
                         and len(parts[3]) % 2 == 0)
            except ValueError:
                valid = False
        if not valid:
            ds_errors.append(value)
    if ds_errors:
        out.append(ValidationItem(check="ds_format", status="error",
            message="One or more DS records have invalid numeric fields or digest encoding.",
            evidence={"values": ds_errors}))

    dnskey_errors = []
    for value in _values(records, "DNSKEY"):
        parts = value.split()
        valid = False
        if len(parts) == 4:
            try:
                decoded = base64.b64decode(parts[3], validate=True)
                valid = (0 <= int(parts[0]) <= 65535 and int(parts[1]) == 3
                         and 0 <= int(parts[2]) <= 255 and bool(decoded))
            except (ValueError, binascii.Error):
                valid = False
        if not valid:
            dnskey_errors.append(value)
    if dnskey_errors:
        out.append(ValidationItem(check="dnskey_format", status="error",
            message="One or more DNSKEY records have invalid flags, protocol, algorithm or base64 key data.",
            evidence={"values": dnskey_errors}))

    naptr_errors = []
    for value in _values(records, "NAPTR"):
        try:
            parts = shlex.split(value)
            valid = (len(parts) == 6 and int(parts[0]) >= 0 and int(parts[1]) >= 0
                     and hostname_ok(parts[5]))
        except (ValueError, IndexError):
            valid = False
        if not valid:
            naptr_errors.append(value)
    if naptr_errors:
        out.append(ValidationItem(check="naptr_format", status="error",
            message="One or more NAPTR records do not match the expected six-field format.",
            evidence={"values": naptr_errors}))

    rrsig_errors = []
    for value in _values(records, "RRSIG"):
        parts = value.split()
        valid = False
        if len(parts) >= 9:
            try:
                valid = (0 <= int(parts[1]) <= 255 and 0 <= int(parts[2]) <= 255
                         and all(int(parts[i]) >= 0 for i in (3, 4, 5, 6))
                         and hostname_ok(parts[7]) and bool(parts[8]))
            except ValueError:
                valid = False
        if not valid:
            rrsig_errors.append(value)
    if rrsig_errors:
        out.append(ValidationItem(check="rrsig_format", status="warning",
            message="One or more RRSIG records could not be parsed into the expected signature fields.",
            evidence={"values": rrsig_errors}))

    https_svcb_errors = []
    for kind in ("HTTPS", "SVCB"):
        for value in _values(records, kind):
            parts = value.split()
            try:
                valid = len(parts) >= 2 and int(parts[0]) >= 0 and hostname_ok(parts[1])
            except ValueError:
                valid = False
            if not valid:
                https_svcb_errors.append({"type": kind, "value": value})
    if https_svcb_errors:
        out.append(ValidationItem(check="https_svcb_format", status="warning",
            message="One or more HTTPS/SVCB records have an invalid priority or target field.",
            evidence={"records": https_svcb_errors}))

    soa_errors = []
    for value in _values(records, "SOA"):
        parts = value.split()
        try:
            valid = (len(parts) == 7 and hostname_ok(parts[0]) and hostname_ok(parts[1])
                     and all(int(part) >= 0 for part in parts[2:]))
        except ValueError:
            valid = False
        if not valid:
            soa_errors.append(value)
    if soa_errors:
        out.append(ValidationItem(check="soa_format", status="error",
            message="One or more SOA records have invalid names or numeric timing fields.",
            evidence={"values": soa_errors}))

    recursive_resolvers = {"8.8.8.8", "1.1.1.1", "9.9.9.9"}
    for kind in ("A", "AAAA", "CNAME", "TXT", "CAA", "MX", "NS", "SOA", "DNSKEY", "DS",
                 "TLSA", "NAPTR", "HTTPS", "SVCB", "SRV", "PTR", "RRSIG"):
        errors = [r for r in records if r.record_type == kind and r.error
                  and r.resolver in recursive_resolvers]
        if errors:
            status = "error" if len({r.resolver for r in errors}) == len(recursive_resolvers) else "warning"
            out.append(ValidationItem(
                check=f"query_{kind.lower()}", status=status,
                message=f"{kind} queries failed on all configured recursive resolvers." if status == "error"
                        else f"At least one recursive resolver failed the {kind} query; compare resolver responses.",
                evidence={"errors": [{"resolver": r.resolver, "error": r.error} for r in errors]},
            ))
    return out
