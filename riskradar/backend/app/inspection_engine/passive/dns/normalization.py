"""Strict domain normalization for passive DNS queries."""
import ipaddress
import re

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    raw = value.strip().rstrip(".")
    if not raw or len(raw) > 253 or "://" in raw or "/" in raw or "@" in raw:
        raise ValueError("Enter a valid domain name without a URL, path, or email address.")
    try:
        ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("This DNS inspection endpoint expects a domain name, not an IP address.")
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The domain could not be converted to IDNA format.") from exc
    labels = domain.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("Enter a fully qualified domain name, such as example.com.")
    return domain
