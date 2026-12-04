"""Targeted DKIM selector checks; selectors are never guessed."""
import dns.asyncresolver

from .models import ValidationItem
from .resolver import RESOLVERS


async def inspect_dkim(domain: str, selectors: list[str]) -> list[ValidationItem]:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [RESOLVERS["cloudflare"]]
    resolver.timeout = 3
    resolver.lifetime = 3
    results = []
    for selector in selectors:
        selector = selector.strip()
        if not selector or len(selector) > 63 or any(
            c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in selector
        ):
            results.append(ValidationItem(
                check=f"dkim:{selector or 'empty'}", status="error",
                message="A supplied DKIM selector contains invalid characters.",
                evidence={"selector": selector, "status": "invalid_selector"},
            ))
            continue
        owner = f"{selector}._domainkey.{domain}"
        try:
            answer = await resolver.resolve(owner, "TXT", search=False)
            values = ["".join(part.decode("utf-8", "replace") for part in r.strings) for r in answer]
            key_records = []
            for value in values:
                tags = {}
                for part in value.split(";"):
                    if "=" in part:
                        key, item = part.split("=", 1)
                        tags[key.strip().lower()] = item.strip()
                if ("p" in tags and tags["p"] and tags.get("v", "DKIM1").upper() == "DKIM1"):
                    key_records.append(value)
            results.append(ValidationItem(
                check=f"dkim:{selector}", status="pass" if key_records else "warning",
                message="A DKIM public-key TXT record was found." if key_records else "TXT answer found, but it did not contain a usable DKIM public-key tag.",
                evidence={"selector": selector, "owner": owner, "records": values},
            ))
        except Exception as exc:
            results.append(ValidationItem(
                check=f"dkim:{selector}", status="warning",
                message="No usable DKIM TXT answer was returned for this supplied selector.",
                evidence={"selector": selector, "owner": owner, "error": type(exc).__name__},
            ))
    return results
