# TIP Global Intelligence data layer

This directory contains the versioned D1 schema for TIP's Global Threat Landscape.

## What is stored

Only normalized threat metadata is retained: indicator type/value, source, category,
confidence where supplied, source timestamps, optional country attribution, and a
source reference. Raw feed archives, malware payloads, passwords, API keys, and
personal data are not stored.

Country attribution is shown only when a source supplies a defensible country value.
It describes observed infrastructure/source geography, not an attacker's physical
location. CVE/KEV records are vulnerability intelligence and are not counted as
geolocated attack events.

## Provisioning

The GitHub Actions workflow **Provision TIP Global Intelligence database** creates
(or reuses) the Cloudflare D1 database, adds the generated binding to
`worker/wrangler.toml`, applies migrations, and deploys the Worker.

Before running it, add these repository Actions secrets:

- `CLOUDFLARE_API_TOKEN`: Cloudflare API token with permission to manage Workers
  and D1 for the TIP account.
- `CLOUDFLARE_ACCOUNT_ID`: Cloudflare account ID.

Run it from GitHub → Actions → Provision TIP Global Intelligence database →
Run workflow. The workflow does not print or commit credentials.

## Retention and capacity

The schema supports expiry timestamps and source-level health/ingestion diagnostics.
The collector will apply source-specific expiry and deduplication. D1 usage should be
monitored from Cloudflare; do not retain entire source payloads merely to increase
historical volume.
