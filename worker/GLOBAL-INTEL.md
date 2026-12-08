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

## Collection and API

The Worker runs a scheduled collection every 30 minutes. The initial collectors are:
- CISA KEV: public vulnerability catalog; CVEs are stored separately from threat IOCs.
- AlienVault OTX: subscribed community pulses, enabled when the existing `OTX_API_KEY` Worker secret is configured.
- abuse.ch URLhaus and ThreatFox: enabled when the existing abuse.ch authentication secret is configured (`ABUSECH_API_KEY`, `ABUSE_CH_API_KEY`, or `ABUSECH_AUTH_KEY`).

The abuse.ch community APIs have fair-use and commercial-use conditions; review the provider terms before using TIP commercially. Feed collection stores IOC metadata only and never downloads malware payloads. A source without its required key is not silently marked healthy.

Read-only endpoints:
- `GET /api/global/summary`
- `GET /api/global/events`
- `GET /api/global/countries`
- `GET /api/global/health`

Indicator lookups may add positive provider observations to D1. OTX pulse association is stored as contextual evidence, not a malicious verdict. The map displays database totals and source health; country counts are only exposed when a source supplies country attribution.
