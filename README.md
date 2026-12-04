# Threat Intelligence Platform (TIP)

A unified threat-intelligence investigation workspace. Each indicator is organized into focused analysis scopes, with available provider evidence and infrastructure findings presented in one report.

**Live website:** https://listechhub.github.io/TIP/  
**API base:** https://tip.lakshinfinityservice.workers.dev  
**Worker name:** `tip`

## Current capabilities

- Indicator lookup for public IPv4/IPv6 addresses, domains and HTTP/HTTPS URLs.
- Reputation context from VirusTotal, AlienVault OTX, AbuseIPDB, urlscan.io, abuse.ch URLhaus and abuse.ch ThreatFox (where supported/configured).
- AbuseIPDB confidence score, network context and recent community reports.
- DNS A, AAAA, MX, NS and TXT lookups for domain/URL hosts.
- IANA RDAP bootstrap-based domain and IP registration enrichment.
- RiskRadar passive DNS discovery, validation, DNSSEC evidence and resolver comparison through the separate Render API.
- Approximate IP hosting geolocation and network path visualization.
- Browser-local investigation history, saved indicators, filtering and JSON/CSV export.
- Session-only telemetry, risk distribution, event stream and printable reports.

## Repository structure

- `index.html`, `config.js`, `assets/`: GitHub Pages frontend.
- `worker/`: Cloudflare Worker API.
- `riskradar/backend/`: authenticated Python/FastAPI DNS inspection service.
- `render.yaml`: Render Blueprint for the RiskRadar DNS API.

## Frontend deployment

GitHub Pages is configured to publish the `main` branch from the repository root.

Live URL: https://listechhub.github.io/TIP/

The frontend API endpoint is configured in `config.js`:

```js
window.TIP_CONFIG = {
  API_BASE: "https://tip.lakshinfinityservice.workers.dev"
};
```

## Cloudflare Worker deployment

The Worker configuration is in `worker/wrangler.toml` and its deployed name is `tip`.

For a Cloudflare Workers Builds integration, use:

- Repository: `listechhub/TIP`
- Production branch: `main`
- Root directory: `worker`
- Build command: leave blank
- Deploy command: `npm run deploy`

The Worker uses encrypted secrets. Configure these in Cloudflare Worker settings; do not add keys to GitHub or frontend files:

- `VIRUSTOTAL_API_KEY`
- `OTX_API_KEY`
- `ABUSEIPDB_API_KEY`  
- `URLSCAN_API_KEY`  
- `ABUSECH_API_KEY` (abuse.ch Auth-Key used for URLhaus and ThreatFox)
- `RISKRADAR_DNS_API` (Render service base URL, without a path)
- `RISKRADAR_API_TOKEN` (same value as the Render `TIP_API_TOKEN` environment variable)

The allowed frontend origin is configured by `ALLOWED_ORIGIN` in `worker/wrangler.toml`.

## API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Worker health check |
| GET | `/api/recent` | Placeholder; server-side history is not enabled |
| POST | `/api/lookup` | Query connected threat-intelligence providers |
| POST | `/api/enrich` | DNS and RDAP enrichment |

POST requests use a JSON body such as:

```json
{"indicator":"8.8.8.8"}
```

The Worker validates indicator syntax and queries provider APIs. urlscan.io searches its existing scan index; URLhaus and ThreatFox query their IOC databases. Submitted URLs are treated as indicators; the Worker does not submit them for scanning, open them or crawl their destinations.

## RiskRadar DNS API deployment

The Python API is deployed separately from the Cloudflare Worker using the root-level `render.yaml` Blueprint. Its service root is `riskradar/backend` and its public process health endpoint is `/health`.

Render creates the `TIP_API_TOKEN` secret. Copy that value into the Cloudflare Worker secret `RISKRADAR_API_TOKEN`; set `RISKRADAR_DNS_API` to the Render service base URL (do not append `/health` or an API route). Never place either value in frontend files or commit them to GitHub.

The frontend checks `GET /api/dns/health` on page load. That route passes through the Worker and verifies the Render API token without launching a full DNS scan. DNS inspection is submitted separately to `POST /api/dns/inspect`.

## Data and privacy notes

- Saved indicators and recent investigations are stored in the current browser's local storage; they are not shared across devices or users.
- The session monitor and dashboard counters describe this browser's local history, not global platform activity.
- The hosting-location feature resolves domains using Cloudflare DNS and sends resolved public IP addresses to public geolocation providers to obtain approximate location/network information.
- Geolocation is approximate. CDN and cloud IP addresses may identify an edge location rather than the origin server.
- Provider availability, quotas, coverage and results vary. A missing report is not proof that an indicator is safe.
- The displayed risk score is a heuristic summary of available provider signals, not a definitive verdict.

## Operational security

This is a community investigation tool, not a production-certified security service. CORS is a browser-origin policy, not authentication; it does not prevent direct API calls. Before broad public use, add server-side rate limiting/abuse controls, request timeouts, monitoring, retention/privacy policies and an operational incident process. Corroborate findings before taking action.


## Unified analysis scopes

The frontend provides dedicated entry points for IP intelligence, domain intelligence, URL intelligence, and RiskRadar DNS discovery/validation. A single indicator lookup continues to use the existing provider integrations; the report overview summarizes provider availability and keeps infrastructure enrichment and DNS evidence in their respective scopes. Unsupported analysis types are not presented as completed capabilities. File-hash analysis is not currently implemented.
