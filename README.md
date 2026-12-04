# Threat Intelligence Platform (TIP)

A browser-based threat-intelligence investigation workspace with a GitHub Pages frontend and a Cloudflare Worker API.

**Live website:** https://listechhub.github.io/TIP/  
**API base:** https://tip.lakshinfinityservice.workers.dev  
**Worker name:** `tip`

## Current capabilities

- Indicator lookup for public IPv4/IPv6 addresses, domains and HTTP/HTTPS URLs.
- Reputation context from VirusTotal, AlienVault OTX, AbuseIPDB, urlscan.io, abuse.ch URLhaus and abuse.ch ThreatFox (where supported/configured).
- AbuseIPDB confidence score, network context and recent community reports.
- DNS A, AAAA, MX, NS and TXT lookups for domain/URL hosts.
- IANA RDAP bootstrap-based domain and IP registration enrichment.
- Approximate IP hosting geolocation and network path visualization.
- Browser-local investigation history, saved indicators, filtering and JSON/CSV export.
- Session-only telemetry, risk distribution, event stream and printable reports.

## Repository structure

- `index.html`, `config.js`, `assets/`: GitHub Pages frontend.
- `worker/`: Cloudflare Worker API.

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

## Data and privacy notes

- Saved indicators and recent investigations are stored in the current browser's local storage; they are not shared across devices or users.
- The session monitor and dashboard counters describe this browser's local history, not global platform activity.
- The hosting-location feature resolves domains using Cloudflare DNS and sends resolved public IP addresses to public geolocation providers to obtain approximate location/network information.
- Geolocation is approximate. CDN and cloud IP addresses may identify an edge location rather than the origin server.
- Provider availability, quotas, coverage and results vary. A missing report is not proof that an indicator is safe.
- The displayed risk score is a heuristic summary of available provider signals, not a definitive verdict.

## Operational security

This is a community investigation tool, not a production-certified security service. CORS is a browser-origin policy, not authentication; it does not prevent direct API calls. Before broad public use, add server-side rate limiting/abuse controls, request timeouts, monitoring, retention/privacy policies and an operational incident process. Corroborate findings before taking action.
