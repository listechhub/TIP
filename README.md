# Threat Intelligence Platform (TIP)

A unified threat-intelligence investigation workspace. Each indicator is organized into focused analysis scopes, with available provider evidence and infrastructure findings presented in one report.

**Live website:** https://listechhub.github.io/TIP/  
**API base:** https://tip.lakshinfinityservice.workers.dev  
**Worker name:** `tip`

## Current capabilities

- Indicator lookup for public IPv4/IPv6 addresses, domains, HTTP/HTTPS URLs and MD5/SHA-1/SHA-256 file hashes (hash-only metadata lookups; no file uploads).
- Reputation context from VirusTotal, AlienVault OTX, AbuseIPDB, urlscan.io, abuse.ch URLhaus and abuse.ch ThreatFox (where supported/configured; provider keys are optional and depend on each provider's current free-tier terms and quotas).
- DNS A, AAAA, MX, NS, TXT, SOA, CAA, DS and DNSKEY lookups through Cloudflare DNS-over-HTTPS.
- SPF and DMARC presence checks, plus DKIM TXT checks for selectors supplied by the operator.
- DNSSEC resolver evidence (AD bit and DS/DNSKEY visibility); this is not an independent cryptographic chain validation.
- IANA RDAP bootstrap-based domain and IP registration enrichment.
- Passive Certificate Transparency discovery, active DNS hostname validation, TLS and HTTP security checks.
- CVE research candidates enriched with NVD CPE affected-version metadata, CISA KEV and FIRST.org EPSS prioritization; results remain subject to vendor/build validation.
- Audit/compliance evidence crosswalks and SOC operational evidence requirements.
- Approximate IP hosting geolocation and network path visualization.
- Browser-local investigation history, saved indicators, filtering and JSON/CSV export.

## Repository structure

- `index.html`, `analysis.html`, `config.js`, `assets/`: GitHub Pages frontend.
- `worker/`: Cloudflare Worker API and DNS inspection engine.
- `.github/workflows/`: Worker deployment, GitHub Pages deployment and root-site synchronization automation.

## Frontend deployment

GitHub Pages publishes the `main` branch from the repository root.

Live URL: https://listechhub.github.io/TIP/

The frontend API endpoint is configured in `config.js`:

```js
window.TIP_CONFIG = {
  API_BASE: "https://tip.lakshinfinityservice.workers.dev"
};
```

## Cloudflare Worker deployment

The Worker configuration is in `worker/wrangler.toml`; the deployed Cloudflare Worker script name is `tip` (the API health response identifies the service as `tip-threat-api`).

For Cloudflare Workers Builds:

- Repository: `listechhub/TIP`
- Production branch: `main`
- Root directory: `worker`
- Build command: leave blank
- Deploy command: `npm run deploy`

**No paid API or self-hosted scanner is required for the baseline public service.** Configure optional provider keys as encrypted Cloudflare Worker secrets only. Never add API keys to GitHub or frontend files:

- `VIRUSTOTAL_API_KEY`
- `OTX_API_KEY`
- `ABUSEIPDB_API_KEY`
- `URLSCAN_API_KEY`
- `ABUSECH_API_KEY`
- `NVD_API_KEY` (optional; improves NVD API rate limits)

No new API key is required for FIRST.org EPSS or the CISA KEV catalog; both are public feeds. EPSS is queried automatically for returned CVE candidates. `NVD_API_KEY` is optional and improves NVD rate limits. Optional reputation-provider keys may have free-tier limits, changeable terms or non-commercial restrictions; do not assume unlimited or commercial-use access.

The allowed frontend origin is configured by `ALLOWED_ORIGIN` in `worker/wrangler.toml`.

## DNS inspection architecture

DNS inspection runs directly from the Cloudflare Worker using Cloudflare DNS-over-HTTPS. There is no separate DNS hosting service or external DNS API token.

The Worker performs public DNS record queries, basic SPF/DMARC presence checks, optional DKIM selector TXT queries, DNSSEC evidence collection, Certificate Transparency discovery, TLS checks and HTTP security-header inspection. DNSSEC AD-bit and DS/DNSKEY observations are resolver evidence, not a complete independent DNSSEC validation. SPF/DMARC checks are presence checks rather than full policy syntax evaluation.

## API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Worker health check |
| GET | `/api/dns/health` | Cloudflare DNS inspection engine status |
| POST | `/api/dns/inspect` | DNS, TLS, headers and discovery inspection |
| POST | `/api/lookup` | Query connected threat-intelligence providers |
| POST | `/api/enrich` | DNS and RDAP enrichment |
| POST | `/api/domain-discovery` | Passive related-domain discovery and DNS validation |
| POST | `/api/related-assess` | Assess discovered related hostnames |
| POST | `/api/deepsearch` | Separate domain exposure and public intelligence investigation |

## Security hardening

- Only public IP addresses are accepted as IP indicators; private, loopback, link-local and reserved ranges are rejected.
- Outbound requests to user-supplied hosts use `safeFetch`: HTTPS only, IP literals and internal hostnames blocked, redirects re-validated per hop (max 3).
- Every API route requires the configured `ALLOWED_ORIGIN`. This is a browser-origin check, not authentication; add Cloudflare Turnstile or WAF rules before broad public use.
- Third-party text sent to Workers AI is sanitised and wrapped in `<evidence>` tags with an instruction to treat it as untrusted data. AI output is informational and never used for scoring.

## Data and privacy notes

- Saved indicators and recent investigations are stored in the current browser's local storage; they are not shared across devices or users.
- The session monitor and dashboard counters describe this browser's local history, not global platform activity.
- The hosting-location feature resolves domains using Cloudflare DNS and sends resolved public IP addresses to public geolocation providers to obtain approximate location/network information.
- Geolocation is approximate. CDN and cloud IP addresses may identify an edge location rather than the origin server.
- Indicator queries may be sent to configured third-party intelligence providers and public DNS/RDAP/CT services. Do not submit confidential indicators or personal data unless the operator has reviewed each provider's privacy and retention terms.
- Provider availability, quotas, coverage and results vary. A missing report is not proof that an indicator is safe.
- The displayed risk score is a heuristic summary of available provider signals and infrastructure evidence, not a definitive verdict.

## Public deployment and free-service policy

The public baseline is designed to run without a paid scanner subscription or a self-hosted server. It uses the Cloudflare Worker for orchestration and public/free intelligence endpoints where their terms permit. Optional provider API keys are operator-managed; visitors never need to supply keys. A provider key may be subject to a free-tier quota, non-commercial restriction or changing terms. If a provider is unavailable, unconfigured or rate-limited, its result must be shown as unavailable/not configured rather than silently treated as clean.

The Worker uses Cloudflare's native Workers Rate Limiting bindings for per-route, per-client request limits, with an in-memory fallback if a binding is unavailable. These native limits are approximate and maintained separately in each Cloudflare location; they are not a strict worldwide quota. Optional WAF rate-limiting rules can add another edge layer. Keep CORS as an additional browser control only; it is not authentication and does not stop direct API calls. Monitor Worker usage and provider quotas, and adjust limits to the Cloudflare plan and observed legitimate traffic.

This is a community investigation tool, not a production-certified security service. It does not provide continuous monitoring, authenticated penetration testing, full TCP port scanning, or independent compliance certification. Add a public privacy/acceptable-use notice, retention policy, abuse contact and operational incident process before broad launch. Corroborate findings before taking action.

## Single-input unified analysis

The Dashboard is a quick-check workspace for public IPv4/IPv6 addresses, domains, HTTP/HTTPS URLs and MD5/SHA-1/SHA-256 file hashes. It queries the applicable reputation providers and shows a concise result; it does not run the full DNS or infrastructure inspection.

The Analysis Console is the detailed investigation workspace. For applicable domain and URL indicators it runs DNS, RDAP, TLS, HTTP security-header and passive discovery checks, then organizes the returned evidence into the analysis report. IP indicators receive applicable IP reputation and infrastructure checks; domain-only DNS checks are not shown for IP-only indicators. File hashes use existing VirusTotal, MalwareBazaar and CIRCL Hashlookup metadata only; files are never uploaded, downloaded or executed.

Not configured, unavailable, no match, not run and not applicable are distinct outcomes and must not be treated as a clean verdict. A hash match or no-match is not a safety verdict.


## Retired Global Threat Map

The Global Threat Map, scheduled collector, D1 storage, migrations and related dashboard code have been retired. The current Worker has no D1 binding or Global Threat Map cron trigger. No global collection job is part of this deployment.

## Deep Search public-source integrations

Deep Search is a separate domain-exposure workspace and report. Its public-source coverage is intentionally passive and does not perform brute-force discovery, authenticated scanning, or credential harvesting.

Optional Cloudflare Worker secrets:
- `URLSCAN_API_KEY`: searches public urlscan.io scan metadata. Account access and provider quotas/terms apply.
- `GITHUB_TOKEN`: optional authenticated GitHub public code search. Without this secret, Deep Search falls back to unauthenticated GitHub repository search over README metadata; it does not download repository files or expose secret values. GitHub's anonymous search quota is limited, so rate-limited responses are reported as unavailable.

Common Crawl document URL indexing is queried without an API key and is subject to archive coverage and rate limits.

Add optional keys in Cloudflare Worker **Settings → Variables and Secrets** as encrypted secrets. Never place provider keys in GitHub files or browser JavaScript. The site continues to work without optional keys; those source sections show **Not configured** rather than implying a clean result.

Safety and coverage:
- GitHub results are public code references containing the domain, not confirmed exposed secrets.
- urlscan results are public scan metadata, not proof of compromise.
- Common Crawl results are historical archive URL metadata; documents are not downloaded or parsed.
- Email addresses, passwords, tokens, API keys and secret values are not returned.
- A missing match is not proof that no exposure exists.
- Deep Search does not merge with Analysis Console inputs, history or reports.

## Deep Search workspace

Deep Search is a separate domain-exposure investigation workspace at `deep-search.html`. It has its own domain input, API request, report rendering and browser-local history; it does not call or merge the Analysis Console input, inspection flow, or report state.

Deep Search uses public DNS, IANA RDAP, Certificate Transparency, public web-scan metadata, public code-search references, historical document URL metadata and public breach-disclosure reporting. No paid breach database integration is required.

Public breach-disclosure discovery uses the GDELT DOC 2.0 public news index to return article metadata and publisher links for exact-domain searches combined with breach-related terms. It searches a rolling three-month news window, requires no API key, and is explicitly labelled as unverified reporting rather than a confirmed breach. GDELT may rate-limit requests and its news coverage is incomplete. Public email/identity discovery, global code-secret discovery and public document search remain limited to their separately documented sources; these states must not be represented as clean results. The platform does not fetch credential dumps, stealer logs, private resources or usable secret values. Deep Search does not establish that a domain is owned by the visitor; sensitive domain-wide breach searches rely on the upstream provider's domain-verification controls.

Deep Search reports are stored only in the visitor's browser local storage, separately from Analysis Console history. No persistent server-side report database is enabled.


### Public breach disclosure collection

Deep Search queries the GDELT DOC 2.0 public news index for the submitted exact domain combined with breach, ransomware, cyberattack, hacking and data-leak terms. It returns only article title, publisher domain, publication/seen date, language, country and the publisher URL. It does not fetch article bodies, leaked files, credential dumps or passwords. Results are **unverified public-reporting leads**, not confirmed breaches; users must review and corroborate the linked publisher report. The search covers GDELT's rolling three-month news window and can be rate-limited. No API key is required. Attribution: [The GDELT Project](https://www.gdeltproject.org/).

No persistent server-side breach database is enabled. Deep Search returns metadata in the current report; its existing browser history stores the searched domain and timestamp, not a server-side copy of the report. No raw breach data or credentials are stored.


## Public launch, privacy and analytics

- Public pages: [About](https://listechhub.github.io/TIP/about.html), [Privacy Policy](https://listechhub.github.io/TIP/privacy.html), and [Terms of Use](https://listechhub.github.io/TIP/terms.html).
- The public site does not require visitor accounts and does not identify anonymous visitors by name.
- Optional website analytics use Cloudflare Web Analytics for aggregate page-view and performance reporting. To enable it, add `listechhub.github.io` under **Cloudflare Dashboard → Web Analytics → Add a site**, copy the site's beacon token, and place it in `CF_WEB_ANALYTICS_TOKEN` in `config.js`. The token is a public site identifier, not an API secret. Do not place provider API keys in frontend files.
- Cloudflare Web Analytics is intended for aggregate usage/performance measurement, not individual visitor tracking. API request volume and errors should be reviewed separately in the Cloudflare Worker metrics dashboard; avoid retaining raw IP-address logs unless there is a documented security need and appropriate notice.
- Never send passwords, access tokens, private keys, personal data or confidential indicators through public TIP lookups. Indicator values may be sent to configured third-party intelligence sources to fulfil a lookup.

See [docs/PUBLIC_LAUNCH.md](docs/PUBLIC_LAUNCH.md) for the operator checklist.
