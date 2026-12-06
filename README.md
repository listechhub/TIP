# Threat Intelligence Platform (TIP)

A unified threat-intelligence investigation workspace. Each indicator is organized into focused analysis scopes, with available provider evidence and infrastructure findings presented in one report.

**Live website:** https://listechhub.github.io/TIP/  
**API base:** https://tip.lakshinfinityservice.workers.dev  
**Worker name:** `tip`

## Current capabilities

- Indicator lookup for public IPv4/IPv6 addresses, domains and HTTP/HTTPS URLs.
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

The Worker configuration is in `worker/wrangler.toml`; deployed Worker name is `tip`.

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
- `HIBP_API_KEY` (optional; requires an eligible Have I Been Pwned subscription and verified domain ownership). Public breach-disclosure news search uses GDELT and requires no key.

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

The main search accepts one IPv4/IPv6 address, domain, or HTTP/HTTPS URL. The Cloudflare Worker detects the indicator type and queries applicable configured threat-intelligence providers. The frontend also runs DNS and RDAP enrichment for the relevant host. For domain and URL indicators, it runs DNS, TLS, security-header and passive discovery checks through the same Cloudflare Worker and consolidates the evidence into one investigation report. IP indicators receive applicable IP reputation and infrastructure checks; domain DNS inspection is not run for IP-only indicators.

Not configured, unavailable, no match, and not run are distinct outcomes and must not be treated as a clean verdict. File-hash analysis is not currently implemented.


## Deep Search public-source integrations

Deep Search is a separate domain-exposure workspace and report. Its public-source coverage is intentionally passive and does not perform brute-force discovery, authenticated scanning, or credential harvesting.

Optional Cloudflare Worker secrets:
- `HIBP_API_KEY`: Have I Been Pwned domain breach metadata. Requires an eligible HIBP subscription and verified domain ownership.
- `URLSCAN_API_KEY`: searches public urlscan.io scan metadata. Account access and provider quotas/terms apply.
- `GITHUB_TOKEN`: authenticated GitHub code search, restricted to public repositories. Use a least-privilege token; GitHub search quotas apply. (The token-free public-search fallback is being evaluated separately.)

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

The initial Deep Search baseline uses public DNS, IANA RDAP and Certificate Transparency data, plus optional Have I Been Pwned verified-domain breach metadata. Configure `HIBP_API_KEY` only as an encrypted Cloudflare Worker secret when the operator has an eligible HIBP subscription and has verified the domain in HIBP. Without it, breach coverage is explicitly marked not configured. HIBP email-address values are discarded in the Worker; only aggregate breach names and counts are returned. No password values are queried or exposed.

Public breach-disclosure discovery uses the GDELT DOC 2.0 public news index to return article metadata and publisher links for exact-domain searches combined with breach-related terms. It searches a rolling three-month news window, requires no API key, and is explicitly labelled as unverified reporting rather than a confirmed breach. GDELT may rate-limit requests and its news coverage is incomplete. HIBP remains a separate optional verified-domain breach database. Public email/identity discovery, global code-secret discovery and public document search remain limited to their separately documented sources; these states must not be represented as clean results. The platform does not fetch credential dumps, stealer logs, private resources or usable secret values. Deep Search does not establish that a domain is owned by the visitor; sensitive domain-wide breach searches rely on the upstream provider's domain-verification controls.

Deep Search reports are stored only in the visitor's browser local storage, separately from Analysis Console history. No persistent server-side report database is enabled.


### Public breach disclosure collection

Deep Search queries the GDELT DOC 2.0 public news index for the submitted exact domain combined with breach, ransomware, cyberattack, hacking and data-leak terms. It returns only article title, publisher domain, publication/seen date, language, country and the publisher URL. It does not fetch article bodies, leaked files, credential dumps or passwords. Results are **unverified public-reporting leads**, not confirmed breaches; users must review and corroborate the linked publisher report. The search covers GDELT's rolling three-month news window and can be rate-limited. No API key is required. Attribution: [The GDELT Project](https://www.gdeltproject.org/).

HIBP remains optional and separate: its verified-domain breach search requires an eligible subscription and proof of domain ownership. A HIBP result is not queried when the operator has not configured that integration.

No persistent server-side breach database is enabled. Deep Search returns metadata in the current report; its existing browser history stores the searched domain and timestamp, not a server-side copy of the report. No raw breach data or credentials are stored.
