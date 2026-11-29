# Threat Intelligence Platform (TIP)

A starter threat-intelligence lookup website with a GitHub Pages frontend and a Cloudflare Worker API.

## Project structure

- `index.html`, `config.js`, `assets/`: GitHub Pages frontend.
- `worker/`: Cloudflare Worker API.

## 1. Publish the website with GitHub Pages

In GitHub, open **Settings → Pages**. Select **Deploy from a branch**, choose **main** and **/(root)**, then save. The website should be available at:

`https://listechhub.github.io/TIP/`

## 2. Deploy the API with Cloudflare Workers Builds

Create or edit the Cloudflare Worker Git integration for this repository:

- Repository: `listechhub/TIP`
- Production branch: `main`
- Root directory: `worker`
- Build command: leave blank
- Deploy command: `npm run deploy`

The `worker/wrangler.toml` file names the Worker `tip-threat-api`. The API health endpoint will be:

`https://tip-threat-api.<your-workers-subdomain>.workers.dev/api/health`

If the dashboard asks for a Worker name or the generated URL differs, use the actual deployed URL.

## 3. Connect the frontend

Edit the root `config.js` and replace the placeholder API_BASE with your actual Worker base URL, for example:

`API_BASE: "https://tip.lakshinfinityservice.workers.dev"`

Commit the change. GitHub Pages will publish it.

## 4. Add provider API keys securely

Do not put API keys in GitHub files or frontend JavaScript. In the Cloudflare Worker settings, open **Settings → Variables and Secrets** and add these as encrypted secrets:

- `VIRUSTOTAL_API_KEY`
- `OTX_API_KEY`
- `ABUSEIPDB_API_KEY`

Only add keys for providers you have accounts with. The API still responds when a provider key is not configured and labels that provider as not configured.

## API routes

- `GET /api/health` — health check.
- `GET /api/recent` — placeholder response; persistent history is not enabled.
- `POST /api/lookup` — JSON body: `{"indicator":"example.com"}`.

Supported indicators: public IPv4/IPv6 addresses, domains and HTTP/HTTPS URLs. Submitted URLs are queried as indicators; the Worker does not open or crawl them.

## Important launch notes

This is a starter project, not a production-certified security service. Provider quotas and terms apply. Add rate limiting, abuse controls, monitoring, and suitable privacy disclosures before making the API broadly public. CORS is not authentication and does not prevent direct API calls. Results can be incomplete or delayed; corroborate findings before taking action.