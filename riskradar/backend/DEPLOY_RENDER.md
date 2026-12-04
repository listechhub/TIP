# RiskRadar DNS API — Render test deployment

This service is intended for controlled testing from the existing TIP website.

## Deploy

1. In Render, choose **New → Blueprint** and connect the `listechhub/TIP` GitHub repository.
2. Select the repository's `main` branch and deploy the detected `render.yaml` blueprint.
3. Render creates `tip-riskradar-dns-api`. Wait for its first deploy to finish.
4. Open `https://YOUR-SERVICE.onrender.com/health`. It should return `{"ok":true,"service":"riskradar-dns-api"}`.
5. In the Render service's Environment page, copy the generated `TIP_API_TOKEN` value. Do not publish it or place it in frontend JavaScript.

## Cloudflare Worker settings

After the Python service is deployed, add these Worker environment values/secrets:

- Variable `RISKRADAR_DNS_API`: the Render base URL, for example `https://YOUR-SERVICE.onrender.com`.
- Secret `RISKRADAR_API_TOKEN`: the exact generated `TIP_API_TOKEN` value from Render.

Then update the Cloudflare Worker variables/secrets to this new Render service URL and its newly generated token. Deploy the Worker after saving the settings. Keep the previous Render service running until the new service passes the health check and a DNS inspection test. The browser calls the Worker only; the Worker forwards the request to Render using the secret header.

## Test

From the TIP page, use the DNS inspection panel and submit a domain you are authorized to assess. The service is passive: it queries public DNS resolvers and authoritative DNS. It does not perform zone transfers, brute-force subdomain discovery, or connect to target hosts.

## Free-tier limitations

Render's free service can sleep after inactivity and take time to wake. First DNS inspection after sleeping may therefore be slow. Treat this as a test deployment, not a production SLA. The API requires a token for inspection routes; only `/health` is public.
