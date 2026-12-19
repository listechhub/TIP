# Public launch checklist

## Before announcing TIP

- [ ] Confirm the GitHub Pages build for the latest `main` commit succeeds.
- [ ] Confirm the root-site sync workflow succeeds.
- [ ] Confirm the Cloudflare Worker deploy workflow succeeds.
- [ ] Open Dashboard, Analysis Console and Deep Search on desktop and mobile.
- [ ] Test one domain, one public IP, one URL and one known file hash.
- [ ] Confirm provider states distinguish records, no match, unavailable and not applicable.
- [ ] Confirm no API keys or provider secrets are present in browser-delivered files.
- [ ] Review the [About](../about.html), [Privacy Policy](../privacy.html) and [Terms of Use](../terms.html) pages.
- [ ] Monitor Cloudflare Worker request volume and rate-limit responses after launch.

## Enable aggregate website analytics

The public website is hosted on GitHub Pages, not Cloudflare Pages. Use Cloudflare Web Analytics' manual beacon installation:

1. Open the Cloudflare dashboard and select the account used for TIP.
2. Open **Web Analytics** and choose **Add a site**.
3. Add the hostname `listechhub.github.io` (the TIP path and root landing page share this hostname).
4. Open **Manage site** and copy the JavaScript beacon token/snippet.
5. In the TIP repository, edit `config.js` and set `CF_WEB_ANALYTICS_TOKEN` to the token value. Keep it as a public site token only; never put provider API keys or secrets in this file.
6. Commit the change to `main` after review. The analytics loader is already included on Dashboard, Analysis Console, Deep Search and the policy pages.
7. After deployment, visit each page and check **Cloudflare Dashboard → Web Analytics**. Initial data can take a few minutes to appear.

The beacon is intentionally disabled while the token is blank. It is used for aggregate page/performance analytics, not for identifying visitors by name. Ad blockers and privacy settings may reduce measured visits.

## What visitor information is and is not available

Cloudflare Web Analytics can provide aggregate page views, referring pages, hostnames, broad geographic summaries and performance metrics. It does not provide a named list of individual visitors. TIP has no visitor login or identity verification system.

For API operations, use the Cloudflare Worker dashboard's aggregate metrics for request counts, errors and usage. Do not enable or retain raw IP-address/request-body logging just to count visitors. If temporary security logs are ever needed for abuse investigation, define a purpose, access restriction and short retention period first.

## Privacy and safe operation

- Submitted indicators are sent to the TIP Worker and may be sent to configured third-party intelligence providers to perform checks.
- Do not submit passwords, credentials, private keys, access tokens, personal data or confidential/private indicators.
- A provider no-match or unavailable state is not proof that an indicator is safe or that no incident occurred.
- Keep Cloudflare secrets in Worker secrets/environment settings only. Never put them in `config.js`, HTML, JavaScript, screenshots or public issues.
- Check provider quotas and Cloudflare usage regularly. Increase limits only after reviewing abuse and cost/plan implications.
