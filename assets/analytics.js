/* Optional Cloudflare Web Analytics beacon.
   Enable only after creating a site in Cloudflare Web Analytics and adding its
   public site token to TIP_CONFIG.CF_WEB_ANALYTICS_TOKEN in config.js.
   This beacon is for aggregate page/performance metrics, not visitor identity. */
(() => {
  const token = String(window.TIP_CONFIG?.CF_WEB_ANALYTICS_TOKEN || "").trim();
  if (!token || document.querySelector('script[data-tip-cloudflare-analytics="true"]')) return;
  const beacon = document.createElement("script");
  beacon.defer = true;
  beacon.src = "https://static.cloudflareinsights.com/beacon.min.js";
  beacon.setAttribute("data-cf-beacon", JSON.stringify({ token }));
  beacon.setAttribute("data-tip-cloudflare-analytics", "true");
  document.head.appendChild(beacon);
})();