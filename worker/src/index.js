const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowed = env.ALLOWED_ORIGIN || "https://listechhub.github.io";
    const corsOrigin = origin === allowed ? origin : allowed;
    const headers = {
      ...JSON_HEADERS,
      "access-control-allow-origin": corsOrigin,
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "Content-Type",
      "vary": "Origin"
    };

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    const url = new URL(request.url);

    if (url.pathname === "/api/health" && request.method === "GET") {
      return json({ ok: true, service: "tip-threat-api", time: new Date().toISOString() }, 200, headers);
    }
    if (url.pathname === "/api/recent" && request.method === "GET") {
      return json({ items: [], note: "Recent indicator storage is not enabled in this starter deployment." }, 200, headers);
    }
    if (url.pathname === "/api/lookup" && request.method === "POST") {
      if (origin && origin !== allowed) return json({ error: "Origin not allowed" }, 403, headers);
      let body;
      try { body = await request.json(); } catch { return json({ error: "Request body must be valid JSON" }, 400, headers); }
      const indicator = String(body.indicator || body.value || "").trim();
      const type = detectType(indicator);
      if (!type) return json({ error: "Enter a valid public IP address, domain, or http/https URL." }, 400, headers);
      const sources = await Promise.all([
        checkVirusTotal(type, indicator, env.VIRUSTOTAL_API_KEY),
        checkOTX(type, indicator, env.OTX_API_KEY),
        ...(type === "ip" && indicator.includes(".") ? [checkAbuseIPDB(indicator, env.ABUSEIPDB_API_KEY)] : [])
      ]);
      return json({ indicator, type, checkedAt: new Date().toISOString(), sources }, 200, headers);
    }
    return json({ error: "Not found" }, 404, headers);
  }
};

function json(data, status, headers) {
  return new Response(JSON.stringify(data), { status, headers });
}

function detectType(value) {
  if (!value || value.length > 2048 || /[\s<>]/.test(value)) return null;
  if (/^https?:\/\//i.test(value)) {
    try { const u = new URL(value); return ["http:", "https:"].includes(u.protocol) ? "url" : null; } catch { return null; }
  }
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value)) return "ip";
  if (value.includes(":") && /^[0-9a-f:]+$/i.test(value) && value.length <= 45) return "ip";
  if (value.length <= 253 && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(value)) return "domain";
  return null;
}

async function checkVirusTotal(type, value, key) {
  if (!key) return { name: "VirusTotal", status: "not_configured", summary: "Add VIRUSTOTAL_API_KEY as a Worker secret." };
  let path;
  if (type === "ip") path = "/ip_addresses/" + encodeURIComponent(value);
  else if (type === "domain") path = "/domains/" + encodeURIComponent(value);
  else path = "/urls/" + base64url(value);
  try {
    const r = await fetch("https://www.virustotal.com/api/v3" + path, { headers: { "x-apikey": key } });
    const d = await r.json();
    if (!r.ok) return { name: "VirusTotal", error: d.error?.message || "Provider returned HTTP " + r.status };
    const a = d.data?.attributes || {};
    const s = a.last_analysis_stats || {};
    const total = ["malicious", "suspicious", "harmless", "undetected", "timeout"].reduce((sum, key) => sum + (Number(s[key]) || 0), 0);\n    return { name: "VirusTotal", score: s.malicious ?? null, metrics: { malicious: Number(s.malicious) || 0, suspicious: Number(s.suspicious) || 0, harmless: Number(s.harmless) || 0, total }, summary: s.malicious == null ? "Report retrieved." : s.malicious + " malicious, " + (s.suspicious || 0) + " suspicious, " + (s.harmless || 0) + " harmless detections." };
  } catch { return { name: "VirusTotal", error: "Could not contact provider." }; }
}

async function checkOTX(type, value, key) {
  if (!key) return { name: "AlienVault OTX", status: "not_configured", summary: "Add OTX_API_KEY as a Worker secret." };
  const kind = type === "ip" ? (value.includes(":") ? "IPv6" : "IPv4") : type === "domain" ? "domain" : "URL";
  try {
    const r = await fetch("https://otx.alienvault.com/api/v1/indicators/" + kind + "/" + encodeURIComponent(value) + "/general", {
      headers: { "X-OTX-API-KEY": key, "accept": "application/json" }
    });
    const d = await r.json();
    if (!r.ok) return { name: "AlienVault OTX", error: "Provider returned HTTP " + r.status };
    const count = d.pulse_info?.count ?? 0;
    return { name: "AlienVault OTX", score: count, metrics: { pulseCount: count }, summary: count + " pulse(s) associated with this indicator." };
  } catch { return { name: "AlienVault OTX", error: "Could not contact provider." }; }
}

async function checkAbuseIPDB(value, key) {
  if (!key) return { name: "AbuseIPDB", status: "not_configured", summary: "Add ABUSEIPDB_API_KEY as a Worker secret." };
  try {
    const r = await fetch("https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodeURIComponent(value) + "&maxAgeInDays=90", {
      headers: { "Key": key, "Accept": "application/json" }
    });
    const d = await r.json();
    if (!r.ok) return { name: "AbuseIPDB", error: d.errors?.[0]?.detail || "Provider returned HTTP " + r.status };
    const a = d.data || {};
    return { name: "AbuseIPDB", score: a.abuseConfidenceScore ?? null, metrics: { abuseConfidenceScore: Number(a.abuseConfidenceScore) || 0, totalReports: Number(a.totalReports) || 0 }, summary: "Abuse confidence " + (a.abuseConfidenceScore ?? "unknown") + "%; reports: " + (a.totalReports ?? "unknown") + "." };
  } catch { return { name: "AbuseIPDB", error: "Could not contact provider." }; }
}

function base64url(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  bytes.forEach(b => binary += String.fromCharCode(b));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}