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
    if (url.pathname === "/api/enrich" && request.method === "POST") {
      if (origin && origin !== allowed) return json({ error: "Origin not allowed" }, 403, headers);
      let body;
      try { body = await request.json(); } catch { return json({ error: "Request body must be valid JSON" }, 400, headers); }
      const indicator = String(body.indicator || "").trim();
      const type = detectType(indicator);
      if (!type) return json({ error: "Enter a valid public IP address, domain, or http/https URL." }, 400, headers);
      const host = type === "url" ? new URL(indicator).hostname : indicator;
      const hostType = host.includes(":") || detectType(host) === "ip" ? "ip" : "domain";
      const [dns, registration] = await Promise.all([
        hostType === "domain" ? lookupDns(host) : Promise.resolve({ status: "not_applicable", note: "DNS record lookup is provided for domain and URL hostnames." }),
        lookupRdap(host, hostType)
      ]);
      return json({ indicator, hostname: host, dns, registration, checkedAt: new Date().toISOString() }, 200, headers);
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
    const total = ["malicious", "suspicious", "harmless", "undetected", "timeout"].reduce((sum, key) => sum + (Number(s[key]) || 0), 0);
    return { name: "VirusTotal", score: s.malicious ?? null, metrics: { malicious: Number(s.malicious) || 0, suspicious: Number(s.suspicious) || 0, harmless: Number(s.harmless) || 0, total }, summary: s.malicious == null ? "Report retrieved." : s.malicious + " malicious, " + (s.suspicious || 0) + " suspicious, " + (s.harmless || 0) + " harmless detections." };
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


async function lookupDns(domain) {
  const types = ["A", "AAAA", "MX", "NS", "TXT"];
  const results = await Promise.all(types.map(async type => {
    try {
      const url = "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(domain) + "&type=" + type;
      const response = await fetch(url, { headers: { "accept": "application/dns-json" } });
      if (!response.ok) return [type, []];
      const data = await response.json();
      return [type, (data.Answer || []).slice(0, 12).map(answer => String(answer.data || "").slice(0, 500))];
    } catch { return [type, []]; }
  }));
  const records = Object.fromEntries(results);
  const hasRecords = Object.values(records).some(values => values.length);
  return { status: hasRecords ? "available" : "no_records", records, note: hasRecords ? undefined : "No public records were returned for the queried record types." };
}

async function lookupRdap(value, type) {
  try {
    const endpoint = type === "ip" ? "https://rdap.org/ip/" : "https://rdap.org/domain/";
    const response = await fetch(endpoint + encodeURIComponent(value), { headers: { "accept": "application/rdap+json, application/json" } });
    if (!response.ok) return { status: "unavailable", note: "The RDAP registry returned HTTP " + response.status + "." };
    const data = await response.json();
    const fields = {};
    if (type === "domain") {
      fields["Domain"] = data.ldhName || data.unicodeName || value;
      fields["Registrar / Registry"] = findRdapEntityName(data.entities || []);
      fields["Created"] = rdapEvent(data.events, "registration");
      fields["Updated"] = rdapEvent(data.events, "last changed");
      fields["Expires"] = rdapEvent(data.events, "expiration");
      fields["Status"] = Array.isArray(data.status) ? data.status.slice(0, 8) : [];
      fields["Name servers"] = (data.nameservers || []).map(item => item.ldhName || item.unicodeName).filter(Boolean).slice(0, 12);
    } else {
      fields["Network"] = data.name || "";
      fields["Handle"] = data.handle || "";
      fields["IP range"] = [data.startAddress, data.endAddress].filter(Boolean).join(" – ");
      fields["Country"] = data.country || "";
      fields["Organization"] = findRdapEntityName(data.entities || []);
      fields["Status"] = Array.isArray(data.status) ? data.status.slice(0, 8) : [];
    }
    Object.keys(fields).forEach(key => { if (!fields[key] || (Array.isArray(fields[key]) && !fields[key].length)) delete fields[key]; });
    return { status: "available", fields };
  } catch {
    return { status: "unavailable", note: "The public RDAP service could not be reached or did not return usable data." };
  }
}

function rdapEvent(events, action) {
  const event = (events || []).find(item => String(item.eventAction || "").toLowerCase() === action);
  return event?.eventDate || "";
}

function findRdapEntityName(entities) {
  for (const entity of entities) {
    const card = entity.vcardArray?.[1];
    if (Array.isArray(card)) {
      const name = card.find(item => item[0] === "fn" || item[0] === "org");
      if (name?.[3]) return Array.isArray(name[3]) ? name[3].join(" ") : String(name[3]);
    }
    const nested = findRdapEntityName(entity.entities || []);
    if (nested) return nested;
  }
  return "";
}

function base64url(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  bytes.forEach(b => binary += String.fromCharCode(b));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}