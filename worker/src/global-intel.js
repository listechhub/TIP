const CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const OTX_PULSES_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=100&page=1";
const URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/";
const THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/";

const isoNow = () => new Date().toISOString();
const safeText = (value, max = 500) => String(value ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const idFor = (source, type, value) => source + ":" + type + ":" + value;
const expiryAfter = (value, days) => { const stamp = Date.parse(value || ""); return Number.isFinite(stamp) ? new Date(stamp + days * 86400000).toISOString() : new Date(Date.now() + days * 86400000).toISOString(); };

function validIndicator(type, value) {
  const v = String(value || "").trim();
  if (!v || v.length > 2048) return false;
  if (type === "ip") {
    if (v.includes(":")) return /^[0-9a-f:]+$/i.test(v) && v.includes(":");
    const p = v.split(".");
    return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && Number(x) <= 255);
  }
  if (type === "domain") return v.length <= 253 && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(v);
  if (type === "url") { try { const u = new URL(v); return ["http:", "https:"].includes(u.protocol); } catch { return false; } }
  if (type === "hash") return /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v);
  if (type === "cve") return /^CVE-\d{4}-\d{4,}$/i.test(v);
  return false;
}

function normalizeOtxType(raw) {
  const t = String(raw || "").toLowerCase();
  if (t.includes("ipv4") || t.includes("ipv6") || t === "ip") return "ip";
  if (t.includes("domain") || t.includes("hostname")) return "domain";
  if (t === "url" || t.includes("uri")) return "url";
  if (t.includes("hash") || t.includes("md5") || t.includes("sha")) return "hash";
  return null;
}

async function fetchJson(url, init = {}) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(18000), headers: { "accept": "application/json", ...(init.headers || {}) } });
  if (!response.ok) throw new Error("HTTP_" + response.status);
  return response.json();
}

async function writeRows(db, sourceKey, sourceName, sourceKind, rows) {
  const now = isoNow();
  const statements = rows.slice(0, 5000).map(row => db.prepare(`
    INSERT INTO global_intel_indicators
      (id, indicator_type, indicator_value, source_key, source_name, category, threat_type, confidence,
       country_code, country_name, first_seen, last_seen, source_reference, source_record_id, expires_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(source_key, indicator_type, indicator_value) DO UPDATE SET
      source_name=excluded.source_name, category=excluded.category, threat_type=excluded.threat_type,
      confidence=COALESCE(excluded.confidence, global_intel_indicators.confidence),
      country_code=COALESCE(excluded.country_code, global_intel_indicators.country_code),
      country_name=COALESCE(excluded.country_name, global_intel_indicators.country_name),
      first_seen=COALESCE(global_intel_indicators.first_seen, excluded.first_seen),
      last_seen=MAX(global_intel_indicators.last_seen, excluded.last_seen),
      source_reference=COALESCE(excluded.source_reference, global_intel_indicators.source_reference),
      source_record_id=COALESCE(excluded.source_record_id, global_intel_indicators.source_record_id),
      expires_at=excluded.expires_at, updated_at=excluded.updated_at
    WHERE
      COALESCE(excluded.source_name, '') <> COALESCE(global_intel_indicators.source_name, '') OR
      COALESCE(excluded.category, '') <> COALESCE(global_intel_indicators.category, '') OR
      COALESCE(excluded.threat_type, '') <> COALESCE(global_intel_indicators.threat_type, '') OR
      (excluded.confidence IS NOT NULL AND excluded.confidence <> global_intel_indicators.confidence) OR
      (excluded.country_code IS NOT NULL AND excluded.country_code <> global_intel_indicators.country_code) OR
      (excluded.country_name IS NOT NULL AND excluded.country_name <> global_intel_indicators.country_name) OR
      (global_intel_indicators.first_seen IS NULL AND excluded.first_seen IS NOT NULL) OR
      excluded.last_seen > global_intel_indicators.last_seen OR
      (excluded.source_reference IS NOT NULL AND excluded.source_reference <> global_intel_indicators.source_reference) OR
      (excluded.source_record_id IS NOT NULL AND excluded.source_record_id <> global_intel_indicators.source_record_id) OR
      COALESCE(excluded.expires_at, '') <> COALESCE(global_intel_indicators.expires_at, '')
  `).bind(
    idFor(sourceKey, row.type, row.value), row.type, row.value, sourceKey, sourceName,
    row.category || "threat-intelligence", row.threatType || null, row.confidence ?? null,
    row.countryCode || null, row.countryName || null, row.firstSeen || null, row.lastSeen || now,
    row.reference || null, row.recordId || null, row.expiresAt || null, now
  ));
  let upserted = 0;
  for (let i = 0; i < statements.length; i += 100) {
    const result = await db.batch(statements.slice(i, i + 100));
    upserted += result.reduce((n, item) => n + (item.meta?.changes || 0), 0);
  }
  await db.prepare(`
    INSERT INTO global_intel_sources
      (source_key, source_name, source_kind, enabled, status, last_attempt_at, last_success_at, records_seen, records_upserted, error_code, status_note, updated_at)
    VALUES (?, ?, ?, 1, 'available', ?, ?, ?, ?, NULL, ?, ?)
    ON CONFLICT(source_key) DO UPDATE SET status='available', last_attempt_at=excluded.last_attempt_at,
      last_success_at=excluded.last_success_at, records_seen=excluded.records_seen,
      records_upserted=excluded.records_upserted, error_code=NULL, status_note=excluded.status_note, updated_at=excluded.updated_at
  `).bind(sourceKey, sourceName, sourceKind, now, now, rows.length, upserted, "Collection completed; metadata only.", now).run();
  return { seen: rows.length, upserted };
}

async function markSource(db, key, name, kind, error) {
  const now = isoNow();
  await db.prepare(`
    INSERT INTO global_intel_sources (source_key, source_name, source_kind, enabled, status, last_attempt_at, error_code, status_note, updated_at)
    VALUES (?, ?, ?, 1, 'unavailable', ?, ?, ?, ?)
    ON CONFLICT(source_key) DO UPDATE SET status='unavailable', last_attempt_at=excluded.last_attempt_at,
      error_code=excluded.error_code, status_note=excluded.status_note, updated_at=excluded.updated_at
  `).bind(key, name, kind, now, safeText(error, 80), "Feed could not be collected; retry on the next scheduled run.", now).run();
}

async function collectCisa(db) {
  const feed = await fetchJson(CISA_KEV_URL);
  const rows = (feed.vulnerabilities || []).map(item => ({
    type: "cve", value: safeText(item.cveID, 40).toUpperCase(), category: "known-exploited-vulnerability",
    threatType: "CISA KEV", firstSeen: item.dateAdded ? item.dateAdded + "T00:00:00.000Z" : null,
    lastSeen: feed.dateReleased || isoNow(), reference: CISA_KEV_URL, recordId: item.cveID,
    expiresAt: null
  })).filter(row => validIndicator(row.type, row.value));
  return writeRows(db, "cisa-kev", "CISA Known Exploited Vulnerabilities", "vulnerability-catalog", rows);
}

async function collectOtx(db, apiKey) {
  const data = await fetchJson(OTX_PULSES_URL, { headers: { "X-OTX-API-KEY": apiKey } });
  const rows = [];
  for (const pulse of (data.results || [])) {
    for (const item of (pulse.indicators || [])) {
      const type = normalizeOtxType(item.type);
      const value = safeText(item.indicator, 2048);
      if (!type || !validIndicator(type, value)) continue;
      rows.push({
        type, value, category: "otx-pulse", threatType: safeText(item.title || pulse.name || "Community threat indicator", 160),
        firstSeen: pulse.created || item.created || null, lastSeen: pulse.modified || item.created || isoNow(),
        expiresAt: expiryAfter(pulse.modified || item.created || isoNow(), 90), reference: "https://otx.alienvault.com/pulse/" + encodeURIComponent(pulse.id),
        recordId: String(pulse.id || "")
      });
    }
  }
  return writeRows(db, "alienvault-otx", "AlienVault Open Threat Exchange", "community-pulse-feed", rows);
}

async function collectUrlhaus(db, apiKey) {
  const data = await fetchJson(URLHAUS_RECENT_URL, { method: "GET", headers: { "Auth-Key": apiKey } });
  const rows = (data.urls || []).map(item => ({
    type: "url", value: safeText(item.url, 2048), category: "malware-distribution-url",
    threatType: safeText(item.threat || "malware", 120), firstSeen: item.dateadded || null,
    lastSeen: item.dateadded || isoNow(), expiresAt: expiryAfter(item.dateadded || isoNow(), 30), reference: "https://urlhaus.abuse.ch/host/" + encodeURIComponent(item.host || ""),
    recordId: String(item.id || "")
  })).filter(row => validIndicator(row.type, row.value));
  return writeRows(db, "urlhaus", "abuse.ch URLhaus", "malware-url-feed", rows);
}

async function collectThreatFox(db, apiKey) {
  const data = await fetchJson(THREATFOX_URL, { method: "POST", headers: { "Auth-Key": apiKey, "content-type": "application/json" }, body: JSON.stringify({ query: "get_iocs", days: 3 }) });
  if (data.query_status !== "ok") throw new Error("QUERY_" + safeText(data.query_status, 60));
  const rows = (data.data || []).map(item => {
    const raw = String(item.ioc_type || "").toLowerCase();
    const type = raw.includes("ip") ? "ip" : raw.includes("domain") ? "domain" : raw.includes("url") ? "url" : raw.includes("hash") ? "hash" : null;
    return type ? {
      type, value: safeText(item.ioc, 2048), category: "malware-c2-or-ioc",
      threatType: safeText(item.malware_printable || item.malware || "malware IOC", 120),
      confidence: Number.isFinite(Number(item.confidence_level)) ? Number(item.confidence_level) : null,
      firstSeen: item.first_seen || null, lastSeen: item.last_seen || item.first_seen || isoNow(),
      reference: "https://threatfox.abuse.ch/ioc/" + encodeURIComponent(item.id || ""),
      recordId: String(item.id || ""), expiresAt: item.expired ? isoNow() : expiryAfter(item.last_seen || item.first_seen || isoNow(), 180)
    } : null;
  }).filter(row => row && validIndicator(row.type, row.value));
  return writeRows(db, "threatfox", "abuse.ch ThreatFox", "malware-ioc-feed", rows);
}

export async function runGlobalIntelCollection(env) {
  if (!env.TIP_DB) throw new Error("D1 binding TIP_DB is not configured.");
  const db = env.TIP_DB;
  const tasks = [
    ["cisa-kev", "CISA Known Exploited Vulnerabilities", "vulnerability-catalog", () => collectCisa(db)]
  ];
  if (env.OTX_API_KEY) tasks.push(["alienvault-otx", "AlienVault Open Threat Exchange", "community-pulse-feed", () => collectOtx(db, env.OTX_API_KEY)]);
  const abuseKey = env.ABUSECH_API_KEY || env.ABUSE_CH_API_KEY || env.ABUSECH_AUTH_KEY;
  if (abuseKey) {
    tasks.push(["urlhaus", "abuse.ch URLhaus", "malware-url-feed", () => collectUrlhaus(db, abuseKey)]);
    tasks.push(["threatfox", "abuse.ch ThreatFox", "malware-ioc-feed", () => collectThreatFox(db, abuseKey)]);
  }
  const results = [];
  await db.prepare("DELETE FROM global_intel_indicators WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(isoNow()).run();
  for (const [key, name, kind, run] of tasks) {
    try { results.push({ source: key, status: "available", ...await run() }); }
    catch (error) { await markSource(db, key, name, kind, error?.message || "COLLECTION_FAILED").catch(() => {}); results.push({ source: key, status: "unavailable", error: safeText(error?.message || "COLLECTION_FAILED", 100) }); }
  }
  return { collected_at: isoNow(), results };
}


const DNS_JSON_URL = "https://cloudflare-dns.com/dns-query";
const GEO_CACHE_MS = 24 * 60 * 60 * 1000;
const GEO_RETRY_MS = 30 * 60 * 1000;
const GEO_FAILURE_CACHE_MS = 30 * 60 * 1000;

function hostnameForIndicator(type, value) {
  if (type === "ip") return null;
  try {
    const host = type === "url" ? new URL(value).hostname : String(value).toLowerCase().replace(/\.$/, "");
    return host.toLowerCase().replace(/^\[|\]$/g, "");
  } catch { return null; }
}

function isPublicIp(value) {
  const ip = String(value || "").trim();
  if (ip.includes(":")) {
    const v = ip.toLowerCase();
    return /^[0-9a-f:]+$/.test(v) && v.includes(":") &&
      !v.startsWith("::") && !v.startsWith("fc") && !v.startsWith("fd") &&
      !v.startsWith("fe8") && !v.startsWith("fe9") && !v.startsWith("fea") &&
      !v.startsWith("feb") && !v.startsWith("ff") && !v.startsWith("2001:db8") &&
      !v.startsWith("::ffff:");
  }
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a,b] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 0 || b === 168)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && p[2] === 100) return false;
  if (a === 203 && b === 0 && p[2] === 113) return false;
  return true;
}

async function resolvePublicAddresses(host) {
  const answers = await Promise.all(["A", "AAAA"].map(async type => {
    const response = await fetch(DNS_JSON_URL + "?name=" + encodeURIComponent(host) + "&type=" + type, {
      headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) return [];
    const data = await response.json();
    const expected = type === "A" ? 1 : 28;
    return (data.Answer || []).filter(row => row.type === expected).map(row => ({ ip: String(row.data || "").trim(), recordType: type }));
  }));
  const unique = [];
  for (const item of answers.flat()) if (isPublicIp(item.ip) && !unique.some(row => row.ip === item.ip)) unique.push(item);
  return unique.slice(0, 2);
}

async function lookupPublicIpGeo(ip) {
  const failures = [];
  const providers = [
    {
      name: "ipwho.is",
      url: "https://ipwho.is/" + encodeURIComponent(ip),
      parse(data) {
        if (data.success !== true) return null;
        const connection = data.connection || {};
        return {
          countryCode: safeText(data.country_code || "", 2).toUpperCase() || null,
          countryName: safeText(data.country || "", 100) || null,
          region: safeText(data.region || "", 100) || null,
          city: safeText(data.city || "", 100) || null,
          latitude: Number(data.latitude), longitude: Number(data.longitude),
          asn: safeText(connection.asn || "", 32) || null,
          networkName: safeText(connection.org || connection.isp || "", 160) || null
        };
      }
    },
    {
      name: "ipapi.co",
      url: "https://ipapi.co/" + encodeURIComponent(ip) + "/json/",
      parse(data) {
        if (data.error === true || data.reserved === true) return null;
        return {
          countryCode: safeText(data.country_code || "", 2).toUpperCase() || null,
          countryName: safeText(data.country_name || "", 100) || null,
          region: safeText(data.region || "", 100) || null,
          city: safeText(data.city || "", 100) || null,
          latitude: Number(data.latitude), longitude: Number(data.longitude),
          asn: safeText(data.asn || "", 32) || null,
          networkName: safeText(data.org || "", 160) || null
        };
      }
    }
  ];

  for (const provider of providers) {
    try {
      const response = await fetch(provider.url, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(4500)
      });
      if (!response.ok) {
        failures.push(provider.name + ":HTTP_" + response.status);
        continue;
      }
      const data = await response.json();
      const parsed = provider.parse(data);
      const latitude = Number(parsed?.latitude), longitude = Number(parsed?.longitude);
      if (!parsed || !Number.isFinite(latitude) || !Number.isFinite(longitude) ||
          latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) {
        const reason = safeText(data?.reason || data?.message || (data?.error ? "PROVIDER_ERROR" : "NO_VALID_COORDINATES"), 48)
          .toUpperCase().replace(/[^A-Z0-9_-]/g, "_");
        failures.push(provider.name + ":" + reason);
        continue;
      }
      return { geo: { ...parsed, latitude, longitude, provider: provider.name }, diagnostic: provider.name };
    } catch (error) {
      failures.push(provider.name + ":" + (error?.name === "TimeoutError" ? "TIMEOUT" : "REQUEST_FAILED"));
    }
  }
  return { geo: null, diagnostic: failures.join("|").slice(0, 180) || "ALL_PROVIDERS_UNAVAILABLE" };
}
async function enrichOneIndicator(db, indicator) {
  const now = isoNow();
  const type = indicator.indicator_type;
  const hostname = hostnameForIndicator(type, indicator.indicator_value);
  let addresses = [];
  if (type === "ip") {
    if (isPublicIp(indicator.indicator_value)) addresses = [{ ip: indicator.indicator_value, recordType: "DIRECT" }];
  } else if (hostname && isPublicIp(hostname)) {
    addresses = [{ ip: hostname, recordType: "URL_HOST" }];
  } else if (hostname && validIndicator("domain", hostname)) {
    try { addresses = await resolvePublicAddresses(hostname); } catch { addresses = []; }
  }

  if (!addresses.length) {
    await db.prepare("INSERT INTO global_intel_ip_enrichment (id, indicator_id, indicator_type, indicator_value, source_key, hostname, ip_address, resolution_status, resolved_at, expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, '', 'unresolved', ?, ?, ?) ON CONFLICT(indicator_id, ip_address) DO UPDATE SET hostname=excluded.hostname, resolution_status='unresolved', resolved_at=excluded.resolved_at, expires_at=excluded.expires_at, updated_at=excluded.updated_at")
      .bind("enrich:" + indicator.id + ":none", indicator.id, type, indicator.indicator_value, indicator.source_key, hostname, now, new Date(Date.now() + 6 * 3600000).toISOString(), now).run();
    return { resolved: 0, geolocated: 0 };
  }

  const statements = [];
  let geolocated = 0;
  for (const address of addresses) {
    const lookup = await lookupPublicIpGeo(address.ip);
    const geo = lookup.geo;
    if (geo) geolocated++;
    statements.push(db.prepare("INSERT INTO global_intel_ip_enrichment (id, indicator_id, indicator_type, indicator_value, source_key, hostname, ip_address, record_type, country_code, country_name, region, city, latitude, longitude, asn, network_name, geolocation_provider, resolution_status, resolved_at, expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(indicator_id, ip_address) DO UPDATE SET hostname=excluded.hostname, record_type=excluded.record_type, country_code=excluded.country_code, country_name=excluded.country_name, region=excluded.region, city=excluded.city, latitude=excluded.latitude, longitude=excluded.longitude, asn=excluded.asn, network_name=excluded.network_name, geolocation_provider=excluded.geolocation_provider, resolution_status=excluded.resolution_status, resolved_at=excluded.resolved_at, expires_at=excluded.expires_at, updated_at=excluded.updated_at")
      .bind("enrich:" + indicator.id + ":" + address.ip, indicator.id, type, indicator.indicator_value, indicator.source_key, hostname, address.ip, address.recordType,
        geo?.countryCode || null, geo?.countryName || null, geo?.region || null, geo?.city || null,
        geo?.latitude ?? null, geo?.longitude ?? null, geo?.asn || null, geo?.networkName || null,
        geo?.provider || lookup.diagnostic, geo ? "geolocated" : "geo_unavailable", now,
        new Date(Date.now() + (geo ? GEO_CACHE_MS : GEO_FAILURE_CACHE_MS)).toISOString(), now));
  }
  await db.batch(statements);
  return { resolved: addresses.length, geolocated };
}

export async function runGlobalIntelEnrichment(env) {
  if (!env.TIP_DB) throw new Error("D1 binding TIP_DB is not configured.");
  const db = env.TIP_DB, now = isoNow();
  const retryBefore = new Date(Date.now() - GEO_RETRY_MS).toISOString();
  const candidates = await db.prepare("SELECT i.id, i.indicator_type, i.indicator_value, i.source_key FROM global_intel_indicators i WHERE i.indicator_type IN ('ip','domain','url') AND (i.expires_at IS NULL OR i.expires_at > ?) AND NOT EXISTS (SELECT 1 FROM global_intel_ip_enrichment e WHERE e.indicator_id = i.id AND ((e.resolution_status = 'geolocated' AND e.expires_at > ?) OR (e.resolution_status = 'unresolved' AND e.expires_at > ?) OR (e.resolution_status = 'geo_unavailable' AND e.resolved_at > ?))) ORDER BY i.last_seen DESC LIMIT 80")
    .bind(now, now, now, retryBefore).all();
  const batch = (candidates.results || []).slice(0, 8);
  let resolved = 0, geolocated = 0, processed = 0;
  for (let i = 0; i < batch.length; i += 4) {
    const results = await Promise.all(batch.slice(i, i + 4).map(row =>
      enrichOneIndicator(db, row).catch(() => ({ resolved: 0, geolocated: 0 }))
    ));
    processed += results.length;
    resolved += results.reduce((n, row) => n + row.resolved, 0);
    geolocated += results.reduce((n, row) => n + row.geolocated, 0);
  }
  return { processed, resolved, geolocated, checked_at: isoNow() };
}

export async function handleGlobalIntelRequest(request, env, headers) {
  if (!env.TIP_DB) return Response.json({ status: "not_configured", message: "Global intelligence database is not provisioned yet." }, { status: 503, headers });
  const url = new URL(request.url);
  const db = env.TIP_DB;
  try {
    if (url.pathname === "/api/global/summary") {
      const [totals, sources, recent, enrichment] = await Promise.all([
        db.prepare("SELECT indicator_type, COUNT(*) AS count FROM global_intel_indicators WHERE expires_at IS NULL OR expires_at > ? GROUP BY indicator_type").bind(isoNow()).all(),
        db.prepare("SELECT source_key, source_name, source_kind, status, last_attempt_at, last_success_at, records_seen, records_upserted, error_code, status_note FROM global_intel_sources ORDER BY source_name").all(),
        db.prepare("SELECT COUNT(*) AS count, MAX(last_seen) AS latest FROM global_intel_indicators WHERE last_seen >= ?").bind(new Date(Date.now() - 86400000).toISOString()).first(),
        db.prepare("SELECT COUNT(DISTINCT ip_address) AS resolved_ips, COUNT(DISTINCT CASE WHEN latitude IS NOT NULL AND longitude IS NOT NULL THEN ip_address END) AS geolocated_ips, COUNT(DISTINCT indicator_id) AS enriched_indicators, MAX(resolved_at) AS latest FROM global_intel_ip_enrichment WHERE ip_address <> '' AND expires_at > ?").bind(isoNow()).first()
      ]);
      return Response.json({ status: "available", generated_at: isoNow(), totals: totals.results || [], last_24h: recent || { count: 0, latest: null }, sources: sources.results || [], enrichment: enrichment || { resolved_ips: 0, geolocated_ips: 0, enriched_indicators: 0, latest: null }, note: "Counts are collected indicator records, not confirmed attacks. Geolocations describe resolved IP network infrastructure, not attacker physical locations. CVEs and hashes are not geolocated." }, { headers });
    }
    if (url.pathname === "/api/global/events") {
      const type = url.searchParams.get("type");
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      const query = type && ["ip","domain","url","hash","cve"].includes(type)
        ? db.prepare("SELECT indicator_type, indicator_value, source_key, source_name, category, threat_type, confidence, country_code, country_name, first_seen, last_seen, source_reference FROM global_intel_indicators WHERE indicator_type = ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY last_seen DESC LIMIT ?").bind(type, isoNow(), limit)
        : db.prepare("SELECT indicator_type, indicator_value, source_key, source_name, category, threat_type, confidence, country_code, country_name, first_seen, last_seen, source_reference FROM global_intel_indicators WHERE expires_at IS NULL OR expires_at > ? ORDER BY last_seen DESC LIMIT ?").bind(isoNow(), limit);
      const rows = await query.all();
      return Response.json({ status: "available", generated_at: isoNow(), events: rows.results || [] }, { headers });
    }
    if (url.pathname === "/api/global/countries") {
      const rows = await db.prepare("SELECT country_code, country_name, SUM(count) AS count FROM (SELECT country_code, country_name, COUNT(*) AS count FROM global_intel_indicators WHERE country_code IS NOT NULL AND country_code <> '' AND (expires_at IS NULL OR expires_at > ?) GROUP BY country_code, country_name UNION ALL SELECT country_code, country_name, COUNT(DISTINCT ip_address) AS count FROM global_intel_ip_enrichment WHERE country_code IS NOT NULL AND country_code <> '' AND ip_address <> '' AND expires_at > ? GROUP BY country_code, country_name) GROUP BY country_code, country_name ORDER BY count DESC").bind(isoNow(), isoNow()).all();
      return Response.json({ status: "available", generated_at: isoNow(), countries: rows.results || [], note: "Country totals combine source-supplied attribution and public IP infrastructure geolocation. They do not identify attacker physical locations." }, { headers });
    }
    if (url.pathname === "/api/global/locations") {
      const rows = await db.prepare("SELECT country_code, country_name, region, city, ROUND(latitude, 1) AS latitude, ROUND(longitude, 1) AS longitude, COUNT(DISTINCT ip_address) AS ip_count, COUNT(DISTINCT indicator_id) AS indicator_count, MAX(resolved_at) AS latest_seen, GROUP_CONCAT(DISTINCT source_key) AS sources FROM global_intel_ip_enrichment WHERE latitude IS NOT NULL AND longitude IS NOT NULL AND ip_address <> '' AND expires_at > ? GROUP BY country_code, country_name, region, city, ROUND(latitude, 1), ROUND(longitude, 1) ORDER BY indicator_count DESC LIMIT 150").bind(isoNow()).all();
      return Response.json({ status: "available", generated_at: isoNow(), locations: rows.results || [], note: "Points represent approximate public IP infrastructure locations from DNS-resolved threat indicators, not attacker origins." }, { headers });
    }
    if (url.pathname === "/api/global/health") {
      const [row, geo] = await Promise.all([
        db.prepare("SELECT COUNT(*) AS records, MAX(updated_at) AS last_updated FROM global_intel_indicators").first(),
        db.prepare("SELECT COUNT(DISTINCT ip_address) AS resolved_ips, COUNT(DISTINCT CASE WHEN latitude IS NOT NULL AND longitude IS NOT NULL THEN ip_address END) AS geolocated_ips, COUNT(DISTINCT CASE WHEN resolution_status = 'geo_unavailable' THEN ip_address END) AS geo_unavailable_ips, MAX(CASE WHEN resolution_status = 'geo_unavailable' THEN geolocation_provider END) AS latest_geo_diagnostic, MAX(resolved_at) AS last_enriched FROM global_intel_ip_enrichment WHERE ip_address <> '' AND expires_at > ?").bind(isoNow()).first()
      ]);
      return Response.json({ status: "available", database: "connected", records: row?.records || 0, last_updated: row?.last_updated || null, enrichment: geo || {} }, { headers });
    }
    return null;
  } catch {
    return Response.json({ status: "error", message: "Global intelligence database query failed." }, { status: 500, headers });
  }
}

export async function storeOnDemandLookup(env, type, value, sources) {
  if (!env.TIP_DB || !["ip","domain","url"].includes(type) || !validIndicator(type, value) || !Array.isArray(sources)) return;
  const now = isoNow();
  const statements = sources.filter(source => {
    const metrics = source && source.metrics || {};
    return source && (source.malicious === true || source.detected === true ||
      Number(metrics.malicious) > 0 || Number(metrics.suspicious) > 0 ||
      Number(metrics.abuseConfidenceScore) > 0 || Number(metrics.pulseCount) > 0);
  }).slice(0, 20).map(source => {
      const metrics = source.metrics || {};
      const key = safeText(source.name || "provider", 80).toLowerCase().replace(/[^a-z0-9-]/g, "-");
      const name = safeText(source.name || key, 120);
      const confidence = Number.isFinite(Number(metrics.abuseConfidenceScore)) ? Number(metrics.abuseConfidenceScore)
        : Number.isFinite(Number(source.confidence)) ? Number(source.confidence) : null;
      const category = Number(metrics.pulseCount) > 0 && !Number(metrics.malicious) && !Number(metrics.abuseConfidenceScore)
        ? "associated-pulse-context" : "provider-positive-observation";
      return env.TIP_DB.prepare(`
        INSERT INTO global_intel_indicators
          (id, indicator_type, indicator_value, source_key, source_name, category, threat_type, confidence, first_seen, last_seen, source_reference, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_key, indicator_type, indicator_value) DO UPDATE SET last_seen=excluded.last_seen, updated_at=excluded.updated_at
      `).bind(idFor(key, type, value), type, value, key, name, category,
        safeText(source.summary || "Provider observation", 160), confidence, now, now,
        source.reference || null, now);
    });
  for (let i = 0; i < statements.length; i += 100) await env.TIP_DB.batch(statements.slice(i, i + 100));
}
