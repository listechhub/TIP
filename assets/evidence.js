/* Evidence workspace: recover the lookup from the URL, run detailed checks here, and always render connection status. */
(function () {
  "use strict";

  var KEY = "tip-current-evidence-v1";
  var root = document.getElementById("evidence-content");
  var context = document.getElementById("evidence-context");
  var params = new URLSearchParams(window.location.search);
  var requestedIndicator = (params.get("indicator") || "").trim();
  var requestedSeverity = (params.get("severity") || "").trim().toLowerCase();
  var api = String((window.TIP_CONFIG && window.TIP_CONFIG.API_BASE) || "").replace(/\/$/, "");

  function el(tag, cls, value) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (value !== undefined && value !== null) node.textContent = String(value);
    return node;
  }
  function section(title, sub) {
    var node = el("section", "evidence-section");
    var head = el("div", "evidence-section-head");
    head.append(el("div", "", title), el("span", "", sub || ""));
    node.append(head);
    return node;
  }
  function save(raw) {
    var value;
    try { value = JSON.stringify(raw); } catch (e) { return false; }
    var ok = false;
    try { sessionStorage.setItem(KEY, value); ok = true; } catch (e) {}
    try { localStorage.setItem(KEY, value); ok = true; } catch (e) {}
    return ok;
  }
  function load() {
    var values = [];
    try { values.push(sessionStorage.getItem(KEY)); } catch (e) {}
    try { values.push(localStorage.getItem(KEY)); } catch (e) {}
    for (var i = 0; i < values.length; i++) {
      try {
        var raw = JSON.parse(values[i] || "null");
        if (raw && (raw.lookup || raw.dns || raw.enrichment || raw.enrichmentError)) return raw;
      } catch (e) {}
    }
    return {};
  }
  async function request(path, body) {
    var response = await fetch(api + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    var text = await response.text();
    var data;
    try { data = text ? JSON.parse(text) : {}; }
    catch (e) { throw new Error(path + " returned unreadable data (HTTP " + response.status + ")."); }
    if (!response.ok) throw new Error((data && data.error) || (path + " failed (HTTP " + response.status + ")."));
    return data;
  }
  function pre(parent, value) {
    var details = el("details", "evidence-raw");
    details.append(el("summary", "", "View complete structured response"), el("pre", "", JSON.stringify(value, null, 2)));
    parent.append(details);
  }
  function table(parent, headers, rows) {
    if (!rows || !rows.length) return;
    var wrap = el("div", "evidence-table-wrap");
    var tableNode = el("table", "evidence-table");
    var thead = el("thead", "");
    var headerRow = el("tr", "");
    headers.forEach(function (value) { headerRow.append(el("th", "", value)); });
    thead.append(headerRow);
    var tbody = el("tbody", "");
    rows.forEach(function (row) {
      var tr = el("tr", "");
      row.forEach(function (value) {
        var display = value === undefined || value === null || value === "" ? "—"
          : Array.isArray(value) ? value.join(", ")
          : typeof value === "object" ? JSON.stringify(value) : String(value);
        tr.append(el("td", "", display));
      });
      tbody.append(tr);
    });
    tableNode.append(thead, tbody);
    wrap.append(tableNode);
    parent.append(wrap);
  }
  function moduleSection(data) {
    var modules = Array.isArray(data.modules) ? data.modules : [];
    var node = section("Security inspection coverage", modules.length + " module records");
    var grid = el("div", "evidence-module-grid");
    if (!modules.length) node.append(el("p", "evidence-muted", "The inspection service returned no module records."));
    modules.forEach(function (module) {
      var card = el("article", "evidence-module-card");
      var level = String(module.risk_level || "Not assessed");
      card.dataset.severity = level.toLowerCase();
      var top = el("div", "evidence-module-top");
      top.append(el("span", "evidence-module-id", "AREA " + String(module.id === undefined ? "—" : module.id).padStart(2, "0")),
        el("span", "evidence-severity", level));
      card.append(top, el("h3", "", module.name || "Inspection area"),
        el("p", "evidence-module-summary", module.summary || "No summary returned."));
      var meta = el("div", "evidence-module-meta");
      meta.append(el("span", "", "Status: " + (module.status || "Not returned")),
        el("span", "", "Validation: " + (module.validation_status || "Not available")));
      card.append(meta);
      var findings = Array.isArray(module.findings) ? module.findings : [];
      if (findings.length) {
        var list = el("ul", "evidence-findings");
        findings.forEach(function (finding) { list.append(el("li", "", typeof finding === "object" ? JSON.stringify(finding) : finding)); });
        card.append(list);
      } else card.append(el("p", "evidence-muted", "No specific findings returned for this area."));
      if (module.risk_reason) card.append(el("p", "evidence-muted", "Assessment: " + module.risk_reason));
      grid.append(card);
    });
    node.append(grid);
    if (data.validation) pre(node, data.validation);
    pre(node, modules);
    root.append(node);
  }
  function dnsSection(dns) {
    var engines = dns && dns.engines && typeof dns.engines === "object" ? dns.engines : {};
    var node = section("DNS discovery & validation", dns.domain || "Cloudflare and Render results");
    if (dns.error) node.append(el("p", "evidence-muted", "DNS inspection failed: " + dns.error));
    if (dns.notApplicable) node.append(el("p", "evidence-muted", dns.reason || "DNS inspection is not applicable to this indicator."));
    ["cloudflare", "render"].forEach(function (name) {
      var engine = engines[name] || {};
      var card = el("article", "evidence-provider-card");
      card.append(el("h3", "", name === "cloudflare" ? "Cloudflare DNS" : "RiskRadar · Render"),
        el("p", "", engine.status || engine.error || "No engine status returned."));
      if (engine.data) {
        var data = engine.data;
        if (Array.isArray(data.records)) table(card, ["Record", "Resolver", "Status", "TTL", "Values"],
          data.records.map(function (record) { return [record.record_type || record.type, record.resolver, record.rcode || record.status, record.ttl, record.values || record.value]; }));
        if (Array.isArray(data.validations)) table(card, ["Validation", "Status", "Details"],
          data.validations.map(function (item) { return [item.check, item.status, item.message]; }));
        if (Array.isArray(data.findings)) table(card, ["Severity", "Finding", "Evidence", "Remediation"],
          data.findings.map(function (item) { return [item.severity, item.title, item.description, item.remediation]; }));
        pre(card, data);
      }
      node.append(card);
    });
    if (Array.isArray(dns.modules)) moduleSection(dns);
    if (dns.subdomain_discovery) { var sub = section("Subdomain discovery", "Certificate Transparency"); pre(sub, dns.subdomain_discovery); root.append(sub); }
    if (dns.ssl_tls) { var tls = section("SSL/TLS inspection", "Certificate and HTTPS observations"); pre(tls, dns.ssl_tls); root.append(tls); }
    if (dns.http_security_headers) { var headers = section("HTTP security headers", "Response header assessment"); pre(headers, dns.http_security_headers); root.append(headers); }
    pre(node, dns);
    root.append(node);
  }
  function render(raw) {
    context.replaceChildren();
    root.replaceChildren();
    var lookup = raw.lookup;
    if (lookup) {
      context.append(el("strong", "", lookup.indicator || requestedIndicator || "Current indicator"),
        el("span", "", String(lookup.type || "indicator").toUpperCase() + " · " +
          (lookup.checkedAt ? new Date(lookup.checkedAt).toLocaleString() : "Investigation")));
      var intro = section("Inspection target", "Current investigation");
      intro.append(el("p", "", "Indicator: " + (lookup.indicator || "—") + " · Type: " + (lookup.type || "—")));
      root.append(intro);
    } else {
      context.append(el("strong", "", requestedIndicator || "Investigation evidence"),
        el("span", "", "Lookup information is not available yet."));
    }
    if (raw.enrichment) {
      var enrichment = section("DNS & registration enrichment", "Public records and RDAP");
      if (raw.enrichment.dns) pre(enrichment, raw.enrichment.dns);
      if (raw.enrichment.registration) pre(enrichment, raw.enrichment.registration);
      pre(enrichment, raw.enrichment);
      root.append(enrichment);
    } else if (raw.enrichmentError) root.append(el("p", "evidence-muted", "Enrichment unavailable: " + raw.enrichmentError));
    if (raw.dns) dnsSection(raw.dns);
    else root.append(el("p", "evidence-muted", "Detailed DNS/module inspection has not returned a result yet."));
    if (raw.lookup && Array.isArray(raw.lookup.sources)) {
      var status = section("Reputation handoff", raw.lookup.sources.length + " provider responses retained");
      status.append(el("p", "evidence-muted", "Provider reputation details remain on the Analysis Console. This confirms the lookup payload was received by Evidence."));
      root.append(status);
    }
    if (requestedSeverity) {
      var cards = root.querySelectorAll(".evidence-module-card[data-severity]");
      var shown = 0;
      cards.forEach(function (card) {
        card.hidden = card.dataset.severity !== requestedSeverity;
        if (!card.hidden) shown++;
      });
      context.append(el("span", "", "Severity filter: " + requestedSeverity + " · " + shown + " matching module(s)"));
      if (cards.length && !shown) root.append(el("p", "evidence-muted", "No inspection modules matched this severity. The remaining modules are available when you clear the severity filter."));
    }
  }
  async function run() {
    if (!root || !context) return;
    if (!api) {
      render(load());
      context.append(el("span", "", "API configuration is missing. Check config.js."));
      return;
    }
    var raw = load();
    var storedIndicator = raw.lookup && raw.lookup.indicator;
    if (requestedIndicator && requestedIndicator !== storedIndicator) raw = {};
    if (!raw.lookup && requestedIndicator) {
      context.replaceChildren(el("strong", "", requestedIndicator), el("span", "", "Recovering the lookup from the indicator link…"));
      try {
        raw.lookup = await request("/api/lookup", { indicator: requestedIndicator });
        save(raw);
      } catch (error) {
        render(raw);
        context.append(el("span", "", "Lookup recovery failed: " + error.message));
        return;
      }
    }
    if (!raw.lookup) {
      render(raw);
      context.append(el("span", "", "No saved investigation was found. Return to Analysis Console and run a new lookup."));
      return;
    }

    var indicator = raw.lookup.indicator || requestedIndicator;
    var type = String(raw.lookup.type || "").toLowerCase();
    var host = null;
    try { host = type === "domain" ? indicator : type === "url" ? new URL(indicator).hostname : null; } catch (e) {}
    context.replaceChildren(el("strong", "", indicator),
      el("span", "", "Detailed inspection is running here · reputation lookup recovered"));
    root.replaceChildren(el("p", "evidence-muted", "Running DNS discovery, module validation and registration enrichment."));

    var jobs = [];
    if (host) {
      jobs.push(request("/api/dns/inspect", { domain: host, dkim_selectors: [] })
        .then(function (data) { raw.dns = data; })
        .catch(function (error) { raw.dns = { domain: host, error: error.message, engines: {} }; }));
    } else {
      raw.dns = { notApplicable: true, reason: "DNS discovery and domain inspection apply to domain and URL indicators." };
    }
    jobs.push(request("/api/enrich", { indicator: indicator })
      .then(function (data) { raw.enrichment = data; raw.enrichmentError = null; })
      .catch(function (error) { raw.enrichmentError = error.message; }));
    await Promise.all(jobs);
    save(raw);
    render(raw);
  }
  run().catch(function (error) {
    if (root) root.replaceChildren(el("p", "evidence-muted", "Evidence workspace could not complete: " + (error.message || String(error))));
    if (context) context.append(el("span", "", "A visible error was recorded instead of leaving the page empty."));
  });
})();