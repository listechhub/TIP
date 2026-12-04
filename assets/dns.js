(() => {
  const form = document.querySelector("#dns-inspect-form");
  if (!form) return;
  const domainInput = document.querySelector("#dns-domain");
  const selectorsInput = document.querySelector("#dns-selectors");
  const button = document.querySelector("#dns-inspect-button");
  const status = document.querySelector("#dns-api-status");
  const message = document.querySelector("#dns-message");
  const report = document.querySelector("#dns-report");
  const apiBase = String(window.TIP_CONFIG?.API_BASE || "").replace(/\/+$/, "");

  function node(tag, className, value) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (value !== undefined && value !== null) el.textContent = String(value);
    return el;
  }
  function section(title, content) {
    const wrap = node("section", "dns-result-section");
    wrap.append(node("h3", "", title), content);
    return wrap;
  }
  function jsonBlock(value) {
    const pre = node("pre", "dns-json");
    pre.textContent = JSON.stringify(value ?? {}, null, 2);
    return pre;
  }
  function table(headers, rows) {
    const tableEl = node("table", "dns-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    headers.forEach(label => headRow.append(node("th", "", label)));
    thead.append(headRow);
    const tbody = document.createElement("tbody");
    rows.forEach(row => {
      const tr = document.createElement("tr");
      row.forEach(value => tr.append(node("td", "", Array.isArray(value) ? value.join(", ") : value ?? "—")));
      tbody.append(tr);
    });
    tableEl.append(thead, tbody);
    return tableEl;
  }
  function render(data) {
    report.replaceChildren();
    const engines = data.engines || {};
    const cloudflare = engines.cloudflare?.data || null;
    const renderData = engines.render?.data || (data.records ? data : null);

    function heading(title, state) {
      const wrap = node("section", "dns-result-section");
      const status = state || "unavailable";
      wrap.append(node("h3", "", title + " · " + status.replace(/_/g, " ")));
      return wrap;
    }
    function jsonDetails(title, value) {
      const details = node("details", "dns-raw-details");
      const summary = node("summary", "", title + " · View complete raw response");
      details.append(summary, jsonBlock(value));
      return details;
    }
    if (cloudflare) {
      const cfSection = heading("Cloudflare DNS inspection", engines.cloudflare.status);
      cfSection.append(node("p", "", "Resolver: " + (cloudflare.resolver || cloudflare.engine || "Cloudflare DNS")));
      const cfRecords = Array.isArray(cloudflare.records) ? cloudflare.records : [];
      cfSection.append(table(
        ["Record", "Status", "TTL", "AD bit", "Values / error"],
        cfRecords.map(record => [record.type, record.status, record.ttl ?? "—", record.authenticated_data ? "Yes" : "No", (record.values || []).join(" | ") || record.error || "No record returned"])
      ));
      const cfValidations = Array.isArray(cloudflare.validations) ? cloudflare.validations : [];
      cfSection.append(node("h4", "", "Cloudflare validation signals"));
      cfSection.append(cfValidations.length
        ? table(["Check", "Status", "Details"], cfValidations.map(item => [item.check, item.status, item.message]))
        : node("p", "", "No validation signals returned."));
      cfSection.append(node("h4", "", "Cloudflare DNSSEC evidence"));
      cfSection.append(jsonBlock(cloudflare.dnssec || {}));
      if (Array.isArray(cloudflare.errors) && cloudflare.errors.length) cfSection.append(node("p", "dns-error-note", "Partial query errors: " + cloudflare.errors.join("; ")));
      cfSection.append(jsonDetails("Cloudflare full result", cloudflare));
      report.append(cfSection);
    } else {
      const missing = heading("Cloudflare DNS inspection", "unavailable");
      missing.append(node("p", "", engines.cloudflare?.error || "Cloudflare DNS result was not returned."));
      report.append(missing);
    }

    const tls = data.ssl_tls || {};
    const tlsSection = heading("SSL/TLS Security", tls.status || "unavailable");
    const live = tls.live_https || {};
    tlsSection.append(node("h4", "", "Live HTTPS connection"));
    tlsSection.append(table(["Check", "Result"], [
      ["Connection", live.status || "not checked"],
      ["HTTP response", live.http_status ?? "—"],
      ["Final URL", live.final_url || live.url || "—"],
      ["Redirected", live.redirected === true ? "Yes" : live.redirected === false ? "No" : "—"],
      ["Strict-Transport-Security", live.strict_transport_security || "Not returned"],
      ["Content-Security-Policy", live.content_security_policy || "Not returned"]
    ]));
    if (live.error) tlsSection.append(node("p", "dns-error-note", live.error));
    const ct = tls.certificate_transparency || {};
    tlsSection.append(node("h4", "", "Certificate Transparency evidence"));
    tlsSection.append(node("p", "", (ct.source || "crt.sh") + " · " + (ct.count ?? 0) + " certificate record(s)"));
    const certs = Array.isArray(ct.certificates) ? ct.certificates : [];
    tlsSection.append(certs.length
      ? table(["Common name", "Names", "Issuer", "Not before", "Not after"], certs.map(cert => [cert.common_name, cert.name_value, cert.issuer_name, cert.not_before, cert.not_after]))
      : node("p", "empty-history", ct.error || "No certificate records were returned."));
    (tls.limitations || []).forEach(note => tlsSection.append(node("p", "empty-history", note)));
    tlsSection.append(jsonDetails("SSL/TLS raw result", tls));
    report.append(tlsSection);

    const modules = Array.isArray(data.modules) ? data.modules : [];
    const moduleSection = heading("Inspection Modules · 18-module coverage", modules.length ? "reported" : "not available");
    const validation = data.validation || {};
    const counts = validation.counts || {};
    moduleSection.append(node("p", "", "Overall observed risk: " + (validation.overall_risk || "Not assessed") + " · " + (validation.assessed_modules ?? 0) + " assessed of " + (validation.total_modules ?? modules.length) + " modules."));
    moduleSection.append(node("p", "", ["Critical", "Warning", "Moderate", "Secure", "Informational", "Error", "Not assessed"].map(level => level + ": " + (counts[level] || 0)).join(" · ")));
    moduleSection.append(node("p", "empty-history", validation.scoring_note || "Classifications reflect returned evidence only; unavailable checks are not treated as secure."));
    moduleSection.append(node("p", "", modules.length + " of 18 module statuses returned. Status reflects evidence availability, not a guarantee that every active test ran."));
    moduleSection.append(modules.length
      ? table(["#", "Inspection module", "Risk level", "Validation", "Module status", "Summary", "Findings / leads"], modules.map(item => [item.id, item.name, item.risk_level || "Not classified", item.validation_status || "—", item.status, item.summary, Array.isArray(item.findings) ? item.findings.join(" · ") : "—"]))
      : node("p", "empty-history", "Module coverage information was not returned."));
    moduleSection.append(jsonDetails("All module results", modules));
    report.append(moduleSection);

    const headersData = data.http_security_headers || {};
    const headersSection = heading("HTTP Security Headers", headersData.status || "unavailable");
    const headerSummary = headersData.summary || {};
    headersSection.append(node("p", "", "Present: " + (headerSummary.present ?? 0) + " · Missing: " + (headerSummary.missing ?? 0) + " · Review: " + (headerSummary.review ?? 0)));
    if (headersData.http_status != null) {
      headersSection.append(table(["Connection detail", "Result"], [
        ["HTTP status", headersData.http_status],
        ["Final URL", headersData.final_url || "—"],
        ["Redirected", headersData.redirected === true ? "Yes" : headersData.redirected === false ? "No" : "—"]
      ]));
    }
    const headerChecks = Array.isArray(headersData.checks) ? headersData.checks : [];
    headersSection.append(headerChecks.length
      ? table(["Security header", "Status", "Observed value / evidence", "Recommendation"], headerChecks.map(item => [item.name + " (" + item.header + ")", item.status, item.detail, item.recommendation]))
      : node("p", "dns-error-note", headersData.error || "HTTP security headers were not returned."));
    (headersData.notes || []).forEach(note => headersSection.append(node("p", "empty-history", note)));
    headersSection.append(jsonDetails("HTTP security headers raw result", headersData));
    report.append(headersSection);

    const discovery = data.subdomain_discovery;
    const discoverySection = heading("Subdomain Discovery · Certificate Transparency", discovery?.status || "unavailable");
    discoverySection.append(node("p", "", discovery?.source || "Passive public certificate-log search"));
    if (discovery?.error) discoverySection.append(node("p", "dns-error-note", discovery.error));
    const discovered = Array.isArray(discovery?.subdomains) ? discovery.subdomains : [];
    discoverySection.append(node("p", "", discovered.length + " subdomain(s) returned" + (discovery?.truncated ? " · display limited to 500" : "")));
    discoverySection.append(discovered.length
      ? table(["Discovered subdomain"], discovered.map(name => [name]))
      : node("p", "empty-history", "No subdomains were returned by the Certificate Transparency source."));
    if (discovery?.note) discoverySection.append(node("p", "empty-history", discovery.note));
    discoverySection.append(jsonDetails("Subdomain discovery raw result", discovery || {}));
    report.append(discoverySection);

    if (renderData) {
      const renderSection = heading("RiskRadar DNS inspection · Render", engines.render?.status || "available");
      const score = renderData.score || {};
      const scoreCard = node("div", "dns-score");
      scoreCard.append(
        node("span", "dns-kicker", "RENDER DNS HEALTH SCORE"),
        node("strong", "dns-score-value", score.score ?? score.health_score ?? score.value ?? "—"),
        node("span", "dns-score-note", score.coverage_percent != null ? "Evidence coverage " + score.coverage_percent + "%" : "RiskRadar Render engine result")
      );
      renderSection.append(scoreCard);
      const records = Array.isArray(renderData.records) ? renderData.records : [];
      renderSection.append(section("Render DNS record evidence", table(
        ["Type", "Resolver", "Response", "TTL", "Authoritative", "AD", "Values / error"],
        records.map(r => [r.record_type, r.resolver, r.rcode, r.ttl, r.authoritative ? "Yes" : "No", r.authenticated_data ? "Yes" : "No", (r.values || []).join(" | ") || r.error || "No values"])
      )));
      const validations = Array.isArray(renderData.validations) ? renderData.validations : [];
      renderSection.append(section("Render validation checks", table(
        ["Check", "Status", "Details"],
        validations.map(v => [v.check, v.status, v.message])
      )));
      const findings = Array.isArray(renderData.findings) ? renderData.findings : [];
      const findingRows = findings.map(f => [f.severity, f.title, f.description, f.remediation]);
      renderSection.append(section("Render findings & remediation", findingRows.length
        ? table(["Severity", "Finding", "Evidence summary", "Recommended action"], findingRows)
        : node("p", "empty-history", "No findings were returned for the inspected evidence.")));
      renderSection.append(section("Render DNSSEC evidence", jsonBlock(renderData.dnssec)));
      renderSection.append(section("Render resolver comparison", jsonBlock(renderData.resolver_comparison)));
      renderSection.append(jsonDetails("Render full result", renderData));
      report.append(renderSection);
    } else {
      const missing = heading("RiskRadar DNS inspection · Render", "unavailable");
      missing.append(node("p", "dns-error-note", engines.render?.error || "Render DNS result was not returned."));
      if (engines.render?.data) missing.append(jsonBlock(engines.render.data));
      report.append(missing);
    }
    report.hidden = false;
  }

  async function checkConnection() {
    if (!apiBase) {
      status.textContent = "DNS API unavailable";
      message.textContent = "The TIP API base URL is not configured.";
      return;
    }
    status.textContent = "Checking DNS API…";
    try {
      const response = await fetch(apiBase + "/api/dns/health", { method: "GET", cache: "no-store" });
      const data = await response.json().catch(() => ({}));
      if (!response.ok || data.ok !== true || data.authenticated !== true) {
        throw new Error(data.error || data.detail || "DNS API health check failed (HTTP " + response.status + ").");
      }
      status.textContent = "RiskRadar DNS API connected";
      message.textContent = "Cloudflare Worker, Render DNS API and API authentication are responding.";
    } catch (error) {
      status.textContent = "DNS API unavailable";
      message.textContent = error.message || "The DNS API connection could not be verified.";
    }
  }

  checkConnection();

  async function inspectDomain(domain, selectors = []) {
    if (!apiBase) {
      status.textContent = "DNS API unavailable";
      message.textContent = "The TIP API base URL is not configured.";
      return { ok: false, error: message.textContent };
    }
    const cleanDomain = String(domain || "").trim();
    if (!cleanDomain) return { ok: false, error: "A domain is required for DNS inspection." };
    status.textContent = "Running automatic DNS discovery…";
    message.textContent = "Querying DNS records, email security, DNSSEC and resolver consistency for " + cleanDomain + ".";
    report.hidden = true;
    try {
      const response = await fetch(apiBase + "/api/dns/inspect", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain: cleanDomain, dkim_selectors: selectors.slice(0, 10) })
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || data.detail || "DNS inspection failed (HTTP " + response.status + ").");
      render(data);
      const overall = data.overall_status || "legacy";
      status.textContent = overall === "both_available" ? "Cloudflare + Render DNS inspections complete"
        : overall === "partial" ? "DNS inspection partially complete · see both engine results"
        : "DNS inspection results returned";
      message.textContent = "Both DNS engines were requested for " + (data.domain || cleanDomain) + ". Each result and any engine error is displayed separately; no successful result is discarded.";

      return { ok: true, data };
    } catch (error) {
      status.textContent = "DNS inspection failed";
      message.textContent = error.message || "DNS inspection could not be completed.";
      return { ok: false, error: message.textContent };
    }
  }

  // Shared entry point used by the main unified lookup and the optional manual DNS form.
  window.TIP_DNS = window.TIP_DNS || {};
  window.TIP_DNS.inspectDomain = inspectDomain;

  form.addEventListener("submit", async event => {
    event.preventDefault();
    const domain = domainInput.value.trim();
    const selectors = selectorsInput.value.split(",").map(v => v.trim()).filter(Boolean).slice(0, 10);
    button.disabled = true;
    button.textContent = "Inspecting…";
    try {
      await inspectDomain(domain, selectors);
    } finally {
      button.disabled = false;
      button.textContent = "Inspect DNS";
    }
  });
})();
