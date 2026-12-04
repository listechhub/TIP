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
    const score = data.score || {};
    const scoreCard = node("div", "dns-score");
    scoreCard.append(
      node("span", "dns-kicker", "DNS HEALTH SCORE"),
      node("strong", "dns-score-value", score.score ?? score.health_score ?? score.value ?? "—"),
      node("span", "dns-score-note", score.coverage_percent != null ? "Evidence coverage " + score.coverage_percent + "%" : "Separate from the platform's overall threat score")
    );
    report.append(scoreCard);

    const records = Array.isArray(data.records) ? data.records : [];
    report.append(section("DNS record evidence", table(
      ["Type", "Resolver", "Response", "TTL", "Authoritative", "AD", "Values / error"],
      records.map(r => [r.record_type, r.resolver, r.rcode, r.ttl, r.authoritative ? "Yes" : "No", r.authenticated_data ? "Yes" : "No", (r.values || []).join(" | ") || r.error || "No values"])
    )));

    const validations = Array.isArray(data.validations) ? data.validations : [];
    report.append(section("Validation checks", table(
      ["Check", "Status", "Details"],
      validations.map(v => [v.check, v.status, v.message])
    )));

    const findings = Array.isArray(data.findings) ? data.findings : [];
    const findingRows = findings.map(f => [f.severity, f.title, f.description, f.remediation]);
    report.append(section("Findings & remediation", findingRows.length
      ? table(["Severity", "Finding", "Evidence summary", "Recommended action"], findingRows)
      : node("p", "empty-history", "No findings were returned for the inspected evidence.")));

    report.append(section("DNSSEC evidence", jsonBlock(data.dnssec)));
    report.append(section("Resolver comparison", jsonBlock(data.resolver_comparison)));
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
      status.textContent = "RiskRadar DNS API connected · inspection complete";
      message.textContent = "DNS inspection completed for " + (data.domain || cleanDomain) + " at " + (data.inspected_at || "the current time") + ".";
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
