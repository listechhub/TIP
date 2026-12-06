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
  function reportType(title) {
    const value = String(title || "").toLowerCase();
    if (/soc readiness|operational control|incident response|security operations/.test(value)) return "soc";
    if (/compliance|framework|hitrust|iso 27001|nist|soc 2|cis control|owasp/.test(value)) return "compliance";
    if (/cloudflare|render|dns|resolver|dnssec|record/.test(value)) return "dns";
    if (/ssl|tls|certificate|https/.test(value)) return "tls";
    if (/inspection coverage|inspection area/.test(value)) return "coverage";
    if (/http security|header/.test(value)) return "headers";
    if (/subdomain|discovery|certificate transparency/.test(value)) return "discovery";
    if (/email|spf|dkim|dmarc/.test(value)) return "email";
    if (/reputation|threat|abuse|provider|urlhaus|threatfox/.test(value)) return "threat";
    if (/port|service|network/.test(value)) return "network";
    if (/vulnerab|misconfig|application|api security/.test(value)) return "appsec";
    if (/hosting|location|geograph|infrastructure/.test(value)) return "infrastructure";
    if (/privacy|cookie/.test(value)) return "privacy";
    if (/exposure|public file|metadata|disclosure/.test(value)) return "exposure";
    return "general";
  }
  function section(title, content) {
    const wrap = node("section", "dns-result-section");
    wrap.dataset.reportType = reportType(title);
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
    tableEl.style.width = "100%";
    tableEl.style.tableLayout = "fixed";
    const widths = headers.length === 4
      ? ["19%", "13%", "32%", "36%"]
      : headers.length === 3
        ? ["23%", "17%", "60%"]
        : headers.length === 2
          ? ["28%", "72%"]
          : headers.length === 5
            ? ["18%", "26%", "20%", "18%", "18%"]
            : headers.map(() => (100 / headers.length) + "%");
    const colgroup = document.createElement("colgroup");
    widths.forEach(width => {
      const col = document.createElement("col");
      col.style.width = width;
      colgroup.append(col);
    });
    tableEl.append(colgroup);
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
      wrap.dataset.reportType = reportType(title);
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
    const moduleSection = heading("Security Inspection Coverage", modules.length ? "reported" : "not available");
    const validation = data.validation || {};
    const counts = validation.counts || {};
    moduleSection.append(node("p", "", "Overall observed risk: " + (validation.overall_risk || "Not assessed") + " · " + (validation.assessed_modules ?? 0) + " assessed of " + (validation.total_modules ?? modules.length) + " inspection areas."));
    moduleSection.append(node("p", "", ["Critical", "Warning", "Moderate", "Secure", "Informational", "Error", "Not assessed"].map(level => level + ": " + (counts[level] || 0)).join(" · ")));
    moduleSection.append(node("p", "empty-history", validation.scoring_note || "Classifications reflect returned evidence only; unavailable checks are not treated as secure."));
    moduleSection.append(node("p", "", modules.length + " inspection areas reported. Coverage can expand over time; status reflects returned evidence, not a guarantee that every active test ran."));
    if (modules.length) {
      const cards = node("div", "inspection-area-grid");
      modules.forEach(item => {
        const risk = String(item.risk_level || "not assessed").toLowerCase().replace(/[^a-z0-9]+/g, "-");
        const card = node("article", "inspection-area-card");
        card.dataset.risk = risk;
        const top = node("div", "inspection-area-top");
        const identity = node("div", "inspection-area-identity");
        identity.append(node("span", "inspection-area-number", "AREA " + String(item.id ?? "—").padStart(2, "0")));
        identity.append(node("h4", "", item.name || "Inspection area"));
        const state = node("span", "inspection-area-risk", item.risk_level || "Not assessed");
        state.dataset.risk = risk;
        top.append(identity, state);
        card.append(top);
        const meta = node("div", "inspection-area-meta");
        meta.append(
          node("span", "inspection-area-status", "Status · " + (item.status || "Not returned")),
          node("span", "inspection-area-validation", "Validation · " + (item.validation_status || "Not available"))
        );
        card.append(meta);
        if (item.summary) card.append(node("p", "inspection-area-summary", item.summary));
        const findings = Array.isArray(item.findings) ? item.findings.filter(Boolean) : [];
        const findingBlock = node("div", "inspection-area-findings");
        findingBlock.append(node("strong", "", findings.length ? "Findings / evidence" : "Findings"));
        if (findings.length) {
          const list = node("ul", "");
          findings.forEach(finding => list.append(node("li", "", finding)));
          findingBlock.append(list);
        } else {
          findingBlock.append(node("p", "", "No specific findings were returned for this area."));
        }
        card.append(findingBlock);
        cards.append(card);
      });
      moduleSection.append(cards);
    } else {
      moduleSection.append(node("p", "empty-history", "Inspection coverage information was not returned."));
    }
    const cveModule = modules.find(item => Number(item.id) === 21);
    const cveEvidence = cveModule?.evidence || {};
    if (Array.isArray(cveEvidence.candidates) && cveEvidence.candidates.length) {
      moduleSection.append(node("h4", "", "CVE research candidates · applicability not confirmed"));
      moduleSection.append(table(
        ["CVE", "Product / observed version", "CVSS", "CISA KEV", "Description"],
        cveEvidence.candidates.map(item => [
          item.cve_id || "—",
          item.product + " " + item.observed_version,
          item.cvss_score == null ? "—" : item.cvss_score + (item.cvss_severity ? " · " + item.cvss_severity : ""),
          item.cisa_kev_listed ? "Listed" : "Not listed",
          item.description || "No English description returned."
        ])
      ));
    }
    (cveEvidence.limitations || []).forEach(note => moduleSection.append(node("p", "empty-history", note)));

    const socModule = modules.find(item => Number(item.id) === 24);
    const socEvidence = socModule?.evidence || {};
    if (Array.isArray(socEvidence.required_evidence) && socEvidence.required_evidence.length) {
      moduleSection.append(node("h4", "", "SOC / audit evidence required from the organization"));
      const list = node("ul", "inspection-area-evidence-list");
      socEvidence.required_evidence.forEach(item => list.append(node("li", "", item)));
      moduleSection.append(list);
      moduleSection.append(node("p", "empty-history", "These controls remain Not assessed until evidence is supplied or an authorized internal system is connected."));
    }

    const attackModule = modules.find(item => Number(item.id) === 22);
    const attackEvidence = attackModule?.evidence || {};
    if (Array.isArray(attackEvidence.observed_hostnames) && attackEvidence.observed_hostnames.length) {
      moduleSection.append(node("h4", "", "Passive external hostname inventory"));
      moduleSection.append(table(["Observed hostname", "Discovery method"], attackEvidence.observed_hostnames.map(name => [name, "Certificate Transparency / DNS"])));
    }
    if (Array.isArray(attackEvidence.cloud_provider_cname_indicators) && attackEvidence.cloud_provider_cname_indicators.length) {
      moduleSection.append(node("h4", "", "Cloud / CDN DNS indicators"));
      moduleSection.append(table(["CNAME indicator"], attackEvidence.cloud_provider_cname_indicators.map(value => [value])));
    }
    moduleSection.append(jsonDetails("All inspection results", modules));
    report.append(moduleSection);

    const compliance = data.compliance || modules.find(item => Number(item.id) === 23)?.evidence || null;
    if (compliance && Array.isArray(compliance.frameworks)) {
      const complianceSection = heading("Audit & Compliance Evidence Mapping", "technical crosswalk");
      complianceSection.append(node("p", "", "These mappings connect observed technical evidence to framework control areas. They do not establish organizational compliance, audit effectiveness or certification."));
      compliance.frameworks.forEach(framework => {
        const details = document.createElement("details");
        details.className = "dns-raw-details";
        details.open = false;
        details.append(node("summary", "", framework.framework + " · " + (framework.evidence_available || 0) + " technical evidence area(s) · " + (framework.not_assessed || 0) + " not assessed"));
        const controls = Array.isArray(framework.controls) ? framework.controls : [];
        details.append(table(
          ["Control / area", "Evidence status", "Related inspection modules"],
          controls.map(control => [
            control.area + " · " + control.control,
            control.evidence_status === "technical_evidence_available" ? "Technical evidence available" : "Not assessed",
            [...(control.assessed_modules || []), ...(control.not_assessed_modules || []).map(name => name + " (not assessed)")].join(", ") || "No mapped module evidence"
          ])
        ));
        complianceSection.append(details);
      });
      (compliance.limitations || []).forEach(note => complianceSection.append(node("p", "empty-history", note)));
      report.append(complianceSection);
    }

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
    window.dispatchEvent(new CustomEvent("tip:dns-inspection-complete", { detail: data }));
  }

  async function inspectDomain(domain, selectors = [], hostname = domain) {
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
        body: JSON.stringify({ domain: cleanDomain, hostname: String(hostname || cleanDomain).trim(), dkim_selectors: selectors.slice(0, 10) })
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || data.detail || "DNS inspection failed (HTTP " + response.status + ").");
      render(data);
      const overall = data.overall_status || "legacy";
      status.textContent = overall === "both_available" ? "Cloudflare + Render DNS inspections complete"
        : overall === "partial" ? "DNS inspection partially complete · see both engine results"
        : "DNS inspection results returned";
      message.textContent = "DNS records and registration were checked for " + (data.domain || cleanDomain) + "; web and TLS checks targeted " + (data.hostname || hostname || cleanDomain) + ". Each engine result and any error is displayed separately.";

      return { ok: true, data };
    } catch (error) {
      status.textContent = "DNS inspection failed";
      message.textContent = error.message || "DNS inspection could not be completed.";
      // Keep failures inside the consolidated report too; do not leave the DNS
      // evidence area empty just because one request failed.
      const failure = {
        domain: cleanDomain,
        overall_status: "unavailable",
        error: message.textContent,
        engines: {
          cloudflare: { name: "Cloudflare DNS", status: "unavailable", error: message.textContent },
          render: { name: "RiskRadar DNS (Render)", status: "unavailable", error: message.textContent }
        },
        modules: [],
        validation: { overall_risk: "Not assessed", assessed_modules: 0, total_modules: 0 }
      };
      render(failure);
      return { ok: false, error: message.textContent, data: failure };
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
