(() => {
  "use strict";

  const scopeCards = Array.from(document.querySelectorAll("[data-scope]"));
  const indicatorInput = document.querySelector("#indicator");
  const report = document.querySelector("#scope-report-overview");
  const results = document.querySelector("#results");
  const dnsReport = document.querySelector("#dns-report");

  const scopeCopy = {
    ip: "IP address intelligence",
    domain: "Domain reputation and infrastructure",
    url: "URL reputation and abuse intelligence",
    dns: "Passive DNS discovery and validation"
  };

  scopeCards.forEach(card => {
    card.addEventListener("click", () => {
      const scope = card.dataset.scope;
      if (scope === "dns" || !indicatorInput) return;
      const placeholders = {
        ip: "Enter a public IPv4 or IPv6 address",
        domain: "Enter a domain name",
        url: "Enter an http:// or https:// URL"
      };
      indicatorInput.placeholder = placeholders[scope] || "Enter an indicator";
      window.setTimeout(() => indicatorInput.focus({ preventScroll: true }), 0);
    });
  });

  function makeCard(label, state, detail, value) {
    const card = document.createElement("article");
    card.className = "scope-report-card";
    card.dataset.state = state;
    const tag = document.createElement("small");
    tag.textContent = label;
    const heading = document.createElement("strong");
    heading.textContent = value;
    const description = document.createElement("span");
    description.textContent = detail;
    card.append(tag, heading, description);
    return card;
  }

  function summarize() {
    if (!report || !results || results.hidden) return;
    const type = String(results.dataset.indicatorType || "").toLowerCase();
    // The overview currently contains domain/URL-oriented feed and DNS cards.
    // Hide it for IP and file-hash reports rather than displaying unrelated checks.
    if (type === "hash" || type === "ip" || !["domain", "url"].includes(type)) {
      report.hidden = true;
      report.replaceChildren();
      return;
    }
    report.hidden = false;
    const sourceRows = Array.from(document.querySelectorAll("#sources .source"));
    const rows = sourceRows.map(row => ({
      name: row.querySelector("b")?.textContent?.toLowerCase() || "",
      text: row.textContent.toLowerCase()
    }));

    const reputation = rows.filter(row =>
      /virustotal|alienvault|otx|abuseipdb/.test(row.name)
    );
    const urlFeeds = rows.filter(row =>
      /urlscan|urlhaus|threatfox|abuse\.ch/.test(row.name)
    );

    function statusFor(items) {
      if (!items.length) return "not-run";
      const working = items.filter(item =>
        !/not configured|\berror\b|unavailable|failed/.test(item.text)
      ).length;
      if (working === items.length) return "available";
      return working ? "partial" : "unavailable";
    }

    function describe(items) {
      if (!items.length) return "No provider results were returned for this scope.";
      const configured = items.filter(item => !/not configured/.test(item.text)).length;
      const responding = items.filter(item =>
        !/not configured|\berror\b|unavailable|failed/.test(item.text)
      ).length;
      return responding + " responding · " + configured + " configured or attempted";
    }

    const enrichmentStatus = document.querySelector("#enrichment-status")?.textContent?.trim() || "Waiting for lookup";
    const enrichmentText = document.querySelector("#enrichment-content")?.textContent?.trim() || "";
    const enrichmentState = /waiting|not run/i.test(enrichmentStatus) ? "not-run"
      : /available|complete|loaded/i.test(enrichmentStatus) ? "available"
      : /error|unavailable|failed/i.test(enrichmentStatus) ? "unavailable" : "partial";

    const dnsStatus = document.querySelector("#dns-api-status")?.textContent?.trim() || "Not checked";
    const dnsState = dnsReport && !dnsReport.hidden ? "available"
      : /connected/i.test(dnsStatus) ? "not-run"
      : /unavailable|failed|error/i.test(dnsStatus) ? "unavailable" : "not-run";
    const dnsLabel = dnsReport && !dnsReport.hidden ? "Inspection complete"
      : /connected/i.test(dnsStatus) ? "API connected · not inspected" : dnsStatus;

    const cards = [
      makeCard("REPUTATION", statusFor(reputation), describe(reputation), reputation.length ? reputation.length + " feeds" : "Not returned"),
      makeCard("URL THREAT FEEDS", statusFor(urlFeeds), describe(urlFeeds), urlFeeds.length ? urlFeeds.length + " feeds" : "Not returned"),
      makeCard("INFRASTRUCTURE", enrichmentState, enrichmentText ? enrichmentText.slice(0, 150) : enrichmentStatus, enrichmentStatus),
      makeCard("DNS DISCOVERY", dnsState, dnsReport && !dnsReport.hidden ? "DNS evidence is also included below in this consolidated report." : "Run DNS discovery to add record, validation and DNSSEC evidence to this report.", dnsLabel)
    ];

    report.replaceChildren(...cards);
    const note = document.createElement("p");
    note.className = "scope-report-note";
    note.textContent = "Scope status reflects the evidence returned in this browser session. Not configured, unavailable, not run and no match are different outcomes; none should be interpreted as a clean verdict.";
    report.append(note);
    syncDnsEvidence();

    const reportHeading = document.querySelector("#result-title");
    if (reportHeading) reportHeading.setAttribute("aria-label", scopeCopy[kind] || "Indicator investigation report");
  }

  function syncDnsEvidence() {
    if (!results || results.hidden || !dnsReport || dnsReport.hidden) return;
    let section = document.querySelector("#scope-dns-evidence");
    if (!section) {
      section = document.createElement("section");
      section.id = "scope-dns-evidence";
      section.className = "enrichment-panel";
      const heading = document.createElement("h3");
      heading.textContent = "DNS discovery & validation evidence";
      section.append(heading);
      const sourceList = document.querySelector("#scope-provider-results");
      results.insertBefore(section, sourceList || null);
    }
    const copy = dnsReport.cloneNode(true);
    copy.id = "unified-dns-report-copy";
    copy.hidden = false;
    section.replaceChildren(section.firstElementChild, copy);
  }

  if (dnsReport) {
    const dnsObserver = new MutationObserver(() => {
      syncDnsEvidence();
      summarize();
    });
    dnsObserver.observe(dnsReport, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] });
  }

  if (results) {
    const visibilityObserver = new MutationObserver(summarize);
    visibilityObserver.observe(results, { attributes: true, attributeFilter: ["hidden"] });

    const sources = document.querySelector("#sources");
    if (sources) {
      const sourceObserver = new MutationObserver(summarize);
      sourceObserver.observe(sources, { childList: true, subtree: true });
    }

    const enrichment = document.querySelector("#enrichment-content");
    if (enrichment) {
      const enrichmentObserver = new MutationObserver(summarize);
      enrichmentObserver.observe(enrichment, { childList: true, subtree: true });
    }
    summarize();
  }
})();
