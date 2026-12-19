(() => {
  const form = document.querySelector("#lookup-form");
  const input = document.querySelector("#indicator");
  const button = document.querySelector("#lookup-button");
  const message = document.querySelector("#message");
  const results = document.querySelector("#results");
  const setWorkspaceState = state => {
    document.body.classList.remove("workspace-idle", "workspace-inspecting", "workspace-report");
    document.body.classList.add("workspace-" + state);
  };
  setWorkspaceState("idle");
  const apiBase = (window.TIP_CONFIG?.API_BASE || "").replace(/\/$/, "");
  const HISTORY_KEY = "tip-phase2-history-v1";
  const MAX_HISTORY = 20;
  const SAVED_KEY = "tip-phase3-saved-v1";
  const MAX_SAVED = 100;
  let currentIndicator = null;
  let enrichmentRequestId = 0;
  let primaryInfrastructureReport = null;
  let activeLookupData = null;
  // Shared display priority: risk severity first; unavailable checks remain last.
  const REPORT_PRIORITY = { Critical: 7, Warning: 6, High: 6, Moderate: 5, Informational: 4, Secure: 3, Error: 2, "Not assessed": 1 };
  function reportPriority(level) { return REPORT_PRIORITY[String(level || "Not assessed")] || 0; }
  function highestPriority(entries) {
    return (entries || []).reduce((best, entry) => Math.max(best, reportPriority(entry.level || entry.risk_level)), 0);
  }
  window.addEventListener("tip:lookup-complete", event => {
    activeLookupData = event.detail || activeLookupData;
    renderRemediationSummary();
  });
  window.addEventListener("tip:dns-inspection-complete", event => {
    primaryInfrastructureReport = event.detail || null;
    renderRemediationSummary();
  });

  // Prefill an indicator passed from the dashboard; never launch a lookup automatically.
  const requestedIndicator = new URLSearchParams(window.location.search).get("indicator");
  if (requestedIndicator) input.value = requestedIndicator.trim().slice(0, 2048);

  document.querySelector("#print-report").addEventListener("click", () => window.print());
  function startNewInvestigation() {
    results.hidden = true;
    hideAnalysisProgress();
    message.textContent = "";
    input.value = "";
    button.disabled = false;
    button.innerHTML = 'Run deep analysis';
    setWorkspaceState("idle");
    window.scrollTo({ top: 0, behavior: "smooth" });
    window.setTimeout(() => {
      input.focus({ preventScroll: true });
      form.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 80);
  }
  document.querySelector("#new-investigation").addEventListener("click", startNewInvestigation);
  document.querySelector("#new-investigation-top").addEventListener("click", startNewInvestigation);
  document.querySelector("#save-indicator").addEventListener("click", saveCurrentIndicator);
  document.querySelector("#saved-filter").addEventListener("input", renderSavedIndicators);
  document.querySelector("#export-json").addEventListener("click", () => exportSaved("json"));
  document.querySelector("#export-csv").addEventListener("click", () => exportSaved("csv"));
  document.querySelector("#clear-history").addEventListener("click", () => {
    if (!window.confirm("Clear the investigation history saved in this browser?")) return;
    saveHistory([]);
    renderDashboard();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = input.value.trim();
    if (!value) {
      message.textContent = "Enter an IP address, domain, URL or MD5 / SHA-1 / SHA-256 file hash to analyze.";
      results.hidden = true;
      return;
    }
    if (!apiBase || apiBase.includes("YOUR-WORKER-NAME")) {
      message.textContent = "The API is not connected yet. Add your deployed Cloudflare Worker URL in config.js.";
      results.hidden = true;
      return;
    }

    button.disabled = true;
    primaryInfrastructureReport = null;
    activeLookupData = null;
    relatedAssessmentResults = [];
    document.querySelector("#consolidated-remediation-guidance")?.remove();
    button.textContent = "Analyzing…";
    message.textContent = "";
    results.hidden = true;
    setWorkspaceState("inspecting");
    showAnalysisProgress(value, "validation", "Validating the indicator and preparing connected checks…");

    try {
      setAnalysisProgress("providers", "Querying connected threat-intelligence providers…");
      const response = await fetch(apiBase + "/api/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator: value })
      });
      const responseText = await response.text();
      let data = {};
      if (responseText) {
        try { data = JSON.parse(responseText); }
        catch { throw new Error("The API returned an unreadable response (HTTP " + response.status + "). Check the Cloudflare Worker deployment."); }
      }
      if (!response.ok) throw new Error(data.error || "The API request failed (HTTP " + response.status + ").");
      if (!data || !Array.isArray(data.sources) || !data.indicator) {
        throw new Error("The API response is missing expected lookup data. Check the Worker deployment.");
      }
      activeLookupData = data;
      render(data);
      // Keep the newly rendered report hidden until every applicable investigation
      // request has settled, so stale/partial content cannot be mistaken for final output.
      results.hidden = true;
      window.dispatchEvent(new CustomEvent("tip:lookup-complete", { detail: data }));
      setAnalysisProgress("infrastructure", "Running DNS, registration and infrastructure enrichment…");
      const indicatorType = String(data.type || "").toLowerCase();
      let inspectionHostname = data.hostname || null;
      if (!inspectionHostname && indicatorType === "url") {
        try { inspectionHostname = new URL(data.indicator).hostname; } catch { inspectionHostname = null; }
      }
      if (!inspectionHostname && indicatorType === "domain") inspectionHostname = data.indicator.replace(/^\*\./, "");
      const inspectionDomain = data.canonicalDomain || (indicatorType === "domain" ? data.indicator.replace(/^\*\./, "") : null);
      const enrichmentIndicator = inspectionDomain || data.indicator;
      const tasks = data.inputMode === "tld_pattern" || indicatorType === "hash" ? [] : [loadEnrichment(enrichmentIndicator)];
      if (!inspectionDomain) {
        const dnsStatus = document.querySelector("#dns-api-status");
        const dnsMessage = document.querySelector("#dns-message");
        const dnsReport = document.querySelector("#dns-report");
        const enrichmentStatus = document.querySelector("#enrichment-status");
        const enrichmentContent = document.querySelector("#enrichment-content");
        if (dnsStatus) dnsStatus.textContent = "Not applicable to this input";
        if (dnsMessage) dnsMessage.textContent = data.inputMode === "tld_pattern" ? "A TLD pattern produces candidate-domain reputation results. DNS, TLS and web checks require selecting one discovered candidate domain." : "DNS and hostname infrastructure inspection is not applicable to this indicator.";
        if (dnsReport) { dnsReport.replaceChildren(); dnsReport.hidden = true; }
        const staleDnsEvidence = document.querySelector("#scope-dns-evidence");
        if (staleDnsEvidence) staleDnsEvidence.remove();
        if (enrichmentStatus) enrichmentStatus.textContent = "Not applicable";
        if (enrichmentContent) enrichmentContent.replaceChildren();
      }
      if (inspectionDomain && window.TIP_DNS && typeof window.TIP_DNS.inspectDomain === "function") {
        tasks.push(window.TIP_DNS.inspectDomain(inspectionDomain, [], inspectionHostname || inspectionDomain));
      } else if (inspectionDomain) {
        const dnsStatus = document.querySelector("#dns-api-status");
        const dnsMessage = document.querySelector("#dns-message");
        if (dnsStatus) dnsStatus.textContent = "DNS inspection script unavailable";
        if (dnsMessage) dnsMessage.textContent = "The DNS inspection module did not load. Refresh the page and try again.";
      }
      await Promise.allSettled(tasks);
      if (inspectionDomain && indicatorType === "domain") {
        setAnalysisProgress("infrastructure", "Discovering exact-name TLDs, active subdomains and root/www hostnames…");
        try {
          const pages = [];
          let offset = 0;
          let pageError = null;
          let hasMore = true;
          while (hasMore && offset <= 112) {
            const discoveryResponse = await fetch(apiBase + "/api/domain-discovery", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ domain: inspectionDomain, hostname: inspectionHostname || inspectionDomain, offset })
            });
            const discoveryPayload = await discoveryResponse.json().catch(() => ({}));
            if (!discoveryResponse.ok || !discoveryPayload.discovery) {
              const reason = discoveryPayload.error || "HTTP " + discoveryResponse.status;
              if (!pages.length) throw new Error(reason);
              pageError = reason;
              break;
            }
            const page = discoveryPayload.discovery;
            pages.push(page);
            hasMore = Boolean(page.hasMoreTldCandidates || page.hasMoreSubdomains);
            offset += Number(page.pageSize) || 8;
            setAnalysisProgress("infrastructure", "Validating active related domains: " + Math.min(offset, 120) + " checked in discovery pages…");
          }
          const firstPage = pages[0];
          const lastPage = pages[pages.length - 1];
          const uniqueNames = key => [...new Set(pages.flatMap(page => page[key] || []))];
          const total = key => pages.reduce((sum, page) => sum + (Number(page[key]) || 0), 0);
          data.relatedDomainDiscovery = {
            ...firstPage,
            exactTldCandidates: uniqueNames("exactTldCandidates"),
            subdomains: uniqueNames("subdomains"),
            hostVariants: uniqueNames("hostVariants"),
            hostVariantAssessments: pages.flatMap(page => page.hostVariantAssessments || []).filter((item, index, all) => all.findIndex(other => other.domain === item.domain) === index),
            inactiveTldCount: total("inactiveTldCount"),
            inactiveSubdomainCount: total("inactiveSubdomainCount"),
            unknownTldCount: total("unknownTldCount"),
            unknownSubdomainCount: total("unknownSubdomainCount"),
            tldDiscoveryTruncated: Boolean(lastPage.tldDiscoveryTruncated),
            subdomainDiscoveryTruncated: Boolean(lastPage.subdomainDiscoveryTruncated),
            hasMoreTldCandidates: Boolean(lastPage.hasMoreTldCandidates),
            hasMoreSubdomains: Boolean(lastPage.hasMoreSubdomains),
            pageError
          };
          if (pageError) {
            data.relatedDomainDiscovery.status = "partial";
            data.relatedDomainDiscovery.pageError = pageError;
          }
          renderDomainDiscovery(data);
          await assessRelatedDomains(data);
        } catch (discoveryError) {
          data.relatedDomainDiscovery = {
            status: "unavailable",
            error: discoveryError.message || "The discovery endpoint is unavailable.",
            subdomainError: discoveryError.message || "The discovery endpoint is unavailable.",
            exactTldCandidates: [], subdomains: [], hostVariants: []
          };
          renderDomainDiscovery(data);
          const discoveryNotice = document.createElement("p");
          discoveryNotice.className = "domain-discovery-notice";
          discoveryNotice.textContent = "Discovery service unavailable: " + (discoveryError.message || "request failed") +
            ". The primary reputation and infrastructure report is still available. Redeploy the Cloudflare Worker if this endpoint is not recognized.";
          document.querySelector("#domain-discovery-results")?.append(discoveryNotice);
        }
      } else if (data.relatedDomainDiscovery) {
        renderDomainDiscovery(data);
        await assessRelatedDomains(data);
      }
      setAnalysisProgress("report", "Finalizing the risk assessment and assembling the report…");
      applyIndicatorLayout(data);
      results.hidden = false;
      setWorkspaceState("report");
      // Refresh the top-level remediation panel after the report is visible and all checks have settled.
      renderRemediationSummary();
      hideAnalysisProgress();
      results.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) {
      hideAnalysisProgress();
      results.hidden = true;
      setWorkspaceState("idle");
      message.textContent = error instanceof TypeError
        ? "Unable to reach the API. Check your internet connection and the Worker URL in config.js."
        : (error.message || "The lookup failed. Please try again.");
    } finally {
      button.disabled = false;
      button.innerHTML = 'Analyze indicator <span>→</span>';
    }
  });

  function applyIndicatorLayout(data) {
    const type = String(data?.type || "").toLowerCase();
    const isHash = type === "hash";
    const isDomain = type === "domain";
    const isUrl = type === "url";
    const isIp = type === "ip";
    const show = (selector, visible) => {
      const node = document.querySelector(selector);
      if (node) node.hidden = !visible;
    };
    // Explicit allow-list: each indicator sees only panels that can return
    // evidence for that indicator. Unknown types fail closed.
    show("#scope-file-hash", isHash);
    show("#risk-panel", isIp || isDomain || isUrl);
    show("#summary", isIp || isDomain || isUrl);
    show("#scope-report-overview", isDomain || isUrl);
    show("#scope-infrastructure", isDomain || isUrl);
    show("#scope-hosting", isIp || isDomain || isUrl);
    show("#scope-domain-discovery", isDomain);
    show("#scope-provider-results", isIp || isDomain || isUrl);
    show("#scope-dns-evidence", isDomain || isUrl);
    const remediation = document.querySelector("#consolidated-remediation-guidance");
    if (remediation) remediation.hidden = isHash || isIp || !(isDomain || isUrl);
    results.dataset.indicatorType = type || "unknown";
  }

  function showAnalysisProgress(indicator, stage, detail) {
    const panel = document.querySelector("#analysis-progress");
    const target = document.querySelector("#progress-indicator");
    if (target) target.textContent = indicator;
    if (panel) panel.hidden = false;
    setAnalysisProgress(stage, detail);
  }

  function setAnalysisProgress(stage, detail) {
    const label = document.querySelector("#progress-stage");
    if (label) label.textContent = detail;
    const order = ["validation", "providers", "infrastructure", "report"];
    const current = order.indexOf(stage);
    document.querySelectorAll("[data-progress-step]").forEach(item => {
      const index = order.indexOf(item.dataset.progressStep);
      item.classList.toggle("is-complete", index >= 0 && index < current);
      item.classList.toggle("is-active", index === current);
    });
  }

  function hideAnalysisProgress() {
    const panel = document.querySelector("#analysis-progress");
    if (panel) panel.hidden = true;
  }

  function calculateRisk(sources) {
    const candidates = [];
    sources.forEach(source => {
      if (source.error || source.status === "not_configured" || !source.metrics) return;
      if (source.name === "VirusTotal" && source.metrics.total > 0) {
        const m = source.metrics;
        const score = Math.min(100, ((m.malicious + (m.suspicious * 0.5)) / m.total) * 100);
        candidates.push({ name: source.name, score, weight: 0.35 });
      } else if (source.name === "AlienVault OTX" && Number.isFinite(source.metrics.pulseCount)) {
        candidates.push({ name: source.name, score: Math.min(100, source.metrics.pulseCount * 20), weight: 0.15 });
      } else if (source.name === "AbuseIPDB" && Number.isFinite(source.metrics.abuseConfidenceScore)) {
        candidates.push({ name: source.name, score: Math.max(0, Math.min(100, source.metrics.abuseConfidenceScore)), weight: 0.50 });
      }
    });
    if (!candidates.length) return { score: null, level: "Insufficient data", count: 0 };
    const weightTotal = candidates.reduce((sum, item) => sum + item.weight, 0);
    const score = Math.round(candidates.reduce((sum, item) => sum + item.score * item.weight, 0) / weightTotal);
    const level = score >= 70 ? "Critical" : score >= 40 ? "High" : score >= 20 ? "Moderate" : "Low";
    return { score, level, count: candidates.length };
  }

  function renderDomainDiscovery(data) {
    const domainDiscoveryPanel = document.querySelector("#scope-domain-discovery");
    const domainDiscoveryList = document.querySelector("#domain-discovery-results");
    const discoveryList = domainDiscoveryList || document.querySelector("#sources");
    if (domainDiscoveryList) domainDiscoveryList.replaceChildren();
    if (data.relatedDomainDiscovery) {
      if (domainDiscoveryPanel) domainDiscoveryPanel.hidden = false;
      const related = data.relatedDomainDiscovery;
      const renderNameGroup = (title, names, note) => {
        const row = document.createElement("div");
        row.className = "source";
        const left = document.createElement("div");
        const heading = document.createElement("b");
        heading.textContent = title;
        const detail = document.createElement("p");
        detail.textContent = names.length ? names.join(", ") : note;
        left.append(heading, detail);
        const right = document.createElement("div");
        right.className = "value";
        right.textContent = names.length + " found";
        row.append(left, right);
        discoveryList.append(row);
      };
      const hostVariants = related.hostVariants || [];
      renderNameGroup("Active root and www hostnames · DNS verified", hostVariants, Number(related.unknownHostVariantCount) > 0 ? "DNS validation could not confirm the root/www hostname(s); they are not classified as inactive." : "Neither the root hostname nor its www hostname returned a public A/AAAA record.");
      const tldActive = related.exactTldCandidates || [];
      const subdomainsActive = related.subdomains || [];
      renderNameGroup("Active exact-name TLD domains · DNS verified", tldActive,
        related.error || (Number(related.unknownTldCount) > 0 ? "DNS validation could not complete for some exact-name TLD candidates; they are not classified as inactive." : "No exact-name TLD candidates currently resolve in public DNS."));
      renderNameGroup("Active subdomains · DNS verified · " + (data.canonicalDomain || data.indicator),
        subdomainsActive, related.subdomainError || (Number(related.unknownSubdomainCount) > 0 ? "DNS validation could not complete for some discovered subdomains; they are not classified as inactive." : "No discovered subdomains currently resolve in public DNS."));
      const activityNote = document.createElement("p");
      activityNote.className = "domain-discovery-notice";
      activityNote.textContent = "Activity check: public DNS A/AAAA records. Confirmed " +
        tldActive.length + " active exact-name TLD domain(s) and " + subdomainsActive.length + " active subdomain(s). " +
        (Number(related.inactiveTldCount) || 0) + " TLD candidate(s) and " +
        (Number(related.inactiveSubdomainCount) || 0) + " subdomain(s) returned no A/AAAA records; " +
        (Number(related.unknownTldCount) || 0) + " TLD candidate(s), " +
        (Number(related.unknownSubdomainCount) || 0) + " subdomain(s), and " +
        (Number(related.unknownHostVariantCount) || 0) + " root/www hostname(s) could not be validated because DNS requests failed. " +
        "Unknown results are not classified as inactive. DNS resolution confirms an active DNS name, not that its website is reachable.";
      discoveryList.append(activityNote);
      if (related.pageError) {
        const pageWarning = document.createElement("p");
        pageWarning.className = "domain-discovery-notice";
        pageWarning.textContent = "Some discovery pages could not be loaded: " + related.pageError + ". Results from completed pages are retained; remaining names are not treated as inactive.";
        discoveryList.append(pageWarning);
      }
      if (related.tldDiscoveryTruncated || related.subdomainDiscoveryTruncated) {
        const sourceLimitNote = document.createElement("p");
        sourceLimitNote.className = "domain-discovery-notice";
        sourceLimitNote.textContent = "The passive discovery source returned more names than this lookup's safe validation window. Validated " +
          tldActive.length + " active TLD candidate(s) from " + (Number(related.tldCandidatesObserved) || tldActive.length) +
          " observed, and " + subdomainsActive.length + " active subdomain(s) from " +
          (Number(related.subdomainsObserved) || subdomainsActive.length) +
          " observed. Additional source records may require another discovery pass; they have not been treated as inactive.";
        discoveryList.append(sourceLimitNote);
      }
      (data.relatedDomainResults || []).forEach(candidate => appendRelatedAssessment(candidate, discoveryList));
    } else if (data.type === "domain") {
      if (domainDiscoveryPanel) domainDiscoveryPanel.hidden = false;
      const notice = document.createElement("p");
      notice.className = "domain-discovery-notice";
      notice.textContent = "Primary lookup completed. Passive TLD, subdomain and root/www hostname discovery is starting…";
      discoveryList.append(notice);
    }

  }

  function renderFileHashVerdict(sources) {
    const panel = document.querySelector("#file-hash-verdict");
    if (!panel) return;
    const virusTotal = sources.find(source => source.name === "VirusTotal") || {};
    const malware = sources.find(source => source.name === "MalwareBazaar") || {};
    const circl = sources.find(source => source.name === "CIRCL Hashlookup") || {};
    const vtMetrics = virusTotal.metrics || {};
    const vtMalicious = Number(vtMetrics.malicious) || 0;
    const vtSuspicious = Number(vtMetrics.suspicious) || 0;
    let state = "unknown", title = "VERDICT UNAVAILABLE", message = "The connected file-intelligence sources could not provide enough information. Try again later or verify the hash with another trusted source.";
    if (malware.status === "available" || vtMalicious > 0) {
      state = "malicious"; title = "MALWARE EVIDENCE RETURNED";
      message = [
        malware.status === "available" ? "MalwareBazaar returned a known malware-sample record." : "",
        vtMalicious > 0 ? "VirusTotal reports " + vtMalicious + " malicious engine detection(s)." : ""
      ].filter(Boolean).join(" ") + " Treat this hash as a significant threat-intelligence indicator; it does not prove that a device is infected.";
    } else if (vtSuspicious > 0) {
      state = "partial"; title = "SUSPICIOUS FILE DETECTIONS";
      message = "VirusTotal reports " + vtSuspicious + " suspicious engine detection(s), with no malicious detections reported. This warrants investigation but is not a confirmed malware verdict.";
    } else if (circl.status === "available") {
      state = "known"; title = "KNOWN FILE · NOT A MALWARE VERDICT";
      message = "CIRCL identified this hash in a reference dataset. The other sources returned no positive malicious detections; unavailable or unconfigured sources are not evidence of safety. This is file identification/context only.";
    } else if (virusTotal.status === "available" && Number(vtMetrics.total) === 0) {
      state = "partial"; title = "VIRUSTOTAL REPORT · NO ENGINE RESULTS";
      message = "VirusTotal returned a file report, but it contains no completed engine results. Treat the reputation as inconclusive; no safety verdict can be made.";
    } else if (virusTotal.status === "available" && vtMalicious === 0 && vtSuspicious === 0 && Number(vtMetrics.total) > 0) {
      state = "clear"; title = "NO MALICIOUS DETECTIONS IN RETURNED REPORT";
      message = "The available VirusTotal report shows no malicious or suspicious engine detections. Other sources may be unavailable or have no record; this is not a clean bill of health.";
    } else if ([virusTotal, malware, circl].filter(source => source.status === "no_match").length >= 2) {
      state = "clear"; title = "NO MATCH IN RESPONDING SOURCES";
      message = "No matching record was returned by the responding sources. New, private, modified or unreported files may not appear in these datasets; this does not prove the file is safe.";
    } else if (malware.status === "no_match" || virusTotal.status === "no_match") {
      state = "partial"; title = "NO MATCH · PARTIAL SOURCE COVERAGE";
      message = "At least one source returned no match, but other sources did not provide a complete result. The file cannot be declared safe from this partial check.";
    }
    panel.dataset.state = state;
    const heading = panel.querySelector("[data-verdict-title]");
    const detail = panel.querySelector("[data-verdict-message]");
    if (heading) heading.textContent = title;
    if (detail) detail.textContent = message;
    panel.hidden = false;
    panel.classList.remove("verdict-pop");
    void panel.offsetWidth;
    panel.classList.add("verdict-pop");
  }

  function formatFileSize(value) {
    if (value === null || value === undefined || value === "") return value;
    const bytes = Number(String(value).replace(/[^0-9.]/g, ""));
    if (!Number.isFinite(bytes) || bytes <= 0) return String(value);
    if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
    return bytes + " bytes";
  }

  function renderFileHashIntel(data) {
    const statusNode = document.querySelector("#file-hash-status");
    const details = document.querySelector("#file-hash-details");
    if (!statusNode || !details) return;
    details.replaceChildren();
    const sources = ["VirusTotal", "MalwareBazaar", "CIRCL Hashlookup"].map(name =>
      (data.sources || []).find(item => item.name === name) || { name, status: "unavailable", error: "No response was returned by this source." }
    );
    renderFileHashVerdict(sources);
    const matched = sources.filter(source => source.status === "available").length;
    const checked = sources.filter(source => ["available", "no_match"].includes(source.status)).length;
    statusNode.textContent = checked + "/3 SOURCES RESPONDED · " + matched + " REPORTS / RECORDS FOUND";
    statusNode.dataset.status = matched ? "available" : checked === 3 ? "no_match" : checked > 0 ? "partial" : "unavailable";

    sources.forEach(source => {
      const card = document.createElement("section");
      card.className = "file-hash-source file-hash-source-" + (source.name === "CIRCL Hashlookup" ? "circl" : source.name === "VirusTotal" ? "virustotal" : "malwarebazaar");
      const heading = document.createElement("div");
      heading.className = "file-hash-source-heading";
      const title = document.createElement("h4");
      title.textContent = source.name;
      const badge = document.createElement("span");
      badge.className = "file-hash-status";
      badge.dataset.status = source.status || "unavailable";
      badge.textContent = source.status === "available"
        ? (source.name === "MalwareBazaar" ? "MALWARE SAMPLE MATCH" : source.name === "VirusTotal" ? "REPORT FOUND" : "KNOWN-FILE MATCH")
        : source.status === "no_match" ? "NO MATCH"
        : source.status === "invalid_input" ? "INVALID HASH"
        : source.status === "not_configured" ? "NOT CONFIGURED" : "UNAVAILABLE";
      heading.append(title, badge);
      card.append(heading);
      const record = Array.isArray(source.results) ? source.results[0] : null;
      if (!record) {
        const note = document.createElement("p");
        note.className = "file-hash-empty";
        note.textContent = source.error || source.summary || "No file metadata was returned.";
        card.append(note);
        details.append(card);
        return;
      }
      const grid = document.createElement("div");
      grid.className = "file-hash-fields";
      const fields = source.name === "MalwareBazaar" ? [
        ["File name", record.fileName], ["File type", record.fileType], ["File size", record.fileSize],
        ["Malware family / signature", record.signature], ["First seen (UTC)", record.firstSeen],
        ["Last seen (UTC)", record.lastSeen], ["Reporter", record.reporter], ["Delivery method", record.deliveryMethod],
        ["MD5", record.md5], ["SHA-1", record.sha1], ["SHA-256", record.sha256]
      ] : source.name === "VirusTotal" ? [
        ["File name", record.fileName], ["File type", record.typeDescription], ["File size", record.size],
        ["Malicious detections", source.metrics?.malicious], ["Suspicious detections", source.metrics?.suspicious],
        ["Harmless detections", source.metrics?.harmless], ["Undetected engines", source.metrics?.undetected],
        ["Total engine results", source.metrics?.total], ["Community reputation", record.reputation],
        ["First submitted (UTC)", record.firstSeen ? new Date(record.firstSeen * 1000).toISOString() : null],
        ["Last analysed (UTC)", record.lastAnalysisDate ? new Date(record.lastAnalysisDate * 1000).toISOString() : null],
        ["MD5", record.md5], ["SHA-1", record.sha1], ["SHA-256", record.sha256]
      ] : [
        ["File name", record.fileName], ["File size", record.fileSize], ["MIME type", record.mimetype],
        ["Source dataset", record.source], ["Database", record.database], ["CIRCL trust context", record.trust],
        ["Product", record.productName], ["Product version", record.productVersion],
        ["Operating system", record.operatingSystem], ["OS version", record.operatingSystemVersion],
        ["MD5", record.md5], ["SHA-1", record.sha1], ["SHA-256", record.sha256], ["SHA-512", record.sha512]
      ];
      fields.forEach(([labelText, valueText]) => {
        if (valueText === null || valueText === undefined || valueText === "") return;
        if (labelText === "Operating system" && typeof valueText === "object") {
          valueText = valueText.OpSystemName || valueText.Name || valueText.name || valueText.CodeName || valueText.Code || "";
        }
        if (labelText === "File size") valueText = formatFileSize(valueText);
        if (typeof valueText === "object") return;
        const line = document.createElement("div"); line.className = "file-hash-field";
        const label = document.createElement("span"); label.textContent = labelText;
        const value = document.createElement("strong"); value.textContent = String(valueText);
        line.append(label, value); grid.append(line);
      });
      card.append(grid);
      if (source.name === "MalwareBazaar" && Array.isArray(record.tags) && record.tags.length) {
        const tagLine = document.createElement("div"); tagLine.className = "file-hash-tags";
        const label = document.createElement("span"); label.textContent = "Malware tags"; tagLine.append(label);
        record.tags.forEach(tag => { const chip = document.createElement("span"); chip.className = "file-hash-tag"; chip.textContent = String(tag); tagLine.append(chip); });
        card.append(tagLine);
      }
      if (source.name === "VirusTotal" && record.detections?.length) {
        const tagLine = document.createElement("div"); tagLine.className = "file-hash-tags";
        const label = document.createElement("span"); label.textContent = "Malicious / suspicious engines"; tagLine.append(label);
        record.detections.forEach(item => {
          const chip = document.createElement("span"); chip.className = "file-hash-tag";
          chip.textContent = item.engine + " · " + item.category + (item.result ? " · " + item.result : "");
          tagLine.append(chip);
        });
        card.append(tagLine);
      }
      if (source.name === "VirusTotal" && record.reportUrl) {
        const link = document.createElement("a"); link.href = record.reportUrl; link.target = "_blank"; link.rel = "noopener noreferrer";
        link.className = "file-hash-source-note"; link.textContent = "Open VirusTotal file report ↗"; card.append(link);
      }
      if (source.name === "CIRCL Hashlookup") {
        const note = document.createElement("p");
        note.className = "file-hash-source-note";
        note.textContent = "CIRCL identifies files present in its reference datasets. A match or trust value is contextual metadata, not proof that a file is safe.";
        card.append(note);
      }
      details.append(card);
    });
  }

  function render(data) {
    document.querySelector("#result-title").textContent = data.indicator;
    const isFileHash = data.type === "hash";
    document.querySelector("#result-kind").textContent = isFileHash ? "File hash · " + ({32:"MD5",40:"SHA-1",64:"SHA-256"}[String(data.indicator || "").length] || "Hash") : data.inputMode === "subdomain_wildcard" ? "Domain · wildcard scope" : data.inputMode === "tld_pattern" ? "Domain pattern · TLD candidates" : data.type;
    const fileHashPanel = document.querySelector("#scope-file-hash");
    const riskPanel = document.querySelector("#risk-panel");
    const infrastructurePanel = document.querySelector("#scope-infrastructure");
    const hostingPanel = document.querySelector("#scope-hosting");
    if (fileHashPanel) fileHashPanel.hidden = !isFileHash;
    if (riskPanel) riskPanel.hidden = isFileHash;
    if (infrastructurePanel) infrastructurePanel.hidden = isFileHash;
    if (hostingPanel) hostingPanel.hidden = isFileHash;
    const overviewPanel = document.querySelector("#scope-report-overview");
    if (overviewPanel) overviewPanel.hidden = isFileHash;
    const discoveryPanel = document.querySelector("#scope-domain-discovery");
    if (discoveryPanel) discoveryPanel.hidden = isFileHash;
    if (isFileHash) renderFileHashIntel(data);
    const summary = document.querySelector("#summary");
    summary.replaceChildren();
    const allSources = data.sources || [];
    const fileSourceNames = new Set(["VirusTotal", "MalwareBazaar", "CIRCL Hashlookup"]);
    const sources = isFileHash ? allSources.filter(source => fileSourceNames.has(source.name)) : allSources;
    const responding = sources.filter(source => source.status !== "not_configured" && !source.error).length;
    const backendRisk = data.riskAssessment && data.riskAssessment.score !== null && data.riskAssessment.score !== undefined && Number.isFinite(Number(data.riskAssessment.score))
      ? data.riskAssessment : null;
    const scoreValue = backendRisk ? Number(backendRisk.score) : null;
    const derivedLevel = scoreValue === null ? null : scoreValue >= 70 ? "Critical" : scoreValue >= 40 ? "High" : scoreValue >= 20 ? "Moderate" : "Low";
    const risk = isFileHash
      ? { score: null, level: "File assessment", count: 0 }
      : backendRisk
        ? { score: scoreValue, level: backendRisk.level || derivedLevel, count: Array.isArray(backendRisk.signals) ? backendRisk.signals.length : (backendRisk.candidatesAssessed || 1) }
        : calculateRisk(sources);
    const riskScore = document.querySelector("#risk-score");
    const riskLevel = document.querySelector("#risk-level");
    const riskNote = document.querySelector("#risk-note");
    const meter = document.querySelector("#risk-meter-fill");
    riskScore.textContent = risk.score === null ? "—" : risk.score + "/100";
    riskLevel.textContent = risk.level;
    riskLevel.dataset.level = risk.level.toLowerCase().replace(/\s+/g, "-");
    riskNote.textContent = data.inputMode === "tld_pattern"
      ? "Highest observed candidate-domain provider score across " + (data.patternResults || []).length + " candidate(s). Each candidate is assessed independently; this is not a single-domain certification."
      : data.inputMode === "subdomain_wildcard"
        ? "Domain-level provider intelligence is correlated to the wildcard root. Subdomain discovery and exact-host infrastructure evidence are shown separately."
        : data.canonicalDomain && data.hostname && data.canonicalDomain !== data.hostname
          ? "Provider intelligence is normalized to registered domain " + data.canonicalDomain + "; hostname-specific infrastructure checks remain separate."
          : risk.count
            ? "Provider-only component based on " + risk.count + " usable provider result(s); it is not the composite module score."
            : "Not enough configured provider data to calculate a risk estimate. Missing or failed sources are not treated as clean.";
    meter.style.width = risk.score === null ? "0%" : risk.score + "%";
    meter.dataset.level = risk.level.toLowerCase();

    const cards = [
      ["Sources checked", sources.length],
      ["Sources responding", responding],
      ["Checked at", data.checkedAt ? new Date(data.checkedAt).toLocaleString() : "Unknown"]
    ];
    cards.forEach(([label, value]) => {
      const card = document.createElement("div");
      card.className = "summary-card";
      const strong = document.createElement("strong");
      strong.textContent = value;
      const span = document.createElement("span");
      span.textContent = label;
      card.append(strong, span);
      summary.append(card);
    });

    const list = document.querySelector("#sources");
    list.replaceChildren();
    renderDomainDiscovery(data);
    if (data.inputMode === "subdomain_wildcard") {
      const wildcardPanel = document.querySelector("#scope-domain-discovery");
      const wildcardList = document.querySelector("#domain-discovery-results");
      if (wildcardPanel) wildcardPanel.hidden = false;
      renderSubdomainDiscovery("Passive subdomain discovery · " + (data.canonicalDomain || data.hostname), data.subdomainDiscovery, wildcardList || list);
    }
    if (Array.isArray(data.patternResults) && data.patternResults.length) {
      data.patternResults.forEach(candidate => {
        const row = document.createElement("div");
        row.className = "source";
        const left = document.createElement("div");
        const name = document.createElement("b");
        name.textContent = "Candidate domain · " + candidate.domain;
        const detail = document.createElement("p");
        const candidateRisk = candidate.riskAssessment || {};
        detail.textContent = "Independent provider assessment: " + (candidateRisk.score == null ? "Insufficient data" : (candidateRisk.level || "Unclassified") + " · " + candidateRisk.score + "/100") + " · " + (candidate.sources || []).length + " provider result(s).";
        left.append(name, detail);
        const right = document.createElement("div");
        right.className = "value";
        right.textContent = candidateRisk.score == null ? "Not scored" : candidateRisk.score + "/100";
        row.append(left, right);
        list.append(row);
        renderSubdomainDiscovery("Subdomains · " + candidate.domain, candidate.subdomainDiscovery);
      });
    }
    sources.forEach(source => {
      const row = document.createElement("div");
      const metrics = source.metrics || {};
      const returnedRecords = Math.max(
        Number(metrics.matches) || 0,
        Number(metrics.totalResults) || 0,
        Number(metrics.totalReports) || 0,
        Number(metrics.pulseCount) || 0,
        Array.isArray(source.results) ? source.results.length : 0,
        Array.isArray(source.reports) ? source.reports.length : 0
      );
      const hasPositiveEvidence = (source.name === "MalwareBazaar" && source.status === "available") ||
        (Number(metrics.malicious) || 0) > 0 ||
        (Number(metrics.suspicious) || 0) > 0 ||
        (Number(metrics.abuseConfidenceScore) || 0) > 0 ||
        (Array.isArray(source.results) && source.results.some(item => item.malicious === true ||
          String(item.status || "").toLowerCase() === "online"));
      const hasRecords = returnedRecords > 0 || hasPositiveEvidence;
      row.className = "source " + (source.status === "not_configured" || source.error
        ? "source-unavailable"
        : hasPositiveEvidence ? "source-hit" : hasRecords ? "source-records" : "source-clear");
      const left = document.createElement("div");
      const name = document.createElement("b");
      name.textContent = source.name || "Threat intelligence source";
      const detail = document.createElement("p");
      detail.textContent = source.error || source.summary || "No summary returned.";
      left.append(name, detail);
      const right = document.createElement("div");
      right.className = "value";
      const countMetric = source.metrics?.matches ?? source.metrics?.totalResults ??
        source.metrics?.totalReports ?? source.metrics?.pulseCount ??
        (Array.isArray(source.results) ? source.results.length : undefined);
      right.textContent = source.status === "not_configured" ? "NOT CONFIGURED"
        : source.error ? "SOURCE ERROR"
        : countMetric !== undefined ? String(countMetric) + (source.name === "urlscan.io" ? " SCANS" : " RECORDS")
        : source.score == null ? (source.status || "NO DATA") : "Score: " + source.score;
      const stateLabel = document.createElement("span");
      stateLabel.className = "source-state-label";
      stateLabel.textContent = row.classList.contains("source-hit") ? "THREAT EVIDENCE"
        : row.classList.contains("source-records") ? "RECORDS FOUND"
        : row.classList.contains("source-unavailable") ? "UNAVAILABLE"
        : "NO MATCH";
      right.prepend(stateLabel);
      row.append(left, right);
      if (source.name === "AbuseIPDB" && source.details) {
        const extra = document.createElement("div");
        extra.className = "abuse-report-details";
        const facts = [
          ["Country", [source.details.countryName, source.details.countryCode].filter(Boolean).join(" (") + (source.details.countryCode && source.details.countryName ? ")" : "")],
          ["ISP", source.details.isp],
          ["Domain", source.details.domain],
          ["Usage type", source.details.usageType],
          ["Distinct reporters", source.details.numDistinctUsers],
          ["Last reported", source.details.lastReportedAt ? new Date(source.details.lastReportedAt).toLocaleString() : null],
          ["Tor exit node", source.details.isTor === null ? null : (source.details.isTor ? "Yes" : "No")]
        ];
        facts.forEach(([labelText, valueText]) => {
          if (valueText === null || valueText === undefined || valueText === "") return;
          const line = document.createElement("p");
          const label = document.createElement("b");
          label.textContent = labelText + ": ";
          const value = document.createElement("span");
          value.textContent = String(valueText);
          line.append(label, value);
          extra.append(line);
        });
        const reports = Array.isArray(source.reports) ? source.reports : [];
        const heading = document.createElement("b");
        heading.textContent = "Recent community reports (" + reports.length + " shown)";
        extra.append(heading);
        if (!reports.length) {
          const empty = document.createElement("p");
          empty.textContent = "No individual reports were returned in the selected 90-day period.";
          extra.append(empty);
        } else {
          reports.forEach(report => {
            const item = document.createElement("p");
            const date = report.reportedAt ? new Date(report.reportedAt).toLocaleString() : "Date unavailable";
            const categories = Array.isArray(report.categories) && report.categories.length
              ? " · Categories: " + report.categories.join(", ")
              : "";
            const country = report.reporterCountryName || report.reporterCountryCode || "";
            item.textContent = date + (country ? " · Reporter country: " + country : "") + categories +
              (report.comment ? " · " + report.comment : "");
            extra.append(item);
          });
        }
        row.append(extra);
      }
      if (["urlscan.io", "abuse.ch URLhaus", "abuse.ch ThreatFox"].includes(source.name) && Array.isArray(source.results) && source.results.length) {
        const extra = document.createElement("div");
        extra.className = "abuse-report-details";
        source.results.forEach(item => {
          const line = document.createElement("p");
          if (source.name === "urlscan.io") {
            const link = document.createElement("a");
            link.href = item.reportUrl || "https://urlscan.io";
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = item.title || item.url || item.domain || "Open urlscan report";
            line.append(link);
            const meta = [item.domain, item.scannedAt ? new Date(item.scannedAt).toLocaleString() : null, item.malicious ? "Marked malicious" : "No malicious verdict in this scan"].filter(Boolean).join(" · ");
            if (meta) line.append(document.createTextNode(" — " + meta));
          } else {
            const primary = item.url || item.ioc || "IOC record";
            line.textContent = [primary, item.threat, item.malware, item.status, item.type, item.confidence !== undefined && item.confidence !== null ? "Confidence " + item.confidence + "%" : null, item.lastSeen ? "Last seen " + item.lastSeen : null].filter(Boolean).join(" · ");
          }
          extra.append(line);
        });
        row.append(extra);
      }
      list.append(row);
    });

    currentIndicator = { indicator: data.indicator, type: data.type, score: risk.score, level: risk.level, checkedAt: data.checkedAt || new Date().toISOString(), sources };
    updateSaveButton();

    addHistory({
      indicator: data.indicator,
      type: data.type,
      score: risk.score,
      level: risk.level,
      checkedAt: data.checkedAt || new Date().toISOString()
    });
    message.textContent = isFileHash ? ""
      : risk.count === 0
        ? "Lookup completed, but there is insufficient configured provider data for a risk estimate."
        : "";
    results.hidden = false;
    renderDashboard();
  }


  let relatedAssessmentResults = [];

  function appendRelatedAssessment(candidate) {
    relatedAssessmentResults.push(candidate);
  }

  function remediationForInspection(moduleId, findings) {
    const text = (findings || []).map(value => String(value)).join(" ").toLowerCase();
    const guidance = [];
    const add = value => { if (!guidance.includes(value)) guidance.push(value); };
    if (/password form submits to http|final response is not https|mixed.content|https connection failed|certificate validation/.test(text) || [3,5,18].includes(Number(moduleId))) {
      if (/password form submits to http/.test(text)) add("Change the affected form action to HTTPS and enforce HTTPS-only submission with HSTS after validating all subdomains.");
      if (/mixed.content/.test(text)) add("Replace HTTP resource URLs with HTTPS, remove insecure third-party dependencies, and verify the page has no mixed-content requests.");
      if (/final response is not https|https connection failed|certificate validation/.test(text)) add("Install or renew a trusted TLS certificate, correct the certificate chain and hostname coverage, and redirect HTTP requests to HTTPS.");
      if ([3,5,18].includes(Number(moduleId)) && !guidance.length) add("Review the HTTPS response, certificate chain, redirects, and browser security console; apply the specific fix indicated by the evidence.");
    }
    if (/missing|not found|needs review|review header|content-security-policy|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|permissions-policy/.test(text) || Number(moduleId) === 4) {
      add("Configure the missing or weak HTTP security headers at the web server, CDN, or reverse proxy. Prioritize a tested Content-Security-Policy, HSTS, X-Content-Type-Options, and an appropriate frame-ancestors policy.");
    }
    if (/spf|dmarc|mx record/.test(text) || Number(moduleId) === 11) {
      add("Publish and validate an SPF policy that lists authorized senders, enable DMARC with reporting and a staged enforcement policy, and confirm MX records point to the intended mail service.");
    }
    if (/secure missing|httponly missing|samesite missing|cookie/.test(text) || Number(moduleId) === 17) {
      add("Set Secure and HttpOnly on session cookies, choose an appropriate SameSite value, and avoid exposing session tokens to client-side scripts.");
    }
    if (/public source map accessible|generator metadata disclosed|server technology header disclosed|public path|disclosed/.test(text) || Number(moduleId) === 13 || Number(moduleId) === 19) {
      add("Remove unnecessary public source maps and sensitive deployment metadata, restrict internal-only files, and review robots.txt/sitemap disclosures so they do not expose private paths. Do not rely on robots.txt as access control.");
    }
    if (/dnssec|dns record|nameserver|dns configuration/.test(text) || Number(moduleId) === 1) {
      add("Review authoritative DNS records for unexpected entries, remove stale records, enable and validate DNSSEC where supported, and restrict zone-transfer and registrar access.");
    }
    if (/malware|phishing|abuse|malicious|threat/.test(text) || Number(moduleId) === 15 || Number(moduleId) === 16) {
      add("Treat the indicator as potentially hostile: isolate affected systems where appropriate, investigate related logs and endpoints, remove malicious content, rotate exposed credentials, and submit a false-positive review to the reporting provider if evidence is incorrect.");
    }
    if (/api|endpoint|swagger|openapi/.test(text) || Number(moduleId) === 6) {
      add("Inventory exposed API routes, require authentication and authorization, validate input, rate-limit sensitive operations, and avoid publishing internal API documentation unintentionally.");
    }
    if (!guidance.length && (findings || []).length) add("Validate the observation against the affected asset, identify the owning service, apply the vendor-recommended secure configuration, and re-run this inspection to confirm the issue is resolved.");
    return guidance;
  }

  function renderRemediationSummary() {
    const resultsRoot = document.querySelector("#results");
    if (!resultsRoot) return;
    const indicatorType = String(activeLookupData?.type || resultsRoot.dataset.indicatorType || "").toLowerCase();
    const previous = document.querySelector("#consolidated-remediation-guidance");
    if (previous) previous.remove();
    // This remediation panel is built from DNS/infrastructure modules only.
    // Never show an empty or misleading version for IP/hash lookups.
    if (!["domain", "url"].includes(indicatorType) || !primaryInfrastructureReport) return;

    const groups = new Map();
    const addModules = (modules, asset) => {
      (Array.isArray(modules) ? modules : []).forEach(module => {
        const id = module.id ?? "";
        const name = module.name || "Inspection area";
        const key = String(id) + "|" + name;
        if (!groups.has(key)) groups.set(key, { id, name, entries: [] });
        const level = module.risk_level || module.level || "Not assessed";
        const findings = Array.isArray(module.findings) && module.findings.length
          ? module.findings.map(value => typeof value === "string" ? value : (value.title || value.description || JSON.stringify(value)))
          : (module.summary && !["Not assessed", "Secure"].includes(level) ? [module.summary] : []);
        groups.get(key).entries.push({ asset, level, findings });
      });
    };

    if (primaryInfrastructureReport) {
      addModules(primaryInfrastructureReport.modules, primaryInfrastructureReport.hostname || primaryInfrastructureReport.domain || (activeLookupData && activeLookupData.canonicalDomain) || "Primary domain");
    }
    relatedAssessmentResults.forEach(candidate => {
      addModules(candidate.infrastructure && candidate.infrastructure.modules, candidate.domain);
    });

    const panel = document.createElement("section");
    panel.id = "consolidated-remediation-guidance";
    panel.className = "consolidated-remediation-guidance";
    panel.setAttribute("aria-live", "polite");
    const title = document.createElement("h3");
    title.textContent = "Remediation & corrective actions";
    const intro = document.createElement("p");
    intro.textContent = "Corrective actions are generated from findings in the primary inspection and any discovered DNS-active assets.";
    panel.append(title, intro);

    let count = 0;
    Array.from(groups.values()).sort((a,b) => highestPriority(b.entries) - highestPriority(a.entries) || Number(a.id || 0) - Number(b.id || 0)).forEach(group => {
      const entries = group.entries.filter(entry => entry.findings.length && !["Secure", "Not assessed", "Error"].includes(entry.level));
      if (!entries.length) return;
      const findings = entries.flatMap(entry => entry.findings);
      const actions = remediationForInspection(group.id, findings);
      if (!actions.length) return;
      count++;
      const card = document.createElement("article");
      card.className = "remediation-action-card";
      const heading = document.createElement("h4");
      const priority = entries.reduce((best, entry) => reportPriority(entry.level) > reportPriority(best) ? entry.level : best, "Informational");
      heading.textContent = (group.id ? "Inspection " + group.id + " · " : "") + group.name + " · " + priority;
      card.append(heading);
      const affected = document.createElement("p");
      affected.className = "remediation-affected-assets";
      affected.textContent = "Affected asset(s): " + [...new Set(entries.map(entry => entry.asset))].join(", ");
      card.append(affected);
      actions.forEach(action => {
        const line = document.createElement("p");
        line.className = "remediation-action";
        line.textContent = "→ " + action;
        card.append(line);
      });
      panel.append(card);
    });

    if (count) {
      const note = document.createElement("p");
      note.className = "remediation-priority-note";
      note.textContent = count + " inspection area(s) have recommended corrective actions. Address Critical and Warning findings first, then re-run the inspection to verify the fixes.";
      panel.append(note);
    } else {
      const empty = document.createElement("p");
      empty.className = "remediation-empty";
      empty.textContent = primaryInfrastructureReport
        ? "No actionable remediation findings have been returned by the completed infrastructure checks. Unavailable or not-assessed checks are not treated as secure."
        : "Remediation guidance will appear here as soon as the primary infrastructure findings are available.";
      panel.append(empty);
    }

    const actions = resultsRoot.querySelector(".report-actions");
    // A reference node may have been moved by another report renderer. Only use
    // insertBefore when it is still a direct child of this exact parent.
    if (actions && actions.parentNode === resultsRoot) resultsRoot.insertBefore(panel, actions);
    else resultsRoot.append(panel);
  }

  function renderConsolidatedRelatedReport(target) {
    const assessments = relatedAssessmentResults.slice();
    if (!target || !assessments.length) return;
    let evidenceSection = document.querySelector("#scope-dns-evidence");
    if (!evidenceSection) {
      evidenceSection = document.createElement("section");
      evidenceSection.id = "scope-dns-evidence";
      evidenceSection.className = "enrichment-panel";
      const resultsRoot = document.querySelector("#results");
      const providerSection = document.querySelector("#scope-provider-results");
      // Guard against stale/detached anchors so a report section can never abort
      // domain discovery rendering with a DOM NotFoundError.
      if (providerSection && providerSection.parentNode === resultsRoot) resultsRoot.insertBefore(evidenceSection, providerSection);
      else resultsRoot.append(evidenceSection);
    }
    let sectionHeading = evidenceSection.querySelector(":scope > h3");
    if (!sectionHeading) {
      sectionHeading = document.createElement("h3");
      evidenceSection.prepend(sectionHeading);
    }
    sectionHeading.textContent = "Unified inspection evidence · grouped by title and category";
    const oldUnified = evidenceSection.querySelector("#consolidated-correlated-evidence");
    if (oldUnified) oldUnified.remove();
    const primaryCopy = evidenceSection.querySelector("#unified-dns-report-copy");
    if (primaryCopy) primaryCopy.hidden = true;

    const report = document.createElement("section");
    report.id = "consolidated-correlated-evidence";
    report.className = "related-assessment-details consolidated-domain-report";
    const heading = document.createElement("h3");
    heading.textContent = "Consolidated inspection findings";
    const intro = document.createElement("p");
    intro.textContent = "Evidence from the primary domain, active root/www hostnames, exact-name TLD domains and active subdomains is grouped by inspection title and category. Each finding identifies the hostname where it was observed.";
    report.append(heading, intro);

    const providerGroups = new Map();
    const primaryDomain = activeLookupData && (activeLookupData.canonicalDomain || activeLookupData.hostname || activeLookupData.indicator) || "Primary indicator";
    (activeLookupData && activeLookupData.sources || []).forEach(source => {
      const key = source.name || "Threat intelligence provider";
      if (!providerGroups.has(key)) providerGroups.set(key, []);
      providerGroups.get(key).push({ domain: primaryDomain, detail: source.error || source.summary || source.status || "No summary returned." });
    });
    assessments.forEach(candidate => {
      (candidate.sources || []).forEach(source => {
        const key = source.name || "Threat intelligence provider";
        if (!providerGroups.has(key)) providerGroups.set(key, []);
        providerGroups.get(key).push({
          domain: candidate.domain,
          detail: source.error || source.summary || source.status || "No summary returned."
        });
      });
    });
    const providerSection = document.createElement("div");
    providerSection.className = "consolidated-report-category";
    const providerTitle = document.createElement("h4");
    providerTitle.textContent = "Provider intelligence";
    providerSection.append(providerTitle);
    providerGroups.forEach((items, name) => {
      const group = document.createElement("div");
      group.className = "consolidated-report-finding";
      const title = document.createElement("b");
      title.textContent = name;
      group.append(title);
      items.forEach(item => {
        const line = document.createElement("p");
        line.textContent = item.domain + " — " + item.detail;
        group.append(line);
      });
      providerSection.append(group);
    });
    report.append(providerSection);

    const moduleGroups = new Map();
    if (primaryInfrastructureReport && Array.isArray(primaryInfrastructureReport.modules)) {
      primaryInfrastructureReport.modules.forEach(module => {
        const key = String(module.id ?? "") + "|" + String(module.name || "Inspection area");
        if (!moduleGroups.has(key)) moduleGroups.set(key, { id: module.id, name: module.name || "Inspection area", entries: [] });
        const findings = Array.isArray(module.findings) && module.findings.length ? module.findings : [module.summary || module.status || "No detailed evidence returned."];
        moduleGroups.get(key).entries.push({ domain: primaryInfrastructureReport.domain || primaryDomain, level: module.risk_level || "Not assessed", findings });
      });
    }
    assessments.forEach(candidate => {
      const modules = candidate.infrastructure && Array.isArray(candidate.infrastructure.modules)
        ? candidate.infrastructure.modules : [];
      modules.forEach(module => {
        const key = String(module.id ?? "") + "|" + String(module.name || "Inspection area");
        if (!moduleGroups.has(key)) moduleGroups.set(key, { id: module.id, name: module.name || "Inspection area", entries: [] });
        const findings = Array.isArray(module.findings) && module.findings.length
          ? module.findings : [module.summary || module.status || "No detailed evidence returned."];
        moduleGroups.get(key).entries.push({
          domain: candidate.domain,
          level: module.risk_level || "Not assessed",
          findings
        });
      });
    });
    const infrastructureSection = document.createElement("div");
    infrastructureSection.className = "consolidated-report-category";
    const infrastructureTitle = document.createElement("h4");
    infrastructureTitle.textContent = "Infrastructure & security inspection";
    infrastructureSection.append(infrastructureTitle);
    const severityOrder = { Critical: 6, Warning: 5, Moderate: 4, Informational: 3, Secure: 2, Error: 1, "Not assessed": 0 };
    Array.from(moduleGroups.values()).sort((a,b) => highestPriority(b.entries) - highestPriority(a.entries) || Number(a.id || 0) - Number(b.id || 0)).forEach(groupData => {
      const card = document.createElement("article");
      card.className = "inspection-area-card consolidated-report-finding";
      const levels = groupData.entries.map(item => item.level);
      const overallLevel = levels.reduce((best, level) =>
        (severityOrder[level] || 0) > (severityOrder[best] || 0) ? level : best, "Not assessed");
      card.dataset.riskCard = overallLevel.toLowerCase();
      const title = document.createElement("b");
      title.textContent = (groupData.id ? "Inspection " + groupData.id + " · " : "") + groupData.name + " · " + overallLevel;
      card.append(title);
      groupData.entries.forEach(entry => {
        entry.findings.forEach(finding => {
          const line = document.createElement("p");
          line.textContent = entry.domain + " · " + entry.level + " — " + finding;
          card.append(line);
        });
      });
      const allFindings = groupData.entries.flatMap(entry => entry.findings);
      if (allFindings.length && !["Secure", "Not assessed", "Error"].includes(overallLevel)) {
        const remediation = document.createElement("div");
        remediation.className = "finding-remediation";
        const remediationHeading = document.createElement("strong");
        remediationHeading.textContent = "Recommended remediation";
        remediation.append(remediationHeading);
        remediationForInspection(groupData.id, allFindings).forEach(action => {
          const item = document.createElement("p");
          item.textContent = "→ " + action;
          remediation.append(item);
        });
        card.append(remediation);
      }
      infrastructureSection.append(card);
    });
    report.append(infrastructureSection);

    // The single top-level remediation panel is maintained by renderRemediationSummary().

    const scoreSection = document.createElement("div");
    scoreSection.className = "consolidated-report-category";
    const scoreTitle = document.createElement("h4");
    scoreTitle.textContent = "Discovered-asset assessment coverage";
    const scoreSummary = document.createElement("p");
    scoreSummary.textContent = assessments.length + " discovered hostname/domain assessment(s) merged into this report. Per-domain scores are not presented as separate reports; the composite score above is calculated from the combined evidence set.";
    scoreSection.append(scoreTitle, scoreSummary);
    report.append(scoreSection);
    evidenceSection.append(report);
    const consolidationNote = document.createElement("p");
    consolidationNote.className = "domain-discovery-notice";
    consolidationNote.textContent = "All primary and discovered-asset inspection findings are now grouped above by inspection title. The separate per-domain assessment cards have been replaced by this consolidated view.";
    target.append(consolidationNote);
    window.dispatchEvent(new CustomEvent("tip:related-assessments-complete", {
      detail: { assessments: assessments }
    }));
  }

  async function assessRelatedDomains(data) {
    const related = data.relatedDomainDiscovery;
    if (!related) return;
    const candidates = [
      ...(related.hostVariantAssessments || []),
      ...(related.exactTldCandidates || []).map(domain => ({ domain, category: "Exact-name TLD" })),
      ...(related.subdomains || []).map(domain => ({ domain, category: "Active subdomain" }))
    ].filter((candidate, index, all) => all.findIndex(item => item.domain === candidate.domain) === index);
    relatedAssessmentResults = [];
    if (!candidates.length) {
      renderRemediationSummary();
      window.dispatchEvent(new CustomEvent("tip:related-assessments-complete", { detail: { assessments: [] } }));
      return;
    }
    const target = document.querySelector("#domain-discovery-results");
    if (!target) return;
    const progress = document.createElement("p");
    progress.className = "domain-discovery-notice";
    progress.textContent = "Full assessments queued for " + candidates.length + " DNS-active domain(s).";
    target.append(progress);
    let completed = 0;
    let failed = 0;
    const batchSize = 2;
    for (let offset = 0; offset < candidates.length; offset += batchSize) {
      const batch = candidates.slice(offset, offset + batchSize);
      await Promise.all(batch.map(async candidate => {
        try {
          const response = await fetch(apiBase + "/api/related-assess", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(candidate)
          });
          const payload = await response.json().catch(() => ({}));
          if (!response.ok || !payload.assessment) throw new Error(payload.error || "HTTP " + response.status);
          appendRelatedAssessment(payload.assessment);
        } catch (error) {
          failed++;
          const issue = document.createElement("p");
          issue.className = "domain-discovery-notice";
          issue.textContent = candidate.domain + " — assessment unavailable: " + (error.message || "request failed") + ". This is not a clean result.";
          target.append(issue);
        } finally {
          completed++;
          progress.textContent = "Full assessments completed: " + completed + " of " + candidates.length +
            " · Failed or timed out: " + failed + ".";
          setAnalysisProgress("infrastructure", "Assessing discovered domains: " + completed + " of " + candidates.length +
            " completed" + (failed ? " · " + failed + " unavailable" : "") + "…");
        }
      }));
    }
    progress.textContent = "Discovered-domain assessment complete: " + completed + " of " + candidates.length +
      " processed · " + failed + " unavailable. Unavailable assessments remain unscored.";
    renderConsolidatedRelatedReport(target);
    renderRemediationSummary();
  }

  async function loadEnrichment(indicator) {
    const requestId = ++enrichmentRequestId;
    const status = document.querySelector("#enrichment-status");
    const content = document.querySelector("#enrichment-content");
    status.textContent = "Loading…";
    content.replaceChildren();
    const loading = document.createElement("p");
    loading.className = "empty-history";
    loading.textContent = "Retrieving public DNS records and RDAP registration data…";
    content.append(loading);
    try {
      const response = await fetch(apiBase + "/api/enrich", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator })
      });
      const data = await response.json();
      if (requestId !== enrichmentRequestId) return;
      if (!response.ok) throw new Error(data.error || "Enrichment request failed.");
      content.replaceChildren();
      status.textContent = data.registration?.status === "available" ? "Enriched" : "Partial data";
      const groups = [];
      if (data.dns?.status === "available") {
        const dns = document.createElement("div"); dns.className = "enrichment-group";
        const heading = document.createElement("h4"); heading.textContent = "DNS records";
        dns.append(heading);
        const records = data.dns.records || {};
        Object.entries(records).forEach(([type, values]) => {
          const line = document.createElement("p");
          const label = document.createElement("b"); label.textContent = type + ": ";
          const value = document.createElement("span"); value.textContent = values.length ? values.join(" · ") : "No records returned";
          line.append(label, value); dns.append(line);
        });
        groups.push(dns);
      } else if (data.dns?.note) {
        const dns = document.createElement("div"); dns.className = "enrichment-group";
        const heading = document.createElement("h4"); heading.textContent = "DNS records";
        const note = document.createElement("p"); note.textContent = data.dns.note;
        dns.append(heading, note); groups.push(dns);
      }
      if (data.registration?.status === "available") {
        const reg = document.createElement("div"); reg.className = "enrichment-group";
        const heading = document.createElement("h4"); heading.textContent = "Registration (RDAP)";
        reg.append(heading);
        const fields = data.registration.fields || {};
        Object.entries(fields).forEach(([labelText, valueText]) => {
          if (!valueText) return;
          const line = document.createElement("p");
          const label = document.createElement("b"); label.textContent = labelText + ": ";
          const value = document.createElement("span"); value.textContent = Array.isArray(valueText) ? valueText.join(", ") : valueText;
          line.append(label, value); reg.append(line);
        });
        groups.push(reg);
      } else {
        const reg = document.createElement("div"); reg.className = "enrichment-group";
        const heading = document.createElement("h4"); heading.textContent = "Registration (RDAP)";
        const note = document.createElement("p"); note.textContent = data.registration?.note || "Registration data is unavailable.";
        reg.append(heading, note); groups.push(reg);
      }
      groups.forEach(group => content.append(group));
      window.dispatchEvent(new CustomEvent("tip:enrichment-complete", { detail: data }));
      if (!groups.length) {
        const empty = document.createElement("p"); empty.className = "empty-history";
        empty.textContent = "No public DNS or registration details were returned."; content.append(empty);
      }
    } catch (error) {
      if (requestId !== enrichmentRequestId) return;
      status.textContent = "Unavailable";
      content.replaceChildren();
      const note = document.createElement("p"); note.className = "empty-history";
      note.textContent = error.message || "DNS and registration enrichment could not be completed.";
      content.append(note);
      window.dispatchEvent(new CustomEvent("tip:enrichment-error", { detail: { message: note.textContent } }));
    }
  }

  window.addEventListener("tip:composite-risk-updated", (event) => {
    const assessment = event.detail || {};
    if (!assessment.indicator || !document.querySelector("#result-title") ||
        document.querySelector("#result-title").textContent !== assessment.indicator) return;
    const items = readHistory();
    const index = items.findIndex(item => item.indicator === assessment.indicator);
    if (index < 0) return;
    items[index] = {
      ...items[index],
      score: assessment.score,
      level: assessment.level,
      scoreType: "composite",
      scoreUpdatedAt: new Date().toISOString()
    };
    saveHistory(items);
    if (currentIndicator && currentIndicator.indicator === assessment.indicator) {
      currentIndicator.score = assessment.score;
      currentIndicator.level = assessment.level;
      currentIndicator.scoreType = "composite";
    }
    renderDashboard();
  });

  function readHistory() {
    try {
      const value = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
      return Array.isArray(value) ? value : [];
    } catch { return []; }
  }

  function saveHistory(items) {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(items)); }
    catch { message.textContent = "Browser storage is unavailable; this investigation will not persist after refresh."; }
  }

  function addHistory(item) {
    const items = readHistory().filter(entry => entry.indicator !== item.indicator);
    items.unshift(item);
    saveHistory(items.slice(0, MAX_HISTORY));
  }

  function renderDashboard() {
    const items = readHistory();
    document.querySelector("#stat-scans").textContent = items.length;
    document.querySelector("#stat-high").textContent = items.filter(item => item.score !== null && item.score >= 40).length;
    document.querySelector("#stat-low").textContent = items.filter(item => item.score !== null && item.score < 20).length;
    document.querySelector("#stat-unique").textContent = new Set(items.map(item => item.indicator)).size;
    const list = document.querySelector("#history-list");
    list.replaceChildren();
    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "empty-history";
      empty.textContent = "No investigations saved in this browser yet.";
      list.append(empty);
      return;
    }
    items.slice(0, 8).forEach(item => {
      const row = document.createElement("div");
      row.className = "history-item";
      const details = document.createElement("div");
      const indicator = document.createElement("button");
      indicator.type = "button";
      indicator.className = "history-indicator";
      indicator.textContent = item.indicator;
      indicator.addEventListener("click", () => runIndicator(item.indicator));
      const meta = document.createElement("span");
      meta.textContent = (item.type || "indicator").toUpperCase() + " · " + new Date(item.checkedAt).toLocaleString();
      details.append(indicator, meta);
      const risk = document.createElement("span");
      risk.className = "history-risk";
      risk.textContent = item.score === null ? "Insufficient data" : item.level + " · " + item.score + "/100";
      row.append(details, risk);
      list.append(row);
    });
  }


  function readSaved() {
    try { const value = JSON.parse(localStorage.getItem(SAVED_KEY) || "[]"); return Array.isArray(value) ? value : []; }
    catch { return []; }
  }
  function writeSaved(items) {
    try { localStorage.setItem(SAVED_KEY, JSON.stringify(items.slice(0, MAX_SAVED))); }
    catch { message.textContent = "Browser storage is unavailable; saved indicators cannot be stored on this device."; }
  }
  function saveCurrentIndicator() {
    if (!currentIndicator) return;
    const items = readSaved().filter(item => item.indicator !== currentIndicator.indicator);
    items.unshift(currentIndicator);
    writeSaved(items);
    renderSavedIndicators();
    updateSaveButton();
  }
  function updateSaveButton() {
    const exists = currentIndicator && readSaved().some(item => item.indicator === currentIndicator.indicator);
    document.querySelector("#save-indicator").textContent = exists ? "★ Update saved indicator" : "☆ Save indicator";
  }
  function renderSavedIndicators() {
    const all = readSaved();
    const query = document.querySelector("#saved-filter").value.trim().toLowerCase();
    const items = all.filter(item => [item.indicator, item.type, item.level].join(" ").toLowerCase().includes(query));
    document.querySelector("#saved-count").textContent = all.length + " saved";
    const list = document.querySelector("#saved-list");
    list.replaceChildren();
    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "empty-history";
      empty.textContent = all.length ? "No saved indicators match this search." : "No saved indicators yet. Analyze an indicator and select Save indicator.";
      list.append(empty); return;
    }
    items.forEach(item => {
      const row = document.createElement("div"); row.className = "history-item";
      const details = document.createElement("div");
      const indicator = document.createElement("button");
      indicator.type = "button"; indicator.className = "history-indicator"; indicator.textContent = item.indicator;
      indicator.addEventListener("click", () => runIndicator(item.indicator));
      const meta = document.createElement("span");
      meta.textContent = (item.type || "indicator").toUpperCase() + " · Saved in this browser";
      details.append(indicator, meta);
      const actions = document.createElement("div"); actions.className = "saved-actions";
      const risk = document.createElement("span"); risk.className = "history-risk";
      risk.textContent = item.score === null ? "Insufficient data" : item.level + " · " + item.score + "/100";
      const remove = document.createElement("button"); remove.type = "button"; remove.className = "text-button"; remove.textContent = "Remove";
      remove.addEventListener("click", () => {
        writeSaved(readSaved().filter(saved => saved.indicator !== item.indicator));
        renderSavedIndicators(); updateSaveButton();
      });
      actions.append(risk, remove); row.append(details, actions); list.append(row);
    });
  }
  function runIndicator(value) {
    input.value = value; form.requestSubmit(); window.scrollTo({ top: 0, behavior: "smooth" });
  }
  function csvCell(value) {
    let textValue = String(value ?? "");
    if (/^[=+@-]/.test(textValue)) textValue = "'" + textValue;
    return '"' + textValue.replace(/"/g, '""') + '"';
  }
  function exportSaved(format) {
    const items = readSaved();
    if (!items.length) { message.textContent = "There are no saved indicators to export yet."; return; }
    let content, type, extension;
    if (format === "json") {
      content = JSON.stringify({ exportedAt: new Date().toISOString(), items }, null, 2);
      type = "application/json"; extension = "json";
    } else {
      const columns = ["indicator","type","risk_score","risk_level","checked_at","source_count"];
      const rows = items.map(item => [item.indicator,item.type,item.score ?? "",item.level,item.checkedAt,(item.sources || []).length]);
      content = [columns,...rows].map(row => row.map(csvCell).join(",")).join(String.fromCharCode(13, 10));
      type = "text/csv;charset=utf-8"; extension = "csv";
    }
    const blob = new Blob([content], {type});
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url; link.download = "tip-saved-indicators-" + new Date().toISOString().slice(0,10) + "." + extension;
    document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  }

  renderDashboard();
  renderSavedIndicators();
})();