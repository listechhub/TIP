(() => {
  const form = document.querySelector("#deep-search-form");
  const input = document.querySelector("#deep-domain");
  const button = document.querySelector("#deep-search-button");
  const message = document.querySelector("#deep-message");
  const progress = document.querySelector("#deep-progress");
  const progressLabel = document.querySelector("#deep-progress-label");
  const report = document.querySelector("#deep-report");
  const sectionsNode = document.querySelector("#deep-sections");
  const summaryNode = document.querySelector("#deep-summary");
  const apiBase = (window.TIP_CONFIG?.API_BASE || "").replace(/\/$/, "");
  const HISTORY_KEY = "tip-deepsearch-history-v1";
  const MAX_HISTORY = 12;
  let latestReport = null;
  let searchStartedAt = 0;
  let elapsedTimer = null;
  let receivedSections = new Set();
  const TOTAL_REPORT_SECTIONS = 10;
  const elapsedNode = document.querySelector("#deep-progress-elapsed");
  const progressCountNode = document.querySelector("#deep-progress-count");
  const setDeepWorkspaceState = state => {
    document.body.classList.remove("deep-idle", "deep-inspecting", "deep-report-state");
    document.body.classList.add("deep-" + state);
  };
  setDeepWorkspaceState("idle");
  function resetDeepInvestigation() {
    latestReport = null;
    report.hidden = true;
    progress.hidden = true;
    message.textContent = "";
    message.classList.remove("is-error");
    input.value = "";
    button.disabled = false;
    button.textContent = "Start Deep Search →";
    sectionsNode.replaceChildren();
    summaryNode.replaceChildren();
    stopProgressClock();
    setDeepWorkspaceState("idle");
    window.scrollTo({ top: 0, behavior: "smooth" });
    window.setTimeout(() => input.focus({ preventScroll: true }), 80);
  }
  function formatElapsed(ms) {
    const total = Math.floor(ms / 1000);
    const minutes = String(Math.floor(total / 60)).padStart(2, "0");
    const seconds = String(total % 60).padStart(2, "0");
    return minutes + ":" + seconds;
  }
  function updateElapsed() {
    if (elapsedNode && searchStartedAt) elapsedNode.textContent = "Elapsed " + formatElapsed(Date.now() - searchStartedAt);
    if (progressCountNode) progressCountNode.textContent = receivedSections.size + " of " + TOTAL_REPORT_SECTIONS + " report sections received";
  }
  function startProgressClock() {
    searchStartedAt = Date.now();
    receivedSections = new Set();
    updateElapsed();
    if (elapsedTimer) clearInterval(elapsedTimer);
    elapsedTimer = setInterval(updateElapsed, 1000);
  }
  function stopProgressClock() {
    updateElapsed();
    if (elapsedTimer) clearInterval(elapsedTimer);
    elapsedTimer = null;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function validRootDomain(value) {
    const domain = String(value || "").trim().toLowerCase().replace(/\.$/, "");
    return domain.length <= 253 && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain) && domain.split(".").length >= 2;
  }
  function readHistory() {
    try { const value = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); return Array.isArray(value) ? value.slice(0, MAX_HISTORY) : []; }
    catch { return []; }
  }
  function saveHistory(domain, checkedAt) {
    const items = readHistory().filter(item => item.domain !== domain);
    items.unshift({ domain, checked_at: checkedAt });
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY))); } catch {}
    renderHistory();
  }
  function renderHistory() {
    const host = document.querySelector("#deep-history-list");
    host.replaceChildren();
    const items = readHistory();
    if (!items.length) { host.append(el("p", "deep-empty", "No Deep Search investigations saved in this browser.")); return; }
    items.forEach(item => {
      const row = el("div", "deep-history-item");
      const open = el("button", "", item.domain);
      open.type = "button";
      open.addEventListener("click", () => { input.value = item.domain; form.requestSubmit(); });
      const date = el("small", "", item.checked_at ? new Date(item.checked_at).toLocaleString() : "");
      row.append(open, date); host.append(row);
    });
  }
  function statusLabel(status) {
    return ({available:"Available",partial:"Partial",no_match:"No match",not_configured:"Not configured",not_available:"Not available",not_run:"Not run",unavailable:"Unavailable",error:"Error"})[status] || status || "Unknown";
  }
  // Render the AI's limited Markdown safely with DOM nodes (never inject HTML).
  function appendInlineMarkdown(parent, source) {
    const pattern = /(\*\*([^*]+)\*\*|__([^_]+)__|\*([^*]+)\*|_([^_]+)_|`([^`]+)`)/g;
    let cursor = 0, match;
    while ((match = pattern.exec(source))) {
      if (match.index > cursor) parent.append(document.createTextNode(source.slice(cursor, match.index)));
      const token = match[0];
      const node = token.startsWith("**") || token.startsWith("__") ? el("strong", "", match[2] || match[3])
        : token.startsWith("`") ? el("code", "", match[6])
        : el("em", "", match[4] || match[5]);
      parent.append(node);
      cursor = pattern.lastIndex;
    }
    if (cursor < source.length) parent.append(document.createTextNode(source.slice(cursor)));
  }
  function renderAssessmentMarkdown(markdown) {
    const host = el("div", "deep-ai-summary");
    const lines = String(markdown || "").replace(/\r/g, "").split("\n");
    let paragraph = [], list = null, listType = "";
    const flushParagraph = () => {
      if (!paragraph.length) return;
      const p = el("p");
      appendInlineMarkdown(p, paragraph.join(" "));
      host.append(p); paragraph = [];
    };
    const closeList = () => { if (list) host.append(list); list = null; listType = ""; };
    lines.forEach(raw => {
      const line = raw.trim();
      if (!line) { flushParagraph(); closeList(); return; }
      const heading = /^(#{1,4})\s+(.+)$/.exec(line);
      if (heading) {
        flushParagraph(); closeList();
        const level = Math.min(4, heading[1].length + 1);
        const h = el("h" + level);
        appendInlineMarkdown(h, heading[2].replace(/\*\*/g, ""));
        host.append(h); return;
      }
      const bullet = /^(?:[-*•])\s+(.+)$/.exec(line);
      const numbered = /^(?:\d+[.)])\s+(.+)$/.exec(line);
      if (bullet || numbered) {
        flushParagraph();
        const type = numbered ? "ol" : "ul";
        if (!list || listType !== type) { closeList(); list = el(type); listType = type; }
        const li = el("li");
        appendInlineMarkdown(li, (bullet || numbered)[1]);
        list.append(li); return;
      }
      closeList();
      paragraph.push(line.replace(/^\*\s+/, ""));
    });
    flushParagraph(); closeList();
    if (!host.childNodes.length) host.append(el("p", "", "No AI assessment text was returned."));
    return host;
  }
  function appendData(section, data) {
    if (!data) return;
    const diagnosticMessages = Array.isArray(data.diagnostics)
      ? data.diagnostics.map(message => typeof message === "string" ? message.trim() : "").filter(Boolean)
      : [];
    if (diagnosticMessages.length || data.retry_at) {
      const diagnostics = el("details", "deep-diagnostics");
      diagnostics.append(el("summary", "", "Source diagnostics"));
      const diagnosticList = el("ul");
      diagnosticMessages.forEach(message => diagnosticList.append(el("li", "", message)));
      if (data.retry_at) diagnosticList.append(el("li", "", "Retry after: " + data.retry_at));
      diagnostics.append(diagnosticList);
      section.append(diagnostics);
    } else if (section.id === "documents" && section.dataset.status === "unavailable") {
      const diagnostics = el("details", "deep-diagnostics");
      diagnostics.append(el("summary", "", "Source diagnostics"));
      const diagnosticList = el("ul");
      diagnosticList.append(el("li", "", "The archive providers did not return a usable response. This is a source-availability issue, not a no-results finding."));
      diagnostics.append(diagnosticList);
      section.append(diagnostics);
    }

    } else if (section.id === "breach-incident-intel") {
      const panel = el("div", "deep-breach-intel");
      const legend = el("p", "deep-breach-legend", "Evidence is grouped by source reliability. An advisory mention or media report is not, by itself, proof of a breach.");
      panel.append(legend);
      const sec = el("a", "deep-sec-search", "Search official SEC EDGAR 8-K filings for this exact domain ↗");
      sec.href = data.sec_search_url || "https://www.sec.gov/edgar/search/";
      sec.target = "_blank"; sec.rel = "noopener noreferrer";
      panel.append(sec);
      if (data.sec_search_note) panel.append(el("small", "deep-source", data.sec_search_note));
      const sourceChecks = Array.isArray(data.source_status) ? data.source_status : [];
      if (sourceChecks.length) {
        const checks = el("div", "deep-news-provider-checks");
        checks.append(el("strong", "deep-news-provider-heading", "Source verification"));
        sourceChecks.forEach(provider => {
          const row = el("div", "deep-news-provider-row");
          const state = provider.status === "results" ? "RECORDS FOUND" : provider.status === "no_match" ? "NO MATCH" : provider.status === "unavailable" ? "UNAVAILABLE" : "PARTIAL";
          const badge = el("span", "deep-news-provider-state", state);
          badge.dataset.status = provider.status || "unavailable";
          row.append(el("span", "deep-news-provider-name", provider.name || "Public source"), badge, el("small", "deep-news-provider-detail", provider.detail || ""));
          checks.append(row);
        });
        panel.append(checks);
      }
      const records = Array.isArray(data.results) ? data.results : [];
      if (records.length) {
        const list = el("ul", "deep-breach-records");
        records.forEach(item => {
          const li = el("li");
          const link = el("a", "", item.title || "Public incident reference");
          link.href = item.url; link.target = "_blank"; link.rel = "noopener noreferrer";
          li.append(link);
          li.append(el("small", "deep-source", [item.publisher, item.published_at, item.verification, item.evidence_type === "government_advisory" ? "Advisory — not breach confirmation" : "Media lead — unverified"].filter(Boolean).join(" · ")));
          if (item.assessment) li.append(el("p", "", item.assessment));
          list.append(li);
        });
        panel.append(list);
      } else {
        panel.append(el("p", "", data.status === "unavailable" ? "Incident sources could not be checked. No conclusion can be drawn." : "No matching public incident references were returned by the responding sources. This is not proof that no breach occurred."));
      }
      const timeline = Array.isArray(data.timeline) ? data.timeline : [];
      if (timeline.length) {
        panel.append(el("strong", "deep-news-provider-heading", "Public incident reference timeline"));
        const list = el("ol", "deep-breach-timeline");
        timeline.forEach(item => {
          const li = el("li");
          const link = el("a", "", item.title);
          link.href = item.url; link.target = "_blank"; link.rel = "noopener noreferrer";
          li.append(el("time", "", new Date(item.date).toLocaleDateString()), link, el("small", "deep-source", item.verification));
          list.append(li);
        });
        panel.append(list);
      }
      section.append(panel);
    } else if (section.id === "public-disclosures") {
      const providerChecks = Array.isArray(data.provider_status) ? data.provider_status : [];
      if (providerChecks.length) {
        const checks = el("div", "deep-news-provider-checks");
        checks.append(el("strong", "deep-news-provider-heading", "News source checks"));
        providerChecks.forEach(provider => {
          const row = el("div", "deep-news-provider-row");
          const name = el("span", "deep-news-provider-name", provider.name || "News provider");
          const state = el("span", "deep-news-provider-state", provider.status === "results" ? "LEADS FOUND" : provider.status === "no_match" ? "RESPONDED · NO MATCH" : "UNAVAILABLE");
          state.dataset.status = provider.status || "unavailable";
          const detail = el("small", "deep-news-provider-detail", provider.detail || "");
          row.append(name, state, detail);
          checks.append(row);
        });
        section.append(checks);
      }
      const results = Array.isArray(data.results) ? data.results : [];
      section.append(el("p", "deep-source", "Public reporting leads: " + results.length + " · Search window: " + (data.query_window || "not specified")));
      if (results.length) {
        const list = el("ul");
        results.forEach(item => {
          const li = el("li");
          if (item.url) {
            const link = el("a", "", item.title || "Public incident report");
            link.href = item.url; link.target = "_blank"; link.rel = "noopener noreferrer";
            li.append(link);
          } else li.append(el("span", "", item.title || "Public incident report"));
          const meta = [item.publisher, item.published_at, item.source_country, item.language, "Unverified reporting lead"].filter(Boolean).join(" · ");
          if (meta) li.append(el("small", "deep-source", meta));
          list.append(li);
        });
        section.append(list);
      } else section.append(el("p", "", section.dataset.status === "unavailable" ? "No report references were returned because the news sources were unavailable." : "No matching public reporting references were returned by the responding news sources."));
    } else if (section.id === "official-incidents") {
      const checks = Array.isArray(data.provider_status) ? data.provider_status : [];
      if (checks.length) {
        const panel = el("div", "deep-news-provider-checks");
        panel.append(el("strong", "deep-news-provider-heading", "Official source checks"));
        checks.forEach(provider => {
          const row = el("div", "deep-news-provider-row");
          const state = provider.status === "results" ? "ADVISORY MENTIONS" : provider.status === "no_match" ? "RESPONDED · NO MATCH" : "UNAVAILABLE";
          const name = el("span", "deep-news-provider-name", provider.name || "Official source");
          const badge = el("span", "deep-news-provider-state", state);
          badge.dataset.status = provider.status || "unavailable";
          row.append(name, badge, el("small", "deep-news-provider-detail", provider.detail || ""));
          panel.append(row);
        });
        section.append(panel);
      }
      const results = Array.isArray(data.results) ? data.results : [];
      if (results.length) {
        const list = el("ul");
        results.forEach(item => {
          const li = el("li");
          const link = el("a", "", item.title || "Official advisory");
          link.href = item.url; link.target = "_blank"; link.rel = "noopener noreferrer";
          li.append(link);
          li.append(el("small", "deep-source", [item.publisher, item.published_at, "Official government advisory", "Domain mention is not proof of compromise"].filter(Boolean).join(" · ")));
          list.append(li);
        });
        section.append(list);
      } else {
        section.append(el("p", "", data.status === "unavailable" ? "The official advisory source could not be reached. This is not a clean result." : "No exact-domain mention was found in the current CISA advisory feed. This does not rule out a breach or other incident."));
      }
    } else if (section.id === "ai-assessment") {
      if (data.summary) section.append(renderAssessmentMarkdown(data.summary));
      if (data.generated_at) section.append(el("small", "deep-source", "Generated " + new Date(data.generated_at).toLocaleString()));
    } else if (section.id === "infrastructure" && data.records) {
      const list = el("ul");
      Object.entries(data.records).forEach(([type, values]) => {
        if (Array.isArray(values) && values.length) list.append(el("li", "", type + ": " + values.join(", ")));
      });
      if (list.childNodes.length) section.append(list);
      else section.append(el("p", "", data.note || "No public DNS records were returned."));
    } else if (section.id === "registration" && data.fields) {
      const dl = el("dl", "deep-kv");
      Object.entries(data.fields).forEach(([key, value]) => { dl.append(el("dt","",key),el("dd","",Array.isArray(value)?value.join(", "):value)); });
      section.append(dl);
    } else if (section.id === "certificates" && Array.isArray(data.subdomains)) {
      section.append(el("p", "", data.count + " certificate-observed subdomain name(s); these are not proof of current reachability."));
      const list = el("ul");
      data.subdomains.slice(0,30).forEach(name => list.append(el("li","",name)));
      if (data.count > 30) list.append(el("li","","Showing first 30 of " + data.count + " names."));
      section.append(list);
    } else if (section.id === "threat-correlation") {
      const assessment = data.riskAssessment || {};
      const overview = el("div", "deep-threat-overview");
      const score = assessment.score === null || assessment.score === undefined ? "Insufficient data" : assessment.score + "/100 · " + (assessment.level || "Unrated");
      overview.append(el("strong", "", "Reputation assessment: " + score));
      if (assessment.explanation) overview.append(el("p", "", assessment.explanation));
      if (assessment.confidence) overview.append(el("small", "deep-source", "Confidence: " + assessment.confidence));
      if (data.checked_at) overview.append(el("small", "deep-source", "Checked " + new Date(data.checked_at).toLocaleString()));
      section.append(overview);
      const providers = Array.isArray(data.sources) ? data.sources : [];
      if (providers.length) {
        const list = el("ul", "deep-threat-providers");
        providers.forEach(provider => {
          const li = el("li");
          const status = provider.status || (provider.error ? "error" : "available");
          li.append(el("strong", "", provider.name || "Threat provider"));
          const badge = el("span", "deep-status", statusLabel(status));
          badge.dataset.status = status;
          li.append(badge);
          const detail = provider.summary || provider.error;
          if (detail) li.append(el("p", "", detail));
          const metrics = provider.metrics || {};
          const metricText = [
            Number.isFinite(metrics.malicious) ? metrics.malicious + " malicious" : "",
            Number.isFinite(metrics.suspicious) ? metrics.suspicious + " suspicious" : "",
            Number.isFinite(metrics.total) ? metrics.total + " engines" : "",
            Number.isFinite(metrics.pulseCount) ? metrics.pulseCount + " OTX pulses" : "",
            Number.isFinite(metrics.matches) ? metrics.matches + " IOC matches" : "",
            Number.isFinite(metrics.abuseConfidenceScore) ? metrics.abuseConfidenceScore + "% abuse confidence" : ""
          ].filter(Boolean).join(" · ");
          if (metricText) li.append(el("small", "deep-source", metricText));
          list.append(li);
        });
        section.append(list);
      } else section.append(el("p", "", "No provider results were returned."));
    } else if (["public-identities","public-secrets","documents"].includes(section.id)) {
      const results = Array.isArray(data.results) ? data.results : [];
      if (section.id === "public-identities" && data.total !== undefined) section.append(el("p","","Public scan references: " + data.total));
      if (section.id === "public-secrets" && data.total !== undefined) section.append(el("p","","Public repository/code references: " + data.total));
      const list = el("ul");
      results.forEach(item => {
        const li = el("li");
        const href = item.reference || item.url;
        const label = item.title || (item.repository ? item.repository + " / " + (item.path || "") : item.url) || "Public source reference";
        if (href) {
          const link = el("a","",label);
          link.href = href; link.target = "_blank"; link.rel = "noopener noreferrer";
          li.append(link);
        } else li.textContent = label;
        const meta = [item.repository, item.path, item.captured_at, item.mime_type, item.scanned_at, item.updated_at, item.description, item.malicious ? "Provider marked malicious" : ""].filter(Boolean).join(" · ");
        if (meta) li.append(el("small","deep-source",meta));
        list.append(li);
      });
      if (results.length) section.append(list);
      else section.append(el("p","","No public references were returned by this source."));
    }
  }
  function sectionNodeAppend(section, node) { section.append(node); }
  function renderReport(payload) {
    latestReport = payload;
    document.querySelector("#deep-report-title").textContent = "Domain exposure report — " + payload.domain;
    document.querySelector("#deep-report-meta").textContent = "Checked " + new Date(payload.checked_at).toLocaleString() + " · Independent Deep Search report";
    summaryNode.replaceChildren();
    const metrics = [
      ["Available sections",payload.summary?.available_sections ?? 0],
      ["Partial sections",payload.summary?.partial_sections ?? 0],
      ["No-match sections",payload.summary?.no_match_sections ?? 0],
      ["Unavailable / not configured",payload.summary?.unavailable_sections ?? 0],
      ["Not assessed",payload.summary?.not_run_sections ?? 0]
    ];
    metrics.forEach(([label,value]) => { const card=el("div","deep-stat");card.append(el("strong","",value),el("span","",label));summaryNode.append(card); });
    sectionsNode.replaceChildren();
    (payload.sections || []).forEach(item => {
      const card=el("article","deep-section");
      card.id=item.id; card.dataset.status=item.status||"unknown";
      const top=el("div","deep-section-top");
      top.append(el("h3","",item.title));
      const badge=el("span","deep-status",statusLabel(item.status));badge.dataset.status=item.status||"unknown";top.append(badge);
      card.append(top);
      if(item.source) card.append(el("p","deep-source","Source: "+item.source));
      if(item.note) card.append(el("p","",item.note));
      appendData(card,item.data);
      sectionsNode.append(card);
    });
    document.querySelector("#deep-privacy-note").textContent = payload.privacy || "";
    // Keep the report hidden until the inspection flow has fully settled.
  }

  function updateStreamSummary(summary) {
    const metrics = [
      ["Available sections", summary?.available_sections ?? 0],
      ["Partial sections", summary?.partial_sections ?? 0],
      ["No-match sections", summary?.no_match_sections ?? 0],
      ["Unavailable / not configured", summary?.unavailable_sections ?? 0],
      ["Not assessed", summary?.not_run_sections ?? 0]
    ];
    summaryNode.replaceChildren();
    metrics.forEach(([label, value]) => {
      const card = el("div", "deep-stat");
      card.append(el("strong", "", value), el("span", "", label));
      summaryNode.append(card);
    });
  }
  function renderStreamSection(item) {
    if (!latestReport) return;
    receivedSections.add(item.id);
    updateElapsed();
    latestReport.sections = latestReport.sections || [];
    const previous = latestReport.sections.findIndex(section => section.id === item.id);
    if (previous >= 0) latestReport.sections.splice(previous, 1);
    latestReport.sections.push(item);
    const card = el("article", "deep-section");
    card.id = item.id; card.dataset.status = item.status || "unknown";
    const top = el("div", "deep-section-top");
    top.append(el("h3", "", item.title));
    const badge = el("span", "deep-status", statusLabel(item.status));
    badge.dataset.status = item.status || "unknown";
    top.append(badge);
    card.append(top);
    if (item.source) card.append(el("p", "deep-source", "Source: " + item.source));
    if (item.note) card.append(el("p", "", item.note));
    appendData(card, item.data);
    const old = sectionsNode.querySelector('[data-section-id="' + item.id + '"]');
    if (old) old.remove();
    card.dataset.sectionId = item.id;
    sectionsNode.append(card);
    const counts = { available_sections: 0, partial_sections: 0, no_match_sections: 0, unavailable_sections: 0, not_run_sections: 0 };
    latestReport.sections.forEach(section => {
      if (section.status === "available") counts.available_sections++;
      else if (section.status === "partial") counts.partial_sections++;
      else if (section.status === "no_match") counts.no_match_sections++;
      else if (["unavailable", "not_available", "not_configured"].includes(section.status)) counts.unavailable_sections++;
      else if (section.status === "not_run") counts.not_run_sections++;
    });
    latestReport.summary = counts;
    updateStreamSummary(counts);
  }
  async function consumeDeepSearchStream(response, domain) {
    const reader = response.body?.getReader();
    if (!reader) throw new Error("The report stream was not available. Please retry.");
    const decoder = new TextDecoder();
    let buffer = "";
    let completed = false;
    const handleFrame = frame => {
      let eventName = "message";
      const dataLines = [];
      frame.split(/\r?\n/).forEach(line => {
        if (line.startsWith("event:")) eventName = line.slice(6).trim();
        else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
      });
      if (!dataLines.length) return;
      let data;
      try { data = JSON.parse(dataLines.join("\n")); } catch { return; }
      if (eventName === "meta") {
        latestReport = { domain: data.domain || domain, checked_at: data.checked_at || new Date().toISOString(), sections: [], summary: {} };
        document.querySelector("#deep-report-title").textContent = "Domain exposure report — " + latestReport.domain;
        document.querySelector("#deep-report-meta").textContent = "Investigation started " + new Date(latestReport.checked_at).toLocaleString() + " · Results appear as sources finish";
        sectionsNode.replaceChildren();
        updateStreamSummary({});
      } else if (eventName === "progress") {
        progressLabel.textContent = data.label || "Collecting public-source evidence…";
      } else if (eventName === "section") {
        renderStreamSection(data.section);
      } else if (eventName === "complete") {
        latestReport = data;
        (data.sections || []).forEach(section => receivedSections.add(section.id));
        updateElapsed();
        progressLabel.textContent = "All source checks have finished; final report assembled.";
        updateStreamSummary(data.summary);
        document.querySelector("#deep-privacy-note").textContent = data.privacy || "";
        document.querySelector("#deep-report-meta").textContent = "Checked " + new Date(data.checked_at).toLocaleString() + " · Independent Deep Search report";
        report.hidden = false;
        completed = true;
      } else if (eventName === "fatal") {
        throw new Error(data.message || "Deep Search could not complete.");
      }
    };
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let boundary;
      while ((boundary = buffer.indexOf("\n\n")) >= 0) {
        const frame = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        handleFrame(frame);
      }
    }
    if (buffer.trim()) handleFrame(buffer);
    if (!completed) throw new Error("The investigation ended before the final report was received. Completed sections remain visible; please retry for the remaining checks.");
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const domain=input.value.trim().toLowerCase().replace(/\.$/,"");
    if(!validRootDomain(domain)){message.textContent="Enter a valid root domain, such as example.com. URLs, IPs and wildcard patterns are not accepted.";message.classList.add("is-error");report.hidden=true;return;}
    if(!apiBase){message.textContent="The TIP API endpoint is not configured.";message.classList.add("is-error");return;}
    button.disabled=true;button.textContent="Searching…";message.textContent="";message.classList.remove("is-error");report.hidden=true;progress.hidden=false;progressLabel.textContent="Connecting to public intelligence sources…";latestReport=null;sectionsNode.replaceChildren();summaryNode.replaceChildren();setDeepWorkspaceState("inspecting");startProgressClock();
    try{
      const response=await fetch(apiBase+"/api/deepsearch",{method:"POST",headers:{"Content-Type":"application/json","Accept":"text/event-stream, application/json"},body:JSON.stringify({domain})});
      if(!response.ok) {
        const failure=await response.json().catch(()=>({}));
        throw new Error(failure.error||"Deep Search request failed (HTTP "+response.status+").");
      }
      if((response.headers.get("content-type")||"").includes("text/event-stream")) {
        message.textContent="Collecting public-source evidence. The report will fill in as each source responds; slow sources are given time to finish.";
        await consumeDeepSearchStream(response,domain);
        saveHistory(domain,latestReport.checked_at);
      } else {
        const payload=await response.json();
        receivedSections = new Set((payload.sections || []).map(section => section.id));
        updateElapsed();
        renderReport(payload);saveHistory(domain,payload.checked_at);
      }
      message.textContent="Deep Search completed. Review source coverage and unavailable checks before drawing conclusions.";
    }catch(error){message.textContent=error.message||"Deep Search could not be completed. Please try again.";message.classList.add("is-error");}
    finally{
      stopProgressClock();
      button.disabled=false;
      button.textContent="Start Deep Search →";
      progress.hidden=true;
      if(latestReport && Array.isArray(latestReport.sections) && latestReport.sections.length){
        report.hidden=false;
        setDeepWorkspaceState("report-state");
      }else{
        report.hidden=true;
        setDeepWorkspaceState("idle");
      }
    }
  });
  document.querySelector("#deep-new-investigation").addEventListener("click",resetDeepInvestigation);
  document.querySelector("#deep-export-json").addEventListener("click",()=>{
    if(!latestReport)return;
    const blob=new Blob([JSON.stringify(latestReport,null,2)],{type:"application/json"});
    const url=URL.createObjectURL(blob);const link=el("a");link.href=url;link.download="tip-deep-search-"+latestReport.domain+".json";link.click();URL.revokeObjectURL(url);
  });
  document.querySelector("#deep-print").addEventListener("click",()=>window.print());
  document.querySelector("#deep-clear-history").addEventListener("click",()=>{
    if(!window.confirm("Clear Deep Search history saved in this browser?"))return;
    try{localStorage.removeItem(HISTORY_KEY);}catch{}renderHistory();
  });
  renderHistory();
})();
