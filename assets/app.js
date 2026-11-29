(() => {
  const form = document.querySelector("#lookup-form");
  const input = document.querySelector("#indicator");
  const button = document.querySelector("#lookup-button");
  const message = document.querySelector("#message");
  const results = document.querySelector("#results");
  const apiBase = (window.TIP_CONFIG?.API_BASE || "").replace(/\/$/, "");
  const HISTORY_KEY = "tip-phase2-history-v1";
  const SAVED_KEY = "tip-phase3-saved-v1";
  const MAX_HISTORY = 20;
  const MAX_SAVED = 100;
  let currentInvestigation = null;

  document.querySelector("#print-report").addEventListener("click", () => window.print());
  document.querySelector("#save-indicator").addEventListener("click", saveCurrentIndicator);
  document.querySelector("#clear-history").addEventListener("click", () => {
    if (!window.confirm("Clear the investigation history saved in this browser?")) return;
    saveHistory([]);
    renderDashboard();
  });
  document.querySelector("#saved-filter").addEventListener("input", renderSavedIndicators);
  document.querySelector("#export-json").addEventListener("click", () => exportSaved("json"));
  document.querySelector("#export-csv").addEventListener("click", () => exportSaved("csv"));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = input.value.trim();
    if (!value) {
      message.textContent = "Enter an IP address, domain, or URL to analyze.";
      results.hidden = true;
      return;
    }
    if (!apiBase || apiBase.includes("YOUR-WORKER-NAME")) {
      message.textContent = "The API is not connected yet. Add your deployed Cloudflare Worker URL in config.js.";
      results.hidden = true;
      return;
    }

    button.disabled = true;
    button.textContent = "Analyzing…";
    message.textContent = "";
    results.hidden = true;
    currentInvestigation = null;

    try {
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
      render(data);
    } catch (error) {
      message.textContent = error instanceof TypeError
        ? "Unable to reach the API. Check your internet connection and the Worker URL in config.js."
        : (error.message || "The lookup failed. Please try again.");
    } finally {
      button.disabled = false;
      button.innerHTML = 'Analyze indicator <span>→</span>';
    }
  });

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

  function render(data) {
    document.querySelector("#result-title").textContent = data.indicator;
    document.querySelector("#result-kind").textContent = data.type;
    const summary = document.querySelector("#summary");
    summary.replaceChildren();
    const sources = data.sources || [];
    const responding = sources.filter(source => source.status !== "not_configured" && !source.error).length;
    const risk = calculateRisk(sources);
    const riskScore = document.querySelector("#risk-score");
    const riskLevel = document.querySelector("#risk-level");
    const riskNote = document.querySelector("#risk-note");
    const meter = document.querySelector("#risk-meter-fill");
    riskScore.textContent = risk.score === null ? "—" : risk.score + "/100";
    riskLevel.textContent = risk.level;
    riskLevel.dataset.level = risk.level.toLowerCase().replace(/\s+/g, "-");
    riskNote.textContent = risk.count
      ? "Heuristic estimate from " + risk.count + " usable provider result(s). This is investigative context, not a definitive verdict."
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
    sources.forEach(source => {
      const row = document.createElement("div");
      row.className = "source";
      const left = document.createElement("div");
      const name = document.createElement("b");
      name.textContent = source.name || "Threat intelligence source";
      const detail = document.createElement("p");
      detail.textContent = source.error || source.summary || "No summary returned.";
      left.append(name, detail);
      const right = document.createElement("div");
      right.className = "value";
      right.textContent = source.score == null
        ? (source.status === "not_configured" ? "Not configured" : (source.error ? "Error" : (source.status || "No score")))
        : "Score: " + source.score;
      row.append(left, right);
      list.append(row);
    });

    currentInvestigation = {
      indicator: data.indicator,
      type: data.type,
      score: risk.score,
      level: risk.level,
      checkedAt: data.checkedAt || new Date().toISOString(),
      sources,
      enrichment: null
    };
    addHistory(currentInvestigation);
    updateSaveButton();
    message.textContent = risk.count === 0
      ? "Lookup completed, but there is insufficient configured provider data for a risk estimate."
      : "";
    results.hidden = false;
    renderDashboard();
    loadEnrichment(data.indicator);
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function loadEnrichment(indicator) {
    const status = document.querySelector("#enrichment-status");
    const content = document.querySelector("#enrichment-content");
    status.textContent = "Loading…";
    content.replaceChildren();
    const loading = document.createElement("p");
    loading.className = "empty-history";
    loading.textContent = "Retrieving public DNS and registration information…";
    content.append(loading);
    try {
      const response = await fetch(apiBase + "/api/enrich", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Enrichment request failed.");
      if (!currentInvestigation || currentInvestigation.indicator !== indicator) return;
      currentInvestigation.enrichment = data.enrichment || {};
      renderEnrichment(currentInvestigation.enrichment);
      updateSavedEnrichment(currentInvestigation);
      status.textContent = "Updated " + new Date(data.checkedAt || Date.now()).toLocaleTimeString();
    } catch (error) {
      if (!currentInvestigation || currentInvestigation.indicator !== indicator) return;
      status.textContent = "Unavailable";
      content.replaceChildren();
      const note = document.createElement("p");
      note.className = "empty-history";
      note.textContent = error.message || "Additional enrichment could not be retrieved.";
      content.append(note);
    }
  }

  function renderEnrichment(enrichment) {
    const content = document.querySelector("#enrichment-content");
    content.replaceChildren();
    const dns = enrichment.dns;
    if (dns && Array.isArray(dns.records)) {
      const dnsTitle = document.createElement("h4");
      dnsTitle.textContent = "DNS records · " + (dns.provider || "Public DNS");
      content.append(dnsTitle);
      const grid = document.createElement("div");
      grid.className = "dns-grid";
      dns.records.forEach(record => {
        const card = document.createElement("div");
        card.className = "dns-card";
        const type = document.createElement("strong");
        type.textContent = record.type;
        const values = document.createElement("p");
        values.textContent = record.records?.length ? record.records.join("\n") : (record.status === "unavailable" ? "Lookup unavailable" : "No records returned");
        card.append(type, values);
        grid.append(card);
      });
      content.append(grid);
    }
    const registration = enrichment.registration;
    if (registration) {
      const title = document.createElement("h4");
      title.textContent = "Registration / RDAP";
      content.append(title);
      if (registration.status !== "ok") {
        const note = document.createElement("p");
        note.className = "empty-history";
        note.textContent = registration.summary || registration.error || "Registration information unavailable.";
        content.append(note);
      } else {
        const details = document.createElement("dl");
        details.className = "rdap-details";
        const fields = [
          ["Name", registration.name],
          ["Handle", registration.handle],
          ["Country", registration.country],
          ["IP range", [registration.startAddress, registration.endAddress].filter(Boolean).join(" – ")]
        ];
        fields.filter(item => item[1]).forEach(([label, value]) => {
          const term = document.createElement("dt");
          term.textContent = label;
          const description = document.createElement("dd");
          description.textContent = value;
          details.append(term, description);
        });
        (registration.events || []).forEach(event => {
          if (!event.date) return;
          const term = document.createElement("dt");
          term.textContent = event.action || "RDAP event";
          const description = document.createElement("dd");
          description.textContent = event.date;
          details.append(term, description);
        });
        if (details.children.length) content.append(details);
        if (registration.nameservers?.length) {
          const names = document.createElement("p");
          names.className = "enrichment-footnote";
          names.textContent = "Nameservers: " + registration.nameservers.join(", ");
          content.append(names);
        }
        (registration.entities || []).forEach(entity => {
          if (!entity.name) return;
          const item = document.createElement("p");
          item.className = "enrichment-footnote";
          item.textContent = (entity.roles?.join(", ") || "Entity") + ": " + entity.name;
          content.append(item);
        });
      }
    }
    if (!content.children.length) {
      const note = document.createElement("p");
      note.className = "empty-history";
      note.textContent = "No additional public enrichment was available for this indicator.";
      content.append(note);
    }
  }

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
    items.unshift({ indicator: item.indicator, type: item.type, score: item.score, level: item.level, checkedAt: item.checkedAt });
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
    try {
      const value = JSON.parse(localStorage.getItem(SAVED_KEY) || "[]");
      return Array.isArray(value) ? value : [];
    } catch { return []; }
  }

  function writeSaved(items) {
    try { localStorage.setItem(SAVED_KEY, JSON.stringify(items.slice(0, MAX_SAVED))); }
    catch { message.textContent = "Browser storage is unavailable; saved indicators cannot be stored on this device."; }
  }

  function saveCurrentIndicator() {
    if (!currentInvestigation) return;
    const items = readSaved().filter(item => item.indicator !== currentInvestigation.indicator);
    items.unshift(JSON.parse(JSON.stringify(currentInvestigation)));
    writeSaved(items);
    renderSavedIndicators();
    updateSaveButton();
  }

  function updateSaveButton() {
    const saved = currentInvestigation && readSaved().some(item => item.indicator === currentInvestigation.indicator);
    document.querySelector("#save-indicator").textContent = saved ? "★ Update saved indicator" : "☆ Save indicator";
  }

  function updateSavedEnrichment(investigation) {
    const items = readSaved();
    const index = items.findIndex(item => item.indicator === investigation.indicator);
    if (index < 0) return;
    items[index].enrichment = investigation.enrichment;
    writeSaved(items);
    renderSavedIndicators();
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
      list.append(empty);
      return;
    }
    items.forEach(item => {
      const row = document.createElement("div");
      row.className = "history-item";
      const details = document.createElement("div");
      const indicator = document.createElement("button");
      indicator.type = "button";
      indicator.className = "history-indicator";
      indicator.textContent = item.indicator;
      indicator.addEventListener("click", () => runIndicator(item.indicator));
      const meta = document.createElement("span");
      meta.textContent = (item.type || "indicator").toUpperCase() + " · Saved from this browser";
      details.append(indicator, meta);
      const actions = document.createElement("div");
      actions.className = "saved-actions";
      const risk = document.createElement("span");
      risk.className = "history-risk";
      risk.textContent = item.score === null ? "Insufficient data" : item.level + " · " + item.score + "/100";
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "text-button";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => {
        writeSaved(readSaved().filter(saved => saved.indicator !== item.indicator));
        renderSavedIndicators();
        updateSaveButton();
      });
      actions.append(risk, remove);
      row.append(details, actions);
      list.append(row);
    });
  }

  function runIndicator(value) {
    input.value = value;
    form.requestSubmit();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function exportSaved(format) {
    const items = readSaved();
    if (!items.length) {
      message.textContent = "There are no saved indicators to export yet.";
      return;
    }
    let content;
    let type;
    let extension;
    if (format === "json") {
      content = JSON.stringify({ exportedAt: new Date().toISOString(), items }, null, 2);
      type = "application/json";
      extension = "json";
    } else {
      const columns = ["indicator", "type", "risk_score", "risk_level", "checked_at", "dns_record_count", "rdap_status"];
      const rows = items.map(item => {
        const dnsCount = (item.enrichment?.dns?.records || []).reduce((sum, record) => sum + (record.records || []).length, 0);
        return [item.indicator, item.type, item.score ?? "", item.level, item.checkedAt, dnsCount, item.enrichment?.registration?.status || ""];
      });
      content = [columns, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
      type = "text/csv;charset=utf-8";
      extension = "csv";
    }
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "tip-saved-indicators-" + new Date().toISOString().slice(0, 10) + "." + extension;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function csvCell(value) {
    let textValue = String(value ?? "");
    if (/^[=+@-]/.test(textValue)) textValue = "'" + textValue;
    return '"' + textValue.replace(/"/g, '""') + '"';
  }

  renderDashboard();
  renderSavedIndicators();
})();