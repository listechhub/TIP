(() => {
  const form = document.querySelector("#lookup-form");
  const input = document.querySelector("#indicator");
  const button = document.querySelector("#lookup-button");
  const message = document.querySelector("#message");
  const results = document.querySelector("#results");
  const apiBase = (window.TIP_CONFIG?.API_BASE || "").replace(/\/$/, "");
  const HISTORY_KEY = "tip-phase2-history-v1";
  const MAX_HISTORY = 20;

  document.querySelector("#print-report").addEventListener("click", () => window.print());
  document.querySelector("#clear-history").addEventListener("click", () => {
    if (!window.confirm("Clear the investigation history saved in this browser?")) return;
    saveHistory([]);
    renderDashboard();
  });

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

    addHistory({
      indicator: data.indicator,
      type: data.type,
      score: risk.score,
      level: risk.level,
      checkedAt: data.checkedAt || new Date().toISOString()
    });
    message.textContent = risk.count === 0
      ? "Lookup completed, but there is insufficient configured provider data for a risk estimate."
      : "";
    results.hidden = false;
    renderDashboard();
    results.scrollIntoView({ behavior: "smooth", block: "start" });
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
      indicator.addEventListener("click", () => {
        input.value = item.indicator;
        form.requestSubmit();
      });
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

  renderDashboard();
})();