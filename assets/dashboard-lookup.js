(() => {
  const form = document.querySelector("#dashboard-quick-form");
  const input = document.querySelector("#dashboard-indicator");
  const button = document.querySelector("#dashboard-check-button");
  const panel = document.querySelector("#dashboard-quick-results");
  if (!form || !input || !button || !panel) return;

  const apiBase = String(window.TIP_CONFIG?.API_BASE || "").replace(/\/+$/, "");
  const el = (tag, className, value) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (value !== undefined && value !== null) node.textContent = String(value);
    return node;
  };

  function calculateRisk(sources) {
    const candidates = [];
    sources.forEach(source => {
      if (source.error || source.status === "not_configured" || !source.metrics) return;
      if (source.name === "VirusTotal" && source.metrics.total > 0) {
        const m = source.metrics;
        candidates.push({ score: Math.min(100, ((m.malicious + (m.suspicious * 0.5)) / m.total) * 100), weight: 0.35 });
      } else if (source.name === "AlienVault OTX" && Number.isFinite(source.metrics.pulseCount)) {
        candidates.push({ score: Math.min(100, source.metrics.pulseCount * 20), weight: 0.15 });
      } else if (source.name === "AbuseIPDB" && Number.isFinite(source.metrics.abuseConfidenceScore)) {
        candidates.push({ score: Math.max(0, Math.min(100, source.metrics.abuseConfidenceScore)), weight: 0.50 });
      }
    });
    if (!candidates.length) return { score: null, level: "Insufficient data", count: 0 };
    const totalWeight = candidates.reduce((sum, item) => sum + item.weight, 0);
    const score = Math.round(candidates.reduce((sum, item) => sum + item.score * item.weight, 0) / totalWeight);
    return { score, level: score >= 70 ? "Critical" : score >= 40 ? "High" : score >= 20 ? "Moderate" : "Low", count: candidates.length };
  }

  function reputationRows(sources) {
    const rows = [];
    sources.forEach(source => {
      if (source.error || source.status === "not_configured") return;
      const m = source.metrics || {};
      let value = source.summary || source.status || "No reputation detail returned.";
      if (source.name === "VirusTotal" && Number.isFinite(m.malicious)) value = m.malicious + " malicious · " + (m.suspicious || 0) + " suspicious of " + (m.total || 0) + " engines";
      else if (source.name === "AbuseIPDB" && Number.isFinite(m.abuseConfidenceScore)) value = "Abuse confidence " + m.abuseConfidenceScore + "% · " + (m.totalReports || 0) + " reports";
      else if (source.name === "AlienVault OTX" && Number.isFinite(m.pulseCount)) value = m.pulseCount + " threat pulse(s)";
      else if (Number.isFinite(m.matches)) value = m.matches + " matching record(s)";
      else if (Number.isFinite(m.maliciousResults)) value = m.maliciousResults + " malicious result(s) in " + (m.totalResults || 0) + " scan(s)";
      rows.push({ name: source.name || "Threat source", value });
    });
    return rows;
  }

  function showResult(data) {
    const sources = Array.isArray(data.sources) ? data.sources : [];
    const risk = calculateRisk(sources);
    const rows = reputationRows(sources);
    panel.replaceChildren();
    const head = el("div", "dashboard-result-head");
    const left = document.createElement("div");
    left.append(el("p", "dashboard-result-indicator", "QUICK REPUTATION · " + data.type.toUpperCase()), el("h3", "", data.indicator));
    const score = el("div", "dashboard-result-score");
    score.append(el("strong", "", risk.score === null ? "—" : risk.score + "/100"), el("span", "", risk.level));
    left.append(score);
    head.append(left);
    panel.append(head);

    const meta = el("div", "dashboard-result-meta");
    const responding = sources.filter(s => s.status !== "not_configured" && !s.error).length;
    [[sources.length, "Sources queried"], [responding, "Sources responding"], [risk.count, "Score inputs"]].forEach(([v, label]) => {
      const card = document.createElement("div");
      card.append(el("strong", "", v), el("small", "", label));
      meta.append(card);
    });
    panel.append(meta);
    panel.append(el("h4", "", "Reputation signals"));
    const list = el("div", "dashboard-reputation-list");
    if (!rows.length) list.append(el("p", "dashboard-result-note", "No configured provider returned reputation evidence."));
    rows.slice(0, 5).forEach(row => {
      const line = el("div", "dashboard-reputation-row");
      line.append(el("b", "", row.name), el("span", "", row.value));
      list.append(line);
    });
    panel.append(list);
    panel.append(el("p", "dashboard-result-note", risk.score === null
      ? "A risk score could not be calculated from the available provider data. Missing or failed sources are not treated as clean."
      : "Score is a provisional reputation estimate from " + risk.count + " usable provider result(s), not a definitive verdict."));
    const actions = el("div", "dashboard-result-actions");
    const deep = el("a", "dashboard-deep-link", "Open full deep analysis →");
    deep.href = "analysis.html?indicator=" + encodeURIComponent(data.indicator) + "#lookup-form";
    actions.append(deep, el("span", "dashboard-result-note", "Optional · no additional inspection runs until you submit there."));
    panel.append(actions);
    panel.hidden = false;
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    const indicator = input.value.trim();
    if (!indicator) return;
    if (!apiBase || apiBase.includes("YOUR-WORKER-NAME")) {
      panel.replaceChildren(el("p", "dashboard-result-error", "The TIP API is not configured. Please check the Worker API URL."));
      panel.hidden = false;
      return;
    }
    button.disabled = true;
    button.textContent = "Checking reputation…";
    panel.replaceChildren(el("p", "dashboard-result-note", "Checking configured reputation providers. No DNS or deep inspection is running."));
    panel.hidden = false;
    try {
      const response = await fetch(apiBase + "/api/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator })
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || "Lookup failed (HTTP " + response.status + ").");
      if (!data.indicator || !Array.isArray(data.sources)) throw new Error("The API response did not contain valid reputation results.");
      showResult(data);
    } catch (error) {
      panel.replaceChildren(el("p", "dashboard-result-error", error.message || "The reputation lookup failed."));
      panel.hidden = false;
    } finally {
      button.disabled = false;
      button.innerHTML = 'Check reputation <span>→</span>';
    }
  });
})();