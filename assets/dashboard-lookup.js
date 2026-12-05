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
      const m = source.metrics;
      if (source.name === "VirusTotal" && Number.isFinite(m.total) && m.total > 0) {
        candidates.push({name:source.name,score:Math.min(100,((Number(m.malicious||0)+(Number(m.suspicious||0)*0.5))/m.total)*100),weight:0.35,formula:"(malicious + 0.5 × suspicious) ÷ total engines × 100",detail:(m.malicious||0)+" malicious, "+(m.suspicious||0)+" suspicious, "+m.total+" total engines"});
      } else if (source.name === "AlienVault OTX" && Number.isFinite(m.pulseCount)) {
        candidates.push({name:source.name,score:Math.min(100,Math.max(0,Number(m.pulseCount)*20)),weight:0.15,formula:"Threat pulses × 20 (capped at 100)",detail:Number(m.pulseCount)+" associated pulse(s)"});
      } else if (source.name === "AbuseIPDB" && Number.isFinite(m.abuseConfidenceScore)) {
        candidates.push({name:source.name,score:Math.max(0,Math.min(100,Number(m.abuseConfidenceScore))),weight:0.50,formula:"Abuse confidence score",detail:Number(m.abuseConfidenceScore)+"% abuse confidence"});
      }
    });
    if (!candidates.length) return {score:null,level:"Insufficient data",count:0,candidates:[],totalWeight:0};
    const totalWeight=candidates.reduce((sum,item)=>sum+item.weight,0);
    const score=Math.round(candidates.reduce((sum,item)=>sum+item.score*item.weight,0)/totalWeight);
    candidates.forEach(item=>{item.effectiveWeight=item.weight/totalWeight;item.contribution=item.score*item.effectiveWeight;});
    return {score,level:score>=70?"Critical":score>=40?"High":score>=20?"Moderate":"Low",count:candidates.length,candidates,totalWeight};
  }

  function scoreExplanation(risk) {
    const details=el("details","dashboard-score-explanation");
    details.append(el("summary","","How is this score calculated?"));
    details.append(el("p","dashboard-score-intro","This provisional score combines the supported reputation signals returned for this lookup. Only usable provider results are included; available weights are rebalanced to total 100%."));
    if (!risk.candidates.length) {
      details.append(el("p","dashboard-result-note","No supported provider metrics were available, so a score cannot be calculated."));
    } else {
      const table=el("div","dashboard-score-breakdown");
      const header=el("div","dashboard-score-breakdown-head");
      ["Provider / signal","Signal score","Effective weight","Contribution"].forEach(label=>header.append(el("span","",label)));
      table.append(header);
      risk.candidates.forEach(item=>{
        const row=el("div","dashboard-score-breakdown-row");
        row.append(el("b","",item.name),el("span","",item.score.toFixed(1)+"/100"),el("span","",(item.effectiveWeight*100).toFixed(0)+"%"),el("strong","",item.contribution.toFixed(1)));
        row.append(el("small","",item.formula+" · "+item.detail));
        table.append(row);
      });
      details.append(table);
      details.append(el("p","dashboard-score-equation","Final score = sum of (signal score × effective weight), rounded to the nearest whole number = "+risk.score+"/100."));
    }
    details.append(el("p","dashboard-score-method-title","Base scoring weights and formulas"));
    const list=el("ul","dashboard-score-method");
    [
      "VirusTotal — 35% base weight; malicious detections plus half-weighted suspicious detections, divided by total engines.",
      "AlienVault OTX — 15% base weight; 20 points per associated threat pulse, capped at 100.",
      "AbuseIPDB — 50% base weight; uses its abuse confidence percentage."
    ].forEach(line=>list.append(el("li","",line)));
    details.append(list);
    details.append(el("p","dashboard-score-caveat","This is a heuristic reputation indicator, not a probability of compromise or a security verdict. Provider coverage varies by indicator type. Missing, failed or unsupported providers are not treated as clean and do not add zero to the score."));
    return details;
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
    panel.append(scoreExplanation(risk));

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