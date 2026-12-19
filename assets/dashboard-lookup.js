(() => {
  const form = document.querySelector("#dashboard-quick-form");
  const input = document.querySelector("#dashboard-indicator");
  const button = document.querySelector("#dashboard-check-button");
  const panel = document.querySelector("#dashboard-quick-results");
  const progress = document.querySelector("#dashboard-inspection-progress");
  const progressLabel = document.querySelector("#dashboard-progress-label");
  if (!form || !input || !button || !panel) return;

  const setHomeState = state => {
    document.body.classList.remove("home-idle", "home-inspecting", "home-report");
    document.body.classList.add("home-" + state);
  };
  setHomeState("idle");
  function resetHomeLookup() {
    panel.hidden = true;
    panel.replaceChildren();
    if (progress) progress.hidden = true;
    if (progressLabel) progressLabel.textContent = "Connecting to configured reputation providers…";
    input.value = "";
    button.disabled = false;
    button.innerHTML = 'Check indicator <span>→</span>';
    setHomeState("idle");
    window.scrollTo({ top: 0, behavior: "smooth" });
    window.setTimeout(() => input.focus({ preventScroll: true }), 80);
  }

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
    details.append(el("p","dashboard-score-intro",risk.explanation || "The score is calculated from the provider evidence returned for this indicator."));
    const contributors=Array.isArray(risk.contributingSources)?risk.contributingSources:[];
    if (contributors.length) {
      const table=el("div","dashboard-score-breakdown");
      contributors.forEach(item=>{
        const row=el("div","dashboard-score-source-row");
        row.append(el("b","",item.source),el("strong","",Math.round(item.score)+"/100"));
        row.append(el("small","",item.evidence));
        table.append(row);
      });
      details.append(table);
      details.append(el("p","dashboard-score-equation","Strongest source signal: "+risk.strongestSignal+". Corroboration adjustment: +"+(risk.corroborationBonus||0)+" points. Final score: "+risk.score+"/100."));
    } else {
      details.append(el("p","dashboard-result-note",risk.status==="no_positive_malicious_match"?"No positive malicious match was returned by the usable sources. A zero score does not prove the indicator is safe.":"There was not enough usable provider data to calculate a score."));
    }
    const context=Array.isArray(risk.supportingContext)?risk.supportingContext:[];
    if(context.length){
      details.append(el("p","dashboard-score-method-title","Additional source context"));
      const list=el("ul","dashboard-score-method");
      context.forEach(item=>list.append(el("li","",item.source+": "+item.detail)));
      details.append(list);
    }
    details.append(el("p","dashboard-score-caveat","Severity levels: Low 0–19, Moderate 20–39, High 40–69, Critical 70–100. This is a reputation-based triage indicator, not a probability of compromise or a security certification. No-match results and unavailable providers must not be interpreted as proof of safety."));
    return details;
  }

  function reputationRows(sources) {
    const rows = [];
    sources.forEach(source => {
      const m = source.metrics || {};
      const unavailable = !!source.error || source.status === "not_configured" || source.status === "unavailable";
      const positive = !unavailable && (
        (Number(m.malicious) || 0) > 0 ||
        (Number(m.suspicious) || 0) > 0 ||
        (Number(m.abuseConfidenceScore) || 0) > 0 ||
        (Number(m.maliciousResults) || 0) > 0
      );
      const records = !unavailable && (
        (Number(m.matches) || 0) > 0 ||
        (Number(m.totalResults) || 0) > 0 ||
        (Number(m.totalReports) || 0) > 0 ||
        (Number(m.pulseCount) || 0) > 0
      );
      let value = source.error || (source.status === "not_configured" ? "Provider is not configured." : source.summary || source.status || "No reputation detail returned.");
      if (source.name === "VirusTotal" && Number.isFinite(m.malicious)) value = m.malicious + " malicious · " + (m.suspicious || 0) + " suspicious of " + (m.total || 0) + " engines";
      else if (source.name === "AbuseIPDB" && Number.isFinite(m.abuseConfidenceScore)) value = "Abuse confidence " + m.abuseConfidenceScore + "% · " + (m.totalReports || 0) + " reports";
      else if (source.name === "AlienVault OTX" && Number.isFinite(m.pulseCount)) value = m.pulseCount + " threat pulse(s)";
      else if (Number.isFinite(m.matches)) value = m.matches + " matching record(s)";
      else if (Number.isFinite(m.maliciousResults)) value = m.maliciousResults + " malicious result(s) in " + (m.totalResults || 0) + " scan(s)";
      rows.push({ name: source.name || "Threat source", value, state: unavailable ? "unavailable" : positive ? "hit" : records ? "records" : "clear", label: unavailable ? "UNAVAILABLE" : positive ? "THREAT EVIDENCE" : records ? "RECORDS FOUND" : "NO MATCH" });
    });
    return rows;
  }

  function showResult(data) {
    const sources = Array.isArray(data.sources) ? data.sources : [];
    const risk = data.riskAssessment || calculateRisk(sources);
    const rows = reputationRows(sources);
    panel.replaceChildren();
    const head = el("div", "dashboard-result-head");
    const left = document.createElement("div");
    left.append(el("p", "dashboard-result-indicator", "QUICK REPUTATION · " + (data.inputMode === "tld_pattern" ? "TLD PATTERN" : data.inputMode === "subdomain_wildcard" ? "SUBDOMAIN SCOPE" : data.type.toUpperCase())), el("h3", "", data.indicator));
    const score = el("div", "dashboard-result-score");
    score.append(el("strong", "", risk.score === null ? "—" : risk.score + "/100"), el("span", "", risk.level));
    left.append(score);
    head.append(left);
    panel.append(head);
    panel.append(scoreExplanation(risk));
    if (Array.isArray(data.patternResults) && data.patternResults.length) {
      panel.append(el("h4", "", "Discovered candidate domains"));
      const candidates = el("div", "dashboard-reputation-list");
      data.patternResults.forEach(item => {
        const candidateRisk = item.riskAssessment || {};
        const line = el("div", "dashboard-reputation-row");
        line.append(el("b", "", item.domain), el("span", "", candidateRisk.score == null ? "Insufficient data" : (candidateRisk.level || "Unclassified") + " · " + candidateRisk.score + "/100"));
        candidates.append(line);
        const discovered = item.subdomainDiscovery?.subdomains || [];
        const subline = el("p", "dashboard-result-note", item.subdomainDiscovery?.error ||
          (discovered.length ? "Subdomains found: " + discovered.join(", ") : "No subdomains returned by passive certificate records."));
        candidates.append(subline);
      });
      panel.append(candidates);
    }
    if (data.inputMode === "subdomain_wildcard") {
      const discovered = data.subdomainDiscovery?.subdomains || [];
      panel.append(el("p", "dashboard-result-note", data.subdomainDiscovery?.error ||
        (discovered.length ? "Passive subdomains found: " + discovered.join(", ") : "No subdomains returned by passive certificate records.")));
      panel.append(el("p", "dashboard-result-note", "Provider reputation is correlated to the registered root domain. Discovered hostnames are leads; submit an individual hostname for full infrastructure inspection."));
    }

    const meta = el("div", "dashboard-result-meta");
    const responding = sources.filter(s => s.status !== "not_configured" && !s.error).length;
    [[sources.length, "Sources queried"], [responding, "Sources responding"], [Array.isArray(risk.contributingSources) ? risk.contributingSources.length : (risk.count || 0), "Score inputs"]].forEach(([v, label]) => {
      const card = document.createElement("div");
      card.append(el("strong", "", v), el("small", "", label));
      meta.append(card);
    });
    panel.append(meta);
    panel.append(el("h4", "", "Reputation signals"));
    const list = el("div", "dashboard-reputation-list");
    if (!rows.length) list.append(el("p", "dashboard-result-note", "No configured provider returned reputation evidence."));
    rows.slice(0, 5).forEach(row => {
      const line = el("div", "dashboard-reputation-row dashboard-source-" + row.state);
      const sourceHead = el("div", "dashboard-source-heading");
      sourceHead.append(el("b", "", row.name), el("small", "dashboard-source-state", row.label));
      line.append(sourceHead, el("span", "dashboard-source-detail", row.value));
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
    const again = el("button", "dashboard-new-lookup", "New lookup");
    again.type = "button";
    again.addEventListener("click", resetHomeLookup);
    actions.append(again);
    panel.append(actions);
    panel.hidden = false;
    if (progress) progress.hidden = true;
    setHomeState("report");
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
    button.textContent = "Checking…";
    panel.hidden = true;
    panel.replaceChildren();
    if (progress) progress.hidden = false;
    if (progressLabel) progressLabel.textContent = "Querying configured reputation providers for " + indicator + "…";
    setHomeState("inspecting");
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
      if (progress) progress.hidden = true;
      setHomeState("idle");
    } finally {
      button.disabled = false;
      button.innerHTML = 'Check indicator <span>→</span>';
    }
  });
})();