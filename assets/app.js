(() => {
  const form = document.querySelector("#lookup-form");
  const input = document.querySelector("#indicator");
  const button = document.querySelector("#lookup-button");
  const message = document.querySelector("#message");
  const results = document.querySelector("#results");
  const apiBase = (window.TIP_CONFIG?.API_BASE || "").replace(/\/$/, "");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = input.value.trim();
    if (!value) return;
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
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Lookup failed");
      render(data);
    } catch (error) {
      message.textContent = error.message || "Unable to reach the API. Check the Worker URL and try again.";
    } finally {
      button.disabled = false;
      button.innerHTML = 'Analyze indicator <span>→</span>';
    }
  });

  function render(data) {
    document.querySelector("#result-title").textContent = data.indicator;
    document.querySelector("#result-kind").textContent = data.type;
    const summary = document.querySelector("#summary");
    summary.replaceChildren();
    const cards = [
      ["Sources checked", data.sources?.length ?? 0],
      ["Sources responding", (data.sources || []).filter(s => !s.error).length],
      ["Checked at", new Date(data.checkedAt).toLocaleString()]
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
    (data.sources || []).forEach(source => {
      const row = document.createElement("div");
      row.className = "source";
      const left = document.createElement("div");
      const name = document.createElement("b");
      name.textContent = source.name;
      const detail = document.createElement("p");
      detail.textContent = source.error || source.summary || "No summary returned.";
      left.append(name, detail);
      const right = document.createElement("div");
      right.className = "value";
      right.textContent = source.score == null ? (source.status || "No score") : "Score: " + source.score;
      row.append(left, right);
      list.append(row);
    });
    message.textContent = "";
    results.hidden = false;
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }
})();