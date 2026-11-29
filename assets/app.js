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
        try {
          data = JSON.parse(responseText);
        } catch {
          throw new Error("The API returned an unreadable response (HTTP " + response.status + "). Check the Cloudflare Worker deployment.");
        }
      }
      if (!response.ok) {
        throw new Error(data.error || "The API request failed (HTTP " + response.status + ").");
      }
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

  function render(data) {
    document.querySelector("#result-title").textContent = data.indicator;
    document.querySelector("#result-kind").textContent = data.type;
    const summary = document.querySelector("#summary");
    summary.replaceChildren();
    const sources = data.sources || [];
    const responding = sources.filter(source =>
      source.status !== "not_configured" && !source.error
    ).length;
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

    message.textContent = responding === 0
      ? "Lookup completed, but no configured provider returned a result. Add provider API keys in Cloudflare Worker secrets to enable live intelligence checks."
      : "";
    results.hidden = false;
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }
})();