/* TIP motion layer: shared, page-aware motion for Dashboard, Analysis and Deep Search. */
(function () {
  "use strict";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var targets = document.querySelectorAll([
    ".home-simple .home-hero-copy", ".home-simple .dashboard-quick-form",
    ".home-simple .dashboard-workspace-rail", ".home-simple .simple-about",
    ".dashboard-heading", ".scope-card", ".dashboard-card", ".live-card",
    ".info-grid article", ".search-panel", ".history-panel", ".dns-workbench",
    ".analysis-page .hero", ".analysis-page .consolidated-remediation-guidance",
    ".deep-search-page .deep-hero", ".deep-search-page .deep-history",
    ".deep-search-page .deep-safety"
  ].join(","));
  if (!reduce && "IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("p-in");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -28px 0px" });
    targets.forEach(function (el) {
      if (el.closest("[hidden]")) return;
      var siblings = el.parentElement ? el.parentElement.children : [];
      var index = Array.prototype.indexOf.call(siblings, el);
      el.style.setProperty("--d", Math.min(Math.max(index, 0), 5) * 0.07 + "s");
      el.classList.add("p-reveal");
      io.observe(el);
    });
  }

  if (!reduce && window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
    document.addEventListener("pointermove", function (event) {
      var card = event.target.closest && event.target.closest(
        ".scope-card,.dashboard-card,.live-card,.info-grid article,.workspace-rail-card,.deep-stat,.deep-section,.deep-history-item"
      );
      if (!card) return;
      var rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", event.clientX - rect.left + "px");
      card.style.setProperty("--my", event.clientY - rect.top + "px");
    }, { passive: true });
  }

  // Only plain numeric values are animated; labels and formatted scores stay intact.
  function animateCounter(el) {
    if (!el || reduce || el.dataset.motionAnimating === "true") return;
    var raw = el.textContent.trim();
    if (!/^\d+(?:\.\d+)?$/.test(raw) || raw === el.dataset.motionShown) return;
    var end = Number(raw);
    if (!Number.isFinite(end)) return;
    var decimals = (raw.split(".")[1] || "").length;
    var started = performance.now();
    el.dataset.motionAnimating = "true";
    function frame(now) {
      var progress = Math.min((now - started) / 850, 1);
      el.textContent = (end * (1 - Math.pow(1 - progress, 4))).toFixed(decimals);
      if (progress < 1) requestAnimationFrame(frame);
      else {
        el.textContent = raw;
        el.dataset.motionShown = raw;
        el.dataset.motionAnimating = "false";
      }
    }
    requestAnimationFrame(frame);
  }
  var counterSelector = "#stat-scans,#stat-high,#stat-low,#stat-unique,#risk-score,#donut-total";
  var counterObserver = new MutationObserver(function (mutations) {
    mutations.forEach(function (mutation) {
      var el = mutation.target.nodeType === 3 ? mutation.target.parentElement : mutation.target;
      if (el && el.matches && el.matches(counterSelector)) animateCounter(el);
    });
  });
  document.querySelectorAll(counterSelector).forEach(function (el) {
    counterObserver.observe(el, { childList: true, characterData: true, subtree: true });
  });

  // Shared scan indicator: each page is wired to its actual form and result panel.
  var forms = document.querySelectorAll("#lookup-form,#dashboard-quick-form,#deep-search-form");
  var fallbackTimer = null;
  function finishScan() {
    document.body.classList.remove("p-scanning");
    if (fallbackTimer) {
      window.clearTimeout(fallbackTimer);
      fallbackTimer = null;
    }
  }
  forms.forEach(function (form) {
    form.addEventListener("submit", function () {
      document.body.classList.add("p-scanning");
      if (fallbackTimer) window.clearTimeout(fallbackTimer);
      fallbackTimer = window.setTimeout(finishScan, 90000);
    });
  });

  ["#results", "#dashboard-quick-results", "#deep-report"].forEach(function (selector) {
    var panel = document.querySelector(selector);
    if (!panel) return;
    new MutationObserver(function () {
      if (!panel.hidden) panel.classList.add("p-motion-result");
    }).observe(panel, { attributes: true, attributeFilter: ["hidden"] });
  });
  // The submit button is re-enabled only after its lookup handler finishes.
  ["#lookup-button", "#dashboard-check-button", "#deep-search-button"].forEach(function (selector) {
    var button = document.querySelector(selector);
    if (!button) return;
    new MutationObserver(function () {
      if (!button.disabled) finishScan();
    }).observe(button, { attributes: true, attributeFilter: ["disabled"] });
  });

  ["#message", "#deep-message"].forEach(function (selector) {
    var message = document.querySelector(selector);
    if (!message) return;
    new MutationObserver(function () {
      if (message.textContent.trim()) finishScan();
    }).observe(message, { childList: true, characterData: true, subtree: true });
  });
})();
