/* TIP motion layer: add with <script defer src="assets/motion.js"></script> */
(function () {
  "use strict";
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Scroll reveal with stagger
  var targets = document.querySelectorAll(
    ".dashboard-heading,.scope-card,.dashboard-card,.live-card,.info-grid article,.search-panel,.history-panel,.dns-workbench"
  );
  if (!reduce && "IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("p-in"); io.unobserve(e.target); }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    targets.forEach(function (el) {
      var i = Array.prototype.indexOf.call(el.parentElement.children, el);
      el.style.setProperty("--d", Math.min(i, 6) * 0.08 + "s");
      el.classList.add("p-reveal");
      io.observe(el);
    });
  }

  // 2. Cursor-follow glow on cards
  document.addEventListener("pointermove", function (e) {
    var card = e.target.closest && e.target.closest(".scope-card,.dashboard-card,.live-card,.info-grid article");
    if (!card) return;
    var r = card.getBoundingClientRect();
    card.style.setProperty("--mx", e.clientX - r.left + "px");
    card.style.setProperty("--my", e.clientY - r.top + "px");
  }, { passive: true });

  // 3. Count-up for numbers written by app.js (no changes to app.js needed)
  function animate(el) {
    var text = el.textContent.trim();
    if (text === el.dataset.shown) return;          // our own write
    var end = parseFloat(text);
    if (isNaN(end) || reduce) { el.dataset.shown = text; return; }
    var dec = (text.split(".")[1] || "").length, t0 = performance.now(), dur = 1100;
    (function step(t) {
      var p = Math.min((t - t0) / dur, 1), v = end * (1 - Math.pow(1 - p, 4));
      var s = v.toFixed(dec);
      el.dataset.shown = s; el.textContent = s;
      if (p < 1) requestAnimationFrame(step);
    })(t0);
  }
  var counters = document.querySelectorAll("#stat-scans,#stat-high,#stat-low,#stat-unique,#risk-score,#donut-total");
  var mo = new MutationObserver(function (m) { m.forEach(function (x) { animate(x.target.nodeType === 3 ? x.target.parentNode : x.target); }); });
  counters.forEach(function (el) { mo.observe(el, { childList: true, characterData: true, subtree: true }); });

  // 4. Scanning state: progress bar while a lookup runs
  var form = document.getElementById("lookup-form"), results = document.getElementById("results");
  if (form) {
    form.addEventListener("submit", function () {
      document.body.classList.add("p-scanning");
      setTimeout(done, 45000);                       // safety fallback
    });
  }
  function done() { document.body.classList.remove("p-scanning"); }
  if (results) {
    new MutationObserver(function () {
      if (!results.hidden) {
        done();
        results.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
      }
    }).observe(results, { attributes: true, attributeFilter: ["hidden"] });
  }
  var msg = document.getElementById("message");
  if (msg) new MutationObserver(function () { if (msg.textContent.trim()) done(); })
    .observe(msg, { childList: true, characterData: true, subtree: true });
})();
