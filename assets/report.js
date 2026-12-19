/* TIP report organiser. Reorganises the rendered report only; it never changes
   lookup logic. All steps are idempotent (data-tidy flags) because scopes.js
   re-clones the DNS evidence whenever the DNS report changes. */
(function () {
  'use strict';
  var doc = document;
  var results = doc.getElementById('results');
  if (!results) return;

  var obs = null, timer = null, spy = null;

  var STATUS = {
    ok: ['found', 'present', 'reachable', 'available', 'secure', 'pass', 'passed'],
    warn: ['missing', 'partial', 'moderate', 'warning'],
    bad: ['error', 'unavailable', 'failed', 'timeout', 'critical'],
    mute: ['no_record', 'not_run', 'not assessed', 'not_assessed', 'unknown', 'not configured']
  };
  function statusClass(t) {
    t = t.toLowerCase();
    for (var k in STATUS) if (STATUS[k].indexOf(t) > -1) return k === 'mute' ? 'st' : 'st st-' + k;
    return '';
  }
  function el(tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  /* Consistent report taxonomy: category first, then severity, then title. */
  var CATEGORY_ORDER = {
    threat: 1, appsec: 2, network: 3, tls: 4, headers: 5, exposure: 6,
    privacy: 7, dns: 8, email: 9, discovery: 10, infrastructure: 11,
    compliance: 12, soc: 13, coverage: 14, general: 15
  };
  var SEVERITY_ORDER = {
    critical: 8, warning: 7, high: 7, moderate: 6, medium: 5,
    informational: 4, low: 3, secure: 2, passed: 2, error: 1,
    unavailable: 0, "not assessed": -1, unknown: -1
  };
  function categoryFor(title) {
    var t = String(title || "").toLowerCase();
    if (/soc readiness|operational control|incident response|security operations/.test(t)) return "soc";
    if (/compliance|framework|hitrust|iso 27001|nist|soc 2|cis control|owasp/.test(t)) return "compliance";
    if (/vulnerab|cve|kev|misconfig|application|api security/.test(t)) return "appsec";
    if (/reputation|threat|abuse|provider|urlhaus|threatfox/.test(t)) return "threat";
    if (/port|service|network/.test(t)) return "network";
    if (/ssl|tls|certificate|https/.test(t)) return "tls";
    if (/header|csp|cors|clickjack/.test(t)) return "headers";
    if (/exposure|public file|metadata|disclosure/.test(t)) return "exposure";
    if (/privacy|cookie|session/.test(t)) return "privacy";
    if (/cloudflare|render|dns|resolver|dnssec|record/.test(t)) return "dns";
    if (/email|spf|dkim|dmarc/.test(t)) return "email";
    if (/subdomain|discovery|certificate transparency/.test(t)) return "discovery";
    if (/hosting|location|geograph|infrastructure/.test(t)) return "infrastructure";
    if (/inspection coverage|inspection area/.test(t)) return "coverage";
    return "general";
  }
  function severityFor(text) {
    var t = String(text || "").toLowerCase();
    for (var key in SEVERITY_ORDER) if (t.indexOf(key) !== -1) return SEVERITY_ORDER[key];
    return 0;
  }
  function compareReportItems(a, b, categoryA, categoryB, titleA, titleB, severityA, severityB) {
    var ca = CATEGORY_ORDER[categoryA] || CATEGORY_ORDER.general;
    var cb = CATEGORY_ORDER[categoryB] || CATEGORY_ORDER.general;
    return ca - cb || severityB - severityA || String(titleA).localeCompare(String(titleB));
  }

  /* ---------- sticky navigation ---------- */
  var TARGETS = [
    ['Overview', 'scope-report-overview'],
    ['Risk score', 'evidence-risk-report'],
    ['Severity findings', 'scope-dns-evidence'],
    ['Provider intelligence', 'scope-provider-results'],
    ['DNS & registration', 'scope-infrastructure'],
    ['Hosting', 'scope-hosting']
  ];

  function ensureNav() {
    var nav = results.querySelector(':scope > .report-nav');
    if (!nav) {
      nav = el('nav', 'report-nav');
      nav.setAttribute('aria-label', 'Report sections');
      nav.appendChild(el('div', 'report-nav-chips'));
      var tools = el('div', 'report-nav-tools');
      var open = el('button', 'tool-btn', 'Expand all'); open.type = 'button';
      var shut = el('button', 'tool-btn', 'Collapse all'); shut.type = 'button';
      open.addEventListener('click', function () { setAll(true); });
      shut.addEventListener('click', function () { setAll(false); });
      tools.appendChild(open); tools.appendChild(shut);
      tools.appendChild(el('span', 'sep'));
      nav.appendChild(tools);
      var heading = results.querySelector(':scope > .results-heading');
      if (heading && heading.nextSibling) results.insertBefore(nav, heading.nextSibling); else results.appendChild(nav);
      /* keep Save / Print reachable: move the existing buttons (listeners stay attached) */
      var actions = results.querySelector(':scope > .report-actions');
      if (actions) tools.appendChild(actions);
    }
    var risk = results.querySelector(':scope > .risk-panel');
    if (risk && !risk.id) risk.id = 'report-risk';

    var chips = nav.querySelector('.report-nav-chips'), want = [];
    TARGETS.forEach(function (t) {
      var target = doc.getElementById(t[1]);
      if (target && !target.hidden && !target.closest("[hidden]")) want.push(t);
    });
    var sig = want.map(function (t) { return t[1]; }).join('|');
    if (chips.getAttribute('data-sig') !== sig) {
      chips.textContent = '';
      want.forEach(function (t) {
        var a = el('a', '', t[0]); a.href = '#' + t[1];
        a.addEventListener('click', function (e) {
          var target = doc.getElementById(t[1]);
          if (!target) return;
          e.preventDefault();
          if (t[1] === 'scope-dns-evidence') setAll(true);
          target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
        chips.appendChild(a);
      });
      chips.setAttribute('data-sig', sig);
      watch(want);
    }
    var tb = doc.querySelector('.topbar');
    if (tb) root().style.setProperty('--tb', tb.offsetHeight + 'px');
  }
  function root() { return doc.documentElement; }

  function watch(list) {
    if (spy) spy.disconnect();
    if (!('IntersectionObserver' in window)) return;
    spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        var chips = results.querySelectorAll('.report-nav-chips a');
        for (var i = 0; i < chips.length; i++)
          chips[i].setAttribute('aria-current', String(chips[i].getAttribute('href') === '#' + en.target.id));
      });
    }, { rootMargin: '-30% 0px -60% 0px' });
    list.forEach(function (t) { var n = doc.getElementById(t[1]); if (n) spy.observe(n); });
  }

  /* ---------- collapsible modules ---------- */
  function setAll(open) {
    var mods = results.querySelectorAll('.is-module');
    for (var i = 0; i < mods.length; i++) toggle(mods[i], open);
  }
  function toggle(mod, open) {
    var btn = mod.querySelector(':scope > h3 .sec-toggle'), body = mod.querySelector(':scope > .sec-body');
    if (!btn || !body) return;
    btn.setAttribute('aria-expanded', String(open));
    body.hidden = !open;
  }
  function modules() {
    var secs = results.querySelectorAll('.dns-report > .dns-result-section');
    Array.prototype.forEach.call(secs, function (sec) {
      if (sec.getAttribute('data-tidy')) return;
      var h3 = sec.querySelector(':scope > h3');
      if (!h3) return;
      sec.setAttribute('data-tidy', '1');
      sec.classList.add('is-module');
      var parts = h3.textContent.split(' · ');
      var status = parts.length > 1 ? parts.pop().trim() : '';
      var title = parts.join(' · ').trim() || h3.textContent.trim();
      var btn = el('button', 'sec-toggle'); btn.type = 'button';
      btn.appendChild(el('span', 'sec-title', title));
      if (status) {
        var b = el('span', 'sec-badge', status);
        b.setAttribute('data-s', status.toLowerCase());
        btn.appendChild(b);
        var statusKey = status.toLowerCase();
        if (/critical|high|malicious|confirmed|vulnerable|exposed|failed/.test(statusKey)) sec.classList.add('module-alert');
        else if (/warning|moderate|partial|suspicious|review/.test(statusKey)) sec.classList.add('module-warning');
        else if (/secure|passed|available|found|present|healthy|complete/.test(statusKey)) sec.classList.add('module-positive');
        else if (/error|unavailable|not assessed|not configured|unknown|timeout/.test(statusKey)) sec.classList.add('module-muted');
      }
      btn.appendChild(el('span', 'sec-chev'));
      h3.textContent = ''; h3.appendChild(btn);
      var body = el('div', 'sec-body');
      var kids = Array.prototype.slice.call(sec.children).filter(function (c) { return c !== h3; });
      kids.forEach(function (k) { body.appendChild(k); });
      sec.appendChild(body);
      /* Promote concrete findings inside each module without treating every
         returned record or informational result as a confirmed threat. */
      var bodyText = body.textContent.toLowerCase();
      if (!sec.classList.contains('module-alert') && /\b(critical|confirmed malicious|actively exploited|known exploited|vulnerable|exposed publicly)\b/.test(bodyText)) {
        sec.classList.add('module-alert');
      } else if (!sec.classList.contains('module-alert') && /\b(warning|suspicious|needs review|partially protected|weak configuration)\b/.test(bodyText)) {
        sec.classList.add('module-warning');
      }
      var openByDefault = /coverage/i.test(title);
      btn.setAttribute('aria-controls', (body.id = 'sec-' + Math.random().toString(36).slice(2, 8)));
      btn.addEventListener('click', function () { toggle(sec, btn.getAttribute('aria-expanded') !== 'true'); });
      toggle(sec, openByDefault);
    });
    /* Sort each rendered report by assessment category, then severity, then title. */
    var reports = results.querySelectorAll('.dns-report');
    Array.prototype.forEach.call(reports, function (report) {
      var sections = Array.prototype.slice.call(report.querySelectorAll(':scope > .dns-result-section'));
      sections.sort(function (a, b) {
        var at = a.querySelector(':scope > h3 .sec-title');
        var bt = b.querySelector(':scope > h3 .sec-title');
        var ab = a.querySelector(':scope > h3 .sec-badge');
        var bb = b.querySelector(':scope > h3 .sec-badge');
        var an = at ? at.textContent.trim() : '';
        var bn = bt ? bt.textContent.trim() : '';
        var ac = a.getAttribute('data-report-type') || categoryFor(an);
        var bc = b.getAttribute('data-report-type') || categoryFor(bn);
        return compareReportItems(a, b, ac, bc, an, bn,
          severityFor(ab ? ab.textContent : ''), severityFor(bb ? bb.textContent : ''));
      });
      var current = Array.prototype.slice.call(report.querySelectorAll(':scope > .dns-result-section'));
      var needsMove = sections.some(function (section, index) { return current[index] !== section; });
      if (needsMove) sections.forEach(function (section) { report.appendChild(section); });
    });
  }

  /* ---------- tables: status chips + clamped long values ---------- */
  function chips() {
    var cells = results.querySelectorAll('.dns-table tbody td');
    Array.prototype.forEach.call(cells, function (td) {
      if (td.getAttribute('data-st') || td.children.length) return;
      td.setAttribute('data-st', '1');
      var cls = statusClass(td.textContent.trim());
      if (!cls) return;
      var s = el('span', cls, td.textContent.trim());
      td.textContent = ''; td.appendChild(s);
    });
  }
  function clamp(node) {
    if (node.getAttribute('data-clamp')) return;
    node.setAttribute('data-clamp', '1');
    var wrap = el('div', 'clamp');
    while (node.firstChild) wrap.appendChild(node.firstChild);
    node.appendChild(wrap);
    var btn = el('button', 'clamp-btn', 'Show all'); btn.type = 'button';
    btn.setAttribute('aria-expanded', 'false');
    btn.addEventListener('click', function () {
      var o = wrap.classList.toggle('open');
      btn.textContent = o ? 'Show less' : 'Show all';
      btn.setAttribute('aria-expanded', String(o));
    });
    node.appendChild(btn);
  }
  function longValues() {
    var cells = results.querySelectorAll('.dns-table td, .enrichment-group p > span');
    Array.prototype.forEach.call(cells, function (c) {
      if (c.getAttribute('data-clamp')) return;
      if (c.textContent.length > 200 && !c.querySelector('pre,table')) clamp(c);
    });
  }
  function lists() {
    var uls = results.querySelectorAll('.inspection-area-findings ul');
    Array.prototype.forEach.call(uls, function (ul) {
      if (ul.getAttribute('data-list')) return;
      ul.setAttribute('data-list', '1');
      var items = ul.children, n = items.length, LIMIT = 10;
      if (n <= LIMIT) return;
      ul.classList.add('long-list');
      for (var i = LIMIT; i < n; i++) items[i].hidden = true;
      var btn = el('button', 'clamp-btn', 'Show ' + (n - LIMIT) + ' more'); btn.type = 'button';
      var more = false;
      btn.addEventListener('click', function () {
        more = !more;
        for (var j = LIMIT; j < n; j++) items[j].hidden = !more;
        btn.textContent = more ? 'Show fewer' : 'Show ' + (n - LIMIT) + ' more';
      });
      ul.parentNode.insertBefore(btn, ul.nextSibling);
    });
  }

  /* ---------- 19-area coverage: hide empty findings, add a filter ---------- */
  function areas() {
    var grids = results.querySelectorAll('.inspection-area-grid');
    Array.prototype.forEach.call(grids, function (grid) {
      if (grid.getAttribute('data-tidy')) return;
      grid.setAttribute('data-tidy', '1');
      var cards = Array.prototype.slice.call(grid.querySelectorAll('.inspection-area-card'));
      var counts = {}, order = [];
      var priority = { critical: 7, warning: 6, high: 6, moderate: 5, informational: 4, secure: 3, error: 2, 'not assessed': 1 };
      cards.sort(function (a, b) {
        var ar = a.querySelector('.inspection-area-risk'), br = b.querySelector('.inspection-area-risk');
        var ak = (ar ? ar.textContent : 'Not assessed').trim().toLowerCase();
        var bk = (br ? br.textContent : 'Not assessed').trim().toLowerCase();
        var at = (a.querySelector('b, h3, .sec-title') || a).textContent.trim();
        var bt = (b.querySelector('b, h3, .sec-title') || b).textContent.trim();
        var ac = a.getAttribute('data-report-type') || categoryFor(at);
        var bc = b.getAttribute('data-report-type') || categoryFor(bt);
        return compareReportItems(a, b, ac, bc, at, bt, priority[ak] || 0, priority[bk] || 0);
      }).forEach(function (card) {
        /* Move cards into their sorted order; this runs once per rendered grid. */
        grid.appendChild(card);
        var r = card.querySelector('.inspection-area-risk');
        var risk = (r ? r.textContent : 'Not assessed').trim();
        card.setAttribute('data-risk-card', risk.toLowerCase());
        if (!counts[risk]) { counts[risk] = 0; order.push(risk); }
        counts[risk]++;
        var f = card.querySelector('.inspection-area-findings');
        if (f && /no specific findings/i.test(f.textContent)) {
          f.classList.add('is-empty');
          var meta = card.querySelector('.inspection-area-meta');
          if (meta) meta.appendChild(el('span', 'no-find', 'No findings'));
        }
      });
      var bar = el('div', 'area-filter');
      bar.setAttribute('role', 'group'); bar.setAttribute('aria-label', 'Filter inspection areas');
      var make = function (label, key, n) {
        var b = el('button', '', label + ' · ' + n); b.type = 'button';
        b.setAttribute('aria-pressed', key === '*' ? 'true' : 'false');
        b.addEventListener('click', function () {
          Array.prototype.forEach.call(bar.children, function (x) { x.setAttribute('aria-pressed', String(x === b)); });
          cards.forEach(function (c) { c.hidden = key !== '*' && c.getAttribute('data-risk-card') !== key.toLowerCase(); });
        });
        bar.appendChild(b);
      };
      make('All', '*', cards.length);
      order.forEach(function (r) { make(r, r, counts[r]); });
      grid.parentNode.insertBefore(bar, grid);
    });
  }

  /* ---------- run ---------- */
  function tidy() {
    if (obs) obs.disconnect();
    try { ensureNav(); modules(); chips(); longValues(); lists(); areas(); } catch (e) { /* cosmetic only */ }
    if (obs) obs.observe(results, { childList: true, subtree: true });
  }
  function schedule() { clearTimeout(timer); timer = setTimeout(tidy, 150); }

  obs = new MutationObserver(schedule);
  obs.observe(results, { childList: true, subtree: true });
  window.addEventListener('resize', schedule);
  window.addEventListener('beforeprint', function () { setAll(true); });
  tidy();
})();
