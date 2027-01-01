/* TIP live theme: accent themes, animated network background, animated icons.
   Purely visual. Does not touch lookup logic. */
(function () {
  'use strict';
  var doc = document, root = doc.documentElement;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- themes ---------- */
  var THEMES = {
    cyber:  { a: [88, 213, 245], b: [139, 108, 255], d: '#187da2' },
    aurora: { a: [92, 240, 180], b: [79, 139, 255],  d: '#1c8a68' },
    ember:  { a: [255, 176, 74], b: [255, 93, 108],  d: '#a8661a' }
  };
  var palette = { a: THEMES.cyber.a.slice(), b: THEMES.cyber.b.slice() };
  var mode = 'cyber', autoTimer = null, hue = 190;

  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }

  function hsl2rgb(h, s, l) {
    s /= 100; l /= 100;
    var k = function (n) { return (n + h / 30) % 12; };
    var a = s * Math.min(l, 1 - l);
    var f = function (n) { return Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1))))); };
    return [f(0), f(8), f(4)];
  }

  function apply(a, b, d) {
    palette.a = a; palette.b = b;
    var s = root.style;
    s.setProperty('--signal', 'rgb(' + a.join(',') + ')');
    s.setProperty('--signal-rgb', a.join(','));
    s.setProperty('--accent2', 'rgb(' + b.join(',') + ')');
    s.setProperty('--accent2-rgb', b.join(','));
    if (d) s.setProperty('--signal-d', d);
    var m = doc.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute('content', '#060c18');
  }

  function setTheme(name) {
    clearInterval(autoTimer);
    mode = name;
    if (name === 'auto') {
      var tick = function () {
        hue = (hue + 1.2) % 360;
        apply(hsl2rgb(hue, 92, 64), hsl2rgb((hue + 70) % 360, 85, 66), null);
      };
      tick();
      if (!reduce) autoTimer = setInterval(tick, 180);
    } else {
      var t = THEMES[name] || THEMES.cyber;
      apply(t.a.slice(), t.b.slice(), t.d);
    }
    root.setAttribute('data-theme', name);
    var btns = doc.querySelectorAll('.theme-switch button');
    for (var i = 0; i < btns.length; i++) btns[i].setAttribute('aria-pressed', String(btns[i].getAttribute('data-t') === name));
    store('tip-theme', name);
  }

  function buildSwitch() {
    var bar = doc.querySelector('.topbar');
    if (!bar || bar.querySelector('.theme-switch')) return;
    var wrap = doc.createElement('div');
    wrap.className = 'theme-switch';
    wrap.setAttribute('role', 'group');
    wrap.setAttribute('aria-label', 'Live theme');
    [['cyber', 'Cyber theme'], ['aurora', 'Aurora theme'], ['ember', 'Ember theme'], ['auto', 'Live colour cycle']].forEach(function (t) {
      var b = doc.createElement('button');
      b.type = 'button'; b.setAttribute('data-t', t[0]); b.setAttribute('aria-label', t[1]); b.title = t[1];
      b.setAttribute('aria-pressed', 'false');
      b.addEventListener('click', function () { setTheme(t[0]); });
      wrap.appendChild(b);
    });
    var status = bar.querySelector('.status');
    bar.insertBefore(wrap, status || null);
  }

  /* ---------- animated icons ---------- */
  var svg = function (inner, cls) {
    return '<svg class="ti ' + (cls || '') + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + inner + '</svg>';
  };
  var ICON = {
    brand: svg('<path d="M12 2.5 20 5.5v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10v-6z"/><circle class="ripple" cx="12" cy="11.5" r="8"/><path class="sweepline" style="transform-origin:12px 11.5px" d="M12 11.5V6.2"/><circle class="fill pulse" cx="12" cy="11.5" r="1.4"/>'),
    ip: svg('<circle class="fill pulse" cx="12" cy="12" r="2.6"/><circle class="dash" cx="12" cy="12" r="8.5"/><g class="spin"><circle class="fill" cx="12" cy="3.5" r="1.7"/></g>'),
    domain: svg('<circle cx="12" cy="12" r="9"/><ellipse class="meridian" cx="12" cy="12" rx="4.2" ry="9"/><path d="M3.2 9h17.6M3.2 15h17.6" opacity=".6"/>'),
    url: svg('<path class="flow" d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path class="flow" d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>'),
    dns: svg('<circle class="ripple" cx="12" cy="12" r="10"/><circle class="ripple" cx="12" cy="12" r="10"/><circle class="ripple" cx="12" cy="12" r="10"/><path class="sweepline" d="M12 12 12 3.5"/><circle class="fill" cx="12" cy="12" r="1.6"/>'),
    ioc: svg('<g class="lens"><circle cx="10.5" cy="10.5" r="6"/><path d="m15 15 5.5 5.5"/><path class="flow" d="M7.5 10.5h6M10.5 7.5v6" opacity=".7"/></g>'),
    modules: svg('<rect class="cell" x="3" y="3" width="5" height="5" rx="1" style="animation-delay:0s"/><rect class="cell" x="9.5" y="3" width="5" height="5" rx="1" style="animation-delay:.3s"/><rect class="cell" x="16" y="3" width="5" height="5" rx="1" style="animation-delay:.6s"/><rect class="cell" x="3" y="9.5" width="5" height="5" rx="1" style="animation-delay:.9s"/><rect class="cell" x="9.5" y="9.5" width="5" height="5" rx="1" style="animation-delay:1.2s"/><rect class="cell" x="16" y="9.5" width="5" height="5" rx="1" style="animation-delay:1.5s"/><rect class="cell" x="3" y="16" width="5" height="5" rx="1" style="animation-delay:1.8s"/><rect class="cell" x="9.5" y="16" width="5" height="5" rx="1" style="animation-delay:2.1s"/><rect class="cell" x="16" y="16" width="5" height="5" rx="1" style="animation-delay:2.4s"/>'),
    critical: svg('<path class="pulse" d="M12 3 22 20H2z"/><path d="M12 9.5v4.5"/><circle class="fill" cx="12" cy="17" r=".9"/>', 'ti-big'),
    moderate: svg('<path d="M12 3l9 9-9 9-9-9z"/><path class="breathe" d="M12 3l9 9-9 9-9-9z" style="fill:currentColor;fill-opacity:.2"/>'),
    info: svg('<path class="arc" d="M3.5 9.5a12 12 0 0 1 17 0"/><path class="arc" d="M6.5 12.8a7.6 7.6 0 0 1 11 0"/><path class="arc" d="M9.4 16a3.4 3.4 0 0 1 5.2 0"/><circle class="fill pulse" cx="12" cy="19" r="1.4"/>'),
    ok: svg('<circle class="pulse" cx="12" cy="12" r="9"/><path class="tick" d="m7.5 12.5 3 3 6-6.5"/>'),
    wave: svg('<path class="flow" d="M2 12h4l3-7 4 14 3-7h6"/>'),
    target: svg('<circle cx="12" cy="12" r="9"/><circle class="pulse" cx="12" cy="12" r="5"/><circle class="fill" cx="12" cy="12" r="1.6"/>'),
    arrow: svg('<g class="arrow"><path d="M7 17 17 7"/><path d="M9 7h8v8"/></g><circle class="dash" cx="12" cy="12" r="10" opacity=".5"/>')
  };

  function put(el, key) { if (el && !el.querySelector('svg, img')) el.innerHTML = ICON[key]; }

  function icons() {
    put(doc.querySelector('.brand-mark'), 'brand');
    var scope = { ip: 'ip', domain: 'domain', url: 'url', dns: 'dns' };
    var cards = doc.querySelectorAll('.scope-card[data-scope]');
    for (var i = 0; i < cards.length; i++) put(cards[i].querySelector('.scope-icon'), scope[cards[i].getAttribute('data-scope')] || 'ip');
    var ws = doc.querySelectorAll('.workspace-icon');
    for (i = 0; i < ws.length; i++) put(ws[i], /^\s*IOC/i.test(ws[i].textContent) ? 'ioc' : 'modules');
    var pri = { 'priority-critical': 'critical', 'priority-moderate': 'moderate', 'priority-info': 'info', 'priority-neutral': 'ok' };
    var pc = doc.querySelectorAll('.priority-card');
    for (i = 0; i < pc.length; i++) for (var k in pri) if (pc[i].classList.contains(k)) put(pc[i].querySelector('.priority-symbol'), pri[k]);
    var ii = doc.querySelectorAll('.info-icon'), seq = ['wave', 'target', 'arrow'];
    for (i = 0; i < ii.length; i++) put(ii[i], seq[i % 3]);
  }

  /* ---------- live canvas background ---------- */
  function background() {
    var cv = doc.createElement('canvas');
    cv.id = 'live-bg'; cv.setAttribute('aria-hidden', 'true');
    doc.body.insertBefore(cv, doc.body.firstChild);
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    var W = 0, H = 0, dpr = 1, nodes = [], packets = [], mouse = { x: -999, y: -999 }, last = 0, t0 = performance.now();
    var rgba = function (c, a) { return 'rgba(' + (c[0] | 0) + ',' + (c[1] | 0) + ',' + (c[2] | 0) + ',' + a + ')'; };

    function size() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = window.innerWidth; H = window.innerHeight;
      cv.width = W * dpr; cv.height = H * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var n = Math.max(28, Math.min(90, Math.round(W * H / 17000)));
      nodes = [];
      for (var i = 0; i < n; i++) nodes.push({
        x: Math.random() * W, y: Math.random() * H,
        vx: (Math.random() - .5) * .22, vy: (Math.random() - .5) * .22,
        r: Math.random() * 1.6 + .8, p: Math.random() * 6.28, hot: Math.random() < .07
      });
      if (reduce) frame(performance.now(), true);
    }

    function frame(now, once) {
      var dt = Math.min(48, now - last || 16); last = now;
      var scanning = doc.body.classList.contains('scanning');
      var speed = scanning ? 2.6 : 1;
      var A = palette.a, B = palette.b, T = (now - t0) / 1000;

      ctx.clearRect(0, 0, W, H);
      var base = ctx.createLinearGradient(0, 0, W, H);
      base.addColorStop(0, '#040a16'); base.addColorStop(1, '#070b1c');
      ctx.fillStyle = base; ctx.fillRect(0, 0, W, H);

      /* drifting aurora glows */
      var glows = [
        [W * (.2 + .12 * Math.sin(T * .11)), H * (.15 + .1 * Math.cos(T * .09)), Math.max(W, H) * .55, A, .2],
        [W * (.85 + .08 * Math.cos(T * .13)), H * (.35 + .12 * Math.sin(T * .1)), Math.max(W, H) * .5, B, .17],
        [W * (.5 + .15 * Math.sin(T * .07)), H * (.95 + .05 * Math.cos(T * .12)), Math.max(W, H) * .6, A, .12]
      ];
      for (var g = 0; g < glows.length; g++) {
        var q = glows[g], rg = ctx.createRadialGradient(q[0], q[1], 0, q[0], q[1], q[2]);
        rg.addColorStop(0, rgba(q[3], q[4])); rg.addColorStop(1, rgba(q[3], 0));
        ctx.fillStyle = rg; ctx.fillRect(0, 0, W, H);
      }

      /* expanding radar rings from the top-right */
      var cx = W * .84, cy = H * .2;
      for (var r = 0; r < 3; r++) {
        var ph = ((T * .09 + r / 3) % 1), rad = ph * Math.max(W, H) * .7;
        ctx.strokeStyle = rgba(A, (1 - ph) * .13); ctx.lineWidth = 1;
        ctx.beginPath(); ctx.arc(cx, cy, rad, 0, 6.283); ctx.stroke();
      }

      /* nodes */
      var i, j, n, m, d, dx, dy;
      for (i = 0; i < nodes.length; i++) {
        n = nodes[i];
        if (!once) { n.x += n.vx * speed * dt / 16; n.y += n.vy * speed * dt / 16; }
        if (n.x < -20) n.x = W + 20; else if (n.x > W + 20) n.x = -20;
        if (n.y < -20) n.y = H + 20; else if (n.y > H + 20) n.y = -20;
        dx = n.x - mouse.x; dy = n.y - mouse.y; d = dx * dx + dy * dy;
        if (d < 14000 && d > 1) { var f = (1 - d / 14000) * .6; n.x += dx / Math.sqrt(d) * f; n.y += dy / Math.sqrt(d) * f; }
      }
      var LINK = Math.min(160, Math.max(110, W / 9)), L2 = LINK * LINK;
      ctx.lineWidth = 1;
      for (i = 0; i < nodes.length; i++) {
        n = nodes[i];
        for (j = i + 1; j < nodes.length; j++) {
          m = nodes[j]; dx = n.x - m.x; dy = n.y - m.y; d = dx * dx + dy * dy;
          if (d < L2) {
            ctx.strokeStyle = rgba(A, (1 - d / L2) * .22);
            ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(m.x, m.y); ctx.stroke();
            if (!once && packets.length < 26 && Math.random() < (scanning ? .0035 : .0007)) packets.push({ a: n, b: m, t: 0 });
          }
        }
        dx = n.x - mouse.x; dy = n.y - mouse.y; d = dx * dx + dy * dy;
        if (d < 24000) { ctx.strokeStyle = rgba(B, (1 - d / 24000) * .4); ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke(); }
      }
      for (i = 0; i < nodes.length; i++) {
        n = nodes[i];
        var tw = .55 + .45 * Math.sin(T * 1.4 + n.p);
        ctx.fillStyle = n.hot ? rgba(scanning ? [255, 93, 108] : B, .5 + .5 * tw) : rgba(A, .35 + .4 * tw);
        ctx.beginPath(); ctx.arc(n.x, n.y, n.hot ? n.r + 1.1 : n.r, 0, 6.283); ctx.fill();
        if (n.hot) { ctx.strokeStyle = rgba(scanning ? [255, 93, 108] : B, .25 * tw); ctx.beginPath(); ctx.arc(n.x, n.y, 6 + tw * 5, 0, 6.283); ctx.stroke(); }
      }
      /* data packets travelling along links */
      for (i = packets.length - 1; i >= 0; i--) {
        var p = packets[i]; p.t += .018 * speed * dt / 16;
        if (p.t >= 1) { packets.splice(i, 1); continue; }
        var px = p.a.x + (p.b.x - p.a.x) * p.t, py = p.a.y + (p.b.y - p.a.y) * p.t;
        ctx.fillStyle = rgba([255, 255, 255], .9); ctx.beginPath(); ctx.arc(px, py, 1.8, 0, 6.283); ctx.fill();
        ctx.fillStyle = rgba(A, .25); ctx.beginPath(); ctx.arc(px, py, 6, 0, 6.283); ctx.fill();
      }
      if (!once && !reduce) requestAnimationFrame(frame);
    }

    window.addEventListener('pointermove', function (e) { mouse.x = e.clientX; mouse.y = e.clientY; }, { passive: true });
    window.addEventListener('pointerleave', function () { mouse.x = mouse.y = -999; });
    var rt; window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(size, 150); });
    doc.addEventListener('visibilitychange', function () { if (!doc.hidden && !reduce) { last = performance.now(); requestAnimationFrame(frame); } });
    size();
    if (!reduce) requestAnimationFrame(frame);
  }

  function init() {
    buildSwitch();
    var saved = store('tip-theme');
    setTheme(saved === 'auto' || THEMES[saved] ? saved : 'cyber');
    icons();
    background();
  }
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', init); else init();
})();
