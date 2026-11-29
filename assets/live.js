/* Live + graphic layer. Reads the page's own state; does not change app.js behaviour. */
(function(){
  'use strict';
  var $=function(id){return document.getElementById(id)};
  var pad=function(n){return String(n).padStart(2,'0')};
  var now=function(){var d=new Date();return pad(d.getUTCHours())+':'+pad(d.getUTCMinutes())+':'+pad(d.getUTCSeconds())};

  /* UTC clock */
  setInterval(function(){var c=$('clock-utc');if(c)c.textContent=now()+' UTC'},1000);

  /* Event log */
  function log(text,cls){
    var ol=$('event-log');if(!ol)return;
    var li=document.createElement('li');if(cls)li.className=cls;
    var t=document.createElement('time');t.textContent=now();
    var s=document.createElement('span');s.textContent=text;
    li.appendChild(t);li.appendChild(s);ol.insertBefore(li,ol.firstChild);
    while(ol.children.length>30)ol.removeChild(ol.lastChild);
  }

  /* Lookups per 2 s, last 60 s */
  var N=30,buckets=new Array(N).fill(0),barsEl=$('bars');
  if(barsEl)for(var i=0;i<N;i++)barsEl.appendChild(document.createElement('i'));
  function drawBars(){
    if(!barsEl)return;var max=Math.max(3,Math.max.apply(null,buckets));
    for(var i=0;i<N;i++)barsEl.children[i].style.height=Math.max(3,buckets[i]/max*100)+'%';
    var r=$('rate');if(r)r.textContent=buckets.reduce(function(a,b){return a+b},0);
  }
  setInterval(function(){buckets.shift();buckets.push(0);drawBars()},2000);drawBars();

  /* Scanning state */
  var scanTimer;
  function scanning(on){
    document.body.classList.toggle('scanning',on);
    clearTimeout(scanTimer);if(on)scanTimer=setTimeout(function(){scanning(false)},20000);
  }
  var form=$('lookup-form');
  if(form)form.addEventListener('submit',function(){
    var v=($('indicator')||{}).value||'';
    buckets[N-1]++;drawBars();scanning(true);log('Lookup started: '+v.trim().slice(0,80),'ev-run');
  });

  /* Donut from the dashboard counters */
  var C=251.33;
  function num(id){return parseInt(($(id)||{}).textContent,10)||0}
  function donut(){
    var total=num('stat-scans'),hi=num('stat-high'),lo=num('stat-low');
    var ot=Math.max(0,total-hi-lo);
    var parts=[['d-high',hi],['d-low',lo],['d-other',ot]],off=0;
    parts.forEach(function(p){
      var el=$(p[0]);if(!el)return;
      var len=total?p[1]/total*C:0;
      el.style.strokeDasharray=len+' '+(C-len);el.style.strokeDashoffset=-off;off+=len;
    });
    $('donut-total').textContent=total;$('lg-high').textContent=hi;$('lg-low').textContent=lo;$('lg-other').textContent=ot;
  }
  ['stat-scans','stat-high','stat-low'].forEach(function(id){
    var el=$(id);if(el)new MutationObserver(donut).observe(el,{childList:true,characterData:true,subtree:true});
  });donut();

  /* Risk gauge */
  var meter=document.querySelector('.risk-meter'),gauge;
  if(meter){
    meter.parentNode.insertBefore(document.createRange().createContextualFragment(
      '<svg class="gauge" viewBox="0 0 120 70" role="img" aria-label="Risk gauge"><path class="g-track" d="M10 60 A50 50 0 0 1 110 60"/><path class="g-val" id="g-val" d="M10 60 A50 50 0 0 1 110 60"/><text x="6" y="70">0</text><text x="96" y="70">100</text></svg>'),meter);
    gauge=$('g-val');
  }
  function color(v){return v>=70?'var(--crit)':v>=40?'var(--high)':v>=20?'var(--med)':'var(--ok)'}
  function risk(){
    var raw=($('risk-score')||{}).textContent||'',v=parseFloat(raw);
    if(isNaN(v)){if(gauge)gauge.style.strokeDasharray='0 141.4';return}
    v=Math.max(0,Math.min(100,v));
    if(gauge){gauge.style.strokeDasharray=(v/100*141.4)+' 141.4';gauge.style.stroke=color(v)}
    var f=$('risk-meter-fill');if(f)f.style.background=color(v);
    scanning(false);
    var lvl=($('risk-level')||{}).textContent||'';
    log('Result: score '+v+(lvl?' · '+lvl:''),v>=70?'ev-err':'ev-ok');
  }
  var rs=$('risk-score');
  if(rs)new MutationObserver(risk).observe(rs,{childList:true,characterData:true,subtree:true});

  /* Errors / status messages */
  var msg=$('message');
  if(msg)new MutationObserver(function(){
    var t=msg.textContent.trim();if(!t)return;
    scanning(false);log(t.slice(0,120),/error|fail|invalid|unable|rate|limit/i.test(t)?'ev-err':'');
  }).observe(msg,{childList:true,characterData:true,subtree:true});
})();
