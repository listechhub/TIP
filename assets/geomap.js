/* Hosting-location map + path graph. Follows #result-title; does not touch app.js. */
(function(){
  'use strict';
  var GEO_URL='https://ipwho.is/';                       // IP -> location/ASN (HTTPS, CORS)
  var DOH_URL='https://cloudflare-dns.com/dns-query';    // domain -> IPs (DNS-over-HTTPS)
  var MAX_IPS=4;
  var $=function(id){return document.getElementById(id)};
  var cache={},map,layer,pins=[],token=0,deb,pending=null,detailEl=$('geo-detail');

  function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
  function status(t){var s=$('geo-status');if(s)s.textContent=t}

  /* indicator -> host (handles defanged input like hxxp://evil[.]com) */
  var V4=/^\d{1,3}(\.\d{1,3}){3}$/;
  function parse(raw){
    var t=raw.trim().replace(/\[\.\]|\(\.\)/g,'.').replace(/^hxxp/i,'http');
    var host=t;
    try{host=new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t)?t:'http://'+t).hostname}catch(e){}
    host=host.replace(/^\[|\]$/g,'').toLowerCase();
    return {host:host,isIp:V4.test(host)||host.indexOf(':')>-1};
  }
  function doh(host,type){
    return fetch(DOH_URL+'?name='+encodeURIComponent(host)+'&type='+type,{headers:{accept:'application/dns-json'}})
      .then(function(r){return r.json()})
      .then(function(j){var want=type==='A'?1:28;return (j.Answer||[]).filter(function(a){return a.type===want}).map(function(a){return a.data})});
  }
  function resolve(host){
    return doh(host,'A').then(function(a){return a.length?a:doh(host,'AAAA')})
      .then(function(l){return l.filter(function(v,i){return l.indexOf(v)===i})});
  }
  function geo(ip){
    if(cache[ip])return Promise.resolve(cache[ip]);
    return fetch(GEO_URL+encodeURIComponent(ip)).then(function(r){return r.json()}).then(function(j){
      var o=j&&j.success?{ip:ip,ok:true,lat:j.latitude,lon:j.longitude,city:j.city,region:j.region,country:j.country,cc:j.country_code,
        flag:(j.flag&&j.flag.emoji)||'',asn:j.connection&&j.connection.asn,org:(j.connection&&(j.connection.org||j.connection.isp))||''}:{ip:ip,ok:false};
      return cache[ip]=o;
    }).catch(function(){return {ip:ip,ok:false}});
  }

  /* map */
  function ensureMap(){
    if(map||typeof L==='undefined')return;
    map=L.map('geo-map',{worldCopyJump:true,minZoom:2,zoomControl:true,attributionControl:true}).setView([20,10],2);
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',{
      subdomains:'abcd',maxZoom:12,attribution:'&copy; OpenStreetMap contributors &copy; CARTO'}).addTo(map);
    layer=L.layerGroup().addTo(map);
  }
  function placeLabel(g){return [g.city,g.region,g.country].filter(Boolean).filter(function(v,i,a){return a.indexOf(v)===i}).join(', ')}

  function focus(i){
    var g=pins[i];if(!g)return;
    map&&map.flyTo([g.lat,g.lon],g.zoom||5,{duration:1.1});
    g.marker&&g.marker.openPopup();
    var rows=document.querySelectorAll('.geo-path');
    for(var k=0;k<rows.length;k++)rows[k].classList.toggle('active',k===i);
    renderDetail(g);
  }
  function renderDetail(g){
    detailEl.textContent='';
    detailEl.appendChild(el('div','geo-flag',g.flag||'🌐'));
    detailEl.appendChild(el('div','geo-place',placeLabel(g)||'Unknown location'));
    var dl=el('dl');
    [['IP address',g.ip],['Network',(g.asn?'AS'+g.asn+' ':'')+(g.org||'Unknown')],['Coordinates',g.lat.toFixed(2)+', '+g.lon.toFixed(2)]].forEach(function(r){
      var w=el('div');w.appendChild(el('dt',null,r[0]));w.appendChild(el('dd',null,r[1]));dl.appendChild(w)});
    detailEl.appendChild(dl);
  }

  function node(main,sub){var n=el('div','geo-node',main);n.title=main;if(sub)n.appendChild(el('small',null,sub));return n}
  function renderGraph(host,items){
    var g=$('geo-graph');g.textContent='';
    items.forEach(function(it){
      var idx=pins.indexOf(it);
      var row=el(it.ok?'button':'div','geo-path');if(it.ok){row.type='button';row.addEventListener('click',function(){focus(idx)})}
      row.appendChild(node(host,'Indicator'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ip,'IP address'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ok?((it.asn?'AS'+it.asn+' ':'')+(it.org||'Unknown')):'No data','Network'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ok?((it.flag?it.flag+' ':'')+(it.city||it.country||'Unknown')):'Not public','Location'));
      g.appendChild(row);
    });
  }

  function clearView(msg){
    detailEl.textContent='';detailEl.appendChild(el('p','empty-history',msg||''));
    $('geo-graph').textContent='';layer&&layer.clearLayers();pins=[];
    var old=document.querySelector('.geo-empty');old&&old.remove();
  }
  function show(host,items){
    ensureMap();pins=items.filter(function(i){return i.ok&&isFinite(i.lat)&&isFinite(i.lon)});
    renderGraph(host,items);
    var old=document.querySelector('.geo-empty');old&&old.remove();
    if(layer)layer.clearLayers();
    if(!pins.length){
      detailEl.textContent='';detailEl.appendChild(el('p','empty-history','No public location is available for this address (private, reserved or unknown).'));
      if($('geo-map'))$('geo-map').appendChild(el('div','geo-empty','No public location available'));
      status('No location');return;
    }
    if(map){
      map.invalidateSize();
      var pts=pins.map(function(g,i){
        var icon=L.divIcon({className:'geo-pin',html:'<span></span>',iconSize:[18,18]});
        g.marker=L.marker([g.lat,g.lon],{icon:icon}).addTo(layer).bindPopup('<b>'+'</b>',{closeButton:false});
        var pop=document.createElement('div');pop.textContent=g.ip+' · '+(placeLabel(g)||'Unknown');g.marker.setPopupContent(pop);
        g.marker.on('click',function(){focus(i)});
        return [g.lat,g.lon];
      });
      if(pts.length>1)map.flyToBounds(pts,{padding:[50,50],duration:1.1,maxZoom:6});
      else map.flyTo(pts[0],5,{duration:1.1});
    }
    renderDetail(pins[0]);
    var first=document.querySelector('.geo-path');first&&first.classList.add('active');
    status(pins.length+' location'+(pins.length>1?'s':'')+' found');
  }

  function run(raw){
    var my=++token,p=parse(raw);
    if(!p.host){status('No host found');return}
    status('Resolving…');clearView('Looking up hosting location…');
    (p.isIp?Promise.resolve([p.host]):resolve(p.host)).then(function(ips){
      if(my!==token)return null;
      if(!ips.length){status('No DNS record');clearView('No A or AAAA record found for '+p.host+'.');return null}
      status('Locating…');
      return Promise.all(ips.slice(0,MAX_IPS).map(geo));
    }).then(function(items){
      if(!items||my!==token)return;
      var res=$('results');
      if(res&&(res.hidden||!$('geo-map').offsetWidth)){pending={host:p.host,items:items}}else show(p.host,items);
    }).catch(function(){if(my===token){status('Lookup failed');clearView('Could not resolve or locate this indicator.')}});
  }

  /* show a result that finished while the report was still hidden */
  var res=$('results');
  if(res)new MutationObserver(function(){
    if(pending&&!res.hidden){var p=pending;pending=null;setTimeout(function(){show(p.host,p.items)},60)}
  }).observe(res,{attributes:true,attributeFilter:['hidden']});

  /* follow the indicator the report is showing (new lookup, history or saved click) */
  var title=$('result-title');
  if(title)new MutationObserver(function(){
    var t=title.textContent.trim();if(!t||t==='Indicator')return;
    clearTimeout(deb);deb=setTimeout(function(){run(t)},150);
  }).observe(title,{childList:true,characterData:true,subtree:true});
})();
