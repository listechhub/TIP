/* Hosting-location map + path graph. No API keys, no map tiles.
   Follows #result-title; does not touch app.js. */
(function(){
  'use strict';
  var DOH_URL='https://cloudflare-dns.com/dns-query';
  var WORLD_URL='https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json'; // or self-host: 'assets/countries-110m.json'
  var MAX_IPS=4;
  var $=function(id){return document.getElementById(id)};
  var cache={},map,pinLayer,worldLayer,pins=[],token=0,deb,pending=null,detailEl=$('geo-detail');
  var BASE={color:'#2a3d5c',weight:.7,fillColor:'#142033',fillOpacity:1,interactive:false};
  var HOT={color:'#4cc9f0',weight:1.2,fillColor:'#1b6f8f',fillOpacity:.75,interactive:false};

  function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
  function status(t){var s=$('geo-status');if(s)s.textContent=t}

  /* indicator -> host (handles defanged input like hxxp://evil[.]com) */
  var V4=/^\d{1,3}(\.\d{1,3}){3}$/;
  function parse(raw){
    var t=raw.trim().replace(/\[\.\]|\(\.\)/g,'.').replace(/^hxxp/i,'http'),host=t;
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
    /* Query both address families: dual-stack domains should show IPv4 and IPv6 endpoints. */
    return Promise.all([doh(host,'A').catch(function(){return []}),doh(host,'AAAA').catch(function(){return []})])
      .then(function(groups){return groups.reduce(function(all,items){return all.concat(items)},[])
        .filter(function(v,i,a){return a.indexOf(v)===i})});
  }

  /* keyless geolocation providers, tried in order */
  function num(v){v=parseFloat(v);return isFinite(v)?v:null}
  var PROVIDERS=[
    function(ip){return fetch('https://ipwho.is/'+encodeURIComponent(ip)).then(function(r){return r.json()}).then(function(j){
      if(!j||!j.success)return null;var c=j.connection||{};
      return {lat:num(j.latitude),lon:num(j.longitude),city:j.city,region:j.region,country:j.country,cc:j.country_code,asn:c.asn,org:c.org||c.isp}})},
    function(ip){return fetch('https://get.geojs.io/v1/ip/geo/'+encodeURIComponent(ip)+'.json').then(function(r){return r.json()}).then(function(j){
      if(!j||num(j.latitude)===null)return null;
      return {lat:num(j.latitude),lon:num(j.longitude),city:j.city,region:j.region,country:j.country,cc:j.country_code,
        asn:j.asn,org:(j.organization_name||'').replace(/^AS\d+\s*/,'')}})},
    function(ip){return fetch('https://ipapi.co/'+encodeURIComponent(ip)+'/json/').then(function(r){return r.json()}).then(function(j){
      if(!j||j.error||num(j.latitude)===null)return null;
      return {lat:num(j.latitude),lon:num(j.longitude),city:j.city,region:j.region,country:j.country_name,cc:j.country_code,
        asn:String(j.asn||'').replace(/^AS/,''),org:j.org}})}
  ];
  function geo(ip){
    if(cache[ip])return Promise.resolve(cache[ip]);
    var i=0;
    function next(){
      if(i>=PROVIDERS.length)return {ip:ip,ok:false};
      return PROVIDERS[i++](ip).then(function(o){return o&&o.lat!==null&&o.lon!==null?o:next()},next);
    }
    return Promise.resolve(next()).then(function(o){
      if(o&&o.ok===false)return o;
      o.ip=ip;o.ok=true;return cache[ip]=o;
    });
  }

  /* point-in-polygon, so the pin's country can be highlighted */
  function inRing(x,y,r){var c=false;for(var i=0,j=r.length-1;i<r.length;j=i++){
    var xi=r[i][0],yi=r[i][1],xj=r[j][0],yj=r[j][1];
    if((yi>y)!==(yj>y)&&x<(xj-xi)*(y-yi)/(yj-yi)+xi)c=!c}return c}
  function inPoly(x,y,p){if(!inRing(x,y,p[0]))return false;for(var k=1;k<p.length;k++)if(inRing(x,y,p[k]))return false;return true}
  function contains(f,lon,lat){
    var g=f.geometry;if(!g)return false;
    var polys=g.type==='Polygon'?[g.coordinates]:g.type==='MultiPolygon'?g.coordinates:[];
    return polys.some(function(p){return inPoly(lon,lat,p)});
  }
  function highlight(){
    if(!worldLayer)return;
    worldLayer.eachLayer(function(l){
      l.setStyle(pins.some(function(g){return contains(l.feature,g.lon,g.lat)})?HOT:BASE);
    });
  }

  /* map: ocean background, graticule, Natural Earth countries (no tiles) */
  function ensureMap(){
    if(map||typeof L==='undefined')return;
    map=L.map('geo-map',{worldCopyJump:true,minZoom:1,maxZoom:8,zoomSnap:.5,attributionControl:true});
    map.attributionControl.setPrefix(false).addAttribution('Country outlines: Natural Earth');
    map.setView([20,10],2);
    pinLayer=L.layerGroup().addTo(map);
    for(var lo=-180;lo<=180;lo+=30)L.polyline([[-85,lo],[85,lo]],{color:'#1f2e45',weight:.5,interactive:false}).addTo(map);
    for(var la=-60;la<=60;la+=30)L.polyline([[la,-180],[la,180]],{color:'#1f2e45',weight:.5,interactive:false}).addTo(map);
    if(typeof topojson==='undefined'){status('Basemap library missing');return}
    fetch(WORLD_URL).then(function(r){return r.json()}).then(function(w){
      var fc=topojson.feature(w,w.objects.countries);
      worldLayer=L.geoJSON(fc,{style:function(){return BASE}}).addTo(map);
      worldLayer.bringToBack();highlight();
    }).catch(function(){status('Basemap unavailable (pins still shown)')});
  }
  function placeLabel(g){return [g.city,g.region,g.country].filter(Boolean).filter(function(v,i,a){return a.indexOf(v)===i}).join(', ')}

  function focus(i){
    var g=pins[i];if(!g)return;
    if(map)map.flyTo([g.lat,g.lon],4,{duration:1.1});
    if(g.marker)g.marker.openPopup();
    var rows=document.querySelectorAll('.geo-path');
    for(var k=0;k<rows.length;k++)rows[k].classList.toggle('active',k===i);
    renderDetail(g);
  }
  function renderDetail(g){
    detailEl.textContent='';
    detailEl.appendChild(el('span','geo-chip',g.cc||'??'));
    detailEl.appendChild(el('div','geo-place',placeLabel(g)||'Unknown location'));
    var dl=el('dl');
    [['IP address',g.ip],['Network',(g.asn?'AS'+String(g.asn).replace(/^AS/,'')+' ':'')+(g.org||'Unknown')],['Coordinates',g.lat.toFixed(2)+', '+g.lon.toFixed(2)]].forEach(function(r){
      var w=el('div');w.appendChild(el('dt',null,r[0]));w.appendChild(el('dd',null,r[1]));dl.appendChild(w)});
    detailEl.appendChild(dl);
  }

  function node(main,sub){var n=el('div','geo-node',main);n.title=main;if(sub)n.appendChild(el('small',null,sub));return n}
  function renderGraph(host,items){
    var g=$('geo-graph');g.textContent='';
    items.forEach(function(it){
      var idx=pins.indexOf(it),row=el(it.ok?'button':'div','geo-path');
      if(it.ok){row.type='button';row.addEventListener('click',function(){focus(idx)})}
      row.appendChild(node(host,'Indicator'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ip,'IP address'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ok?((it.asn?'AS'+String(it.asn).replace(/^AS/,'')+' ':'')+(it.org||'Unknown')):'No data','Network'));row.appendChild(el('span','geo-link'));
      row.appendChild(node(it.ok?((it.cc?it.cc+' · ':'')+(it.city||it.country||'Unknown')):'Not public','Location'));
      g.appendChild(row);
    });
  }

  function dropOverlay(){var o=document.querySelector('.geo-empty');if(o)o.remove()}
  function clearView(msg){
    detailEl.textContent='';detailEl.appendChild(el('p','empty-history',msg||''));
    $('geo-graph').textContent='';if(pinLayer)pinLayer.clearLayers();pins=[];highlight();dropOverlay();
  }
  function show(host,items){
    ensureMap();pins=items.filter(function(i){return i.ok&&isFinite(i.lat)&&isFinite(i.lon)});
    renderGraph(host,items);dropOverlay();
    if(pinLayer)pinLayer.clearLayers();
    if(!pins.length){
      highlight();detailEl.textContent='';
      detailEl.appendChild(el('p','empty-history','No public location is available for this address (private, reserved or unknown).'));
      $('geo-map').appendChild(el('div','geo-empty','No public location available'));
      status('No location');return;
    }
    if(map){
      map.invalidateSize();
      var pts=pins.map(function(g,i){
        g.marker=L.marker([g.lat,g.lon],{icon:L.divIcon({className:'geo-pin',html:'<span></span>',iconSize:[18,18]})}).addTo(pinLayer);
        var pop=el('div',null,g.ip+' · '+(placeLabel(g)||'Unknown'));g.marker.bindPopup(pop,{closeButton:false});
        g.marker.on('click',function(){focus(i)});
        return [g.lat,g.lon];
      });
      if(pts.length>1)map.flyToBounds(pts,{padding:[50,50],duration:1.1,maxZoom:5});
      else map.flyTo(pts[0],4,{duration:1.1});
      highlight();
    }
    renderDetail(pins[0]);
    var first=document.querySelector('.geo-path');if(first)first.classList.add('active');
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
      if(res&&(res.hidden||!$('geo-map').offsetWidth))pending={host:p.host,items:items};else show(p.host,items);
    }).catch(function(){if(my===token){status('Lookup failed');clearView('Could not resolve or locate this indicator.')}});
  }

  var res=$('results');
  if(res)new MutationObserver(function(){
    if(pending&&!res.hidden){var p=pending;pending=null;setTimeout(function(){show(p.host,p.items)},60)}
  }).observe(res,{attributes:true,attributeFilter:['hidden']});

  var title=$('result-title');
  if(title)new MutationObserver(function(){
    var t=title.textContent.trim();if(!t||t==='Indicator')return;
    clearTimeout(deb);deb=setTimeout(function(){run(t)},150);
  }).observe(title,{childList:true,characterData:true,subtree:true});
})();
