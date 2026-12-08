/* TIP global geographic reference map.
   This is an interactive Natural Earth country map, not a live attack feed.
   No event markers or activity counts are fabricated. */
(function () {
  'use strict';
  var el = function (id) { return document.getElementById(id); };
  var mapNode = el('global-map');
  var statusNode = el('global-map-status');
  if (!mapNode || !statusNode) return;

  function status(message) { statusNode.textContent = message; }
  function refreshGlobalFeed() {
    var apiBase = window.TIP_CONFIG && window.TIP_CONFIG.API_BASE;
    var totalNode = el('global-feed-total');
    var detailNode = el('global-feed-detail');
    var sourcesNode = el('global-feed-sources');
    if (!apiBase || !totalNode || !detailNode || !sourcesNode) return;
    fetch(apiBase.replace(/\\/$/, '') + '/api/global/summary', { headers: { 'accept': 'application/json' } })
      .then(function (response) {
        if (!response.ok) throw new Error('HTTP ' + response.status);
        return response.json();
      })
      .then(function (data) {
        if (data.status !== 'available') throw new Error('Database not ready');
        var total = (data.totals || []).reduce(function (sum, item) { return sum + Number(item.count || 0); }, 0);
        totalNode.textContent = total.toLocaleString() + ' stored intelligence records';
        var latest = data.last_24h && data.last_24h.latest ? new Date(data.last_24h.latest).toLocaleString() : 'No recent collection timestamp';
        detailNode.textContent = Number(data.last_24h && data.last_24h.count || 0).toLocaleString() + ' records updated in the last 24 hours · Latest: ' + latest;
        var sources = data.sources || [];
        var active = sources.filter(function (item) { return item.status === 'available'; }).length;
        sourcesNode.textContent = active + ' of ' + sources.length + ' configured sources responding' + (sources.length ? ' · ' + sources.map(function (item) { return item.source_name + ': ' + item.status; }).join(' · ') : '');
      })
      .catch(function () {
        totalNode.textContent = 'Global intelligence database not connected';
        detailNode.textContent = 'Provision the D1 database and deploy the Worker to begin scheduled collection. No simulated activity is displayed.';
        sourcesNode.textContent = 'Source diagnostics will appear after the first collection run.';
      });
  }
  function unavailable(message) {
    status(message || 'Geographic reference data is currently unavailable.');
    mapNode.classList.add('map-unavailable');
  }

  if (typeof L === 'undefined' || typeof topojson === 'undefined') {
    unavailable('Map libraries unavailable · retry after refresh');
    return;
  }

  var map = L.map(mapNode, {
    center: [18, 0],
    zoom: 1.45,
    minZoom: 1,
    maxZoom: 5,
    zoomSnap: 0.25,
    worldCopyJump: true,
    scrollWheelZoom: false,
    attributionControl: true
  });
  map.attributionControl.setPrefix(false).addAttribution('Map data: Natural Earth · World Atlas');
  var worldLayer = null;
  var baseStyle = {
    color: '#39718b',
    weight: 0.75,
    opacity: 0.8,
    fillColor: '#12334a',
    fillOpacity: 0.76
  };
  var hoverStyle = {
    color: '#79e3f4',
    weight: 1.35,
    opacity: 1,
    fillColor: '#1d6681',
    fillOpacity: 0.92
  };

  // Subtle graticule for geographic orientation, not event trajectories.
  var grid = L.layerGroup().addTo(map);
  for (var lon = -150; lon <= 180; lon += 30) {
    L.polyline([[-78, lon], [82, lon]], {
      color: '#24465c', weight: 0.45, opacity: 0.48, interactive: false
    }).addTo(grid);
  }
  for (var lat = -60; lat <= 60; lat += 30) {
    L.polyline([[lat, -180], [lat, 180]], {
      color: '#24465c', weight: 0.45, opacity: 0.48, interactive: false
    }).addTo(grid);
  }

  function onEachCountry(feature, layer) {
    var props = feature.properties || {};
    var name = props.name || props.NAME || props.ADMIN || 'Country / territory';
    layer.bindTooltip(name, { sticky: true, direction: 'top', className: 'tip-map-tooltip' });
    layer.on({
      mouseover: function () { layer.setStyle(hoverStyle); if (layer.bringToFront) layer.bringToFront(); },
      mouseout: function () { if (worldLayer) worldLayer.resetStyle(layer); },
      click: function () {
        status('Geographic view: ' + name + ' · no regional event feed connected');
        try { map.fitBounds(layer.getBounds(), { padding: [24, 24], maxZoom: 3 }); } catch (e) {}
      }
    });
  }

  refreshGlobalFeed();
  status('Loading Natural Earth country boundaries…');
  fetch('https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json', { mode: 'cors' })
    .then(function (response) {
      if (!response.ok) throw new Error('HTTP ' + response.status);
      return response.json();
    })
    .then(function (world) {
      var collection = topojson.feature(world, world.objects.countries);
      worldLayer = L.geoJSON(collection, {
        style: function () { return baseStyle; },
        onEachFeature: onEachCountry
      }).addTo(map);
      map.fitBounds(worldLayer.getBounds(), { padding: [16, 16] });
      status('Country boundaries loaded · select a country to explore');
      refreshGlobalFeed();
      window.setTimeout(function () { map.invalidateSize(); }, 80);
    })
    .catch(function () {
      unavailable('Country boundaries could not be loaded · no activity data displayed');
    });

  window.addEventListener('resize', function () {
    window.setTimeout(function () { map.invalidateSize(); }, 80);
  });
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) map.invalidateSize();
  });
})();
