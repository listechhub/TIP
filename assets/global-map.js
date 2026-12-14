/* TIP D1-backed global intelligence map.
   Country activity is rendered only when the API returns source-supplied country attribution.
   Indicators are intelligence records, not confirmed attacks. */
(function () {
  'use strict';
  var el = function (id) { return document.getElementById(id); };
  var mapNode = el('global-map');
  var statusNode = el('global-map-status');
  if (!mapNode || !statusNode) return;
  var apiBase = window.TIP_CONFIG && window.TIP_CONFIG.API_BASE;
  var countriesByCode = {};
  var countriesByName = {};
  var worldLayer = null;
  var locationLayer = null;
  var map = null;
  var refreshTimer = null;
  var selectedCountry = null;
  var lastSummary = null;

  function status(message) { statusNode.textContent = message; }
  function api(path) {
    if (!apiBase) return Promise.reject(new Error('API endpoint is not configured'));
    return fetch(apiBase.replace(/\/$/, '') + path, { headers: { accept: 'application/json' }, cache: 'no-store' })
      .then(function (response) { if (!response.ok) throw new Error('HTTP ' + response.status); return response.json(); });
  }
  function number(value) { return Number(value || 0).toLocaleString(); }
  function date(value) { return value ? new Date(value).toLocaleString() : 'Not available'; }
  function safeText(value) { return String(value == null ? '' : value); }
  function countryCode(properties) {
    properties = properties || {};
    return String(properties.ISO_A2 || properties.iso_a2 || properties.ISO_A3 || properties.iso_a3 || properties.ADM0_A3 || '').toUpperCase();
  }
  function styleFor(feature) {
    var code = countryCode(feature.properties);
    var props = feature.properties || {};
    var name = String(props.name || props.NAME || props.ADMIN || '').toLowerCase();
    var item = countriesByCode[code] || countriesByName[name];
    if (!item) return { color: '#39718b', weight: 0.75, opacity: 0.8, fillColor: '#12334a', fillOpacity: 0.76 };
    var max = Math.max(1, Number(item.count || 1));
    var intensity = Math.min(0.78, 0.28 + Math.log10(max + 1) * 0.16);
    return { color: '#6bd9ee', weight: 1, opacity: 0.95, fillColor: '#16a6b8', fillOpacity: intensity };
  }
  function showCountry(name, code) {
    var item = countriesByCode[code] || countriesByName[String(name || '').toLowerCase()];
    selectedCountry = name;
    var panel = el('global-country-summary');
    if (!panel) return;
    panel.textContent = item
      ? name + ': ' + number(item.count) + ' source-attributed indicators (' + (item.country_name || item.country_code) + '). This is source-supplied country attribution, not confirmed attack location.'
      : name + ': no source-supplied country attribution is currently available in D1. No activity is inferred.';
  }
  function renderEvents(data) {
    var node = el('global-recent-events');
    if (!node) return;
    var events = data && data.events || [];
    node.textContent = '';
    if (!events.length) {
      var empty = document.createElement('p');
      empty.className = 'global-events-empty';
      empty.textContent = 'No stored indicators were returned for this filter.';
      node.appendChild(empty);
      return;
    }
    events.slice(0, 8).forEach(function (event) {
      var row = document.createElement('article');
      row.className = 'global-event-row';
      var top = document.createElement('div');
      top.className = 'global-event-top';
      var type = document.createElement('strong');
      type.textContent = safeText(event.indicator_type).toUpperCase();
      var source = document.createElement('span');
      source.textContent = safeText(event.source_name || event.source_key);
      top.appendChild(type); top.appendChild(source);
      var value = document.createElement('code');
      value.textContent = safeText(event.indicator_value);
      var meta = document.createElement('small');
      meta.textContent = safeText(event.category || 'intelligence') + ' · Last seen: ' + date(event.last_seen);
      row.appendChild(top); row.appendChild(value); row.appendChild(meta);
      if (event.source_reference) {
        var link = document.createElement('a');
        link.href = event.source_reference;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = 'Source reference';
        row.appendChild(link);
      }
      node.appendChild(row);
    });
  }
  function renderLocations(data) {
    if (!locationLayer) return;
    locationLayer.clearLayers();
    var locations = data && data.locations || [];
    locations.forEach(function (item) {
      var lat = Number(item.latitude), lon = Number(item.longitude);
      if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) return;
      var count = Number(item.indicator_count || 1);
      var marker = L.circleMarker([lat, lon], {
        radius: Math.max(5, Math.min(13, 4 + Math.log2(count + 1) * 1.5)),
        color: '#8df3ff', weight: 1.2, opacity: 0.95,
        fillColor: '#18c8e5', fillOpacity: 0.72
      });
      var title = [item.city, item.region, item.country_name].filter(Boolean).join(', ') || item.country_code || 'Unknown infrastructure location';
      var popup = document.createElement('div');
      var heading = document.createElement('strong');
      heading.textContent = title;
      var details = document.createElement('p');
      details.textContent = number(item.ip_count) + ' public IPs · ' + number(count) +
        ' linked threat indicators · ' + (item.country_code || 'Country unavailable');
      var note = document.createElement('small');
      note.textContent = 'Approximate IP network infrastructure location, not attacker origin.';
      popup.appendChild(heading); popup.appendChild(details); popup.appendChild(note);
      marker.bindPopup(popup);
      var tooltip = document.createElement('span');
      tooltip.textContent = title + ' · ' + number(count) + ' indicators';
      marker.bindTooltip(tooltip, { direction: 'top', className: 'tip-map-tooltip' });
      marker.addTo(locationLayer);
    });
    var countryNode = el('global-country-summary');
    if (countryNode) {
      var totalIps = locations.reduce(function (sum, item) { return sum + Number(item.ip_count || 0); }, 0);
      var totalIndicators = locations.reduce(function (sum, item) { return sum + Number(item.indicator_count || 0); }, 0);
      countryNode.textContent = locations.length
        ? number(locations.length) + ' mapped infrastructure clusters · ' + number(totalIps) +
          ' public IPs · ' + number(totalIndicators) + ' linked indicators. Locations describe hosting/network infrastructure, not attacker origins.'
        : 'DNS/IP enrichment is running. No public IP infrastructure locations have been geolocated yet.';
    }
    if (locations.length) status('Live D1 layer · ' + locations.length + ' infrastructure clusters');
  }
  function renderSummary(data) {
    lastSummary = data;
    var totalNode = el('global-feed-total');
    var detailNode = el('global-feed-detail');
    var sourcesNode = el('global-feed-sources');
    var cveNode = el('global-cve-total');
    var updatedNode = el('global-feed-updated');
    var total = (data.totals || []).reduce(function (sum, item) { return sum + Number(item.count || 0); }, 0);
    if (totalNode) totalNode.textContent = number(total) + ' stored intelligence records';
    if (detailNode) detailNode.textContent = number(data.last_24h && data.last_24h.count) + ' records updated in the last 24 hours · ' + number(data.enrichment && data.enrichment.geolocated_ips) + ' public IPs geolocated · Latest: ' + date(data.last_24h && data.last_24h.latest);
    if (sourcesNode) {
      var sources = data.sources || [];
      var active = sources.filter(function (item) { return item.status === 'available'; }).length;
      sourcesNode.textContent = active + ' of ' + sources.length + ' configured sources responding' +
        (sources.length ? ' · ' + sources.map(function (item) { return item.source_name + ': ' + item.status; }).join(' · ') : '');
    }
    if (cveNode) {
      var cves = (data.totals || []).filter(function (item) { return item.indicator_type === 'cve'; })[0];
      cveNode.textContent = number(cves && cves.count);
    }
    if (updatedNode) updatedNode.textContent = 'Summary refreshed ' + date(data.generated_at);
  }
  function refresh() {
    return Promise.all([
      api('/api/global/summary').then(renderSummary),
      api('/api/global/countries').then(function (data) {
        countriesByCode = {};
        countriesByName = {};
        (data.countries || []).forEach(function (item) {
          if (item.country_code) countriesByCode[String(item.country_code).toUpperCase()] = item;
          if (item.country_name) countriesByName[String(item.country_name).toLowerCase()] = item;
        });
        if (worldLayer) worldLayer.setStyle(styleFor);
        var count = Object.keys(countriesByCode).length;
        var countryNode = el('global-country-summary');
        if (countryNode && !selectedCountry) countryNode.textContent = count
          ? number(count) + ' countries have source-supplied attribution.'
          : 'No country attribution is currently present in the collected feeds. The map will remain geographically neutral rather than inventing locations.';
        if (count) status('Country boundaries loaded · ' + count + ' countries with source-supplied attribution');
      }),
      api('/api/global/events?limit=8' + (el('global-event-filter') && el('global-event-filter').value ? '&type=' + encodeURIComponent(el('global-event-filter').value) : ''))
        .then(renderEvents),
      api('/api/global/locations').then(renderLocations)
    ]).catch(function () {
      var detail = el('global-feed-detail');
      if (detail && !lastSummary) detail.textContent = 'The D1 intelligence API could not be reached. Map boundaries may still load independently.';
      var eventNode = el('global-recent-events');
      if (eventNode && !eventNode.childNodes.length) eventNode.textContent = 'Recent indicator data is temporarily unavailable.';
    });
  }
  function unavailable(message) {
    status(message || 'Geographic reference data is currently unavailable.');
    mapNode.classList.add('map-unavailable');
  }
  if (el('global-event-filter')) {
    el('global-event-filter').addEventListener('change', function () {
      api('/api/global/events?limit=8' + (this.value ? '&type=' + encodeURIComponent(this.value) : ''))
        .then(renderEvents).catch(function () { renderEvents({ events: [] }); });
    });
  }
  if (el('global-refresh-button')) el('global-refresh-button').addEventListener('click', function () {
    var button = this;
    button.disabled = true;
    status('Refreshing D1 intelligence…');
    refresh().finally(function () { button.disabled = false; status('Map refreshed · geographic activity depends on source attribution'); });
  });
  if (typeof L === 'undefined' || typeof topojson === 'undefined') {
    unavailable('Map libraries unavailable · retry after refresh');
    return;
  }
  map = L.map(mapNode, {
    center: [18, 0], zoom: 1.45, minZoom: 1, maxZoom: 5,
    zoomSnap: 0.25, worldCopyJump: true, scrollWheelZoom: false, attributionControl: true
  });
  map.attributionControl.setPrefix(false).addAttribution('Map data: Natural Earth · World Atlas');
  locationLayer = L.layerGroup().addTo(map);
  var grid = L.layerGroup().addTo(map);
  for (var lon = -150; lon <= 180; lon += 30) L.polyline([[-78, lon], [82, lon]], { color: '#24465c', weight: 0.45, opacity: 0.48, interactive: false }).addTo(grid);
  for (var lat = -60; lat <= 60; lat += 30) L.polyline([[lat, -180], [lat, 180]], { color: '#24465c', weight: 0.45, opacity: 0.48, interactive: false }).addTo(grid);
  status('Loading country boundaries and D1 intelligence…');
  refresh();
  fetch('https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json', { mode: 'cors' })
    .then(function (response) { if (!response.ok) throw new Error('HTTP ' + response.status); return response.json(); })
    .then(function (world) {
      var collection = topojson.feature(world, world.objects.countries);
      worldLayer = L.geoJSON(collection, {
        style: styleFor,
        onEachFeature: function (feature, layer) {
          var props = feature.properties || {};
          var name = props.name || props.NAME || props.ADMIN || 'Country / territory';
          var code = countryCode(props);
          layer.bindTooltip(name, { sticky: true, direction: 'top', className: 'tip-map-tooltip' });
          layer.on({
            mouseover: function () { layer.setStyle({ color: '#79e3f4', weight: 1.35, opacity: 1, fillColor: '#1d6681', fillOpacity: 0.92 }); if (layer.bringToFront) layer.bringToFront(); },
            mouseout: function () { if (worldLayer) worldLayer.resetStyle(layer); },
            click: function () {
              showCountry(name, code);
              status('Selected ' + name + ' · source-supplied attribution only');
              try { map.fitBounds(layer.getBounds(), { padding: [24, 24], maxZoom: 3 }); } catch (e) {}
            }
          });
        }
      }).addTo(map);
      map.fitBounds(worldLayer.getBounds(), { padding: [16, 16] });
      // Remove the static SVG placeholder once the interactive map is ready;
      // otherwise both world maps appear stacked in the same frame.
      if (mapNode.parentNode) mapNode.parentNode.classList.add('map-ready');
      status('Country boundaries loaded · selecting a country shows available attribution');
      window.setTimeout(function () { map.invalidateSize(); }, 80);
    })
    .catch(function () { unavailable('Country boundaries could not be loaded · D1 feed remains separate'); });
  window.addEventListener('resize', function () { window.setTimeout(function () { map.invalidateSize(); }, 80); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) map.invalidateSize(); });
  refreshTimer = window.setInterval(refresh, 5 * 60 * 1000);
  window.addEventListener('beforeunload', function () { if (refreshTimer) window.clearInterval(refreshTimer); });
})();