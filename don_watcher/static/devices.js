'use strict';
/* UniFi device cards and the device detail view on the Network tab. Uses helpers from app.js and integrations.js. */

const mbps = (bytesPerSec) => (bytesPerSec == null ? '—' : `${((bytesPerSec * 8) / 1e6).toFixed(bytesPerSec * 8 >= 1e8 ? 0 : 1)} Mb/s`);
const linkSpeed = (s) => (!s ? '—' : s >= 1000 ? `${s / 1000} Gb/s` : `${s} Mb/s`);

function devFacts(i) {
  if (!i) return '';
  const facts = [];
  if (i.kind === 'Gateway') {
    for (const w of i.wan || []) facts.push(`${esc(w.name)} ${w.up ? esc(w.ip || 'up') : '<span class="text-bad">down</span>'}`);
    if (i.download != null) facts.push(`↓${Math.round(i.download)} ↑${Math.round(i.upload)} Mb/s`);
  }
  if (i.kind === 'Switch' || (i.kind === 'Gateway' && i.ports)) facts.push(`${i.ports_up}/${i.ports} ports up`);
  if (i.poe_max) facts.push(`PoE ${Math.round(i.poe_used || 0)}/${Math.round(i.poe_max)} W`);
  if (i.kind === 'Access point' && i.radios?.length) facts.push(esc(i.radios.join(' / ')));
  if (i.clients != null) facts.push(`${i.clients} client${i.clients === 1 ? '' : 's'}`);
  if (i.uptime) facts.push(`up ${fmtDur(i.uptime)}`);
  return `<div class="dev-facts">${facts.map((f) => `<span>${f}</span>`).join('')}</div>
    <div class="dev-facts muted">${i.version ? `<span>Firmware ${esc(i.version)}</span>` : ''}${i.upgradable ? '<span class="tag tag-warn">update available</span>' : ''}${i.temp != null ? `<span>${Math.round(i.temp)}°C</span>` : ''}</div>`;
}

function devCard(x) {
  const mac = (x.mac || '').toLowerCase();
  return `<div class="card dev ${x.info ? 'clickable' : ''}" ${x.info ? `data-dev-mac="${esc(mac)}"` : ''}>
    <span class="dot ${x.state === 'ONLINE' ? 'up' : 'down'}"></span>
    <div class="grow"><strong>${esc(x.name)}</strong>
      <div class="muted small">${esc([x.info?.kind, x.model, x.ip].filter(Boolean).join(' · '))}${x.state !== 'ONLINE' ? ` · ${esc(x.state)}` : ''}</div>
      ${devFacts(x.info)}
    </div>
  </div>`;
}

async function openDeviceDetail(mac) {
  $('#dev-body').innerHTML = '<p class="muted">Loading…</p>';
  $('#dev-detail').showModal();
  try {
    renderDeviceDetail(await api(`/api/unifi/devices/${mac}`));
  } catch (e) {
    $('#dev-body').innerHTML = `<div class="detail-head"><span class="spacer"></span><button class="icon-btn" data-act="close" aria-label="Close">✕</button></div><p class="error">${esc(e.message)}</p>`;
  }
}

function portGrid(ports) {
  return `<div class="port-grid">${ports.map((p) => {
    const cls = !p.up ? 'off' : p.speed && p.speed < 1000 ? 'slow' : 'on';
    const who = p.clients.map((c) => c.name).join(', ');
    const tip = `${p.name}: ${p.up ? linkSpeed(p.speed) : 'no link'}${p.poe ? ` · PoE ${p.poe} W` : ''}${who ? ` · ${who}` : ''}`;
    return `<div class="port ${cls}" title="${esc(tip)}"><span>${p.port}</span>${p.poe ? '<i>⚡</i>' : ''}${p.uplink ? '<b>↑</b>' : ''}</div>`;
  }).join('')}</div>
  <div class="legend"><span><i class="port-key on"></i>1 Gb/s+</span><span><i class="port-key slow"></i>100 Mb/s or less</span><span><i class="port-key off"></i>No link</span><span>⚡ PoE</span><span>↑ uplink</span></div>`;
}

function renderDeviceDetail(d) {
  const stat = (l, v) => `<div class="stat"><div class="l">${l}</div><div class="v small">${v}</div></div>`;
  const up = d.uplink || {};
  const uplink = up.type === 'wireless' ? 'Wireless mesh'
    : up.speed ? `${linkSpeed(up.speed)}${up.full_duplex === false ? ' half duplex' : ''}${up.device ? ` to ${esc(up.device)}${up.port ? ` port ${up.port}` : ''}` : ''}` : '—';
  const sections = [];

  if (d.wans?.length) {
    sections.push(`<h4>Internet</h4><div class="card table-wrap"><table class="table">
      <thead><tr><th>WAN</th><th>IP</th><th>Link</th><th>↓ / ↑ now</th><th class="hide-sm">Gateway · DNS</th></tr></thead>
      <tbody>${d.wans.map((w) => `<tr><td><span class="dot ${w.up ? 'up' : 'down'}"></span> <strong>${esc(w.name)}</strong></td>
        <td>${esc(w.ip || '—')}</td><td>${linkSpeed(w.speed)}</td><td class="nowrap">${mbps(w.rx_rate)} / ${mbps(w.tx_rate)}</td>
        <td class="hide-sm muted">${esc([w.gateway, (w.dns || []).join(', ')].filter(Boolean).join(' · ') || '—')}</td></tr>`).join('')}</tbody></table></div>
      ${d.speedtest && d.speedtest.download != null ? `<p class="muted">Last speed test${d.speedtest.when ? ` (${fmtAgo(d.speedtest.when)})` : ''}:
        <strong>↓ ${Math.round(d.speedtest.download)} Mb/s</strong> · <strong>↑ ${Math.round(d.speedtest.upload)} Mb/s</strong> · ${d.speedtest.latency ?? '?'} ms latency</p>` : ''}`);
  }
  if (d.radios?.length) {
    sections.push(`<h4>Radios</h4><div class="card table-wrap"><table class="table">
      <thead><tr><th>Band</th><th>Channel</th><th class="hide-sm">Width</th><th class="hide-sm">Power</th><th>Busy</th><th>Clients</th></tr></thead>
      <tbody>${d.radios.map((r) => `<tr><td class="nowrap"><strong>${esc(r.band)}</strong></td><td>${esc(r.channel ?? '—')}</td>
        <td class="hide-sm">${r.width ? `${r.width} MHz` : '—'}</td><td class="hide-sm">${esc(r.power_mode || '—')}${r.tx_power ? ` · ${r.tx_power} dBm` : ''}</td>
        <td>${meter(r.utilisation, 70)}</td><td>${r.clients}${r.satisfaction != null ? ` <span class="muted">· ${Math.round(r.satisfaction)}%</span>` : ''}</td></tr>`).join('')}</tbody></table></div>`);
  }
  if (d.ssids?.length) {
    sections.push(`<h4>SSIDs on this AP</h4><div class="card table-wrap"><table class="table">
      <thead><tr><th>SSID</th><th>Band</th><th>Clients</th><th>Experience</th></tr></thead>
      <tbody>${d.ssids.map((v) => `<tr><td><strong>${esc(v.essid)}</strong></td><td>${esc(v.band)}</td><td>${v.clients}</td>
        <td>${v.satisfaction != null ? `${Math.round(v.satisfaction)}%` : '—'}</td></tr>`).join('')}</tbody></table></div>`);
  }
  if (d.wifi_clients?.length) {
    sections.push(`<h4>Wi-Fi clients <span class="muted">· ${d.wifi_clients.length}</span></h4><div class="card table-wrap"><table class="table">
      <thead><tr><th>Device</th><th>Signal</th><th class="hide-sm">SSID</th><th>Band</th><th class="hide-sm">Rate</th></tr></thead>
      <tbody>${[...d.wifi_clients].sort((a, b) => (a.signal ?? 0) - (b.signal ?? 0)).map((c) => `<tr><td><strong>${esc(c.name)}</strong></td>
        <td class="nowrap ${c.signal != null && c.signal <= -75 ? 'text-warn' : ''}">${c.signal != null ? `${c.signal} dBm` : '—'}</td>
        <td class="hide-sm">${esc(c.essid)}</td><td class="nowrap">${esc(c.band || '')}${c.proto ? ` <span class="muted">${esc(c.proto)}</span>` : ''}</td>
        <td class="hide-sm nowrap">${c.tx_rate ? `${Math.round(c.tx_rate / 1000)} Mb/s` : '—'}</td></tr>`).join('')}</tbody></table></div>`);
  }
  if (d.ports?.length) {
    sections.push(`<h4>Ports <span class="muted">· ${d.ports_up} of ${d.ports.length} connected${d.poe_max ? ` · PoE ${d.poe_used ?? 0} of ${d.poe_max} W` : ''}</span></h4>
      ${portGrid(d.ports)}
      <div class="card table-wrap"><table class="table ports">
      <thead><tr><th>Port</th><th>Link</th><th>Connected</th><th class="hide-sm">PoE</th><th class="hide-sm">↓ / ↑ now</th><th class="hide-sm">Errors</th></tr></thead>
      <tbody>${d.ports.map((p) => `<tr class="${p.up ? '' : 'muted-row'}">
        <td class="nowrap"><strong>${p.port}</strong> <span class="muted">${esc(p.name)}</span>${p.uplink ? ' <span class="tag">uplink</span>' : ''}</td>
        <td class="nowrap ${p.up && (p.speed < 1000 || p.full_duplex === false) ? 'text-warn' : ''}">${p.up ? `${linkSpeed(p.speed)}${p.full_duplex === false ? ' half' : ''}` : 'No link'}</td>
        <td>${p.clients.length ? esc(p.clients.map((c) => c.name).join(', ')) : '<span class="muted">—</span>'}</td>
        <td class="hide-sm nowrap">${p.poe ? `${p.poe} W` : p.poe_capable ? `<span class="muted">${p.poe_on ? 'on, idle' : 'off'}</span>` : '<span class="muted">—</span>'}</td>
        <td class="hide-sm nowrap">${p.up ? `${mbps(p.rx_rate)} / ${mbps(p.tx_rate)}` : ''}</td>
        <td class="hide-sm ${p.errors >= 1000 ? 'text-warn' : 'muted'}">${p.errors ? p.errors.toLocaleString() : '0'}</td></tr>`).join('')}</tbody></table></div>`);
  }

  $('#dev-body').innerHTML = `
    <div class="detail-head">
      <span class="dot ${d.online ? 'up' : 'down'}"></span>
      <div><h3>${esc(d.name)}</h3><div class="muted">${esc([d.kind, d.model, d.ip].filter(Boolean).join(' · '))}</div></div>
      <span class="spacer"></span>
      <button class="icon-btn" data-act="close" aria-label="Close">✕</button>
    </div>
    ${d.upgradable ? `<div class="card alert-list"><div class="alert-row"><span class="dot pending"></span><div><strong>Firmware update available${d.upgrade_to ? `: ${esc(d.upgrade_to)}` : ''}</strong>
      <div class="muted">Running ${esc(d.version)}. Update it from UniFi Devices at a quiet time, since it restarts.</div></div></div></div>` : ''}
    <div class="stat-grid">
      ${stat('Firmware', esc(d.version || '—'))}
      ${stat('Uptime', d.uptime ? fmtDur(d.uptime) : '—')}
      ${stat('Clients', d.clients ?? '—')}
      ${stat('Uplink', uplink)}
      ${stat('Traffic ↓ / ↑', `${mbps(d.rx_rate)} / ${mbps(d.tx_rate)}`)}
      ${stat('CPU / memory', d.cpu != null ? `${Math.round(d.cpu)}% / ${Math.round(d.mem ?? 0)}%` : '—')}
      ${d.temp != null ? stat('Temperature', `${Math.round(d.temp)}°C`) : ''}
      ${stat('MAC', esc(d.mac))}
      ${d.serial ? stat('Serial', esc(d.serial)) : ''}
    </div>
    ${sections.join('')}`;
}

document.addEventListener('DOMContentLoaded', () => {
  $('#view-network').addEventListener('click', (e) => {
    const mac = e.target.closest('[data-dev-mac]')?.dataset.devMac;
    if (mac) openDeviceDetail(mac);
  });
  $('#dev-detail').addEventListener('click', (e) => {
    if (e.target === $('#dev-detail') || e.target.closest('[data-act=close]')) $('#dev-detail').close();
  });
});
