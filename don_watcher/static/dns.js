'use strict';
/* AdGuard Home DNS section of the Network tab, and the per-device DNS view. Uses helpers from app.js and integrations.js. */

const fmtCount = (n) => (n == null ? '—' : n >= 10000 ? `${(n / 1000).toFixed(n >= 100000 ? 0 : 1)}k` : n.toLocaleString());
const blockedPct = (b, t) => (t ? `${Math.round((100 * b) / t)}%` : '—');

function dnsBars(values, blocked, labels) {
  if (!values.length) return '<p class="muted chart-empty">No queries in this range yet.</p>';
  const W = 600, H = 120, pad = 18;
  const max = Math.max(1, ...values);
  const bw = (W - 8) / values.length;
  const bars = values.map((v, i) => {
    const x = 4 + i * bw, h = ((H - pad) * v) / max, hb = ((H - pad) * (blocked[i] || 0)) / max;
    const tip = `${labels[i]}: ${v.toLocaleString()} queries, ${(blocked[i] || 0).toLocaleString()} blocked`;
    return `<g><title>${esc(tip)}</title><rect class="bar-all" x="${x + 0.5}" y="${H - pad - h}" width="${Math.max(1, bw - 1.5)}" height="${h}"/>
      <rect class="bar-blocked" x="${x + 0.5}" y="${H - pad - hb}" width="${Math.max(1, bw - 1.5)}" height="${hb}"/></g>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" class="dns-bars" role="img" aria-label="Queries per hour">${bars}
      <text x="4" y="${H - 3}" class="c-label">${esc(labels[0])}</text><text x="${W - 4}" y="${H - 3}" text-anchor="end" class="c-label">${esc(labels[labels.length - 1])}</text></svg>
    <div class="legend"><span><i class="bar-all"></i>All queries</span><span><i class="bar-blocked"></i>Blocked</span></div>`;
}

function domainList(rows, blocked) {
  if (!rows.length) return `<p class="muted pad">${blocked ? 'Nothing blocked.' : 'No lookups yet.'}</p>`;
  const max = Math.max(...rows.map((r) => r.n));
  return `<div class="domain-list">${rows.map((r) => `<div class="domain-row" title="${esc(r.domain)}">
      <span class="domain-bar ${blocked ? 'blocked' : ''}" style="width:${((100 * r.n) / max).toFixed(1)}%"></span>
      <span class="domain-name">${esc(r.domain)}</span>
      <span class="muted nowrap">${fmtCount(r.n)}${r.clients > 1 ? ` · ${r.clients} devices` : ''}</span>
    </div>`).join('')}</div>`;
}

function dnsSection(d) {
  if (!d) return '';
  if (!d.integration.configured) return setupCard('adguard');
  const s = d.stats || {};
  const devs = d.devices;
  const hours = (s.series_queries || []).length;
  const labels = Array.from({ length: hours }, (_, i) => (i === hours - 1 ? 'now' : `${hours - 1 - i}h ago`));
  const q24 = devs.reduce((a, r) => a + (r.total_24h || 0), 0);
  const b24 = devs.reduce((a, r) => a + (r.blocked_24h || 0), 0);
  return `
    <div class="dns-block">
    ${integrationHeader('adguard', d.integration, s.version ? `AdGuard Home ${s.version}` : '')}
    ${activeAlerts(d.active)}
    <div class="tiles">
      <div class="tile"><div class="tile-label">Queries (AdGuard, ${esc(s.time_units === 'days' ? 'period' : '24h')})</div><div class="tile-value">${fmtCount(s.queries)}</div></div>
      <div class="tile ${s.blocked ? 'down' : 'down zero'}"><div class="tile-label">Blocked</div><div class="tile-value">${fmtCount(s.blocked)} <span class="muted small">${blockedPct(s.blocked, s.queries)}</span></div></div>
      <div class="tile ${(s.avg_ms || 0) >= 100 ? 'down' : ''}"><div class="tile-label">Avg response</div><div class="tile-value">${s.avg_ms != null ? `${s.avg_ms} ms` : '—'}</div></div>
      <div class="tile ${s.protection === false ? 'down' : 'up'}"><div class="tile-label">Protection</div><div class="tile-value">${s.protection === false ? 'Off' : 'On'}</div></div>
    </div>
    ${hours ? `<div class="card chart pad">${dnsBars(s.series_queries, s.series_blocked || [], labels)}</div>` : ''}
    <div class="dns-cols">
      <div><h4>Most blocked <span class="muted">· 7 days</span></h4><div class="card">${domainList(d.top_blocked, true)}</div></div>
      <div><h4>Most looked up <span class="muted">· 7 days, allowed</span></h4><div class="card">${domainList(d.top_allowed, false)}</div></div>
    </div>
    <h4>DNS by device <span class="muted">· ${devs.length} device${devs.length === 1 ? '' : 's'}, ${fmtCount(q24)} queries in 24h, ${blockedPct(b24, q24)} blocked</span></h4>
    <div class="card table-wrap"><table class="table dns-devices">
      <thead><tr><th>Device</th><th>Queries 24h</th><th>Blocked 24h</th><th class="hide-sm">7 days</th><th class="hide-sm">Last query</th></tr></thead>
      <tbody>${devs.map((r) => `<tr class="clickable" data-dns="${esc(r.client)}">
        <td><strong>${esc(r.name)}</strong>${r.name !== (r.ip || r.client) ? `<div class="muted small">${esc(r.unifi ? `${r.ip} · ${r.client}` : r.ip || r.client)}</div>` : ''}</td>
        <td>${fmtCount(r.total_24h)}</td>
        <td class="${r.total_24h && r.blocked_24h / r.total_24h >= 0.4 ? 'text-warn' : ''}">${fmtCount(r.blocked_24h)} <span class="muted">${blockedPct(r.blocked_24h, r.total_24h)}</span></td>
        <td class="hide-sm muted">${fmtCount(r.total)} · ${blockedPct(r.blocked, r.total)} blocked</td>
        <td class="hide-sm muted nowrap">${r.last_seen ? fmtAgo(r.last_seen) : '—'}</td></tr>`).join('')
        || '<tr><td colspan="5" class="muted">No queries read yet. They appear after the next poll.</td></tr>'}</tbody>
    </table></div>
    ${eventLog(d.events)}
    </div>`;
}

async function openDnsDetail(key) {
  state.dnsKey = key;
  state.dnsHours = state.dnsHours || 24 * 7;
  state.dnsBlockedOnly = false;
  $('#dns-body').innerHTML = '<p class="muted">Loading…</p>';
  $('#dns-detail').showModal();
  try { await loadDnsDetail(); } catch (e) { toast(e.message, 'bad'); }
}

async function loadDnsDetail() {
  const key = encodeURIComponent(state.dnsKey);
  const d = await api(`/api/adguard/clients/${key}?hours=${state.dnsHours}`);
  const byHour = Object.fromEntries(d.series.map((r) => [r.hour, r]));
  const span = state.dnsHours;
  // Group into at most ~84 bars so a week reads as 2-hour buckets.
  const group = Math.max(1, Math.ceil(span / 84));
  const vals = [], blk = [], labels = [];
  for (let h = d.first_hour; h < d.first_hour + span; h += group) {
    let t = 0, b = 0;
    for (let k = h; k < h + group; k++) { t += byHour[k]?.total || 0; b += byHour[k]?.blocked || 0; }
    vals.push(t); blk.push(b);
    labels.push(new Date(h * 3600 * 1000).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }));
  }
  const total = d.series.reduce((a, r) => a + r.total, 0);
  const blocked = d.series.reduce((a, r) => a + r.blocked, 0);
  $('#dns-body').innerHTML = `
    <div class="detail-head">
      <div><h3>${esc(d.name)}</h3><div class="muted">${esc([d.ip, d.client !== d.ip ? d.client : '', d.adguard_name && d.adguard_name !== d.name ? `AdGuard: ${d.adguard_name}` : ''].filter(Boolean).join(' · '))}</div></div>
      <span class="spacer"></span>
      <button class="icon-btn" data-act="close" aria-label="Close">✕</button>
    </div>
    <div class="stat-grid">
      <div class="stat"><div class="l">Queries</div><div class="v">${fmtCount(total)}</div></div>
      <div class="stat"><div class="l">Blocked</div><div class="v">${fmtCount(blocked)} <span class="muted small">${blockedPct(blocked, total)}</span></div></div>
      <div class="stat"><div class="l">Domains allowed</div><div class="v">${d.allowed.length >= 25 ? '25+' : d.allowed.length}</div></div>
      <div class="stat"><div class="l">Domains blocked</div><div class="v">${d.blocked.length >= 25 ? '25+' : d.blocked.length}</div></div>
    </div>
    <div class="chart-head">
      <h4>Queries per ${group === 1 ? 'hour' : `${group} hours`}</h4>
      <div class="seg small">${[[24, '24h'], [72, '3d'], [168, '7d']].map(([h, l]) => `<button type="button" data-dns-hours="${h}" class="${h === span ? 'active' : ''}">${l}</button>`).join('')}</div>
    </div>
    <div class="chart">${dnsBars(vals, blk, labels)}</div>
    <div class="dns-cols">
      <div><h4>Blocked</h4><div class="card">${domainList(d.blocked, true)}</div></div>
      <div><h4>Allowed</h4><div class="card">${domainList(d.allowed, false)}</div></div>
    </div>
    <div class="chart-head">
      <h4>Latest queries <span class="muted">· live from AdGuard</span></h4>
      <div class="seg small"><button type="button" data-dns-filter="all" class="${state.dnsBlockedOnly ? '' : 'active'}">All</button><button type="button" data-dns-filter="blocked" class="${state.dnsBlockedOnly ? 'active' : ''}">Blocked</button></div>
    </div>
    <div id="dns-log" class="card table-wrap"><p class="muted pad">Loading…</p></div>`;
  loadDnsLog();
}

async function loadDnsLog() {
  const el = $('#dns-log');
  try {
    const d = await api(`/api/adguard/clients/${encodeURIComponent(state.dnsKey)}/log${state.dnsBlockedOnly ? '?blocked=1' : ''}`);
    el.innerHTML = d.entries.length ? `<table class="table dns-log"><tbody>${d.entries.map((e) => `<tr>
        <td class="nowrap muted">${e.time ? new Date(e.time * 1000).toLocaleTimeString() : ''}</td>
        <td class="wrap-any"><strong>${esc(e.domain)}</strong> <span class="muted">${esc(e.type)}</span>${e.rule ? `<div class="muted small">${esc(e.rule)}</div>` : ''}</td>
        <td class="nowrap"><span class="pill ${e.blocked ? 'down' : e.reason.startsWith('Rewritten') ? 'pending' : 'up'}">${esc(e.blocked ? 'Blocked' : e.reason.startsWith('Rewritten') ? 'Rewritten' : 'Allowed')}</span></td>
        <td class="nowrap muted hide-sm">${e.cached ? 'cached' : `${e.ms} ms`}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted pad">No recent queries from this device in AdGuard’s log.</p>';
  } catch (e) {
    el.innerHTML = `<p class="error pad">${esc(e.message)}</p>`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  $('#view-network').addEventListener('click', (e) => {
    const key = e.target.closest('[data-dns]')?.dataset.dns;
    if (key) openDnsDetail(key);
  });
  $('#dns-detail').addEventListener('click', (e) => {
    if (e.target === $('#dns-detail') || e.target.closest('[data-act=close]')) return $('#dns-detail').close();
    const hours = e.target.closest('[data-dns-hours]')?.dataset.dnsHours;
    if (hours) {
      state.dnsHours = Number(hours);
      return loadDnsDetail().catch((err) => toast(err.message, 'bad'));
    }
    const filter = e.target.closest('[data-dns-filter]')?.dataset.dnsFilter;
    if (filter) {
      state.dnsBlockedOnly = filter === 'blocked';
      for (const b of $$('[data-dns-filter]')) b.classList.toggle('active', b.dataset.dnsFilter === filter);
      loadDnsLog();
    }
  });
});
