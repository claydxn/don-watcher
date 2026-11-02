'use strict';

const $ = (sel) => document.querySelector(sel);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const STATUS = { up: 'Operational', down: 'Down', paused: 'Maintenance', pending: 'Checking' };

function fmtDur(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${Math.max(m, 1)}m`;
}

function dayBar(days, today) {
  return days.map((d, i) => {
    const date = new Date((today - 89 + i) * 86400000).toLocaleDateString([], { month: 'short', day: 'numeric', timeZone: 'UTC' });
    if (!d || !d[1]) return `<i class="day" title="${date}: no data"></i>`;
    const p = (100 * d[0]) / d[1];
    const cls = p >= 99.9 ? 'ok' : p >= 95 ? 'warn' : 'bad';
    return `<i class="day ${cls}" title="${date}: ${p.toFixed(2)}% uptime"></i>`;
  }).join('');
}

async function load() {
  let d;
  try {
    const res = await fetch('/api/public/status');
    d = await res.json();
  } catch {
    $('#updated').textContent = 'failed to refresh';
    return;
  }
  document.title = `${d.title} status`;
  $('#title').textContent = d.title;

  const ms = d.monitors;
  const down = ms.filter((m) => m.status === 'down').length;
  const banner = $('#banner');
  if (!ms.length) {
    banner.className = 'banner none';
    banner.textContent = 'No services are published on this status page yet.';
  } else if (!down) {
    banner.className = 'banner';
    banner.textContent = 'All systems operational';
  } else {
    banner.className = `banner ${down === ms.length ? 'down' : 'partial'}`;
    banner.textContent = down === ms.length ? 'Major outage' : `${down} of ${ms.length} services are having problems`;
  }
  $('#logo').className = `logo ${down ? 'down' : ''}`;

  const groups = new Map();
  for (const m of ms) {
    const g = m.group || 'Services';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(m);
  }
  $('#groups').innerHTML = [...groups].map(([name, list]) => `
    <div class="group">
      ${groups.size > 1 || name !== 'Services' ? `<h2>${esc(name)}</h2>` : ''}
      <div class="card">${list.map((m) => `
        <div class="svc">
          <div class="svc-head">
            <span class="dot ${m.status}"></span>
            <span class="name">${esc(m.name)}</span>
            <span class="pill ${m.status}">${STATUS[m.status] || m.status}</span>
            <span class="uptime">${m.uptime == null ? '—' : `${m.uptime.toFixed(2)}% uptime`}</span>
          </div>
          <div class="days">${dayBar(m.days, d.today)}</div>
          <div class="days-legend"><span>90 days ago</span><span>Today</span></div>
        </div>`).join('')}
      </div>
    </div>`).join('');

  $('#incidents').innerHTML = d.incidents.length ? `
    <h2>Recent incidents</h2>
    <div class="card">${d.incidents.map((i) => `
      <div class="inc">
        <strong>${esc(i.name)}</strong>
        <span class="muted">${new Date(i.started * 1000).toLocaleString()}</span>
        <span class="spacer"></span>
        ${i.ended ? `<span class="pill up">Resolved after ${fmtDur(i.ended - i.started)}</span>`
          : `<span class="pill down">Ongoing for ${fmtDur(d.now - i.started)}</span>`}
      </div>`).join('')}
    </div>` : '';

  $('#updated').textContent = new Date().toLocaleTimeString();
}

load();
setInterval(load, 60000);
