'use strict';

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const BEATS = 40;
const TYPE_LABEL = { http: 'HTTP', tcp: 'TCP', ping: 'Ping', dns: 'DNS' };
const TYPE_HELP = {
  http: ['URL', 'https://example.com/health', 'Requests the URL and checks the status code, optionally a keyword in the response. HTTPS certificates are watched for expiry.'],
  tcp: ['Host', '192.168.1.10', 'Opens a TCP connection to the port - good for databases, SSH, mail, game servers.'],
  ping: ['Host', 'router.lan or 1.1.1.1', 'Sends an ICMP echo request and waits for a reply.'],
  dns: ['Test lookup (domain to resolve)', 'google.com', 'Checks a DNS server is answering: sends it a lookup for the test domain and alerts if it fails, times out or returns the wrong IP. Nothing on the server is changed. Leave the server blank to test the container\'s own resolver.'],
};
const NOTIFIER_TYPES = {
  discord: { label: 'Discord', fields: [['url', 'Webhook URL', 'https://discord.com/api/webhooks/…']] },
  slack: { label: 'Slack', fields: [['url', 'Incoming webhook URL', 'https://hooks.slack.com/services/…']] },
  telegram: { label: 'Telegram', fields: [['bot_token', 'Bot token', '123456789:AA…'], ['chat_id', 'Chat ID', '-1001234567890']] },
  ntfy: { label: 'ntfy', fields: [['url', 'Topic URL', 'https://ntfy.sh/my-alerts'], ['token', 'Access token (optional)', 'tk_…']] },
  gotify: { label: 'Gotify', fields: [['url', 'Server URL', 'https://gotify.example.com'], ['token', 'Application token', '']] },
  email: {
    label: 'Email (SMTP)', fields: [
      ['host', 'SMTP server', 'smtp.example.com'], ['port', 'Port', '587'],
      ['security', 'Security', 'select:starttls,ssl,none'], ['username', 'Username', ''],
      ['password', 'Password', '', 'password'], ['sender', 'From address', 'don-watcher@example.com'],
      ['recipients', 'Send to (comma-separated)', 'you@example.com'],
    ],
  },
  webhook: { label: 'Webhook (JSON POST)', fields: [['url', 'URL', 'https://example.com/hooks/don-watcher']] },
};
const MONITOR_DEFAULTS = {
  type: 'http', name: '', target: '', port: '', interval: 60, timeout: 10, retries: 1, method: 'GET',
  expected_status: '200-399', keyword: '', invert_keyword: 0, ignore_tls: 0, public: 0, notify: 1, grp: '',
  dns_server: '', record_type: 'A',
};

const state = { view: 'monitors', monitors: [], timer: null, detailId: null, detailHours: 24 };

// ---------- helpers ----------

async function api(path, method = 'GET', body) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (method !== 'GET') {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body || {});
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/login' && path !== '/api/password') {
    showLogin();
    throw new Error('Signed out');
  }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function toast(msg, kind = '') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast ${kind}`;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 3500);
}

const now = () => Date.now() / 1000;
const fmtPct = (v) => (v == null ? '—' : `${v >= 99.995 ? '100' : v.toFixed(2)}%`);
const fmtMs = (v) => (v == null ? '—' : `${Math.round(v)} ms`);
const fmtTime = (ts) => new Date(ts * 1000).toLocaleString();
function target(m) {
  if (m.type === 'tcp') return `${m.target}:${m.port}`;
  if (m.type === 'dns' && m.dns_server) return `${m.target} @ ${m.dns_server}${m.port && m.port !== 53 ? `:${m.port}` : ''}`;
  return m.target;
}

function fmtDur(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return s ? `${m}m ${s}s` : `${m}m`;
  return `${s}s`;
}

function fmtAgo(ts) {
  return ts ? `${fmtDur(now() - ts)} ago` : 'never';
}

function statusText(m) {
  const since = m.last_change ? fmtDur(now() - m.last_change) : '';
  switch (m.status) {
    case 'up': return `Up${since ? ` for ${since}` : ''}`;
    case 'down': return `Down${since ? ` for ${since}` : ''} · ${m.last_message}`;
    case 'paused': return 'Paused';
    default: return m.fail_count ? `Retrying · ${m.last_message}` : 'Waiting for first check';
  }
}

function formValues(form) {
  const out = { config: {} };
  for (const el of form.elements) {
    if (!el.name) continue;
    let v;
    if (el.type === 'checkbox') v = el.checked;
    else if (el.type === 'radio') { if (!el.checked) continue; v = el.value; }
    else v = el.value;
    if (el.name.startsWith('cfg.')) out.config[el.name.slice(4)] = v;
    else out[el.name] = v;
  }
  return out;
}

// ---------- boot / views ----------

async function boot() {
  try {
    const s = await api('/api/session');
    document.title = s.title;
    if (!s.authenticated) return showLogin(s.title);
    $('#login').hidden = true;
    $('#app').hidden = false;
    $('#brand-title').textContent = s.title;
    $('#version').textContent = `don-watcher v${s.version}`;
    switchView(location.hash.slice(1));
  } catch (e) {
    toast(e.message, 'bad');
  }
}

function showLogin(title) {
  clearTimeout(state.timer);
  $('#app').hidden = true;
  $('#login').hidden = false;
  if (title) $('.login-title').textContent = title;
  for (const d of $$('dialog[open]')) d.close();
  $('#login [name=password]').focus();
}

function switchView(view) {
  if (!['monitors', 'proxmox', 'network', 'ipam', 'optimise', 'incidents', 'notifiers', 'settings'].includes(view)) view = 'monitors';
  state.view = view;
  history.replaceState(null, '', `#${view}`);
  for (const b of $$('#tabs button')) b.classList.toggle('active', b.dataset.view === view);
  for (const s of $$('.view')) s.hidden = s.id !== `view-${view}`;
  refresh();
}

async function refresh() {
  clearTimeout(state.timer);
  const loaders = {
    monitors: loadMonitors, proxmox: loadProxmox, network: loadNetwork, ipam: loadIpam, optimise: loadOptimise,
    incidents: loadIncidents, notifiers: loadNotifiers, settings: loadSettings,
  };
  try {
    await loaders[state.view]();
  } catch (e) {
    if (e.message !== 'Signed out') toast(e.message, 'bad');
  }
  if (!$('#app').hidden && ['monitors', 'proxmox', 'network', 'incidents'].includes(state.view)) {
    state.timer = setTimeout(refresh, state.view === 'monitors' ? 10000 : 15000);
  }
}

// ---------- monitors ----------

async function loadMonitors() {
  const { monitors } = await api('/api/monitors');
  state.monitors = monitors;
  renderTiles();
  renderMonitors();
  if ($('#detail').open) await loadDetail();
}

function renderTiles() {
  const ms = state.monitors;
  const count = (s) => ms.filter((m) => m.status === s).length;
  const ups = ms.map((m) => m.uptime['24h']).filter((v) => v != null);
  const avg = ups.length ? ups.reduce((a, b) => a + b, 0) / ups.length : null;
  const down = count('down');
  $('#tiles').innerHTML = [
    ['Up', count('up'), 'up'],
    ['Down', down, down ? 'down' : 'down zero'],
    ['Paused', count('paused'), ''],
    ['Average uptime (24h)', fmtPct(avg), ''],
  ].map(([label, value, cls]) => `<div class="tile ${cls}"><div class="tile-label">${label}</div><div class="tile-value">${value}</div></div>`).join('');
}

function beatBar(m) {
  const beats = m.beats.slice(-BEATS);
  return '<i class="beat"></i>'.repeat(BEATS - beats.length) + beats.map(([ts, ok, lat, msg]) =>
    `<i class="beat ${ok ? 'ok' : 'bad'}" title="${esc(fmtTime(ts))} — ${esc(ok ? fmtMs(lat) : msg || 'failed')}"></i>`).join('');
}

function renderMonitors() {
  const list = $('#monitor-list');
  if (!state.monitors.length) {
    list.innerHTML = `<div class="card empty"><h3>No monitors yet</h3>
      <p class="muted">Add a website, API, open port or host and don-watcher will start checking it.</p>
      <button class="btn primary" data-act="add">+ New monitor</button></div>`;
    return;
  }
  const q = $('#search').value.trim().toLowerCase();
  const order = { down: 0, pending: 1, up: 2, paused: 3 };
  const ms = state.monitors
    .filter((m) => !q || `${m.name} ${m.target} ${m.grp}`.toLowerCase().includes(q))
    .sort((a, b) => order[a.status] - order[b.status] || a.name.localeCompare(b.name));
  list.innerHTML = ms.map((m) => `
    <div class="monitor ${m.status}" data-id="${m.id}">
      <span class="dot ${m.status}" title="${m.status}"></span>
      <div class="m-main">
        <div class="m-name">${esc(m.name)}${m.grp ? ` <span class="tag">${esc(m.grp)}</span>` : ''}${m.public ? ' <span class="tag">public</span>' : ''}</div>
        <div class="m-sub"><span class="type">${TYPE_LABEL[m.type]}</span>${esc(target(m))}</div>
        <div class="m-sub m-status ${m.status}">${esc(statusText(m))}</div>
      </div>
      <div class="beats">${beatBar(m)}</div>
      <div class="m-stat uptime"><div class="v">${fmtPct(m.uptime['24h'])}</div><div class="l">uptime 24h</div></div>
      <div class="m-stat latency"><div class="v">${fmtMs(m.avg_latency)}</div><div class="l">avg 24h</div></div>
      <div class="m-actions">
        <button class="icon-btn" data-act="toggle" title="${m.enabled ? 'Pause' : 'Resume'}" aria-label="${m.enabled ? 'Pause' : 'Resume'}">${m.enabled ? '❚❚' : '▶'}</button>
        <button class="icon-btn" data-act="edit" title="Edit" aria-label="Edit">✎</button>
      </div>
    </div>`).join('') || '<p class="muted">No monitors match the filter.</p>';
}

async function monitorAction(act, id) {
  const m = state.monitors.find((x) => x.id === id);
  if (act === 'add') return monitorForm();
  if (!m) return;
  if (act === 'edit') return monitorForm(m);
  if (act === 'toggle') {
    await api(`/api/monitors/${id}/${m.enabled ? 'pause' : 'resume'}`, 'POST');
    toast(m.enabled ? `Paused ${m.name}` : `Resumed ${m.name}`);
    return refresh();
  }
  if (act === 'check') {
    await api(`/api/monitors/${id}/check`, 'POST');
    toast('Check started');
    setTimeout(refresh, 1500);
  }
}

function openModal(html, onSubmit, actions = {}) {
  const dlg = $('#modal');
  const form = $('#modal-form');
  form.innerHTML = html;
  form.onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('[type=submit]', form);
    btn.disabled = true;
    try {
      await onSubmit(form);
      dlg.close();
    } catch (err) {
      $('.error', form).textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  };
  form.onclick = async (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'cancel') dlg.close();
    else if (act && actions[act]) {
      try { await actions[act](form); } catch (err) { $('.error', form).textContent = err.message; }
    }
  };
  dlg.showModal();
  return form;
}

function monitorForm(m) {
  const v = { ...MONITOR_DEFAULTS, ...(m || {}) };
  const opt = (val, cur) => `<option ${val === cur ? 'selected' : ''}>${val}</option>`;
  const chk = (on) => (on ? 'checked' : '');
  const form = openModal(`
    <h3>${m ? 'Edit monitor' : 'New monitor'}</h3>
    <div class="seg">${Object.entries(TYPE_LABEL).map(([k, l]) =>
      `<label><input type="radio" name="type" value="${k}" ${chk(v.type === k)}><span>${l}</span></label>`).join('')}</div>
    <p class="hint" id="type-hint"></p>
    <label>Name<input name="name" maxlength="100" value="${esc(v.name)}" placeholder="My website"></label>
    <div class="row">
      <label class="grow"><span id="target-label">URL</span><input name="target" value="${esc(v.target)}" autocomplete="off"></label>
      <label class="only-tcp">Port<input name="port" type="number" min="1" max="65535" value="${esc(v.port ?? '')}"></label>
    </div>
    <div class="only-dns">
      <div class="row">
        <label class="grow">DNS server to monitor <span class="muted">(e.g. AdGuard's IP)</span><input name="dns_server" value="${esc(v.dns_server)}" placeholder="192.168.1.53" autocomplete="off"></label>
        <label>Port<input name="dns_port" type="number" min="1" max="65535" value="${esc(v.type === 'dns' && v.port ? v.port : 53)}"></label>
        <label>Record<select name="record_type">${['A', 'AAAA'].map((x) => opt(x, v.record_type)).join('')}</select></label>
      </div>
      <label>Expected IP address <span class="muted">(optional)</span><input name="dns_expected" value="${esc(v.type === 'dns' ? v.keyword : '')}" placeholder="203.0.113.10"></label>
    </div>
    <div class="row">
      <label>Check every (sec)<input name="interval" type="number" min="20" max="86400" value="${v.interval}"></label>
      <label>Timeout (sec)<input name="timeout" type="number" min="1" max="60" value="${v.timeout}"></label>
      <label>Retries before alert<input name="retries" type="number" min="0" max="10" value="${v.retries}"></label>
    </div>
    <div class="only-http">
      <div class="row">
        <label>Method<select name="method">${['GET', 'HEAD', 'POST'].map((x) => opt(x, v.method)).join('')}</select></label>
        <label class="grow">Accepted status codes<input name="expected_status" value="${esc(v.expected_status)}"></label>
      </div>
      <label>Keyword <span class="muted">(optional, case-sensitive)</span><input name="keyword" value="${esc(v.type === 'http' ? v.keyword : '')}" placeholder="Text the page must contain"></label>
      <label class="check"><input type="checkbox" name="invert_keyword" ${chk(v.invert_keyword)}> Alert if the keyword <em>is</em> present instead</label>
      <label class="check"><input type="checkbox" name="ignore_tls" ${chk(v.ignore_tls)}> Ignore TLS errors (self-signed certificates)</label>
    </div>
    <label>Group <span class="muted">(optional, groups services on the status page)</span><input name="grp" maxlength="60" value="${esc(v.grp)}" placeholder="e.g. Homelab, Public sites"></label>
    <label class="check"><input type="checkbox" name="notify" ${chk(v.notify)}> Send notifications</label>
    <label class="check"><input type="checkbox" name="public" ${chk(v.public)}> Show on the public status page</label>
    <p class="error"></p>
    <div class="modal-actions">
      ${m ? '<button type="button" class="btn danger" data-act="delete">Delete</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">${m ? 'Save changes' : 'Create monitor'}</button>
    </div>`,
  async (f) => {
    const data = formValues(f);
    if (data.type === 'dns') {
      data.keyword = data.dns_expected;
      data.port = data.dns_port;
    } else if (data.type !== 'http') data.keyword = '';
    delete data.dns_expected;
    delete data.dns_port;
    delete data.config;
    if (m) await api(`/api/monitors/${m.id}`, 'PUT', data);
    else await api('/api/monitors', 'POST', data);
    toast(m ? 'Monitor saved' : 'Monitor created');
    refresh();
  },
  {
    delete: async () => {
      if (!confirm(`Delete "${m.name}" and all of its history?`)) return;
      await api(`/api/monitors/${m.id}`, 'DELETE');
      $('#modal').close();
      $('#detail').close();
      toast('Monitor deleted');
      refresh();
    },
  });

  const syncType = () => {
    const type = $('[name=type]:checked', form).value;
    const [label, placeholder, hint] = TYPE_HELP[type];
    form.dataset.type = type;
    $('#target-label').textContent = label;
    $('[name=target]', form).placeholder = placeholder;
    $('#type-hint').textContent = hint;
  };
  for (const r of $$('[name=type]', form)) r.addEventListener('change', syncType);
  syncType();
  $('[name=name]', form).focus();
}

// ---------- monitor detail ----------

async function openDetail(id) {
  state.detailId = id;
  state.detailHours = 24;
  $('#detail-body').innerHTML = '<p class="muted">Loading…</p>';
  $('#detail').showModal();
  try { await loadDetail(); } catch (e) { toast(e.message, 'bad'); }
}

async function loadDetail() {
  const d = await api(`/api/monitors/${state.detailId}?hours=${state.detailHours}`);
  const m = d.monitor;
  const stat = (label, value, small) => `<div class="stat"><div class="l">${label}</div><div class="v ${small ? 'small' : ''}">${value}</div></div>`;
  let cert = '';
  if (m.cert_expiry) {
    const days = Math.floor((m.cert_expiry - now()) / 86400);
    cert = stat('TLS certificate', `<span class="pill ${days < 14 ? 'down' : 'up'}">${days} days left</span>`);
  }
  const ranges = [[24, '24h'], [168, '7d'], [720, '30d']];
  $('#detail-body').innerHTML = `
    <div class="detail-head">
      <span class="dot ${m.status}"></span>
      <div><h3>${esc(m.name)}</h3><div class="muted">${TYPE_LABEL[m.type]} · ${esc(target(m))}</div></div>
      <span class="spacer"></span>
      <button class="icon-btn" data-act="close" aria-label="Close">✕</button>
    </div>
    <div class="stat-grid">
      ${stat('Status', `<span class="pill ${m.status}">${esc(m.status)}</span>`)}
      ${stat('Uptime 24h', fmtPct(m.uptime['24h']))}
      ${stat('Uptime 7d', fmtPct(m.uptime['7d']))}
      ${stat('Uptime 30d', fmtPct(m.uptime['30d']))}
      ${stat('Avg response 24h', fmtMs(m.avg_latency))}
      ${cert}
      ${stat('Last check', `${fmtAgo(m.last_check)}<br><span class="muted">${esc(m.last_message || '')}</span>`, true)}
      ${stat('Interval', `every ${fmtDur(m.interval)}`, true)}
    </div>
    <div class="chart-head">
      <h4>Response time</h4>
      <div class="seg small">${ranges.map(([h, l]) => `<button type="button" data-hours="${h}" class="${h === state.detailHours ? 'active' : ''}">${l}</button>`).join('')}</div>
    </div>
    <div class="chart">${chart(d.points, d.bucket, state.detailHours)}</div>
    <h4>Recent incidents</h4>
    ${d.incidents.length ? `<table class="table">
      <thead><tr><th>Started</th><th>Duration</th><th>Reason</th></tr></thead>
      <tbody>${d.incidents.map((i) => `<tr><td>${fmtTime(i.started)}</td>
        <td>${i.ended ? fmtDur(i.ended - i.started) : '<span class="pill down">ongoing</span>'}</td>
        <td class="muted">${esc(i.reason)}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted">No incidents recorded.</p>'}
    <div class="modal-actions">
      <span class="spacer"></span>
      ${m.enabled ? '<button class="btn" data-act="check">Check now</button>' : ''}
      <button class="btn" data-act="toggle">${m.enabled ? 'Pause' : 'Resume'}</button>
      <button class="btn primary" data-act="edit">Edit</button>
    </div>`;
}

function niceMax(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 2.5, 5, 10].map((x) => x * p).find((x) => x >= v);
}

// Axes, gridlines and scales shared by every time-series chart.
function chartFrame(hours, bucket, max, fmt) {
  const W = 800, H = 200, L = 48, R = 10, T = 10, B = 24;
  const t1 = now(), t0 = t1 - hours * 3600;
  const x = (t) => L + ((t - t0) / (t1 - t0)) * (W - L - R);
  const y = (v) => T + (1 - v / max) * (H - T - B);
  const bw = Math.max(1.5, ((W - L - R) * bucket) / (t1 - t0));
  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const v = (max * i) / 4;
    grid += `<line class="c-grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/>
      <text class="c-label" x="${L - 6}" y="${y(v) + 3.5}" text-anchor="end">${fmt(v)}</text>`;
  }
  for (let i = 0; i <= 4; i++) {
    const t = t0 + ((t1 - t0) * i) / 4;
    const d = new Date(t * 1000);
    const label = hours <= 24 ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    grid += `<text class="c-label" x="${x(t)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}">${label}</text>`;
  }
  return { W, H, T, B, x, y, bw, grid };
}

function chart(points, bucket, hours) {
  if (!points.length) return '<p class="muted chart-empty">No checks in this range yet.</p>';
  const lats = points.map((p) => p.latency).filter((v) => v != null);
  const { W, H, T, B, x, y, bw, grid } = chartFrame(hours, bucket, niceMax(Math.max(10, ...lats) * 1.1), (v) => `${Math.round(v)} ms`);

  let line = '', area = '', run = [];
  const flush = () => {
    if (!run.length) return;
    const d = run.map((p, i) => `${i ? 'L' : 'M'}${x(p.t + bucket / 2).toFixed(1)},${y(p.latency).toFixed(1)}`).join('');
    line += d;
    area += `${d}L${x(run[run.length - 1].t + bucket / 2).toFixed(1)},${y(0)}L${x(run[0].t + bucket / 2).toFixed(1)},${y(0)}Z`;
    run = [];
  };
  for (const p of points) {
    if (p.latency == null) flush();
    else run.push(p);
  }
  flush();

  const downs = points.filter((p) => !p.ok).map((p) =>
    `<rect class="c-down" x="${x(p.t)}" y="${T}" width="${bw}" height="${H - T - B}"/>`).join('');
  const dots = points.length > 60 ? '' : points.filter((p) => p.latency != null).map((p) =>
    `<circle class="c-pt" cx="${x(p.t + bucket / 2).toFixed(1)}" cy="${y(p.latency).toFixed(1)}" r="2.5"/>`).join('');
  const hits = points.map((p) =>
    `<rect class="c-hit" x="${x(p.t)}" y="${T}" width="${bw}" height="${H - T - B}"><title>${esc(fmtTime(p.t))}\n${p.ok ? fmtMs(p.latency) : 'Down'} (${p.n} check${p.n === 1 ? '' : 's'})</title></rect>`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Response time chart">${grid}${downs}
    <path class="c-area" d="${area}"/><path class="c-line" d="${line}"/>${dots}${hits}</svg>`;
}

// ---------- incidents ----------

async function loadIncidents() {
  const { incidents, now: t } = await api('/api/incidents');
  $('#incident-table').innerHTML = incidents.length ? `
    <thead><tr><th>Monitor</th><th>Started</th><th>Duration</th><th>Reason</th></tr></thead>
    <tbody>${incidents.map((i) => `<tr>
      <td><strong>${esc(i.name)}</strong></td>
      <td>${fmtTime(i.started)}</td>
      <td>${i.ended ? fmtDur(i.ended - i.started) : `<span class="pill down">ongoing · ${fmtDur(t - i.started)}</span>`}</td>
      <td class="muted">${esc(i.reason)}</td></tr>`).join('')}</tbody>`
    : '<tbody><tr><td class="muted">No incidents yet. Everything has stayed up.</td></tr></tbody>';
}

// ---------- notification channels ----------

async function loadNotifiers() {
  const { notifiers } = await api('/api/notifiers');
  state.notifiers = notifiers;
  $('#notifier-list').innerHTML = notifiers.length ? notifiers.map((n) => `
    <div class="card notifier">
      <div><strong>${esc(n.name)}</strong><div class="n-type">${esc(NOTIFIER_TYPES[n.type]?.label || n.type)}</div></div>
      <span class="spacer"></span>
      ${n.enabled ? '<span class="pill up">enabled</span>' : '<span class="pill">disabled</span>'}
      <button class="btn" data-edit="${n.id}">Edit</button>
    </div>`).join('')
    : `<div class="card empty"><h3>No channels yet</h3><p class="muted">Add Discord, Slack, Telegram, ntfy, Gotify, email or a webhook to get alerted.</p></div>`;
}

function notifierForm(n) {
  const v = n || { type: 'discord', name: '', config: {}, enabled: 1 };
  const form = openModal(`
    <h3>${n ? 'Edit' : 'Add'} notification channel</h3>
    <label>Type<select name="type">${Object.entries(NOTIFIER_TYPES).map(([k, t]) =>
      `<option value="${k}" ${k === v.type ? 'selected' : ''}>${t.label}</option>`).join('')}</select></label>
    <label>Name<input name="name" maxlength="100" value="${esc(v.name)}" placeholder="e.g. Ops Discord"></label>
    <div id="cfg-fields"></div>
    <label class="check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> Enabled</label>
    <p class="error"></p>
    <div class="modal-actions">
      ${n ? '<button type="button" class="btn danger" data-act="delete">Delete</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="test">Send test</button>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">Save</button>
    </div>`,
  async (f) => {
    const data = formValues(f);
    if (n) await api(`/api/notifiers/${n.id}`, 'PUT', data);
    else await api('/api/notifiers', 'POST', data);
    toast('Channel saved');
    refresh();
  },
  {
    test: async (f) => {
      const btn = $('[data-act=test]', f);
      btn.disabled = true;
      $('.error', f).textContent = '';
      try {
        await api('/api/notifiers/test', 'POST', formValues(f));
        toast('Test notification sent');
      } finally {
        btn.disabled = false;
      }
    },
    delete: async () => {
      if (!confirm(`Delete channel "${n.name}"?`)) return;
      await api(`/api/notifiers/${n.id}`, 'DELETE');
      $('#modal').close();
      refresh();
    },
  });

  const renderFields = () => {
    const type = $('[name=type]', form).value;
    const cfg = type === v.type ? v.config : {};
    $('#cfg-fields').innerHTML = NOTIFIER_TYPES[type].fields.map(([key, label, ph, kind]) => {
      const val = esc(cfg[key] ?? '');
      if (ph.startsWith('select:')) {
        return `<label>${label}<select name="cfg.${key}">${ph.slice(7).split(',').map((o) =>
          `<option ${o === cfg[key] ? 'selected' : ''}>${o}</option>`).join('')}</select></label>`;
      }
      return `<label>${label}<input name="cfg.${key}" type="${kind || 'text'}" value="${val}" placeholder="${esc(ph)}" autocomplete="off"></label>`;
    }).join('');
  };
  $('[name=type]', form).addEventListener('change', renderFields);
  renderFields();
}

// ---------- settings ----------

async function loadSettings() {
  const s = await api('/api/settings');
  $('#settings-form [name=title]').value = s.title;
}

// ---------- events ----------

document.addEventListener('DOMContentLoaded', () => {
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#login-error').textContent = '';
    try {
      await api('/api/login', 'POST', { password: e.target.password.value });
      e.target.reset();
      boot();
    } catch (err) {
      $('#login-error').textContent = err.message;
    }
  });

  $('#logout').addEventListener('click', async () => {
    await api('/api/logout', 'POST').catch(() => {});
    showLogin();
  });

  $('#tabs').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-view]');
    if (b) switchView(b.dataset.view);
  });

  $('#search').addEventListener('input', renderMonitors);
  $('#add-monitor').addEventListener('click', () => monitorForm());
  $('#add-notifier').addEventListener('click', () => notifierForm());

  $('#monitor-list').addEventListener('click', (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    const row = e.target.closest('.monitor');
    const id = row ? Number(row.dataset.id) : null;
    if (act) monitorAction(act, id).catch((err) => toast(err.message, 'bad'));
    else if (row) openDetail(id);
  });

  $('#detail').addEventListener('click', async (e) => {
    if (e.target === $('#detail')) return $('#detail').close(); // backdrop click
    const hours = e.target.closest('[data-hours]')?.dataset.hours;
    if (hours) {
      state.detailHours = Number(hours);
      return loadDetail().catch((err) => toast(err.message, 'bad'));
    }
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'close') return $('#detail').close();
    if (act) {
      if (act === 'edit') $('#detail').close();
      try {
        await monitorAction(act, state.detailId);
        if (act === 'toggle') await loadDetail();
      } catch (err) {
        toast(err.message, 'bad');
      }
    }
  });

  $('#notifier-list').addEventListener('click', (e) => {
    const id = e.target.closest('[data-edit]')?.dataset.edit;
    if (id) notifierForm(state.notifiers.find((n) => n.id === Number(id)));
  });

  $('#settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/settings', 'PUT', { title: $('[name=title]', e.target).value });
      toast('Settings saved');
      boot();
    } catch (err) {
      toast(err.message, 'bad');
    }
  });

  $('#password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    $('#password-error').textContent = '';
    if (f.new.value !== f.repeat.value) {
      $('#password-error').textContent = 'New passwords do not match';
      return;
    }
    try {
      await api('/api/password', 'POST', { current: f.current.value, new: f.new.value });
      f.reset();
      toast('Password changed - other sessions were signed out');
    } catch (err) {
      $('#password-error').textContent = err.message;
    }
  });

  boot();
});
