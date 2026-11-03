'use strict';
/* Optimise view. Uses helpers from app.js ($, esc, api, toast, fmtAgo, ...) and integrations.js (fmtBytes, fmtSize, meter). */

const SEV = {
  critical: ['down', 'Critical'],
  warn: ['pending', 'Warning'],
  tip: ['', 'Tip'],
};

const fmtMem = (b) => (b == null ? '—' : b >= 1024 ** 3 ? `${+(b / 1024 ** 3).toFixed(2)} GiB` : `${Math.round(b / 1024 ** 2)} MiB`);
const fmtUse = (p) => (p == null ? '—' : `${p < 10 ? p.toFixed(1) : Math.round(p)}%`);
const fmtDays = (d) => (d == null ? '—' : d < 1 ? 'under a day' : `${Math.round(d)} days`);
const scoreClass = (s) => (s >= 85 ? 'up' : s >= 60 ? 'pending' : 'down');

async function loadOptimise() {
  const el = $('#view-optimise');
  if (!state.opt) el.innerHTML = '<p class="muted">Analysing…</p>';
  state.opt = await api('/api/optimise');
  renderOptimise();
}

function renderOptimise() {
  const d = state.opt;
  const el = $('#view-optimise');
  const filter = state.optFilter || 'all';
  const area = state.optArea || '';
  const hidden = d.findings.filter((f) => f.dismissed);
  if (!hidden.length) state.optHidden = false;
  const showHidden = !!state.optHidden;
  const list = d.findings.filter((f) => (showHidden ? f.dismissed : !f.dismissed)
    && (filter === 'all' || f.severity === filter) && (!area || f.area === area));
  const active = d.findings.filter((f) => !f.dismissed);
  const count = (s) => active.filter((f) => f.severity === s).length;
  const areaChips = Object.entries(d.areas)
    .filter(([, a]) => a.applies)
    .map(([key, a]) => `<button type="button" class="area-chip ${area === key ? 'active' : ''}" data-opt-area="${key}">
        <span class="area-score ${scoreClass(a.score)}">${a.score}</span>
        <span><strong>${esc(a.label)}</strong><span class="muted">${areaCounts(a)}</span></span>
      </button>`).join('');

  el.innerHTML = `
    <div class="int-head">
      <div>
        <h2>Optimise</h2>
        <div class="muted">Recommendations from the last 7 days of data · analysed ${fmtAgo(d.generated)}${sourceNote(d.sources)}</div>
      </div>
      <span class="spacer"></span>
      <button class="btn" data-opt-act="refresh">Re-check</button>
    </div>
    <div class="opt-summary">
      <div class="card opt-score">
        <div class="big-score ${scoreClass(d.score)}">${d.score}</div>
        <div><strong>Overall score</strong><div class="muted">${count('critical')} critical · ${count('warn')} warnings · ${count('tip')} tips</div></div>
      </div>
      <div class="area-grid">${areaChips}</div>
    </div>
    <div class="opt-toolbar">
      <div class="seg small" id="opt-filter">${[['all', 'All'], ['critical', 'Critical'], ['warn', 'Warnings'], ['tip', 'Tips']]
        .map(([v, l]) => `<button type="button" data-opt-filter="${v}" class="${filter === v ? 'active' : ''}">${l}</button>`).join('')}</div>
      ${area ? `<button type="button" class="btn small" data-opt-area="">${esc(d.areas[area].label)} ✕</button>` : ''}
      <span class="spacer"></span>
      ${hidden.length || showHidden ? `<button type="button" class="btn small" data-opt-act="hidden">${showHidden ? 'Back to recommendations' : `Dismissed (${hidden.length})`}</button>` : ''}
    </div>
    <div class="opt-list">${list.map(findingCard).join('') || `<div class="card empty"><p class="muted">${
      showHidden ? 'Nothing dismissed.' : active.length ? 'Nothing matches this filter.' : 'Nothing to improve right now. Nice.'}</p></div>`}</div>
    ${tables(d, area)}`;
}

function areaCounts(a) {
  const parts = [
    a.critical && `${a.critical} critical`,
    a.warn && `${a.warn} warning${a.warn === 1 ? '' : 's'}`,
    a.tip && `${a.tip} tip${a.tip === 1 ? '' : 's'}`,
  ].filter(Boolean);
  return parts.join(' · ') || 'All good';
}

function sourceNote(src) {
  const notes = [];
  if (src.proxmox.configured && !src.proxmox.survey_at) notes.push('Proxmox pool and backup checks start after the first survey');
  if (src.unifi.configured && !src.unifi.extended) notes.push('Wi-Fi checks need an API key that can read UniFi’s classic API');
  return notes.length ? `<br>${notes.map(esc).join(' · ')}` : '';
}

function findingCard(f) {
  const [cls, label] = SEV[f.severity];
  return `<div class="card finding ${f.dismissed ? 'muted-row' : ''}">
    <div class="finding-head">
      <span class="pill ${cls}">${label}</span>
      <span class="tag">${esc(state.opt.areas[f.area].label)}</span>
      <span class="spacer"></span>
      ${f.dismissed
        ? `<button type="button" class="btn small" data-opt-restore="${esc(f.id)}">Restore</button>`
        : `<button type="button" class="btn small ghost" data-opt-dismiss="${esc(f.id)}" data-days="30" title="Hide for 30 days">Snooze</button>
           <button type="button" class="btn small ghost" data-opt-dismiss="${esc(f.id)}" data-days="0" title="Hide for good">Dismiss</button>`}
    </div>
    <strong class="finding-title">${esc(f.title)}</strong>
    <p class="muted">${esc(f.detail)}</p>
    ${f.fix ? `<details class="fix"><summary>How to fix</summary><p>${esc(f.fix)}</p></details>` : ''}
  </div>`;
}

const TABLE_AREAS = {
  sizing: 'compute', nodes: 'compute', storage: 'storage', pools: 'storage', disks: 'disks', backups: 'backups',
  networks: 'network', wlans: 'wifi', radios: 'wifi', weak_clients: 'wifi',
};

function section(title, sub, head, rows) {
  return `<details class="opt-table" open><summary><h4>${title}${sub ? ` <span class="muted">· ${sub}</span>` : ''}</h4></summary>
    <div class="card table-wrap"><table class="table"><thead><tr>${head.map((h) => `<th${h.startsWith('~') ? ' class="hide-sm"' : ''}>${h.replace('~', '')}</th>`).join('')}</tr></thead>
    <tbody>${rows.join('')}</tbody></table></div></details>`;
}

function tables(d, area) {
  const t = d.tables;
  const show = (name) => (t[name] || []).length && (!area || TABLE_AREAS[name] === area);
  const out = [];
  const td = (v, sm) => `<td${sm ? ' class="hide-sm"' : ''}>${v}</td>`;

  if (show('sizing')) {
    out.push(section('Guest sizing', 'allocated vs. busiest 5% of the week', ['Guest', 'CPU', 'Memory', 'Disk', '~Fills in', 'Suggestion'],
      t.sizing.map((g) => `<tr>
        <td><strong>${esc(g.label)}</strong></td>
        <td class="nowrap">${g.cores ?? '?'} core${g.cores === 1 ? '' : 's'}${g.cpu_p95 != null ? `<div class="muted">uses ${g.cpu_p95.toFixed(2)}</div>` : ''}</td>
        <td class="nowrap">${fmtMem(g.mem)}${g.mem_p95 != null ? `<div class="muted">uses ${fmtMem(g.mem_p95)}</div>` : ''}</td>
        <td class="nowrap">${fmtSize(g.disk)}${g.disk_pct != null ? `<div class="muted">${fmtUse(g.disk_pct)} used</div>` : ''}</td>
        ${td(g.disk_days != null && g.disk_days < 365 ? fmtDays(g.disk_days) : '<span class="muted">—</span>', true)}
        <td>${g.notes.length ? esc(g.notes.join(' · ')) : '<span class="muted">Right-sized</span>'}</td></tr>`)));
  }
  if (show('nodes')) {
    out.push(section('Nodes', '', ['Node', 'vCPUs / threads', 'CPU (p95)', 'Memory allocated', 'Memory (p95)', '~Swap used'],
      t.nodes.map((n) => `<tr><td><strong>${esc(n.name)}</strong></td>
        <td>${n.vcpus} / ${n.threads ?? '?'}</td><td>${fmtUse(n.cpu_p95)}</td>
        <td>${fmtMem(n.mem_alloc)} of ${fmtMem(n.mem_total)}</td><td>${fmtUse(n.mem_p95)}</td>
        ${td(n.swap_total ? `${fmtMem(n.swap_used)} of ${fmtMem(n.swap_total)}` : '—', true)}</tr>`)));
  }
  if (show('storage') || show('pools')) {
    const rows = (t.storage || []).map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td class="muted">${esc(s.type || '')}</td>
        <td>${meter(s.pct, 85)}</td><td>${s.days != null && s.days < 365 ? fmtDays(s.days) : '<span class="muted">not filling</span>'}</td><td class="hide-sm"></td></tr>`);
    const pools = (t.pools || []).map((p) => `<tr><td><strong>${esc(p.name)}</strong></td><td class="muted">${esc(p.kind)}</td>
        <td>${meter(p.pct, 80)}</td><td>${p.health ? `<span class="pill ${p.health === 'ONLINE' ? 'up' : 'down'}">${esc(p.health)}</span>` : ''}</td>
        <td class="hide-sm muted">${[p.redundancy && `layout: ${esc(p.redundancy)}`, p.frag != null && `${p.frag}% fragmented`,
          p.scrub_days != null ? `scrubbed ${Math.round(p.scrub_days)} days ago` : p.kind === 'ZFS' && 'never scrubbed',
          p.meta_pct != null && `metadata ${fmtUse(p.meta_pct)}`].filter(Boolean).join(' · ')}</td></tr>`);
    out.push(section('Storage', 'pools and when they fill up', ['Storage', 'Type', 'Used', 'Fills in / health', '~Details'], [...rows, ...pools]));
  }
  if (show('disks')) {
    const vcls = { 'Replace now': 'down', 'Replace soon': 'down', Missing: 'down', 'Plan replacement': 'pending', Watch: '', Good: 'up', Unknown: 'paused' };
    out.push(section('Disk replacement outlook', '', ['Disk', 'Age', 'Life left', '~Est. remaining', 'Verdict'],
      t.disks.map((k) => `<tr class="clickable" data-disk-link="${esc(k.rid)}"><td><strong>${esc(k.devpath)}</strong> <span class="muted hide-sm">${esc(k.model)}</span></td>
        <td class="nowrap">${k.years != null ? `${k.years.toFixed(1)} yrs` : '—'}</td><td>${k.life != null ? `${k.life}%` : '—'}</td>
        ${td(k.remaining_years != null ? `~${k.remaining_years < 10 ? k.remaining_years.toFixed(1) : '10+'} yrs` : '—', true)}
        <td><span class="pill ${vcls[k.verdict] ?? ''}">${esc(k.verdict)}</span>${k.why ? `<div class="muted">${esc(k.why)}</div>` : ''}</td></tr>`)));
  }
  if (show('backups')) {
    const now = Date.now() / 1000;
    const fromTasks = t.backups.some((b) => b.source === 'task log');
    out.push(section('Backups', fromTasks ? 'last successful backup from Proxmox’s backup task history' : '',
      ['Guest', 'Last backup', fromTasks ? '~Size' : '~Copies', '~Where', 'In a job'],
      t.backups.map((b) => {
        const age = b.last ? (now - b.last) / 86400 : null;
        return `<tr><td><strong>${esc(b.label)}</strong></td>
          <td class="${age == null ? 'text-bad' : age > 8 ? 'text-warn' : ''}">${age == null ? 'Never' : `${fmtDur(now - b.last)} ago`}</td>
          ${td(b.count ? `${b.count} · ${fmtSize(b.size)}` : b.size_text ? esc(b.size_text) : '—', true)}${td(esc(b.storage || '—'), true)}
          <td>${b.covered == null ? '—' : b.covered ? 'Yes' : '<span class="text-warn">No</span>'}</td></tr>`;
      })));
  }
  if (show('networks')) {
    out.push(section('Networks & VLANs', '', ['Network', 'VLAN', '~Subnet', 'Devices', 'DHCP pool'],
      t.networks.map((n) => `<tr><td><strong>${esc(n.name)}</strong> <span class="muted">${esc(n.purpose || '')}</span></td>
        <td>${n.vlan ?? '<span class="muted">untagged</span>'}</td>${td(esc(n.subnet || '—'), true)}<td>${n.clients}</td>
        <td>${n.pool ? `${n.dhcp_used} of ${n.pool}` : '<span class="muted">—</span>'}</td></tr>`)));
  }
  if (show('wlans')) {
    const sec = (w) => (w.security === 'open' ? '<span class="text-warn">Open</span>' : w.wpa3 ? 'WPA3' : w.wpa3_transition ? 'WPA2/WPA3' : 'WPA2');
    out.push(section('SSIDs', '', ['SSID', 'Security', 'Network', '~Bands', 'Clients'],
      t.wlans.map((w) => `<tr><td><strong>${esc(w.name)}</strong>${w.guest ? ' <span class="tag">guest</span>' : ''}${w.hidden ? ' <span class="tag">hidden</span>' : ''}</td>
        <td>${sec(w)}</td><td>${esc(w.network || '—')}</td>${td(esc({ both: '2.4 + 5 GHz', '2g': '2.4 GHz', '5g': '5 GHz' }[w.band] || w.band), true)}<td>${w.clients}</td></tr>`)));
  }
  if (show('radios')) {
    out.push(section('Wi-Fi radios', '', ['AP', 'Band', 'Channel', '~Width', '~Power', 'Busy', 'Clients'],
      t.radios.map((r) => `<tr><td><strong>${esc(r.ap)}</strong></td><td class="nowrap">${esc(r.band)}</td><td>${esc(r.channel ?? '—')}</td>
        ${td(r.width ? `${r.width} MHz` : '—', true)}${td(esc(r.power_mode || '—') + (r.tx_power ? ` · ${r.tx_power} dBm` : ''), true)}
        <td>${meter(r.utilisation, 70)}</td><td>${r.clients}</td></tr>`)));
  }
  if (show('weak_clients')) {
    out.push(section('Weakest Wi-Fi connections', 'below −75 dBm', ['Device', 'Signal', 'Band', '~AP', '~Speed'],
      t.weak_clients.map((c) => `<tr><td><strong>${esc(c.name)}</strong></td><td class="text-warn nowrap">${c.signal} dBm</td>
        <td class="nowrap">${esc(c.band || '')}</td>${td(esc(c.ap_name || ''), true)}${td(c.tx_rate ? `${Math.round(c.tx_rate / 1000)} Mb/s` : '—', true)}</tr>`)));
  }
  return out.join('');
}

async function optimiseAction(e) {
  const t = e.target;
  const areaBtn = t.closest('[data-opt-area]');
  if (areaBtn) {
    state.optArea = state.optArea === areaBtn.dataset.optArea ? '' : areaBtn.dataset.optArea;
    return renderOptimise();
  }
  const filter = t.closest('[data-opt-filter]')?.dataset.optFilter;
  if (filter) {
    state.optFilter = filter;
    return renderOptimise();
  }
  const act = t.closest('[data-opt-act]')?.dataset.optAct;
  if (act === 'hidden') {
    state.optHidden = !state.optHidden;
    return renderOptimise();
  }
  if (act === 'refresh') return loadOptimise();
  const dismiss = t.closest('[data-opt-dismiss]');
  if (dismiss) {
    const f = state.opt.findings.find((x) => x.id === dismiss.dataset.optDismiss);
    const days = Number(dismiss.dataset.days);
    await api('/api/optimise/dismiss', 'POST', { id: f.id, title: f.title, days });
    toast(days ? 'Snoozed for 30 days' : 'Dismissed');
    return loadOptimise();
  }
  const restore = t.closest('[data-opt-restore]')?.dataset.optRestore;
  if (restore) {
    await api('/api/optimise/restore', 'POST', { id: restore });
    toast('Restored');
    return loadOptimise();
  }
  const disk = t.closest('[data-disk-link]')?.dataset.diskLink;
  if (disk) {
    if (!state.pve) state.pve = await api('/api/proxmox');
    openDiskDetail(disk);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  $('#view-optimise').addEventListener('click', (e) => optimiseAction(e).catch((err) => toast(err.message, 'bad')));
});
