'use strict';
/* Proxmox and Network (UniFi) views. Uses helpers from app.js ($, esc, api, openModal, formValues, ...). */

const INTEGRATIONS = {
  proxmox: {
    title: 'Proxmox VE',
    intro: 'See every container and VM with live CPU, memory and disk usage, storage pool capacity and the SMART health of each physical disk. Get alerts when a guest stops, restarts, fills its disk, a backup fails or a disk starts reporting errors.',
    help: 'Uses a <b>read-only</b> API token. Easiest: on the Proxmox host run <code>bash deploy/proxmox-token.sh &lt;don-watcher-ctid&gt;</code> and it is all set up for you. Or create a token under Datacenter → Permissions → API Tokens and give it the <b>PVEAuditor</b> role on <code>/</code>.',
    fields: [
      ['url', 'API URL', 'text', 'https://192.168.1.10:8006'],
      ['token_id', 'Token ID', 'text', 'don-watcher@pve!monitor'],
      ['secret', 'Token secret', 'secret', 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'],
      ['verify_tls', 'Verify the TLS certificate (leave off for Proxmox’s default self-signed certificate)', 'check'],
      ['interval', 'Poll every (sec)', 'number'],
      ['-', 'Physical disks'],
      ['disks', 'Watch the physical disks: SMART health, error counters, temperature and SSD wear', 'check'],
      ['disk_interval', 'Read SMART every (minutes)', 'number'],
      ['disk_temp', 'Disk temperature above (°C)', 'number'],
      ['disk_life', 'SSD life left below (%, 0 = off)', 'number'],
      ['-', 'Alert thresholds'],
      ['cpu', 'CPU above (%)', 'number'],
      ['cpu_minutes', '…for at least (minutes)', 'number'],
      ['mem', 'Memory above (%)', 'number'],
      ['disk', 'Guest / node disk above (%)', 'number'],
      ['storage', 'Storage pool above (%)', 'number'],
      ['alert_stopped', 'When a guest stops', 'select', [['any', 'Alert if any running guest stops'], ['onboot', 'Only alert for start-at-boot guests'], ['off', 'Never alert']]],
      ['alert_backups', 'Alert on failed backup jobs (and ones with warnings)', 'check'],
      ['notify', 'Send notifications for Proxmox alerts', 'check'],
    ],
  },
  unifi: {
    title: 'UniFi Network',
    intro: 'Get alerted when an unknown device joins, a device turns up on the wrong network or VLAN, a watched device drops off, or a gateway, switch or access point goes offline.',
    help: 'In UniFi Network open <b>Settings → Control Plane → Integrations</b> and create an API key (UniFi Network 9.0 or newer). Use your gateway’s address, e.g. <code>https://192.168.1.1</code>. All devices online at the first sync are treated as known.',
    fields: [
      ['url', 'Gateway / console URL', 'text', 'https://192.168.1.1'],
      ['api_key', 'API key', 'secret', ''],
      ['site', 'Site', 'text', 'default'],
      ['verify_tls', 'Verify the TLS certificate (leave off for the gateway’s self-signed certificate)', 'check'],
      ['interval', 'Poll every (sec)', 'number'],
      ['-', 'Alerts'],
      ['alert_new', 'A new, unknown device joins the network', 'check'],
      ['burst', 'Burst: this many new devices within 10 minutes (0 = off)', 'number'],
      ['alert_network_change', 'A known device turns up on a different network / VLAN', 'check'],
      ['alert_devices', 'A UniFi gateway, switch or access point goes offline', 'check'],
      ['alert_hours', 'A known device is active at an hour it never normally is (learns for 14 days first)', 'check'],
      ['notify', 'Send notifications for network alerts', 'check'],
    ],
  },
  adguard: {
    title: 'AdGuard Home',
    intro: 'See what every device looks up and what AdGuard blocks: top blocked and allowed domains, per-device history and the live query log. Get alerted if protection is turned off or a device suddenly starts hitting blocked domains.',
    help: 'Use the address you open AdGuard Home on, e.g. <code>http://192.168.1.53</code> (add <code>:3000</code> or another port if you changed it), and the same username and password you sign in with. don-watcher only reads from AdGuard.',
    fields: [
      ['url', 'AdGuard Home URL', 'text', 'http://192.168.1.53'],
      ['username', 'Username', 'text', 'admin'],
      ['password', 'Password', 'secret', ''],
      ['verify_tls', 'Verify the TLS certificate (only matters for an https:// URL)', 'check'],
      ['interval', 'Poll every (sec)', 'number'],
      ['retention_days', 'Keep per-device history for (days)', 'number'],
      ['-', 'Alerts'],
      ['alert_protection', 'AdGuard stops running or its protection is turned off', 'check'],
      ['alert_spikes', 'A device suddenly makes far more blocked lookups than usual (adware, malware)', 'check'],
      ['spike_min', '…and at least this many blocked lookups in an hour', 'number'],
      ['notify', 'Send notifications for AdGuard alerts', 'check'],
    ],
  },
};
const LEVEL_PILL = { down: 'down', warn: 'pending', info: '', up: 'up' };

const fmtBytes = (b) => {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b < 10 && i ? b.toFixed(1) : Math.round(b)} ${u[i]}`;
};
const fmtRate = (b) => (b == null ? '—' : `${fmtBytes(b)}/s`);
const pctOf = (used, total) => (used != null && total ? (100 * used) / total : null);

function meter(p, th = 90, title = '') {
  if (p == null) return `<span class="muted" title="${esc(title)}">—</span>`;
  const cls = p >= th ? 'bad' : p >= th - 15 ? 'warn' : '';
  return `<div class="meter ${cls}" title="${esc(title)}"><div class="meter-bar"><i style="width:${Math.min(100, p).toFixed(1)}%"></i></div><span>${p < 10 ? p.toFixed(1) : Math.round(p)}%</span></div>`;
}

function integrationHeader(type, info, sub = '') {
  let pill;
  if (!info.enabled) pill = '<span class="pill paused">Paused</span>';
  else if (info.status === 'ok') pill = '<span class="pill up">Connected</span>';
  else if (info.status === 'error') pill = '<span class="pill down">Error</span>';
  else pill = '<span class="pill pending">Connecting…</span>';
  return `<div class="int-head">
      <div>
        <h2>${INTEGRATIONS[type].title}</h2>
        <div class="muted">${pill} · last poll ${fmtAgo(info.last_poll)}${sub ? ` · ${esc(sub)}` : ''}</div>
        ${info.status === 'error' ? `<p class="error">${esc(info.last_error)}</p>` : ''}
      </div>
      <span class="spacer"></span>
      <button class="btn" data-int-settings="${type}">Settings</button>
    </div>`;
}

function setupCard(type) {
  const def = INTEGRATIONS[type];
  return `<div class="card empty setup">
      <h3>Connect ${def.title}</h3>
      <p class="muted">${def.intro}</p>
      <button class="btn primary" data-int-settings="${type}">Connect ${def.title}</button>
    </div>`;
}

function activeAlerts(list) {
  if (!list.length) return '';
  return `<div class="card alert-list">${list.map((a) => `
      <div class="alert-row">
        <span class="dot ${a.level === 'down' ? 'down' : 'pending'}"></span>
        <div><strong>${esc(a.title)}</strong>${a.body ? `<div class="muted pre">${esc(a.body)}</div>` : ''}</div>
        <span class="spacer"></span>
        <span class="muted nowrap">for ${fmtDur(now() - a.started)}</span>
      </div>`).join('')}</div>`;
}

function eventLog(events) {
  return `<h4>Recent events</h4>
    <div class="card">${events.length ? `<table class="table events">
      <tbody>${events.map((e) => `<tr>
        <td class="nowrap muted">${fmtTime(e.started)}</td>
        <td><span class="pill ${LEVEL_PILL[e.level] ?? ''}">${e.ended == null ? 'active' : e.ended === e.started ? e.level : 'resolved'}</span></td>
        <td><strong>${esc(e.title)}</strong>${e.body ? `<div class="muted pre">${esc(e.body)}</div>` : ''}</td>
      </tr>`).join('')}</tbody></table>` : '<p class="muted pad">Nothing yet.</p>'}</div>`;
}

function integrationForm(type, info) {
  const def = INTEGRATIONS[type];
  const cfg = info.config;
  const field = ([key, label, kind, extra]) => {
    if (key === '-') return `<h4 class="wide">${label}</h4>`;
    if (kind === 'check') return `<label class="check wide"><input type="checkbox" name="${key}" ${cfg[key] ? 'checked' : ''}> ${label}</label>`;
    if (kind === 'select') {
      return `<label class="wide">${label}<select name="${key}">${extra.map(([v, l]) =>
        `<option value="${v}" ${cfg[key] === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>`;
    }
    const secret = kind === 'secret';
    const placeholder = secret && info.has_secret ? 'Saved - leave blank to keep it' : extra || '';
    return `<label class="${kind === 'number' ? '' : 'wide'}">${label}<input name="${key}" type="${secret ? 'password' : kind}"
      value="${secret ? '' : esc(cfg[key] ?? '')}" placeholder="${esc(placeholder)}" autocomplete="off"></label>`;
  };
  openModal(`
    <h3>${def.title}</h3>
    <p class="hint">${def.help}</p>
    <div class="field-grid">${def.fields.map(field).join('')}</div>
    <label class="check"><input type="checkbox" name="enabled" ${info.enabled ? 'checked' : ''}> Integration enabled</label>
    <p class="ok-msg"></p>
    <p class="error"></p>
    <div class="modal-actions">
      ${info.configured ? '<button type="button" class="btn danger" data-act="remove">Remove</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="test">Test connection</button>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">Save</button>
    </div>`,
  async (f) => {
    const { enabled, config, ...values } = formValues(f);
    await api(`/api/integrations/${type}`, 'PUT', { config: values, enabled });
    toast('Saved - connecting now');
    setTimeout(refresh, 3000);
  },
  {
    test: async (f) => {
      const btn = $('[data-act=test]', f);
      const { enabled, config, ...values } = formValues(f);
      $('.error', f).textContent = '';
      $('.ok-msg', f).textContent = 'Testing…';
      btn.disabled = true;
      try {
        $('.ok-msg', f).textContent = (await api(`/api/integrations/${type}/test`, 'POST', { config: values })).message;
      } catch (err) {
        $('.ok-msg', f).textContent = '';
        throw err;
      } finally {
        btn.disabled = false;
      }
    },
    remove: async () => {
      if (!confirm(`Disconnect ${def.title} and delete all of its collected data?`)) return;
      await api(`/api/integrations/${type}`, 'DELETE');
      $('#modal').close();
      toast(`${def.title} removed`);
      refresh();
    },
  });
}

// ---------- Proxmox ----------

const isGuest = (r) => (r.kind === 'lxc' || r.kind === 'qemu') && !r.template;
const guestDot = (r) => (r.status === 'running' ? 'up' : r.onboot ? 'down' : 'paused');

function pveLimits(r) {
  const c = state.pve.integration.config;
  return { cpu: r.cpu_th || c.cpu, mem: r.mem_th || c.mem, disk: r.disk_th || (r.kind === 'storage' ? c.storage : c.disk) };
}

async function loadProxmox() {
  const d = await api('/api/proxmox');
  state.pve = d;
  const el = $('#view-proxmox');
  if (!d.integration.configured) {
    el.innerHTML = setupCard('proxmox');
    return;
  }
  const res = d.resources;
  const nodes = res.filter((r) => r.kind === 'node');
  const guests = res.filter(isGuest);
  const storage = res.filter((r) => r.kind === 'storage');
  const running = guests.filter((g) => g.status === 'running').length;

  const nodeCard = (n) => {
    const lim = pveLimits(n);
    return `<div class="card node clickable" data-rid="${esc(n.rid)}">
      <div class="node-head"><span class="dot ${n.status === 'online' ? 'up' : 'down'}"></span><strong>${esc(n.name)}</strong>
        <span class="muted">${esc((n.extra.pveversion || '').split('/')[1] ? `PVE ${n.extra.pveversion.split('/')[1]}` : '')}</span></div>
      <div class="kv"><span>CPU <span class="muted">${n.maxcpu || '?'} threads</span></span>${meter(n.cpu * 100, lim.cpu)}</div>
      <div class="kv"><span>Memory <span class="muted">${fmtBytes(n.mem)} / ${fmtBytes(n.maxmem)}</span></span>${meter(pctOf(n.mem, n.maxmem), lim.mem)}</div>
      <div class="kv"><span>Root disk <span class="muted">${fmtBytes(n.disk)} / ${fmtBytes(n.maxdisk)}</span></span>${meter(pctOf(n.disk, n.maxdisk), lim.disk)}</div>
      <div class="kv muted"><span>Load ${esc((n.extra.loadavg || []).join(' '))}</span><span>up ${n.uptime ? fmtDur(n.uptime) : '—'}</span></div>
    </div>`;
  };
  const guestRow = (g) => {
    const lim = pveLimits(g);
    const on = g.status === 'running';
    const diskTitle = g.kind === 'qemu' && g.disk == null ? 'Install the QEMU guest agent in this VM to see disk usage' : '';
    return `<tr class="clickable ${g.muted ? 'muted-row' : ''}" data-rid="${esc(g.rid)}">
      <td><span class="dot ${guestDot(g)}" title="${esc(g.status)}"></span></td>
      <td class="nowrap">${g.vmid} <span class="tag">${g.kind === 'lxc' ? 'CT' : 'VM'}</span></td>
      <td><strong>${esc(g.name)}</strong>${g.muted ? ' <span class="tag">muted</span>' : ''}</td>
      <td>${on ? meter(g.cpu * 100, lim.cpu) : ''}</td>
      <td>${on ? meter(pctOf(g.mem, g.maxmem), lim.mem, `${fmtBytes(g.mem)} / ${fmtBytes(g.maxmem)}`) : ''}</td>
      <td>${meter(pctOf(g.disk, g.maxdisk), lim.disk, diskTitle || `${fmtBytes(g.disk)} / ${fmtBytes(g.maxdisk)}`)}</td>
      <td class="nowrap muted hide-sm">${on ? fmtDur(g.uptime) : esc(g.status)}</td>
    </tr>`;
  };

  el.innerHTML = `
    ${integrationHeader('proxmox', d.integration, d.integration.meta.version ? `Proxmox VE ${d.integration.meta.version}` : '')}
    ${activeAlerts(d.active)}
    <div class="node-grid">${nodes.map(nodeCard).join('')}</div>
    ${d.integration.config.disks ? diskSection(d.disks, d.integration) : ''}
    <h4>Guests <span class="muted">· ${running} of ${guests.length} running</span></h4>
    <div class="card table-wrap"><table class="table guests">
      <thead><tr><th></th><th>ID</th><th>Name</th><th>CPU</th><th>Memory</th><th>Disk</th><th class="hide-sm">Uptime</th></tr></thead>
      <tbody>${guests.map(guestRow).join('') || '<tr><td colspan="7" class="muted">No guests yet.</td></tr>'}</tbody>
    </table></div>
    <h4>Storage</h4>
    <div class="card table-wrap"><table class="table">
      <thead><tr><th>Pool</th><th class="hide-sm">Type</th><th>Used</th><th></th></tr></thead>
      <tbody>${storage.map((s) => `<tr>
        <td><span class="dot ${s.status === 'available' ? 'up' : 'down'}"></span> <strong>${esc(s.name)}</strong></td>
        <td class="muted hide-sm">${esc(s.extra.type || '')}${s.extra.shared ? ' · shared' : ''}</td>
        <td class="nowrap muted">${fmtBytes(s.disk)} / ${fmtBytes(s.maxdisk)}</td>
        <td>${meter(pctOf(s.disk, s.maxdisk), pveLimits(s).disk)}</td></tr>`).join('')}</tbody>
    </table></div>
    ${eventLog(d.events)}`;
}

async function openPveDetail(rid) {
  state.pveRid = rid;
  state.pveHours = 24;
  $('#pve-body').innerHTML = '<p class="muted">Loading…</p>';
  $('#pve-detail').showModal();
  try { await loadPveDetail(); } catch (e) { toast(e.message, 'bad'); }
}

function pctChart(points, bucket, hours) {
  if (!points.length) return '<p class="muted chart-empty">No samples in this range yet.</p>';
  const { W, H, x, y, grid } = chartFrame(hours, bucket, 100, (v) => `${v}%`);
  const series = [['cpu', 'CPU', 's-cpu'], ['mem', 'Memory', 's-mem'], ['disk', 'Disk', 's-disk']];
  const paths = series.map(([key, , cls]) => {
    let d = '', pen = false;
    for (const p of points) {
      if (p[key] == null) { pen = false; continue; }
      d += `${pen ? 'L' : 'M'}${x(p.t + bucket / 2).toFixed(1)},${y(Math.min(100, p[key])).toFixed(1)}`;
      pen = true;
    }
    return `<path class="c-series ${cls}" d="${d}"/>`;
  }).join('');
  const legend = series.filter(([key]) => points.some((p) => p[key] != null))
    .map(([, label, cls]) => `<span><i class="${cls}"></i>${label}</span>`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Usage chart">${grid}${paths}</svg><div class="legend">${legend}</div>`;
}

async function loadPveDetail() {
  const d = await api(`/api/proxmox/resources/${state.pveRid}?hours=${state.pveHours}`);
  const r = d.resource;
  const cfg = state.pve.integration.config;
  const on = r.status === 'running' || r.status === 'online';
  const stat = (label, value) => `<div class="stat"><div class="l">${label}</div><div class="v small">${value}</div></div>`;
  const kind = { node: 'Node', lxc: 'Container', qemu: 'Virtual machine' }[r.kind];
  const fs = r.extra.fs || [];
  $('#pve-body').innerHTML = `
    <div class="detail-head">
      <span class="dot ${r.kind === 'node' ? (on ? 'up' : 'down') : guestDot(r)}"></span>
      <div><h3>${r.vmid ? `${r.vmid} · ` : ''}${esc(r.name)}</h3><div class="muted">${kind} on ${esc(r.node)} · ${esc(r.status)}</div></div>
      <span class="spacer"></span>
      <button class="icon-btn" data-act="close" aria-label="Close">✕</button>
    </div>
    <div class="stat-grid">
      ${stat('CPU', on ? `${(r.cpu * 100).toFixed(1)}% of ${r.maxcpu} ${r.kind === 'node' ? 'threads' : 'cores'}` : '—')}
      ${stat('Memory', `${fmtBytes(r.mem)} / ${fmtBytes(r.maxmem)}`)}
      ${stat('Disk', r.disk != null ? `${fmtBytes(r.disk)} / ${fmtBytes(r.maxdisk)}` : r.kind === 'qemu' ? `${fmtBytes(r.extra.disk_size)} provisioned<br><span class="muted">usage needs the guest agent</span>` : '—')}
      ${stat('Uptime', on && r.uptime ? fmtDur(r.uptime) : '—')}
      ${r.kind !== 'node' ? stat('Network in / out', `${fmtRate(r.extra.rate_in)} / ${fmtRate(r.extra.rate_out)}`) : stat('Load average', esc((r.extra.loadavg || []).join(' ')))}
      ${r.kind !== 'node' ? stat('Start at boot', r.onboot ? 'Yes' : 'No') : stat('Kernel', esc(r.extra.kversion || '—'))}
    </div>
    ${fs.length ? `<h4>Filesystems</h4><div class="fs-list">${fs.map((f) => `<div class="kv"><span>${esc(f.mount)} <span class="muted">${fmtBytes(f.used)} / ${fmtBytes(f.total)}</span></span>${meter(pctOf(f.used, f.total), pveLimits(r).disk)}</div>`).join('')}</div>` : ''}
    <div class="chart-head">
      <h4>Usage</h4>
      <div class="seg small">${[[6, '6h'], [24, '24h'], [168, '7d']].map(([h, l]) => `<button type="button" data-hours="${h}" class="${h === state.pveHours ? 'active' : ''}">${l}</button>`).join('')}</div>
    </div>
    <div class="chart">${pctChart(d.points, d.bucket, state.pveHours)}</div>
    <h4>Alert settings</h4>
    <form id="pve-settings" class="field-grid">
      <label>CPU above (%)<input name="cpu_th" type="number" min="1" max="100" value="${r.cpu_th ?? ''}" placeholder="${cfg.cpu} (default)"></label>
      <label>Memory above (%)<input name="mem_th" type="number" min="1" max="100" value="${r.mem_th ?? ''}" placeholder="${cfg.mem} (default)"></label>
      <label>Disk above (%)<input name="disk_th" type="number" min="1" max="100" value="${r.disk_th ?? ''}" placeholder="${cfg.disk} (default)"></label>
      <label class="check wide"><input type="checkbox" name="muted" ${r.muted ? 'checked' : ''}> Mute all alerts for this ${kind.toLowerCase()}</label>
      <div class="wide"><button class="btn primary" type="submit">Save alert settings</button></div>
    </form>
    <h4>Alert history</h4>
    ${d.alerts.length ? `<table class="table"><tbody>${d.alerts.map((a) => `<tr><td class="nowrap muted">${fmtTime(a.started)}</td>
      <td>${esc(a.title)}</td><td class="nowrap">${a.ended == null ? '<span class="pill down">active</span>' : a.ended === a.started ? '' : fmtDur(a.ended - a.started)}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted">No alerts.</p>'}`;
}

// ---------- Physical disks ----------

const DISK_HINTS = {
  'Reallocated sectors': 'Bad sectors the disk has already swapped for spares. A few can stay stable for years; a rising count means the disk is wearing out.',
  'Pending sectors': 'Sectors the disk could not read and is waiting to remap. Often the first sign of a failing disk.',
  'Offline uncorrectable sectors': 'Sectors found unreadable during the disk’s own background scan.',
  'Reported uncorrectable errors': 'Reads that failed even after error correction.',
  'Interface CRC errors': 'Data corrupted between the disk and the controller. Usually a loose or faulty cable, not the disk.',
  'Media errors': 'Unrecovered data integrity errors reported by the NVMe drive.',
  'Grown defects': 'Defective sectors found since the drive left the factory.',
};
const ATA_COUNTER_IDS = [5, 187, 197, 198, 199];
// Disk makers quote decimal sizes (a 4 TB disk is 4,000,787,030,016 bytes), so don't use fmtBytes here.
const fmtSize = (b) => {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return `${b < 10 && i ? b.toFixed(1) : Math.round(b)} ${u[i]}`;
};
const diskName = (k) => (k.model || '').replace(/_/g, ' ') || k.devpath;
const diskType = (k) => ({ hdd: 'HDD', ssd: 'SSD', nvme: 'NVMe', usb: 'USB' }[k.type] || k.type);
const diskHint = (issue) => DISK_HINTS[issue.split(':')[0]] || '';

function diskStatus(k, cfg = state.pve.integration.config) {
  if (!k.online) return ['down', 'Missing'];
  if (k.health === 'FAILED') return ['down', 'Failed'];
  if (k.issues.length) return ['pending', 'Errors'];
  if (k.temp != null && k.temp >= cfg.disk_temp) return ['pending', 'Running hot'];
  if (k.wearout != null && cfg.disk_life && k.wearout <= cfg.disk_life) return ['pending', 'Worn'];
  if (k.health === 'PASSED' || k.health === 'OK') return ['up', 'Healthy'];
  return ['paused', 'No SMART'];
}

function diskTemp(k, cfg) {
  if (k.temp == null) return '<span class="muted">—</span>';
  const cls = k.temp >= cfg.disk_temp ? 'text-bad' : k.temp >= cfg.disk_temp - 5 ? 'text-warn' : '';
  return `<span class="${cls}">${k.temp}°C</span>`;
}

function diskProblems(k, cfg) {
  if (!k.online) return `<span class="text-bad">Not seen since ${fmtTime(k.updated)}</span>`;
  const list = k.issues.map((i) => `<span title="${esc(diskHint(i))}">${esc(i)}</span>`);
  if (k.temp != null && k.temp >= cfg.disk_temp) list.push(`Running hot: ${k.temp}°C`);
  if (k.wearout != null && cfg.disk_life && k.wearout <= cfg.disk_life) list.push(`${k.wearout}% rated life left`);
  if (!list.length) return '<span class="muted">None</span>';
  return `<span class="${k.health === 'FAILED' ? 'text-bad' : 'text-warn'}">${list.join('<br>')}</span>`;
}

function diskSection(disks, info) {
  const cfg = info.config;
  const err = info.meta.disk_error;
  const bad = disks.filter((k) => ['down', 'pending'].includes(diskStatus(k, cfg)[0])).length;
  const rows = disks.map((k) => {
    const [dot, label] = diskStatus(k, cfg);
    return `<tr class="clickable ${k.muted ? 'muted-row' : ''}" data-disk="${esc(k.rid)}">
      <td><span class="dot ${dot}" title="${label}"></span></td>
      <td class="nowrap"><strong>${esc(k.devpath)}</strong> <span class="tag">${esc(diskType(k))}</span>${k.muted ? ' <span class="tag">muted</span>' : ''}</td>
      <td class="hide-sm">${esc(diskName(k))}</td>
      <td class="nowrap muted">${fmtSize(k.size)}</td>
      <td class="nowrap">${diskTemp(k, cfg)}</td>
      <td class="nowrap hide-sm">${k.wearout != null ? `<span class="${cfg.disk_life && k.wearout <= cfg.disk_life ? 'text-warn' : ''}">${k.wearout}%</span>` : '<span class="muted">—</span>'}</td>
      <td>${diskProblems(k, cfg)}</td>
    </tr>`;
  }).join('');
  const summary = disks.length ? ` <span class="muted">· ${bad ? `${bad} need${bad === 1 ? 's' : ''} attention` : 'all healthy'}</span>` : '';
  const errLine = err ? `<p class="error pad">Couldn’t read the disks: ${esc(err)}</p>` : '';
  return `<h4>Physical disks${summary}</h4>
    <div class="card table-wrap">${disks.length ? `<table class="table disks">
      <thead><tr><th></th><th>Disk</th><th class="hide-sm">Model</th><th>Size</th><th>Temp</th><th class="hide-sm" title="SSD rated life left">Life left</th><th>Problems</th></tr></thead>
      <tbody>${rows}</tbody></table>${errLine}` : errLine || '<p class="muted pad">Reading the disks… this happens shortly after connecting.</p>'}</div>`;
}

async function openDiskDetail(rid) {
  state.pveDisk = rid;
  $('#pve-body').innerHTML = '<p class="muted">Loading…</p>';
  $('#pve-detail').showModal();
  try { await loadDiskDetail(); } catch (e) { toast(e.message, 'bad'); }
}

function smartData(k) {
  const attrs = k.smart.attributes || [];
  if (attrs.length) {
    return `<div class="table-wrap"><table class="table smart">
      <thead><tr><th>ID</th><th>Attribute</th><th>Value</th><th>Worst</th><th>Threshold</th><th>Raw</th><th>Failed</th></tr></thead>
      <tbody>${attrs.map((a) => {
        const failing = a.fail && a.fail !== '-';
        const low = Number(a.threshold) > 0 && Number(a.value) <= Number(a.threshold);
        const counted = ATA_COUNTER_IDS.includes(Number(a.id)) && parseInt(a.raw, 10) > 0;
        return `<tr class="${failing || low ? 'row-bad' : counted ? 'row-warn' : ''}">
          <td class="muted">${esc(String(a.id).trim())}</td><td>${esc(String(a.name).replace(/_/g, ' '))}</td>
          <td>${esc(a.value)}</td><td class="muted">${esc(a.worst)}</td><td class="muted">${esc(a.threshold)}</td>
          <td class="nowrap">${esc(a.raw)}</td><td>${failing ? esc(a.fail) : ''}</td></tr>`;
      }).join('')}</tbody></table></div>`;
  }
  if (k.smart.text) {
    const pairs = k.smart.text.split('\n').map((l) => l.match(/^([^:]+):\s+(.+)$/)).filter(Boolean);
    return `${pairs.length ? `<table class="table smart"><tbody>${pairs.map((m) =>
      `<tr><td>${esc(m[1].trim())}</td><td>${esc(m[2].trim())}</td></tr>`).join('')}</tbody></table>` : ''}
      <details><summary class="muted">Full SMART output</summary><pre class="smart-text">${esc(k.smart.text)}</pre></details>`;
  }
  return '<p class="muted">This disk doesn’t report SMART data. That’s common behind USB enclosures and some RAID controllers.</p>';
}

async function loadDiskDetail() {
  const d = await api(`/api/proxmox/disks/${state.pveDisk}`);
  const k = d.disk;
  const cfg = state.pve.integration.config;
  const [dot, label] = diskStatus(k);
  const stat = (l, v) => `<div class="stat"><div class="l">${l}</div><div class="v small">${v}</div></div>`;
  const counters = Object.entries(k.counters);
  const problems = k.online ? k.issues : [`Not seen since ${fmtTime(k.updated)}`];
  $('#pve-body').innerHTML = `
    <div class="detail-head">
      <span class="dot ${dot}"></span>
      <div><h3>${esc(k.devpath)} · ${esc(diskName(k))}</h3><div class="muted">${esc(diskType(k))} · ${fmtSize(k.size)} · node ${esc(k.node)} · ${label}</div></div>
      <span class="spacer"></span>
      <button class="icon-btn" data-act="close" aria-label="Close">✕</button>
    </div>
    ${problems.length ? `<div class="card alert-list">${problems.map((i) => `
      <div class="alert-row"><span class="dot ${k.health === 'FAILED' || !k.online ? 'down' : 'pending'}"></span>
        <div><strong>${esc(i)}</strong>${diskHint(i) ? `<div class="muted">${esc(diskHint(i))}</div>` : ''}</div></div>`).join('')}</div>` : ''}
    <div class="stat-grid">
      ${stat('SMART health', esc(k.health))}
      ${stat('Temperature', k.temp != null ? `${k.temp}°C <span class="muted">· alert at ${cfg.disk_temp}°C</span>` : '—')}
      ${stat('Powered on', k.hours != null ? `${k.hours.toLocaleString()} h <span class="muted">· ${(k.hours / 8766).toFixed(1)} years</span>` : '—')}
      ${stat('Life left', k.wearout != null ? `${k.wearout}%` : '—')}
      ${stat('Serial', esc(k.serial || '—'))}
      ${stat('Used by', esc(k.used || '—'))}
      ${k.rpm ? stat('Speed', `${k.rpm} rpm`) : ''}
      ${stat('Last read', fmtAgo(k.updated))}
    </div>
    ${counters.length ? `<h4>Error counters</h4><div class="fs-list">${counters.map(([n, v]) => `
      <div class="kv"><span title="${esc(DISK_HINTS[n] || '')}">${esc(n)}</span><strong class="${v ? 'text-warn' : 'muted'}">${v}</strong></div>`).join('')}</div>` : ''}
    <h4>SMART ${k.smart.attributes?.length ? 'attributes' : 'data'}</h4>
    ${smartData(k)}
    <h4>Identity</h4>
    <table class="table"><tbody>
      <tr><td class="muted">Model</td><td>${esc(k.model || '—')}</td></tr>
      ${k.vendor && k.vendor !== 'ATA' ? `<tr><td class="muted">Vendor</td><td>${esc(k.vendor)}</td></tr>` : ''}
      <tr><td class="muted">WWN</td><td class="wrap-any">${esc(k.smart.wwn || '—')}</td></tr>
      ${k.smart.by_id ? `<tr><td class="muted">By-id path</td><td class="wrap-any">${esc(k.smart.by_id)}</td></tr>` : ''}
      <tr><td class="muted">First seen</td><td>${fmtTime(k.first_seen)}</td></tr>
    </tbody></table>
    <h4>Alert settings</h4>
    <form id="disk-settings">
      <label class="check"><input type="checkbox" name="muted" ${k.muted ? 'checked' : ''}> Mute all alerts for this disk</label>
      <div class="modal-actions">
        ${!k.online ? '<button type="button" class="btn danger" data-act="forget">Forget this disk</button>' : ''}
        <span class="spacer"></span>
        <button class="btn primary" type="submit">Save</button>
      </div>
    </form>
    <h4>Alert history</h4>
    ${d.alerts.length ? `<table class="table"><tbody>${d.alerts.map((a) => `<tr><td class="nowrap muted">${fmtTime(a.started)}</td>
      <td>${esc(a.title)}</td><td class="nowrap">${a.ended == null ? '<span class="pill down">active</span>' : a.ended === a.started ? '' : fmtDur(a.ended - a.started)}</td></tr>`).join('')}</tbody></table>`
      : '<p class="muted">No alerts.</p>'}`;
}

// ---------- Network (UniFi) ----------

const isPrivateMac = (mac) => '26ae'.includes(mac[1]);
const clientName = (c) => c.alias || c.name || c.hostname || (c.vendor ? `${c.vendor} device` : c.mac);
const offNetwork = (c) => c.known && c.online && c.usual_network && c.network && c.network !== c.usual_network;

function clientTags(c) {
  return [
    !c.known && '<span class="tag tag-warn">new</span>',
    c.watch && '<span class="tag">watched</span>',
    offNetwork(c) && '<span class="tag tag-bad">unexpected network</span>',
    isPrivateMac(c.mac) && '<span class="tag" title="Randomised (private) MAC address, typical of phones and laptops">private MAC</span>',
  ].filter(Boolean).join(' ');
}

async function loadNetwork() {
  const [d, dns] = await Promise.all([api('/api/unifi'), api('/api/adguard')]);
  state.unifi = d;
  state.dns = dns;
  const el = $('#view-network');
  if (!d.integration.configured) {
    el.innerHTML = setupCard('unifi') + dnsSection(dns);
    return;
  }
  const search = $('#net-search');
  const focused = search && document.activeElement === search;
  const cl = d.clients;
  const unknown = cl.filter((c) => !c.known);
  const devOnline = d.devices.filter((x) => x.state === 'ONLINE').length;
  const meta = d.integration.meta;
  el.innerHTML = `
    ${integrationHeader('unifi', d.integration, meta.site ? `site ${meta.site}` : '')}
    ${meta.extended === false ? '<p class="hint">Hostname, vendor and VLAN details are unavailable with this API key, so the network-change pattern is inactive.</p>' : ''}
    ${activeAlerts(d.active)}
    <div class="tiles">
      <div class="tile up"><div class="tile-label">Online clients</div><div class="tile-value">${cl.filter((c) => c.online).length}</div></div>
      <div class="tile ${unknown.length ? 'down' : 'down zero'}"><div class="tile-label">Unknown devices</div><div class="tile-value">${unknown.length}</div></div>
      <div class="tile"><div class="tile-label">Watched</div><div class="tile-value">${cl.filter((c) => c.watch).length}</div></div>
      <div class="tile ${devOnline < d.devices.length ? 'down' : ''}"><div class="tile-label">UniFi devices online</div><div class="tile-value">${devOnline}/${d.devices.length}</div></div>
    </div>
    ${unknown.length ? `<div class="card unknown-box">
      <div class="toolbar"><h3>Unknown devices</h3><button class="btn" data-net-act="approve-all">Mark all as known</button></div>
      ${unknown.map((c) => `<div class="unknown-row">
        <span class="dot ${c.online ? 'up' : 'paused'}"></span>
        <div class="grow"><strong>${esc(clientName(c))}</strong> ${clientTags(c)}
          <div class="muted small">${esc([c.mac, c.ip, c.vendor, c.network || c.ssid].filter(Boolean).join(' · '))} · first seen ${fmtAgo(c.first_seen)}</div></div>
        <button class="btn" data-net-act="edit" data-mac="${c.mac}">Details</button>
        <button class="btn primary" data-net-act="approve" data-mac="${c.mac}">Approve</button>
      </div>`).join('')}
    </div>` : ''}
    <h4>UniFi devices</h4>
    <div class="dev-grid">${d.devices.map((x) => `<div class="card dev">
      <span class="dot ${x.state === 'ONLINE' ? 'up' : 'down'}"></span>
      <div><strong>${esc(x.name)}</strong><div class="muted small">${esc(x.model || '')} · ${esc(x.ip || '')}${x.state !== 'ONLINE' ? ` · ${esc(x.state)}` : ''}</div></div>
    </div>`).join('') || '<p class="muted">None reported.</p>'}</div>
    <div class="toolbar net-toolbar">
      <h4>Clients</h4>
      <div class="seg small" id="net-filter">${[['all', 'All'], ['online', 'Online'], ['unknown', 'Unknown'], ['watched', 'Watched']].map(([k, l]) =>
        `<button type="button" data-filter="${k}" class="${(state.netFilter || 'all') === k ? 'active' : ''}">${l}</button>`).join('')}</div>
      <input type="search" id="net-search" placeholder="Search name, IP, MAC, vendor…" value="${esc(state.netSearch || '')}">
    </div>
    <div class="card table-wrap"><table class="table clients" id="client-table"></table></div>
    ${eventLog(d.events)}
    ${dnsSection(dns)}`;
  renderClients();
  if (focused) {
    const s = $('#net-search');
    s.focus();
    s.setSelectionRange(s.value.length, s.value.length);
  }
}

function renderClients() {
  const filter = state.netFilter || 'all';
  const q = (state.netSearch || '').trim().toLowerCase();
  const rows = state.unifi.clients.filter((c) => {
    if (filter === 'online' && !c.online) return false;
    if (filter === 'unknown' && c.known) return false;
    if (filter === 'watched' && !c.watch) return false;
    return !q || [clientName(c), c.hostname, c.ip, c.mac, c.vendor, c.network, c.ssid].join(' ').toLowerCase().includes(q);
  });
  const t = now();
  $('#client-table').innerHTML = `
    <thead><tr><th></th><th>Device</th><th>IP</th><th class="hide-sm">Network</th><th class="hide-sm">Seen</th><th></th></tr></thead>
    <tbody>${rows.map((c) => `<tr>
      <td><span class="dot ${c.online ? 'up' : 'paused'}"></span></td>
      <td><strong>${esc(clientName(c))}</strong> ${clientTags(c)}
        <div class="muted small">${esc([c.mac, c.vendor].filter(Boolean).join(' · '))}</div></td>
      <td class="nowrap">${esc(c.ip)}</td>
      <td class="hide-sm">${c.wired ? 'Wired' : `Wi-Fi${c.ssid ? ` · ${esc(c.ssid)}` : ''}`}${c.network ? `<div class="muted small">${esc(c.network)}</div>` : ''}</td>
      <td class="nowrap muted hide-sm">${c.online ? `online ${c.connected_at ? fmtDur(t - c.connected_at) : ''}` : fmtAgo(c.last_seen)}</td>
      <td class="nowrap actions">
        ${c.known ? '' : `<button class="icon-btn" data-net-act="approve" data-mac="${c.mac}" title="Mark as known">✓</button>`}
        <button class="icon-btn ${c.watch ? 'on' : ''}" data-net-act="watch" data-mac="${c.mac}" title="${c.watch ? 'Stop watching' : 'Alert me when this device goes offline'}">${c.watch ? '🔔' : '🔕'}</button>
        <button class="icon-btn" data-net-act="edit" data-mac="${c.mac}" title="Details">✎</button>
      </td>
    </tr>`).join('') || '<tr><td colspan="6" class="muted">No devices match.</td></tr>'}</tbody>`;
}

function clientForm(c) {
  const row = (label, value) => (value ? `<div class="kv"><span class="muted">${label}</span><span>${esc(value)}</span></div>` : '');
  openModal(`
    <h3>${esc(clientName(c))} ${clientTags(c)}</h3>
    <div class="fs-list">
      ${row('MAC', c.mac + (isPrivateMac(c.mac) ? ' (randomised)' : ''))}
      ${row('UniFi name', c.name)}${row('Hostname', c.hostname)}${row('Vendor', c.vendor)}${row('IP', c.ip)}
      ${row('Connection', c.wired ? 'Wired' : `Wi-Fi ${c.ssid}`)}${row('Network', c.network)}
      ${row('Usual network', c.usual_network !== c.network ? c.usual_network : '')}${row('Via', c.uplink)}
      ${row('First seen', fmtTime(c.first_seen))}${row('Last seen', c.online ? 'online now' : fmtTime(c.last_seen))}
    </div>
    ${dnsLink(c)}
    <label>Name in don-watcher<input name="alias" maxlength="80" value="${esc(c.alias)}" placeholder="${esc(c.name || c.hostname || 'e.g. Kids iPad')}"></label>
    <label class="check"><input type="checkbox" name="known" ${c.known ? 'checked' : ''}> Known device (approved)</label>
    <label class="check"><input type="checkbox" name="watch" ${c.watch ? 'checked' : ''}> Alert me when this device goes offline</label>
    ${offNetwork(c) ? `<label class="check"><input type="checkbox" name="accept_network"> Accept ${esc(c.network)} as its usual network</label>` : ''}
    <p class="error"></p>
    <div class="modal-actions">
      <button type="button" class="btn danger" data-act="forget">Forget device</button>
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">Save</button>
    </div>`,
  async (f) => {
    const { config, ...values } = formValues(f);
    await api(`/api/unifi/clients/${c.mac}`, 'PUT', values);
    toast('Device saved');
    refresh();
  },
  {
    dns: async (f) => {
      const key = $('[data-act=dns]', f).dataset.key;
      $('#modal').close();
      openDnsDetail(key);
    },
    forget: async () => {
      if (!confirm('Forget this device? If it connects again it will be reported as new.')) return;
      await api(`/api/unifi/clients/${c.mac}`, 'DELETE');
      $('#modal').close();
      refresh();
    },
  });
}

function dnsLink(c) {
  const r = (state.dns?.devices || []).find((x) => x.client === c.mac || (c.ip && x.client === c.ip));
  if (!r) return '';
  return `<div class="dns-link"><span>DNS in the last 24h: <strong>${r.total_24h.toLocaleString()}</strong> lookups,
    <strong>${r.blocked_24h.toLocaleString()}</strong> blocked</span>
    <button type="button" class="btn small" data-act="dns" data-key="${esc(r.client)}">View DNS activity</button></div>`;
}

async function networkAction(act, mac) {
  const c = state.unifi.clients.find((x) => x.mac === mac);
  if (act === 'approve-all') {
    if (!confirm('Mark every unknown device as known?')) return;
    await api('/api/unifi/approve-all', 'POST');
    toast('All devices marked as known');
  } else if (act === 'approve') {
    await api(`/api/unifi/clients/${mac}`, 'PUT', { known: true });
    toast(`${clientName(c)} approved`);
  } else if (act === 'watch') {
    await api(`/api/unifi/clients/${mac}`, 'PUT', { watch: !c.watch });
    toast(c.watch ? 'No longer watching' : `You’ll be alerted if ${clientName(c)} goes offline`);
  } else if (act === 'edit') {
    return clientForm(c);
  }
  refresh();
}

// ---------- events ----------

document.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('click', (e) => {
    const type = e.target.closest('[data-int-settings]')?.dataset.intSettings;
    if (type) integrationForm(type, { proxmox: state.pve, unifi: state.unifi, adguard: state.dns }[type].integration);
  });

  $('#view-proxmox').addEventListener('click', (e) => {
    const disk = e.target.closest('[data-disk]')?.dataset.disk;
    if (disk) return openDiskDetail(disk);
    const rid = e.target.closest('[data-rid]')?.dataset.rid;
    if (rid) openPveDetail(rid);
  });

  $('#pve-detail').addEventListener('click', (e) => {
    if (e.target === $('#pve-detail') || e.target.closest('[data-act=close]')) return $('#pve-detail').close();
    if (e.target.closest('[data-act=forget]')) {
      if (!confirm('Forget this disk? Its alerts are cleared. If it is plugged back in it will show up again.')) return;
      return api(`/api/proxmox/disks/${state.pveDisk}`, 'DELETE').then(() => {
        $('#pve-detail').close();
        toast('Disk forgotten');
        loadProxmox();
      }).catch((err) => toast(err.message, 'bad'));
    }
    const hours = e.target.closest('[data-hours]')?.dataset.hours;
    if (hours) {
      state.pveHours = Number(hours);
      loadPveDetail().catch((err) => toast(err.message, 'bad'));
    }
  });

  $('#pve-detail').addEventListener('submit', async (e) => {
    e.preventDefault();
    const { config, ...values } = formValues(e.target);
    const disk = e.target.id === 'disk-settings';
    try {
      await api(disk ? `/api/proxmox/disks/${state.pveDisk}` : `/api/proxmox/resources/${state.pveRid}`, 'PUT', values);
      toast('Alert settings saved');
      await (disk ? loadDiskDetail() : loadPveDetail());
      loadProxmox();
    } catch (err) {
      toast(err.message, 'bad');
    }
  });

  $('#view-network').addEventListener('click', (e) => {
    const filter = e.target.closest('[data-filter]')?.dataset.filter;
    if (filter) {
      state.netFilter = filter;
      for (const b of $$('#net-filter button')) b.classList.toggle('active', b.dataset.filter === filter);
      return renderClients();
    }
    const btn = e.target.closest('[data-net-act]');
    if (btn) networkAction(btn.dataset.netAct, btn.dataset.mac).catch((err) => toast(err.message, 'bad'));
  });

  $('#view-network').addEventListener('input', (e) => {
    if (e.target.id !== 'net-search') return;
    state.netSearch = e.target.value;
    renderClients();
  });
});
