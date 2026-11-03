'use strict';
/* IPAM tab: subnets, VLANs and every address in them. Uses helpers from app.js and integrations.js (meter). */

const IP_STATES = {
  gateway: 'Gateway', infrastructure: 'Infrastructure', static: 'Static', reserved: 'Reserved', dhcp: 'DHCP reservation',
  reservation: 'DHCP reservation', leased: 'DHCP (in use)', unrecorded: 'In use, not recorded', recent: 'Recently used',
  free: 'Free',
};
const KIND_OPTIONS = [['static', 'Static - assigned by hand on the device'], ['dhcp', 'DHCP reservation - fixed by the DHCP server'],
  ['reserved', 'Reserved - keep free, not in use yet'], ['infrastructure', 'Infrastructure - router, switch, AP, hypervisor']];
const IP_FILTERS = [['all', 'All'], ['used', 'In use'], ['free', 'Free'], ['recorded', 'Recorded'], ['unrecorded', 'Not recorded'],
  ['dhcp', 'DHCP'], ['issues', 'Issues']];

const ipLevel = (r) => (r.issues.some((i) => i.level === 'conflict') ? 'conflict' : r.issues.some((i) => i.level === 'warn') ? 'warn' : '');
const statePill = (r) => `<span class="ipstate ${r.state}">${esc(IP_STATES[r.state] || r.state)}</span>`;

async function loadIpam() {
  if (state.ipamSubnet) return loadIpamSubnet();
  const el = $('#view-ipam');
  const d = await api('/api/ipam');
  state.ipam = d;
  const used = d.subnets.reduce((a, s) => a + s.summary.used, 0);
  const vlanName = (id) => d.vlans.find((v) => v.id === id);
  const searchFocused = document.activeElement?.id === 'ipam-search';
  el.innerHTML = `
    <div class="int-head">
      <div><h2>IPAM</h2>
        <div class="muted">${d.subnets.length} subnet${d.subnets.length === 1 ? '' : 's'} · ${d.vlans.length} VLAN${d.vlans.length === 1 ? '' : 's'} · ${used} address${used === 1 ? '' : 'es'} in use</div></div>
      <span class="spacer"></span>
      ${d.unifi ? '<button class="btn" data-ipam-act="sync">Sync from UniFi</button>' : ''}
      <button class="btn" data-ipam-act="add-vlan">Add VLAN</button>
      <button class="btn primary" data-ipam-act="add-subnet">Add subnet</button>
    </div>
    ${d.unifi ? `<label class="check small-check"><input type="checkbox" id="ipam-autosync" ${d.auto_sync ? 'checked' : ''}> Keep subnets and VLANs in step with UniFi automatically (every 10 minutes). Names and notes you add here are kept.</label>` : ''}
    <input type="search" id="ipam-search" class="ipam-search" placeholder="Find an IP, MAC, hostname or DNS name across all subnets…" value="${esc(state.ipamQuery || '')}">
    <div id="ipam-results"></div>
    ${d.issues.length ? `<div class="card alert-list">${d.issues.slice(0, 12).map((i) => `
      <div class="alert-row clickable" data-subnet="${i.subnet_id}"><span class="dot ${i.level === 'conflict' ? 'down' : 'pending'}"></span>
        <div><strong>${esc(i.text)}</strong><div class="muted">${esc(i.subnet)}</div></div></div>`).join('')}
      ${d.issues.length > 12 ? `<div class="alert-row muted">…and ${d.issues.length - 12} more, inside each subnet.</div>` : ''}</div>` : ''}
    ${d.subnets.length ? `<h4>Subnets</h4>
    <div class="card table-wrap"><table class="table ipam-subnets">
      <thead><tr><th>Subnet</th><th>VLAN</th><th class="hide-sm">Gateway</th><th class="hide-sm">DNS</th><th class="hide-sm">DHCP range</th><th>Used</th><th>Free</th></tr></thead>
      <tbody>${d.subnets.map((s) => {
        const v = vlanName(s.vlan_id);
        const ic = s.issue_counts;
        return `<tr class="clickable" data-subnet="${s.id}">
          <td><strong>${esc(s.name || s.cidr)}</strong>${s.source === 'unifi' ? ' <span class="tag">UniFi</span>' : ''}${ic.conflict ? ` <span class="tag tag-bad">${ic.conflict} conflict${ic.conflict === 1 ? '' : 's'}</span>` : ''}${ic.warn ? ` <span class="tag tag-warn">${ic.warn}</span>` : ''}
            <div class="muted small mono">${esc(s.cidr)}</div></td>
          <td>${v ? `${v.vid} <span class="muted small">${esc(v.name)}</span>` : '<span class="muted">—</span>'}</td>
          <td class="hide-sm mono">${esc(s.gateway || '—')}</td>
          <td class="hide-sm mono small">${esc(s.dns.join(', ') || '—')}</td>
          <td class="hide-sm mono small">${s.dhcp_start ? `${esc(s.dhcp_start)} – ${esc(s.dhcp_end.split('.').pop())}` : '<span class="muted">none</span>'}</td>
          <td>${meter(s.summary.pct, 90, `${s.summary.used} of ${s.summary.usable} used`)}</td>
          <td class="nowrap">${s.summary.free.toLocaleString()}</td></tr>`;
      }).join('')}</tbody></table></div>`
    : `<div class="card empty setup"><h3>No subnets yet</h3>
        <p class="muted">Record your subnets to see every address in them: what is static, what DHCP hands out, what is free, and any conflicts.${d.unifi ? ' Your UniFi networks can be imported in one click.' : ''}</p>
        ${d.unifi ? '<button class="btn primary" data-ipam-act="sync">Import from UniFi</button> ' : ''}<button class="btn" data-ipam-act="add-subnet">Add a subnet by hand</button></div>`}
    ${d.vlans.length ? `<h4>VLANs</h4>
    <div class="card table-wrap"><table class="table">
      <thead><tr><th>ID</th><th>Name</th><th>Subnets</th><th class="hide-sm">Description</th><th></th></tr></thead>
      <tbody>${d.vlans.map((v) => `<tr>
        <td><strong>${v.vid}</strong></td><td>${esc(v.name)}${v.source === 'unifi' ? ' <span class="tag">UniFi</span>' : ''}</td>
        <td class="mono small">${v.subnets.map((id) => esc(d.subnets.find((s) => s.id === id)?.cidr || '')).join(', ') || '<span class="muted">—</span>'}</td>
        <td class="hide-sm muted">${esc(v.description)}</td>
        <td class="actions"><button class="icon-btn" data-ipam-act="edit-vlan" data-id="${v.id}" title="Edit">✎</button></td></tr>`).join('')}</tbody></table></div>` : ''}
    ${d.orphan_count ? `<h4>Outside your subnets <span class="muted">· ${d.orphan_count}</span></h4>
      <div class="card pad"><p class="muted small">Private addresses seen on the network that no recorded subnet covers. Add their subnet to track them.</p>
      <div class="chip-list">${d.orphans.map((ip) => `<span class="chip mono">${esc(ip)}</span>`).join('')}</div></div>` : ''}`;
  if (state.ipamQuery) runIpamSearch();
  if (searchFocused) {
    const s = $('#ipam-search');
    s.focus();
    s.setSelectionRange(s.value.length, s.value.length);
  }
}

let ipamSearchTimer;
async function runIpamSearch() {
  const q = (state.ipamQuery || '').trim();
  const out = $('#ipam-results');
  if (!out) return;
  if (!q) { out.innerHTML = ''; return; }
  const d = await api(`/api/ipam/search?q=${encodeURIComponent(q)}`);
  out.innerHTML = `<div class="card table-wrap ipam-results"><table class="table"><tbody>${d.results.map((r) => `
    <tr class="clickable" data-subnet="${r.subnet_id}" data-ip="${esc(r.ip)}"><td class="mono"><strong>${esc(r.ip)}</strong></td><td>${statePill(r)}</td>
      <td>${esc(r.name || '—')}<div class="muted small">${esc([r.mac, ...r.dns].filter(Boolean).join(' · '))}</div></td>
      <td class="muted hide-sm">${esc(r.subnet)}</td></tr>`).join('') || '<tr><td class="muted">No matches.</td></tr>'}</tbody></table></div>`;
}

async function loadIpamSubnet() {
  const el = $('#view-ipam');
  const d = await api(`/api/ipam/subnets/${state.ipamSubnet}`);
  state.ipamView = d;
  const s = d.subnet, m = d.summary;
  const stat = (l, v) => `<div class="stat"><div class="l">${l}</div><div class="v small">${v}</div></div>`;
  const filterFocused = document.activeElement?.id === 'ipam-filter-q';
  const serious = d.issues.filter((i) => i.level !== 'info');
  el.innerHTML = `
    <button class="btn ghost back" data-ipam-act="back">← All subnets</button>
    <div class="int-head">
      <div><h2>${esc(s.name || s.cidr)}</h2>
        <div class="muted"><span class="mono">${esc(s.cidr)}</span>${d.vlan ? ` · VLAN ${d.vlan.vid} (${esc(d.vlan.name)})` : ' · untagged'}${s.source === 'unifi' ? ' · synced from UniFi' : ''}${s.location ? ` · ${esc(s.location)}` : ''}</div>
        ${s.description ? `<p class="muted">${esc(s.description)}</p>` : ''}</div>
      <span class="spacer"></span>
      ${d.can_scan ? `<button class="btn" data-ipam-act="scan" ${d.scanning ? 'disabled' : ''}>${d.scanning ? 'Scanning…' : 'Scan now'}</button>` : ''}
      <button class="btn" data-ipam-act="export">Export CSV</button>
      <button class="btn" data-ipam-act="edit-subnet">Edit</button>
      <button class="btn primary" data-ipam-act="add-address">Add address</button>
    </div>
    <div class="stat-grid">
      ${stat('Gateway', `<span class="mono">${esc(s.gateway || '—')}</span>`)}
      ${stat('DNS servers', `<span class="mono">${esc(s.dns.join(', ') || '—')}</span>`)}
      ${stat('Domain', esc(s.domain || '—'))}
      ${stat('Netmask', `<span class="mono">${esc(m.netmask)}</span>`)}
      ${stat('Usable range', `<span class="mono">${esc(m.first)} – ${esc(m.last)}</span>`)}
      ${stat('DHCP pool', s.dhcp_start ? `<span class="mono">${esc(s.dhcp_start)} – ${esc(s.dhcp_end)}</span><br><span class="muted">${m.pool_used} of ${m.pool_size} used</span>` : 'None recorded')}
      ${stat('Used / free', `${m.used.toLocaleString()} / ${m.free.toLocaleString()} <span class="muted">of ${m.usable.toLocaleString()}</span>`)}
      ${stat('Static · reservations', `${m.static} · ${m.reservations}`)}
      ${stat('Online now', m.online)}
      ${stat('Last scan', s.last_scan ? fmtAgo(s.last_scan) : d.can_scan ? (s.scan_enabled ? 'scheduled' : 'never') : 'too large to scan')}
    </div>
    <div class="next-free">
      ${d.next_free ? `<span>Next free static address: <strong class="mono">${esc(d.next_free)}</strong></span><button class="btn small" data-ipam-act="use-free" data-ip="${esc(d.next_free)}">Record it</button>` : '<span class="muted">No free static addresses left outside the DHCP pool.</span>'}
      ${d.next_free_pool ? `<span class="muted">· first free in the DHCP pool: <span class="mono">${esc(d.next_free_pool)}</span></span>` : ''}
    </div>
    ${serious.length ? `<div class="card alert-list">${serious.slice(0, 20).map((i) => `
      <div class="alert-row ${i.ip ? 'clickable' : ''}" ${i.ip ? `data-ip="${esc(i.ip)}"` : ''}><span class="dot ${i.level === 'conflict' ? 'down' : 'pending'}"></span>
        <div><strong>${esc(i.text)}</strong></div></div>`).join('')}
      ${serious.length > 20 ? `<div class="alert-row muted">…and ${serious.length - 20} more (use the Issues filter).</div>` : ''}</div>` : ''}
    ${m.unrecorded ? `<div class="card adopt pad"><span><strong>${m.unrecorded}</strong> device${m.unrecorded === 1 ? ' is' : 's are'} using addresses outside the DHCP pool but ${m.unrecorded === 1 ? 'isn’t' : 'aren’t'} recorded here.</span>
      <span class="spacer"></span><button class="btn small" data-ipam-act="show-unrecorded">Show</button>
      <button class="btn small primary" data-ipam-act="adopt">Record all</button></div>` : ''}
    ${m.listable ? `<h4>Address map</h4>
      <div class="ip-map">${d.rows.map((r) => `<button type="button" class="ipcell ${r.state} ${r.in_pool ? 'pool' : ''} ${ipLevel(r)}" data-ip="${esc(r.ip)}"
        title="${esc(`${r.ip} · ${IP_STATES[r.state]}${r.name ? ` · ${r.name}` : ''}${r.in_pool ? ' · DHCP pool' : ''}`)}">${esc(r.ip.split('.').pop())}</button>`).join('')}</div>
      <div class="legend ip-legend">${Object.entries({ gateway: 'Gateway', infrastructure: 'Infrastructure', static: 'Static', reserved: 'Reserved', reservation: 'DHCP reservation', leased: 'DHCP in use', unrecorded: 'In use, not recorded', recent: 'Recently used', free: 'Free' })
        .map(([k, l]) => `<span><i class="ipcell-key ${k}"></i>${l}</span>`).join('')}<span><i class="ipcell-key free pool"></i>Free, in DHCP pool</span></div>`
    : `<p class="hint">This subnet has ${m.usable.toLocaleString()} addresses, so only the ones in use or recorded are listed.</p>`}
    <div class="toolbar net-toolbar">
      <h4>Addresses</h4>
      <div class="seg small">${IP_FILTERS.map(([k, l]) => `<button type="button" data-ipam-filter="${k}" class="${(state.ipamFilter || 'all') === k ? 'active' : ''}">${l}</button>`).join('')}</div>
      <input type="search" id="ipam-filter-q" placeholder="Filter…" value="${esc(state.ipamFilterQ || '')}">
    </div>
    <div class="card table-wrap"><table class="table ipam-addresses" id="ipam-table"></table></div>`;
  renderIpamRows();
  if (filterFocused) {
    const f = $('#ipam-filter-q');
    f.focus();
    f.setSelectionRange(f.value.length, f.value.length);
  }
  clearTimeout(state.ipamScanTimer);
  if (d.scanning) state.ipamScanTimer = setTimeout(() => state.view === 'ipam' && loadIpamSubnet(), 3000);
}

function ipamRowsFiltered() {
  const f = state.ipamFilter || 'all';
  const q = (state.ipamFilterQ || '').trim().toLowerCase();
  return state.ipamView.rows.filter((r) => {
    if (f === 'used' && r.state === 'free') return false;
    if (f === 'free' && r.state !== 'free') return false;
    if (f === 'recorded' && !r.record) return false;
    if (f === 'dhcp' && !r.in_pool && !['reservation', 'dhcp', 'leased'].includes(r.state)) return false;
    if (f === 'unrecorded' && r.state !== 'unrecorded') return false;
    if (f === 'issues' && !ipLevel(r)) return false;
    return !q || [r.ip, r.name, r.mac, ...r.dns, ...r.sources, r.record?.owner, r.record?.description].join(' ').toLowerCase().includes(q);
  });
}

function renderIpamRows() {
  const rows = ipamRowsFiltered();
  const shown = rows.slice(0, 1024);
  const t = now();
  $('#ipam-table').innerHTML = `
    <thead><tr><th>Address</th><th>State</th><th>Name</th><th class="hide-sm">MAC</th><th class="hide-sm">DNS</th><th class="hide-sm">Seen</th><th></th></tr></thead>
    <tbody>${shown.map((r) => `<tr class="${r.state === 'free' ? 'free-row' : ''}">
      <td class="mono nowrap"><strong>${esc(r.ip)}</strong>${r.in_pool ? ' <span class="tag" title="Inside the DHCP pool">pool</span>' : ''}</td>
      <td>${statePill(r)}${ipLevel(r) ? ` <span class="tag ${ipLevel(r) === 'conflict' ? 'tag-bad' : ipLevel(r) === 'warn' ? 'tag-warn' : ''}" title="${esc(r.issues.map((i) => i.text).join('\n'))}">${r.issues.length} issue${r.issues.length === 1 ? '' : 's'}</span>` : ''}</td>
      <td>${esc(r.name || '')}${r.record?.owner ? `<div class="muted small">${esc(r.record.owner)}</div>` : ''}${r.sources.length ? `<div class="muted small">${esc(r.sources.join(', '))}</div>` : ''}</td>
      <td class="hide-sm mono small">${esc(r.mac || '')}</td>
      <td class="hide-sm small">${r.dns.map(esc).join('<br>')}</td>
      <td class="hide-sm nowrap small">${r.online ? '<span class="dot up"></span> now' : r.last_seen ? `<span class="muted">${fmtDur(t - r.last_seen)} ago</span>` : ''}</td>
      <td class="actions"><button class="icon-btn" data-ip="${esc(r.ip)}" title="${r.record ? 'Edit record' : 'Details / record'}">${r.record ? '✎' : '+'}</button></td>
    </tr>`).join('') || '<tr><td colspan="7" class="muted">Nothing matches.</td></tr>'}</tbody>
    ${rows.length > shown.length ? `<tfoot><tr><td colspan="7" class="muted">Showing the first ${shown.length} of ${rows.length}. Use the filter to narrow it down.</td></tr></tfoot>` : ''}`;
}

function addressForm(ip) {
  const v = state.ipamView;
  const r = v?.rows.find((x) => x.ip === ip) || { ip, state: 'free', sources: [], dns: [], issues: [], name: '', mac: '' };
  const rec = r.record;
  const kind = rec?.kind || (r.state === 'reservation' ? 'dhcp' : r.state === 'gateway' ? 'infrastructure' : 'static');
  const row = (label, value) => (value ? `<div class="kv"><span class="muted">${label}</span><span>${value}</span></div>` : '');
  openModal(`
    <h3><span class="mono">${esc(ip || 'New address')}</span> ${ip ? statePill(r) : ''}</h3>
    ${ip ? `<div class="fs-list">
      ${row('Seen by', esc(r.sources.join(', ')))}${row('Discovered name', rec ? '' : esc(r.name))}${row('MAC seen', rec ? '' : esc(r.mac))}
      ${row('DNS', esc(r.dns.join(', ')))}${row('Last seen', r.online ? 'online now' : r.last_seen ? fmtTime(r.last_seen) : '')}
      ${row('DHCP pool', r.in_pool ? 'Inside the pool' : '')}
      ${r.issues.map((i) => `<div class="kv"><span class="${i.level === 'conflict' ? 'text-bad' : 'text-warn'}">${esc(i.text)}</span></div>`).join('')}
    </div>` : ''}
    <div class="field-grid">
      <label class="wide">IP address<input name="ip" value="${esc(ip || '')}" class="mono" required placeholder="192.168.1.20"></label>
      <label class="wide">Type<select name="kind">${KIND_OPTIONS.map(([k, l]) => `<option value="${k}" ${k === kind ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      <label>Hostname<input name="hostname" maxlength="120" value="${esc(rec?.hostname ?? r.name ?? '')}"></label>
      <label>MAC address<input name="mac" class="mono" value="${esc(rec?.mac ?? r.mac ?? '')}" placeholder="aa:bb:cc:dd:ee:ff"></label>
      <label class="wide">DNS name<input name="dns_name" value="${esc(rec?.dns_name ?? '')}" placeholder="${esc(r.dns[0] || 'host.home.lan')}"></label>
      <label>Owner / role<input name="owner" maxlength="80" value="${esc(rec?.owner || '')}" placeholder="e.g. Media server"></label>
      <label>Notes<input name="description" maxlength="500" value="${esc(rec?.description || '')}"></label>
    </div>
    <p class="hint">Recording an address documents it here. It doesn’t change anything on the device, the DHCP server or DNS.</p>
    <p class="error"></p>
    <div class="modal-actions">
      ${rec ? '<button type="button" class="btn danger" data-act="delete">Delete record</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">${rec ? 'Save' : 'Record address'}</button>
    </div>`,
  async (f) => {
    const { config, ...values } = formValues(f);
    if (rec) await api(`/api/ipam/addresses/${rec.id}`, 'PUT', values);
    else await api('/api/ipam/addresses', 'POST', values);
    toast(rec ? 'Record saved' : `${values.ip} recorded`);
    loadIpam();
  },
  {
    delete: async () => {
      if (!confirm(`Delete the record for ${ip}? Anything discovered on the network still shows.`)) return;
      await api(`/api/ipam/addresses/${rec.id}`, 'DELETE');
      $('#modal').close();
      toast('Record deleted');
      loadIpam();
    },
  });
}

function subnetForm(s) {
  const vlans = state.ipam?.vlans || [];
  openModal(`
    <h3>${s ? `Edit ${esc(s.name || s.cidr)}` : 'Add subnet'}</h3>
    ${s?.source === 'unifi' ? '<p class="hint">This subnet syncs from UniFi. The CIDR, gateway, DNS, domain, DHCP range and VLAN are updated from UniFi on each sync, so change those in UniFi. The name, location, notes and scan setting are yours.</p>' : ''}
    <div class="field-grid">
      <label>Subnet (CIDR)<input name="cidr" class="mono" required value="${esc(s?.cidr || '')}" placeholder="192.168.10.0/24"></label>
      <label>Name<input name="name" maxlength="80" value="${esc(s?.name || '')}" placeholder="e.g. Servers"></label>
      <label>VLAN<select name="vlan_id"><option value="">None / untagged</option>${vlans.map((v) => `<option value="${v.id}" ${s?.vlan_id === v.id ? 'selected' : ''}>${v.vid} · ${esc(v.name)}</option>`).join('')}</select></label>
      <label>Gateway<input name="gateway" class="mono" value="${esc(s?.gateway || '')}" placeholder="192.168.10.1"></label>
      <label class="wide">DNS servers<input name="dns" class="mono" value="${esc((s?.dns || []).join(', '))}" placeholder="192.168.1.53, 1.1.1.1"></label>
      <label>DHCP range start<input name="dhcp_start" class="mono" value="${esc(s?.dhcp_start || '')}" placeholder="192.168.10.100"></label>
      <label>DHCP range end<input name="dhcp_end" class="mono" value="${esc(s?.dhcp_end || '')}" placeholder="192.168.10.254"></label>
      <label>Domain<input name="domain" maxlength="120" value="${esc(s?.domain || '')}" placeholder="home.lan"></label>
      <label>Location<input name="location" maxlength="80" value="${esc(s?.location || '')}" placeholder="e.g. Rack, Office"></label>
      <label class="wide">Notes<input name="description" maxlength="500" value="${esc(s?.description || '')}"></label>
      <label class="check wide"><input type="checkbox" name="scan_enabled" ${s?.scan_enabled ? 'checked' : ''}> Ping-scan this subnet every 6 hours to find devices nothing else reports (up to /22)</label>
    </div>
    <p class="error"></p>
    <div class="modal-actions">
      ${s ? '<button type="button" class="btn danger" data-act="delete">Delete subnet</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">Save</button>
    </div>`,
  async (f) => {
    const { config, ...values } = formValues(f);
    if (s) {
      await api(`/api/ipam/subnets/${s.id}`, 'PUT', values);
      toast('Subnet saved');
    } else {
      const r = await api('/api/ipam/subnets', 'POST', values);
      state.ipamSubnet = r.id;
      toast('Subnet added');
    }
    loadIpam();
  },
  {
    delete: async () => {
      if (!confirm(`Delete ${s.cidr} and its ${state.ipamView?.rows.filter((r) => r.record).length || 0} address record(s)?${s.source === 'unifi' ? ' It will come back on the next UniFi sync unless you turn automatic sync off.' : ''}`)) return;
      await api(`/api/ipam/subnets/${s.id}`, 'DELETE');
      $('#modal').close();
      state.ipamSubnet = null;
      toast('Subnet deleted');
      loadIpam();
    },
  });
}

function vlanForm(v) {
  openModal(`
    <h3>${v ? `Edit VLAN ${v.vid}` : 'Add VLAN'}</h3>
    <div class="field-grid">
      <label>VLAN ID<input name="vid" type="number" min="1" max="4094" required value="${v?.vid ?? ''}"></label>
      <label>Name<input name="name" maxlength="80" value="${esc(v?.name || '')}" placeholder="e.g. IoT"></label>
      <label class="wide">Description<input name="description" maxlength="500" value="${esc(v?.description || '')}"></label>
    </div>
    <p class="error"></p>
    <div class="modal-actions">
      ${v ? '<button type="button" class="btn danger" data-act="delete">Delete VLAN</button>' : ''}
      <span class="spacer"></span>
      <button type="button" class="btn" data-act="cancel">Cancel</button>
      <button type="submit" class="btn primary">Save</button>
    </div>`,
  async (f) => {
    const { config, ...values } = formValues(f);
    await api(v ? `/api/ipam/vlans/${v.id}` : '/api/ipam/vlans', v ? 'PUT' : 'POST', values);
    toast('VLAN saved');
    loadIpam();
  },
  {
    delete: async () => {
      if (!confirm(`Delete VLAN ${v.vid}? Its subnets stay, untagged.`)) return;
      await api(`/api/ipam/vlans/${v.id}`, 'DELETE');
      $('#modal').close();
      loadIpam();
    },
  });
}

function exportCsv() {
  const v = state.ipamView;
  const cols = ['ip', 'state', 'in_dhcp_pool', 'name', 'mac', 'dns', 'type', 'owner', 'notes', 'seen_by', 'last_seen', 'issues'];
  const cell = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
  const lines = [cols.join(',')].concat(v.rows.map((r) => [
    r.ip, IP_STATES[r.state], r.in_pool ? 'yes' : '', r.name, r.mac, r.dns.join(' '), r.record?.kind || '', r.record?.owner || '',
    r.record?.description || '', r.sources.join(' '), r.last_seen ? new Date(r.last_seen * 1000).toISOString() : '',
    r.issues.map((i) => i.text).join(' | '),
  ].map(cell).join(',')));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\r\n')], { type: 'text/csv' }));
  a.download = `${v.subnet.cidr.replace('/', '_')}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function ipamAction(e) {
  const t = e.target;
  const act = t.closest('[data-ipam-act]');
  if (act) {
    const a = act.dataset.ipamAct;
    if (a === 'add-subnet') return subnetForm(null);
    if (a === 'edit-subnet') return subnetForm(state.ipamView.subnet);
    if (a === 'add-vlan') return vlanForm(null);
    if (a === 'edit-vlan') return vlanForm(state.ipam.vlans.find((v) => v.id === Number(act.dataset.id)));
    if (a === 'add-address') return addressForm(state.ipamView.next_free || '');
    if (a === 'use-free') return addressForm(act.dataset.ip);
    if (a === 'export') return exportCsv();
    if (a === 'show-unrecorded') {
      state.ipamFilter = 'unrecorded';
      for (const b of $$('[data-ipam-filter]')) b.classList.toggle('active', b.dataset.ipamFilter === 'unrecorded');
      renderIpamRows();
      return $('#ipam-table').scrollIntoView({ behavior: 'smooth' });
    }
    if (a === 'adopt') {
      const n = state.ipamView.summary.unrecorded;
      if (!confirm(`Record ${n} address${n === 1 ? '' : 'es'} using the names and MACs discovered for them? UniFi gear and Proxmox hosts are recorded as infrastructure, everything else as static. You can edit or delete any of them afterwards.`)) return;
      const r = await api(`/api/ipam/subnets/${state.ipamSubnet}/adopt`, 'POST', {});
      toast(`${r.added} address${r.added === 1 ? '' : 'es'} recorded`);
      return loadIpamSubnet();
    }
    if (a === 'back') {
      state.ipamSubnet = null;
      return loadIpam();
    }
    if (a === 'sync') {
      const r = await api('/api/ipam/sync-unifi', 'POST');
      toast(`Synced from UniFi: ${r.created} added, ${r.updated} updated`);
      return loadIpam();
    }
    if (a === 'scan') {
      await api(`/api/ipam/subnets/${state.ipamSubnet}/scan`, 'POST');
      toast('Scan started - results appear in a few seconds');
      return loadIpamSubnet();
    }
  }
  const filter = t.closest('[data-ipam-filter]')?.dataset.ipamFilter;
  if (filter) {
    state.ipamFilter = filter;
    for (const b of $$('[data-ipam-filter]')) b.classList.toggle('active', b.dataset.ipamFilter === filter);
    return renderIpamRows();
  }
  const subnet = t.closest('[data-subnet]');
  if (subnet && !state.ipamSubnet) {
    state.ipamSubnet = Number(subnet.dataset.subnet);
    state.ipamFilterQ = subnet.dataset.ip || '';
    state.ipamFilter = 'all';
    return loadIpam();
  }
  const ip = t.closest('[data-ip]')?.dataset.ip;
  if (ip && state.ipamSubnet) return addressForm(ip);
}

document.addEventListener('DOMContentLoaded', () => {
  const view = $('#view-ipam');
  view.addEventListener('click', (e) => ipamAction(e).catch((err) => toast(err.message, 'bad')));
  view.addEventListener('input', (e) => {
    if (e.target.id === 'ipam-search') {
      state.ipamQuery = e.target.value;
      clearTimeout(ipamSearchTimer);
      ipamSearchTimer = setTimeout(() => runIpamSearch().catch((err) => toast(err.message, 'bad')), 250);
    } else if (e.target.id === 'ipam-filter-q') {
      state.ipamFilterQ = e.target.value;
      renderIpamRows();
    }
  });
  view.addEventListener('change', (e) => {
    if (e.target.id === 'ipam-autosync') {
      api('/api/ipam/settings', 'PUT', { auto_sync: e.target.checked })
        .then(() => toast(e.target.checked ? 'Automatic UniFi sync on' : 'Automatic UniFi sync off'))
        .catch((err) => toast(err.message, 'bad'));
    }
  });
});
