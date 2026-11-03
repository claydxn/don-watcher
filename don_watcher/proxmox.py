"""Proxmox VE integration: node, guest and storage health through the read-only API."""
import json
import re
import time
from urllib.parse import quote

from . import proxmox_disks, proxmox_survey
from .integrations import IntegrationError, http_json, load_survey, resolve_alerts, save_survey
from .notify import fmt_duration

LABEL = 'Proxmox'
DEFAULTS = {
    'url': '', 'token_id': '', 'secret': '', 'verify_tls': False, 'interval': 60,
    'cpu': 90, 'cpu_minutes': 5, 'mem': 90, 'disk': 90, 'storage': 85,
    'alert_stopped': 'any', 'alert_backups': True,
    'disks': True, 'disk_interval': 15, 'disk_temp': 60, 'disk_life': 10, 'notify': True,
}
SECRETS = ('secret',)
REQUIRED = ('url', 'token_id', 'secret')
RANGES = {'interval': (15, 3600), 'cpu': (1, 100), 'cpu_minutes': (0, 120), 'mem': (1, 100),
          'disk': (1, 100), 'storage': (1, 100), 'disk_interval': (5, 1440), 'disk_temp': (30, 90),
          'disk_life': (0, 99)}
CHOICES = {'alert_stopped': ('any', 'onboot', 'off')}

CONFIG_REFRESH = 600      # re-read guest configs (start-at-boot flag) every 10 minutes
AGENT_REFRESH = 300       # ask the QEMU guest agent for filesystem usage every 5 minutes
VERSION_REFRESH = 3600
IGNORED_FS = {'squashfs', 'tmpfs', 'devtmpfs', 'overlay', 'iso9660', 'udf', 'cdfs', 'proc', 'sysfs', 'autofs'}
COLUMNS = ('rid', 'kind', 'node', 'vmid', 'name', 'status', 'cpu', 'maxcpu', 'mem', 'maxmem', 'disk', 'maxdisk',
           'uptime', 'netin', 'netout', 'onboot', 'template', 'extra', 'updated')
UPSERT = (f"INSERT INTO pve_resources({', '.join(COLUMNS)}) VALUES({', '.join('?' * len(COLUMNS))}) "
          f"ON CONFLICT(rid) DO UPDATE SET {', '.join(f'{c}=excluded.{c}' for c in COLUMNS[1:])}")


class Client:
    def __init__(self, cfg):
        self.base = cfg['url'].rstrip('/') + '/api2/json'
        self.headers = {'Authorization': f"PVEAPIToken={cfg['token_id']}={cfg['secret']}"}
        self.verify = cfg['verify_tls']

    def get(self, path, timeout=10):
        return (http_json(self.base + path, self.headers, self.verify, timeout) or {}).get('data')


def test(cfg):
    c = Client(cfg)
    version = c.get('/version') or {}
    res = c.get('/cluster/resources') or []
    if not res:
        raise IntegrationError('connected, but the token can see nothing - give it the PVEAuditor role on "/"')
    nodes = [r for r in res if r.get('type') == 'node']
    guests = [r for r in res if r.get('type') in ('lxc', 'qemu') and not r.get('template')]
    return f"Connected to Proxmox VE {version.get('version', '?')}: {len(nodes)} node(s), {len(guests)} guests."


def label(r):
    if r['kind'] == 'node':
        return f"Node {r['name']}"
    if r['kind'] == 'storage':
        return f"Storage {r['name']}"
    return f"{'CT' if r['kind'] == 'lxc' else 'VM'} {r['vmid']} ({r['name']})"


def pct(used, total):
    return 100.0 * used / total if used is not None and total else None


def fsinfo(c, base):
    """Filesystem usage from the QEMU guest agent, or None if the agent isn't available."""
    try:
        data = c.get(base + '/agent/get-fsinfo', timeout=5) or {}
    except IntegrationError:
        return None
    seen = {}
    for f in data.get('result') or []:
        total, used = f.get('total-bytes'), f.get('used-bytes')
        if not total or used is None or f.get('type') in IGNORED_FS:
            continue
        mount = f.get('mountpoint') or f.get('name') or '?'
        seen[mount] = {'mount': mount, 'used': used, 'total': total}
    return list(seen.values()) or None


def config_ips(cfg):
    """Static IPv4 addresses from a guest config: net0..netN (containers) or ipconfig0..N (VM cloud-init)."""
    ips, macs = [], {}
    for key, value in sorted(cfg.items()):
        if not re.fullmatch(r'(net|ipconfig)\d+', key):
            continue
        parts = dict(p.split('=', 1) for p in str(value).split(',') if '=' in p)
        ip = parts.get('ip', '').split('/')[0]
        if ip and ip not in ('dhcp', 'manual') and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip):
            ips.append(ip)
            mac = parts.get('hwaddr') or next((v for k, v in parts.items() if k in ('virtio', 'e1000', 'vmxnet3', 'rtl8139')), '')
            if mac:
                macs[ip] = mac.lower()
    return ips, macs


def agent_ips(c, base):
    """IPv4 addresses the QEMU guest agent reports inside a VM, or None without an agent."""
    try:
        data = c.get(base + '/agent/network-get-interfaces', timeout=5) or {}
    except IntegrationError:
        return None
    ips, macs = [], {}
    for iface in data.get('result') or []:
        for a in iface.get('ip-addresses') or []:
            ip = a.get('ip-address') or ''
            if a.get('ip-address-type') == 'ipv4' and not ip.startswith(('127.', '169.254.')):
                ips.append(ip)
                if iface.get('hardware-address'):
                    macs[ip] = iface['hardware-address'].lower()
    return ips, macs


def poll(ctx):
    db, cfg, st = ctx.db, ctx.cfg, ctx.state
    c = Client(cfg)
    now = time.time()
    if now - st.get('version_at', 0) > VERSION_REFRESH:
        st['version'] = (c.get('/version') or {}).get('version')
        st['version_at'] = now

    rows = []
    for r in c.get('/cluster/resources') or []:
        kind = r.get('type')
        if kind not in ('node', 'lxc', 'qemu', 'storage'):
            continue
        rows.append({
            'rid': r['id'], 'kind': kind, 'node': r.get('node'), 'vmid': r.get('vmid'),
            'name': r.get('name') or r.get('storage') or r.get('node') or r['id'],
            'status': r.get('status') or 'unknown',
            'cpu': r.get('cpu'), 'maxcpu': r.get('maxcpu'), 'mem': r.get('mem'), 'maxmem': r.get('maxmem'),
            'disk': r.get('disk'), 'maxdisk': r.get('maxdisk'), 'uptime': r.get('uptime'),
            'netin': r.get('netin'), 'netout': r.get('netout'), 'onboot': None,
            'template': int(bool(r.get('template'))), 'updated': now,
            'extra': {'type': r.get('plugintype'), 'shared': r.get('shared')} if kind == 'storage' else {},
        })

    configs = st.setdefault('configs', {})   # rid -> (fetched_at, onboot, (ips, macs))
    agents = st.setdefault('agent', {})      # rid -> (fetched_at, filesystems or None, (ips, macs) or None)
    for row in rows:
        if row['kind'] == 'node' and row['status'] == 'online':
            try:
                s = c.get(f"/nodes/{quote(row['node'])}/status") or {}
            except IntegrationError:
                s = {}
            mem, rootfs = s.get('memory') or {}, s.get('rootfs') or {}
            row['mem'], row['maxmem'] = mem.get('used', row['mem']), mem.get('total', row['maxmem'])
            row['disk'], row['maxdisk'] = rootfs.get('used', row['disk']), rootfs.get('total', row['maxdisk'])
            row['extra'] = {'loadavg': s.get('loadavg'), 'pveversion': s.get('pveversion'), 'swap': s.get('swap'),
                            'kversion': s.get('kversion'), 'cpu_model': (s.get('cpuinfo') or {}).get('model')}
        if row['kind'] not in ('lxc', 'qemu') or row['template']:
            continue
        base = f"/nodes/{quote(row['node'])}/{row['kind']}/{row['vmid']}"
        cached = configs.get(row['rid'])
        if not cached or now - cached[0] > CONFIG_REFRESH:
            try:
                gcfg = c.get(base + '/config') or {}
                cached = (now, int(bool(gcfg.get('onboot'))), config_ips(gcfg))
            except IntegrationError:
                cached = (now, cached[1], cached[2]) if cached else (now, None, ([], {}))
            configs[row['rid']] = cached
        row['onboot'] = cached[1]
        row['extra']['ips'], row['extra']['macs'] = list(cached[2][0]), dict(cached[2][1])
        if row['kind'] == 'qemu':
            # Proxmox can't see inside a VM's disk; only the guest agent can report usage.
            row['extra']['disk_size'] = row['maxdisk']
            row['disk'] = row['maxdisk'] = None
            if row['status'] == 'running':
                agent = agents.get(row['rid'])
                if not agent or now - agent[0] > AGENT_REFRESH:
                    agent = agents[row['rid']] = (now, fsinfo(c, base), agent_ips(c, base))
                if agent[2]:
                    row['extra']['ips'] = sorted(set(row['extra']['ips']) | set(agent[2][0]))
                    row['extra']['macs'].update(agent[2][1])
                if agent[1]:
                    fullest = max(agent[1], key=lambda f: f['used'] / f['total'])
                    row['disk'], row['maxdisk'] = fullest['used'], fullest['total']
                    row['extra']['fs'] = agent[1]
            row['extra']['agent'] = bool(row['disk'] is not None)

    # Network counters are cumulative; turn them into bytes/second.
    net = st.setdefault('net', {})
    metrics = []
    for row in rows:
        if row['kind'] == 'storage':
            if row['status'] == 'available':
                metrics.append((row['rid'], now, None, None, pct(row['disk'], row['maxdisk']), None, None))
            continue
        rate_in = rate_out = None
        prev_net = net.get(row['rid'])
        if row['netin'] is not None:
            if prev_net and now > prev_net[2] and row['netin'] >= prev_net[0] and (row['netout'] or 0) >= prev_net[1]:
                rate_in = (row['netin'] - prev_net[0]) / (now - prev_net[2])
                rate_out = ((row['netout'] or 0) - prev_net[1]) / (now - prev_net[2])
            net[row['rid']] = (row['netin'], row['netout'] or 0, now)
        row['extra']['rate_in'], row['extra']['rate_out'] = rate_in, rate_out
        if row['status'] in ('running', 'online'):
            metrics.append((row['rid'], now, row['cpu'] * 100 if row['cpu'] is not None else None,
                            pct(row['mem'], row['maxmem']), pct(row['disk'], row['maxdisk']), rate_in, rate_out))

    prev = {r['rid']: r for r in db.all('SELECT * FROM pve_resources')}
    seen = {row['rid'] for row in rows}
    with db.tx() as tx:
        for row in rows:
            tx.execute(UPSERT, tuple(json.dumps(row[c]) if c == 'extra' else row[c] for c in COLUMNS))
        for rid in set(prev) - seen:
            tx.execute('DELETE FROM pve_resources WHERE rid=?', (rid,))
        tx.executemany('INSERT INTO pve_metrics(rid, ts, cpu, mem, disk, netin, netout) VALUES(?, ?, ?, ?, ?, ?, ?)',
                       metrics)
    for rid in set(prev) - seen:
        resolve_alerts(db, 'proxmox', rid + ':')

    for row in rows:
        old = prev.get(row['rid'])
        if row['template'] or (old and old['muted']):
            continue
        evaluate(ctx, row, old, now)
    if cfg['alert_backups']:
        check_backups(ctx, c, now)
    # SMART reads are slow and can wake idle drives, so disks are polled on their own, longer interval.
    if cfg['disks'] and now - st.get('disks_at', 0) >= cfg['disk_interval'] * 60:
        st['disks_at'] = now
        online = [r['node'] for r in rows if r['kind'] == 'node' and r['status'] == 'online']
        st['disk_error'] = proxmox_disks.poll(ctx, c, online, now)
    if now - st.get('survey_at', 0) >= proxmox_survey.SURVEY_REFRESH:
        st['survey_at'] = now
        online = [r['node'] for r in rows if r['kind'] == 'node' and r['status'] == 'online']
        save_survey(db, 'proxmox', proxmox_survey.collect(c, online, now, load_survey(db, 'proxmox')[0]))
    return {'version': st.get('version'), 'disk_error': st.get('disk_error') if cfg['disks'] else None}


def evaluate(ctx, row, old, now):
    cfg, alert, st = ctx.cfg, ctx.alert, ctx.state
    rid, name, kind, status = row['rid'], label(row), row['kind'], row['status']
    old_status = old['status'] if old else None

    if kind in ('lxc', 'qemu'):
        mode = cfg['alert_stopped']
        if status == 'running':
            alert.clear(f'{rid}:stopped', f'{name} is running again')
        elif mode != 'off' and (row['onboot'] or (mode == 'any' and old_status == 'running')):
            detail = f"Node {row['node']}" + (' - this guest is set to start at boot' if row['onboot'] else '')
            alert.raise_(f'{rid}:stopped', f'{name} is {status}', detail)
    elif kind == 'node':
        if status == 'online':
            alert.clear(f'{rid}:offline', f'{name} is back online')
        else:
            alert.raise_(f'{rid}:offline', f'{name} is {status}')
    elif kind == 'storage':
        if status == 'available':
            alert.clear(f'{rid}:unavailable', f'{name} is available again')
        elif old_status == 'available':
            alert.raise_(f'{rid}:unavailable', f'{name} is {status}', f"Node {row['node']}")

    # A falling uptime counter means the guest or node restarted between polls.
    if (old and old_status == status and status in ('running', 'online')
            and row['uptime'] is not None and old['uptime'] and row['uptime'] + 120 < old['uptime']):
        alert.event(f'{rid}:restart:{int(now)}', f'{name} restarted',
                    f"It was up for {fmt_duration(old['uptime'])} and has now been up {fmt_duration(row['uptime'])}.",
                    'warn')

    active = status in ('running', 'online', 'available')
    if not active:
        resolve_alerts(ctx.db, 'proxmox', f'{rid}:cpu')
        resolve_alerts(ctx.db, 'proxmox', f'{rid}:mem')
        if kind != 'storage':
            resolve_alerts(ctx.db, 'proxmox', f'{rid}:disk')
        return

    if kind == 'storage':
        threshold(alert, f'{rid}:disk', pct(row['disk'], row['maxdisk']), cfg['storage'], 2,
                  f'{name} is {{:.0f}}% full', f'{name} is back to {{:.0f}}% full')
        return

    def limit(key):
        return (old or {}).get(f'{key}_th') or cfg[key]

    cpu = row['cpu'] * 100 if row['cpu'] is not None else None
    if cpu is not None:
        since = st.setdefault('cpu_since', {})
        th = limit('cpu')
        if cpu >= th:
            since.setdefault(rid, now)
            if now - since[rid] >= cfg['cpu_minutes'] * 60:
                alert.raise_(f'{rid}:cpu', f'{name} CPU at {cpu:.0f}%',
                             f"Above {th:.0f}% for {cfg['cpu_minutes']}+ minutes", 'warn')
        else:
            since.pop(rid, None)
            if cpu < th - 5:
                alert.clear(f'{rid}:cpu', f'{name} CPU back to {cpu:.0f}%')

    mem = pct(row['mem'], row['maxmem'])
    if mem is not None:
        hits = st.setdefault('mem_hits', {})
        th = limit('mem')
        if mem >= th:
            hits[rid] = hits.get(rid, 0) + 1
            if hits[rid] >= 2:
                alert.raise_(f'{rid}:mem', f'{name} memory at {mem:.0f}%', f'Above {th:.0f}%', 'warn')
        else:
            hits.pop(rid, None)
            if mem < th - 5:
                alert.clear(f'{rid}:mem', f'{name} memory back to {mem:.0f}%')

    threshold(alert, f'{rid}:disk', pct(row['disk'], row['maxdisk']), limit('disk'), 2,
              f'{name} disk is {{:.0f}}% full', f'{name} disk back to {{:.0f}}% full')


def threshold(alert, key, value, th, hysteresis, raise_title, clear_title):
    if value is None:
        return
    if value >= th:
        alert.raise_(key, raise_title.format(value), f'Threshold {th:.0f}%', 'warn')
    elif value < th - hysteresis:
        alert.clear(key, clear_title.format(value))


def check_backups(ctx, c, now):
    db, alert = ctx.db, ctx.alert
    last = float(db.get_setting('pve_last_task') or 0) or now  # first run: don't report old history
    try:
        tasks = c.get('/cluster/tasks') or []
    except IntegrationError:
        return
    newest = last
    for t in tasks:
        end = t.get('endtime')
        if t.get('type') != 'vzdump' or not end or end <= last:
            continue
        newest = max(newest, end)
        status = str(t.get('status') or '')
        if status == 'OK':
            continue
        what = f"guest {t['id']}" if t.get('id') else 'backup job'
        if status.startswith('WARNINGS'):
            alert.event(f"backup:{t.get('upid')}", f"Backup of {what} finished with warnings", status, 'warn')
        else:
            alert.event(f"backup:{t.get('upid')}", f"Backup of {what} failed", f"{status} (node {t.get('node')})")
    db.set_setting('pve_last_task', str(newest))
