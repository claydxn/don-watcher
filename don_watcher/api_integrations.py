"""API routes for the Proxmox, UniFi and AdGuard integrations (imported by web.py to register them)."""
import json
import time
from urllib.parse import quote

from . import adguard, checks, integrations, optimise, proxmox_disks, unifi
from .integrations import IntegrationError, resolve_alerts
from .web import ApiError, as_int, flag, route

TYPES = r'(proxmox|unifi|adguard)'
RID = r'((?:node|lxc|qemu|storage)/[\w./-]+)'
DISK = r'(disk/[\w.-]+/[\w.-]+)'
MAC = r'([0-9a-f]{2}(?::[0-9a-f]{2}){5})'
DATA_TABLES = {'proxmox': ('pve_resources', 'pve_metrics', 'pve_disks'), 'unifi': ('unifi_clients', 'unifi_devices'),
               'adguard': ('dns_hourly', 'dns_domains', 'dns_clients')}
STATE_SETTINGS = {'proxmox': ('pve_last_task',), 'unifi': ('unifi_baselined',), 'adguard': ('adguard_last',)}


def saved_config(req, itype):
    row = req.db.one('SELECT * FROM integrations WHERE type=?', (itype,))
    return row, (req.integrations.merged(row) if row else {})


def info(req, itype):
    mod = req.integrations.modules[itype]
    row, cfg = saved_config(req, itype)
    if not row:
        return {'configured': False, 'enabled': True, 'has_secret': False,
                'config': {k: v for k, v in mod.DEFAULTS.items() if k not in mod.SECRETS}}
    return {'configured': True, 'enabled': bool(row['enabled']), 'status': row['status'],
            'last_poll': row['last_poll'], 'last_error': row['last_error'], 'meta': json.loads(row['meta'] or '{}'),
            'has_secret': all(cfg.get(k) for k in mod.SECRETS),
            'config': {k: ('' if k in mod.SECRETS else v) for k, v in cfg.items()}}


def alert_feed(db, source):
    return {
        'active': db.all('SELECT * FROM alerts WHERE source=? AND ended IS NULL ORDER BY started DESC', (source,)),
        'events': db.all('SELECT * FROM alerts WHERE source=? ORDER BY started DESC LIMIT 40', (source,)),
    }


def body_config(req, itype):
    mod = req.integrations.modules[itype]
    _, existing = saved_config(req, itype)
    raw = req.body.get('config') if isinstance(req.body.get('config'), dict) else {}
    try:
        return integrations.clean_config(mod, raw, existing)
    except ValueError as e:
        raise ApiError(400, str(e))


@route('PUT', rf'/api/integrations/{TYPES}')
def api_save_integration(req, itype):
    integrations.save_config(req.db, itype, body_config(req, itype), flag(req.body.get('enabled', True)))
    req.integrations.poke()


@route('POST', rf'/api/integrations/{TYPES}/test')
def api_test_integration(req, itype):
    cfg = body_config(req, itype)
    try:
        return {'message': req.integrations.modules[itype].test(cfg)}
    except IntegrationError as e:
        raise ApiError(502, str(e))
    except Exception as e:
        raise ApiError(502, checks.describe(e))


@route('DELETE', rf'/api/integrations/{TYPES}')
def api_remove_integration(req, itype):
    req.db.run('DELETE FROM integrations WHERE type=?', (itype,))
    for table in DATA_TABLES[itype]:
        req.db.run(f'DELETE FROM {table}')
    for key in STATE_SETTINGS[itype]:
        req.db.run('DELETE FROM settings WHERE key=?', (key,))
    req.db.run('DELETE FROM alerts WHERE source=?', (itype,))
    req.db.run('DELETE FROM surveys WHERE source=?', (itype,))
    req.integrations.state[itype].clear()


# -- Proxmox --------------------------------------------------------------

def pve_row(r):
    r['extra'] = json.loads(r['extra'] or '{}')
    return r


@route('GET', r'/api/proxmox')
def api_proxmox(req):
    rows = [pve_row(r) for r in req.db.all('SELECT * FROM pve_resources ORDER BY kind, vmid, name COLLATE NOCASE')]
    disks = [proxmox_disks.load(r) for r in req.db.all('SELECT * FROM pve_disks ORDER BY node, devpath')]
    for d in disks:
        del d['smart']   # the full SMART report is only sent with the disk's detail
    return {'integration': info(req, 'proxmox'), 'resources': rows, 'disks': disks, 'now': time.time(),
            **alert_feed(req.db, 'proxmox')}


@route('GET', rf'/api/proxmox/resources/{RID}')
def api_proxmox_resource(req, rid):
    row = req.db.one('SELECT * FROM pve_resources WHERE rid=?', (rid,))
    if not row:
        raise ApiError(404, 'Not found')
    hours = as_int(req.query.get('hours'), 1, 24 * 7, 24)
    bucket = max(60, hours * 3600 // 240)
    points = req.db.all(
        'SELECT CAST(ts / ? AS INTEGER) * ? AS t, AVG(cpu) AS cpu, AVG(mem) AS mem, AVG(disk) AS disk, '
        'AVG(netin) AS netin, AVG(netout) AS netout FROM pve_metrics WHERE rid=? AND ts >= ? GROUP BY 1 ORDER BY 1',
        (bucket, bucket, rid, time.time() - hours * 3600))
    alerts = req.db.all("SELECT * FROM alerts WHERE source='proxmox' AND substr(key, 1, ?) = ? "
                        'ORDER BY started DESC LIMIT 20', (len(rid) + 1, rid + ':'))
    return {'resource': pve_row(row), 'points': points, 'bucket': bucket, 'alerts': alerts}


@route('PUT', rf'/api/proxmox/resources/{RID}')
def api_proxmox_resource_settings(req, rid):
    if not req.db.one('SELECT 1 FROM pve_resources WHERE rid=?', (rid,)):
        raise ApiError(404, 'Not found')

    def limit(key):
        v = req.body.get(key)
        return None if v in (None, '') else as_int(v, 1, 100, None)

    muted = flag(req.body.get('muted'))
    req.db.run('UPDATE pve_resources SET muted=?, cpu_th=?, mem_th=?, disk_th=? WHERE rid=?',
               (muted, limit('cpu_th'), limit('mem_th'), limit('disk_th'), rid))
    if muted:
        resolve_alerts(req.db, 'proxmox', rid + ':')


@route('GET', rf'/api/proxmox/disks/{DISK}')
def api_proxmox_disk(req, rid):
    row = req.db.one('SELECT * FROM pve_disks WHERE rid=?', (rid,))
    if not row:
        raise ApiError(404, 'Not found')
    alerts = req.db.all("SELECT * FROM alerts WHERE source='proxmox' AND substr(key, 1, ?) = ? "
                        'ORDER BY started DESC LIMIT 20', (len(rid) + 1, rid + ':'))
    return {'disk': proxmox_disks.load(row), 'alerts': alerts}


@route('PUT', rf'/api/proxmox/disks/{DISK}')
def api_proxmox_disk_settings(req, rid):
    if not req.db.one('SELECT 1 FROM pve_disks WHERE rid=?', (rid,)):
        raise ApiError(404, 'Not found')
    muted = flag(req.body.get('muted'))
    req.db.run('UPDATE pve_disks SET muted=? WHERE rid=?', (muted, rid))
    if muted:
        resolve_alerts(req.db, 'proxmox', rid + ':')


@route('DELETE', rf'/api/proxmox/disks/{DISK}')
def api_proxmox_disk_forget(req, rid):
    proxmox_disks.forget(req.db, rid)


# -- UniFi ----------------------------------------------------------------

@route('GET', r'/api/unifi')
def api_unifi(req):
    clients = req.db.all('SELECT mac, name, alias, hostname, vendor, ip, network, usual_network, ssid, wired, uplink, '
                         'online, known, watch, connected_at, first_seen, last_seen FROM unifi_clients '
                         'ORDER BY online DESC, last_seen DESC')
    devices = req.db.all('SELECT * FROM unifi_devices ORDER BY name COLLATE NOCASE')
    survey, _ = integrations.load_survey(req.db, 'unifi')
    summaries = (survey or {}).get('devices') or {}
    for d in devices:
        d['info'] = summaries.get(str(d['mac'] or '').lower())
    return {'integration': info(req, 'unifi'), 'clients': clients, 'devices': devices, 'now': time.time(),
            **alert_feed(req.db, 'unifi')}


@route('GET', r'/api/unifi/devices/([0-9a-fA-F:]{17})')
def api_unifi_device(req, mac):
    """Live detail for one UniFi device: ports, PoE, radios, WAN, clients. Needs classic API access."""
    row = req.db.one('SELECT * FROM integrations WHERE type=?', ('unifi',))
    if not row:
        raise ApiError(404, 'UniFi is not connected')
    cfg = req.integrations.merged(row)
    c = unifi.Client(cfg)
    try:
        site = c.site(cfg['site'])
    except IntegrationError as e:
        raise ApiError(502, str(e))
    ref = site.get('internalReference') or 'default'
    devices = c.classic(ref, 'stat/device')
    if devices is None:
        raise ApiError(502, 'Device details need an API key that can read UniFi’s classic API.')
    found = next((d for d in devices if str(d.get('mac') or '').lower() == mac.lower()), None)
    if not found:
        raise ApiError(404, 'UniFi doesn’t report this device')
    detail = unifi.device_detail(found, c.classic(ref, 'stat/sta') or [], devices)
    # The official API has the friendly model name (US 8 PoE 150W rather than US8P150).
    known = req.db.one('SELECT model FROM unifi_devices WHERE lower(mac)=?', (mac.lower(),))
    if known and known['model']:
        detail['model'] = known['model']
    # Use the names given in don-watcher, so ports and clients match the rest of the Network tab.
    names = {r['mac']: r['alias'] or r['name'] or r['hostname'] for r in
             req.db.all('SELECT mac, alias, name, hostname FROM unifi_clients')}
    for c in [c for pt in detail['ports'] for c in pt['clients']] + detail['wifi_clients']:
        c['name'] = names.get(c['mac']) or c['name']
    return detail


@route('PUT', rf'/api/unifi/clients/{MAC}')
def api_unifi_client(req, mac):
    row = req.db.one('SELECT * FROM unifi_clients WHERE mac=?', (mac,))
    if not row:
        raise ApiError(404, 'Device not found')
    b = req.body
    alias = str(b.get('alias', row['alias']) or '').strip()[:80]
    known = flag(b.get('known', row['known']))
    watch = flag(b.get('watch', row['watch']))
    usual = row['network'] if b.get('accept_network') else row['usual_network']
    req.db.run('UPDATE unifi_clients SET alias=?, known=?, watch=?, usual_network=? WHERE mac=?',
               (alias, known, watch, usual, mac))
    if b.get('accept_network'):
        resolve_alerts(req.db, 'unifi', f'net:{mac}')
    if not watch:
        resolve_alerts(req.db, 'unifi', f'offline:{mac}')


@route('DELETE', rf'/api/unifi/clients/{MAC}')
def api_unifi_forget(req, mac):
    req.db.run('DELETE FROM unifi_clients WHERE mac=?', (mac,))
    resolve_alerts(req.db, 'unifi', f'net:{mac}')
    resolve_alerts(req.db, 'unifi', f'offline:{mac}')


@route('POST', r'/api/unifi/approve-all')
def api_unifi_approve_all(req):
    req.db.run('UPDATE unifi_clients SET known=1')


# -- AdGuard Home ----------------------------------------------------------

DNS_CLIENT = r'([0-9a-fA-F:.]{2,45})'


def dns_devices(db, since_hour, day_hour):
    """Per-device totals for the last 24 h and the whole retention window, with names."""
    rows = db.all('SELECT client, SUM(total) AS total, SUM(blocked) AS blocked, '
                  'SUM(CASE WHEN hour >= ? THEN total ELSE 0 END) AS total_24h, '
                  'SUM(CASE WHEN hour >= ? THEN blocked ELSE 0 END) AS blocked_24h, MAX(hour) AS last_hour '
                  'FROM dns_hourly WHERE hour >= ? GROUP BY client ORDER BY total_24h DESC, total DESC',
                  (day_hour, day_hour, since_hour))
    info = {r['client']: r for r in db.all('SELECT * FROM dns_clients')}
    for r in rows:
        c = info.get(r['client']) or {}
        r['name'] = adguard.device_name(db, r['client'])
        r['ip'] = c.get('ip') or ''
        r['last_seen'] = c.get('last_seen')
        r['unifi'] = ':' in r['client'] and len(r['client']) == 17
    return rows


@route('GET', r'/api/adguard')
def api_adguard(req):
    now = time.time()
    hour = int(now // 3600)
    survey, _ = integrations.load_survey(req.db, 'adguard')
    devices = dns_devices(req.db, hour - 30 * 24, hour - 23)
    day = int(now // 86400) - 6
    top = lambda blocked: req.db.all(  # noqa: E731
        f"SELECT domain, SUM({'blocked' if blocked else 'total - blocked'}) AS n, COUNT(DISTINCT client) AS clients "
        'FROM dns_domains WHERE day >= ? GROUP BY domain HAVING n > 0 ORDER BY n DESC LIMIT 15', (day,))
    return {'integration': info(req, 'adguard'), 'stats': survey, 'devices': devices,
            'top_blocked': top(True), 'top_allowed': top(False), 'now': now, **alert_feed(req.db, 'adguard')}


@route('GET', rf'/api/adguard/clients/{DNS_CLIENT}')
def api_adguard_client(req, key):
    now = time.time()
    hours = as_int(req.query.get('hours'), 1, 24 * 30, 24 * 7)
    first = int(now // 3600) - hours + 1
    series = req.db.all('SELECT hour, total, blocked FROM dns_hourly WHERE client=? AND hour >= ? ORDER BY hour',
                        (key, first))
    day = int((now - hours * 3600) // 86400)
    domains = lambda blocked: req.db.all(  # noqa: E731
        f"SELECT domain, SUM({'blocked' if blocked else 'total - blocked'}) AS n, MAX(last_seen) AS last_seen "
        'FROM dns_domains WHERE client=? AND day >= ? GROUP BY domain HAVING n > 0 ORDER BY n DESC LIMIT 25', (key, day))
    c = req.db.one('SELECT * FROM dns_clients WHERE client=?', (key,)) or {}
    return {'client': key, 'name': adguard.device_name(req.db, key), 'ip': c.get('ip') or '',
            'adguard_name': c.get('name') or '', 'hours': hours, 'first_hour': first, 'series': series,
            'blocked': domains(True), 'allowed': domains(False)}


@route('GET', rf'/api/adguard/clients/{DNS_CLIENT}/log')
def api_adguard_client_log(req, key):
    """Live recent queries for one device, straight from AdGuard's query log."""
    row = req.db.one('SELECT * FROM integrations WHERE type=?', ('adguard',))
    if not row:
        raise ApiError(404, 'AdGuard is not connected')
    c = req.db.one('SELECT ip FROM dns_clients WHERE client=?', (key,))
    ip = (c or {}).get('ip') or key
    status = '&response_status=filtered' if req.query.get('blocked') else ''
    try:
        r = adguard.Client(req.integrations.merged(row)).get(f'/querylog?limit=100&search={quote(ip)}{status}', timeout=20)
    except IntegrationError as e:
        raise ApiError(502, str(e))
    return {'ip': ip, 'entries': [adguard.entry(e) for e in (r or {}).get('data') or [] if e.get('client') == ip]}


# -- Optimise -------------------------------------------------------------

@route('GET', r'/api/optimise')
def api_optimise(req):
    return optimise.build(req.db)


@route('POST', r'/api/optimise/dismiss')
def api_optimise_dismiss(req):
    fid = str(req.body.get('id') or '')[:200]
    if not fid:
        raise ApiError(400, 'id is required')
    optimise.dismiss(req.db, fid, str(req.body.get('title') or ''), as_int(req.body.get('days'), 0, 3650, 0))


@route('POST', r'/api/optimise/restore')
def api_optimise_restore(req):
    optimise.restore(req.db, str(req.body.get('id') or ''))
