"""UniFi Network integration: unknown clients, UniFi device health and simple behaviour patterns.

Uses the official local Network API (UniFi Network 9.0+, API key from Settings > Control Plane >
Integrations). When the same key also works on the classic API, clients are enriched with
hostname, vendor, VLAN and SSID.
"""
import time
from datetime import datetime
from urllib.parse import quote

from .integrations import HttpError, IntegrationError, http_json, resolve_alerts
from .notify import fmt_duration

LABEL = 'UniFi'
DEFAULTS = {
    'url': '', 'api_key': '', 'site': 'default', 'verify_tls': False, 'interval': 60,
    'alert_new': True, 'burst': 3, 'alert_network_change': True, 'alert_devices': True,
    'alert_hours': False, 'notify': True,
}
SECRETS = ('api_key',)
REQUIRED = ('url', 'api_key')
RANGES = {'interval': (15, 3600), 'burst': (0, 100)}
CHOICES = {}

PREFIXES = ('/proxy/network/integration/v1', '/integration/v1')  # UniFi OS console, self-hosted
LEARN_DAYS = 14          # learn a device's usual hours for this long before flagging odd ones
OFFLINE_POLLS = 2        # a watched device must be missing this many polls in a row
BURST_WINDOW = 600
BAD_STATES = {'OFFLINE', 'CONNECTION_INTERRUPTED', 'ISOLATED'}


class Client:
    def __init__(self, cfg):
        self.url = cfg['url'].rstrip('/')
        self.headers = {'X-API-KEY': cfg['api_key']}
        self.verify = cfg['verify_tls']
        self.prefix = None

    def get(self, path, timeout=15):
        return http_json(self.url + path, self.headers, self.verify, timeout)

    def site(self, wanted):
        for prefix in PREFIXES:
            try:
                r = self.get(prefix + '/sites?limit=200')
            except HttpError as e:
                if e.code == 404:
                    continue
                raise
            self.prefix = prefix
            sites = (r or {}).get('data') or []
            if not sites:
                raise IntegrationError('the API key works but can see no sites')
            wanted = wanted.lower()
            return next((s for s in sites if wanted in (str(s.get('internalReference', '')).lower(),
                                                        str(s.get('name', '')).lower(), str(s.get('id', '')).lower())),
                        sites[0])
        raise IntegrationError('UniFi Network API not found at this URL (needs UniFi Network 9.0 or newer)')

    def paged(self, path):
        out, offset = [], 0
        while True:
            r = self.get(f'{self.prefix}{path}?offset={offset}&limit=200') or {}
            data = r.get('data') or []
            out.extend(data)
            if not data or len(out) >= r.get('totalCount', len(out)) or len(out) >= 10000:
                return out
            offset += len(data)

    def classic_clients(self, site_ref):
        """Richer client details from the classic API, if this key is allowed to use it."""
        try:
            r = self.get(f'/proxy/network/api/s/{quote(site_ref)}/stat/sta')
        except IntegrationError:
            return None
        data = r.get('data') if isinstance(r, dict) else None
        if not isinstance(data, list):
            return None
        return {str(c.get('mac', '')).lower(): c for c in data}


def test(cfg):
    c = Client(cfg)
    site = c.site(cfg['site'])
    clients = c.paged(f"/sites/{site['id']}/clients")
    classic = c.classic_clients(site.get('internalReference') or 'default')
    extra = (' Hostnames, vendors and VLANs are available too.' if classic is not None else
             ' (Hostname, vendor and VLAN details are not available with this key.)')
    return f"Connected to site \"{site.get('name', 'default')}\": {len(clients)} clients online.{extra}"


def parse_time(s):
    try:
        return datetime.fromisoformat(str(s).replace('Z', '+00:00')).timestamp()
    except (TypeError, ValueError):
        return None


def private_mac(mac):
    """Randomised ('private') MACs used by phones have the locally administered bit set."""
    return len(mac) > 1 and mac[1] in '26ae'


def display_name(c):
    return c.get('alias') or c.get('name') or c.get('hostname') or c['mac']


def describe_client(mac, info):
    lines = [f"MAC {mac}" + (' (randomised/private address)' if private_mac(mac) else '')]
    if info.get('ip'):
        lines.append(f"IP {info['ip']}")
    if info.get('vendor'):
        lines.append(f"Vendor {info['vendor']}")
    if info.get('hostname'):
        lines.append(f"Hostname {info['hostname']}")
    where = 'Wired' if info.get('wired') else f"Wi-Fi {info.get('ssid') or ''}".strip()
    if info.get('network'):
        where += f", network {info['network']}"
    if info.get('uplink'):
        where += f", via {info['uplink']}"
    lines.append(where)
    return '\n'.join(lines)


def poll(ctx):
    db, cfg, alert, st = ctx.db, ctx.cfg, ctx.alert, ctx.state
    c = Client(cfg)
    site = c.site(cfg['site'])
    clients = c.paged(f"/sites/{site['id']}/clients")
    devices = c.paged(f"/sites/{site['id']}/devices")
    classic = c.classic_clients(site.get('internalReference') or 'default')
    now = time.time()

    names = {d.get('id'): d.get('name') or d.get('model') or d.get('macAddress') for d in devices}
    sync_devices(ctx, devices, now)

    online = {}
    for cl in clients:
        mac = str(cl.get('macAddress') or '').lower()
        if not mac:
            continue
        x = (classic or {}).get(mac, {})
        ctype = cl.get('type')
        online[mac] = {
            'name': cl.get('name') or x.get('name') or '',
            'hostname': x.get('hostname') or '',
            'vendor': x.get('oui') or '',
            'ip': cl.get('ipAddress') or x.get('ip') or '',
            'network': x.get('network') or (f"VLAN {x['vlan']}" if x.get('vlan') else ''),
            'ssid': x.get('essid') or '',
            'wired': int(ctype == 'WIRED') if ctype else int(bool(x.get('is_wired'))),
            'uplink': names.get(cl.get('uplinkDeviceId')) or '',
            'connected_at': parse_time(cl.get('connectedAt')),
        }

    rows = {r['mac']: r for r in db.all('SELECT * FROM unifi_clients')}
    baseline = not rows and db.get_setting('unifi_baselined') != '1'
    lt = time.localtime(now)
    slot = lt.tm_wday * 24 + lt.tm_hour
    new, unusual = [], []
    with db.tx() as tx:
        for mac, info in online.items():
            row = rows.get(mac)
            if row is None:
                hours = '0' * slot + '1' + '0' * (167 - slot)
                tx.execute('INSERT INTO unifi_clients(mac, name, hostname, vendor, ip, network, usual_network, ssid, '
                           'wired, uplink, connected_at, online, known, first_seen, last_seen, hours) '
                           'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)',
                           (mac, info['name'], info['hostname'], info['vendor'], info['ip'], info['network'],
                            info['network'], info['ssid'], info['wired'], info['uplink'], info['connected_at'],
                            int(baseline), now, now, hours))
                if not baseline:
                    new.append((mac, info))
                continue
            hours = row['hours'] if len(row['hours']) == 168 else '0' * 168
            if hours[slot] == '0':
                if row['known'] and now - (row['first_seen'] or now) > LEARN_DAYS * 86400:
                    unusual.append(row)
                hours = hours[:slot] + '1' + hours[slot + 1:]
            tx.execute("UPDATE unifi_clients SET name=?, hostname=COALESCE(NULLIF(?, ''), hostname), "
                       "vendor=COALESCE(NULLIF(?, ''), vendor), ip=?, network=?, "
                       "usual_network=CASE WHEN usual_network = '' THEN ? ELSE usual_network END, ssid=?, wired=?, "
                       "uplink=?, connected_at=?, online=1, last_seen=?, hours=? WHERE mac=?",
                       (info['name'], info['hostname'], info['vendor'], info['ip'], info['network'], info['network'],
                        info['ssid'], info['wired'], info['uplink'], info['connected_at'], now, hours, mac))
        gone = [mac for mac, r in rows.items() if r['online'] and mac not in online]
        tx.executemany('UPDATE unifi_clients SET online=0 WHERE mac=?', [(m,) for m in gone])

    if baseline:
        db.set_setting('unifi_baselined', '1')
        alert.event('baseline', f'Learned {len(online)} existing devices as known',
                    'Only devices that join from now on will be reported as new.', notify_=False)

    # Pattern 1: a device the network has never seen before.
    for mac, info in new:
        alert.event(f'new:{mac}', f"New device joined: {info['name'] or info['hostname'] or info['vendor'] or mac}",
                    describe_client(mac, info), 'warn', notify_=cfg['alert_new'])

    # Pattern 2: several new devices in a short window (someone got the Wi-Fi key, a rogue switch...).
    if new and cfg['burst']:
        recent = db.one("SELECT COUNT(*) AS n FROM alerts WHERE source='unifi' AND substr(key, 1, 4) = 'new:' "
                        'AND started >= ?', (now - BURST_WINDOW,))['n']
        if recent >= cfg['burst']:
            alert.event(f'burst:{int(now // BURST_WINDOW)}', f'{recent} new devices joined in the last 10 minutes',
                        'An unusual number of unknown devices connected - check the Network tab.', 'down', once=True)

    for mac, info in online.items():
        row = rows.get(mac)
        if not row:
            continue
        name = display_name({**row, **{k: v for k, v in info.items() if v}, 'alias': row['alias']})
        # Pattern 3: a known device appears on a different network / VLAN than usual.
        usual = row['usual_network']
        if cfg['alert_network_change'] and row['known'] and usual and info['network']:
            if info['network'] != usual:
                alert.raise_(f'net:{mac}', f"{name} is on an unexpected network",
                             f"Now on {info['network']}, normally {usual}.\n{describe_client(mac, info)}", 'warn')
            else:
                alert.clear(f'net:{mac}', f'{name} is back on {usual}')
        # Watched devices coming back.
        st.setdefault('missing', {}).pop(mac, None)
        if row['watch']:
            alert.clear(f'offline:{mac}', f'{name} is back online')

    # Pattern 4: a known device online at an hour of the week it has never been seen in.
    if cfg['alert_hours']:
        day = time.strftime('%Y-%m-%d', lt)
        for row in unusual:
            alert.event(f"hours:{row['mac']}:{day}", f'{display_name(row)} is active at an unusual time',
                        f"Not seen online on {time.strftime('%A', lt)}s around {lt.tm_hour:02d}:00 in the last "
                        f"{LEARN_DAYS}+ days.", 'info', once=True)

    # Pattern 5: watched devices that drop off the network.
    missing = st.setdefault('missing', {})
    for mac, row in rows.items():
        if row['watch'] and mac not in online:
            missing[mac] = missing.get(mac, 0) + 1
            if missing[mac] >= OFFLINE_POLLS:
                seen = f"Last seen {fmt_duration(now - row['last_seen'])} ago" if row['last_seen'] else ''
                alert.raise_(f'offline:{mac}', f'{display_name(row)} went offline', seen)

    return {'site': site.get('name'), 'clients': len(online), 'extended': classic is not None}


def sync_devices(ctx, devices, now):
    db, cfg, alert = ctx.db, ctx.cfg, ctx.alert
    prev = {r['id'] for r in db.all('SELECT id FROM unifi_devices')}
    seen = set()
    for d in devices:
        did = d.get('id')
        if not did:
            continue
        seen.add(did)
        state = str(d.get('state') or 'UNKNOWN').upper()
        name = d.get('name') or d.get('model') or d.get('macAddress') or did
        db.run('INSERT INTO unifi_devices(id, name, model, mac, ip, state, updated) VALUES(?, ?, ?, ?, ?, ?, ?) '
               'ON CONFLICT(id) DO UPDATE SET name=excluded.name, model=excluded.model, mac=excluded.mac, '
               'ip=excluded.ip, state=excluded.state, updated=excluded.updated',
               (did, name, d.get('model'), d.get('macAddress'), d.get('ipAddress'), state, now))
        if not cfg['alert_devices']:
            continue
        if state in BAD_STATES:
            alert.raise_(f'device:{did}', f'UniFi {name} is offline',
                         f"{d.get('model') or 'Device'} at {d.get('ipAddress') or 'unknown IP'} reports {state}")
        elif state == 'ONLINE':
            alert.clear(f'device:{did}', f'UniFi {name} is back online')
    for did in prev - seen:
        db.run('DELETE FROM unifi_devices WHERE id=?', (did,))
        resolve_alerts(db, 'unifi', f'device:{did}')
