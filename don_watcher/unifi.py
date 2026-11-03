"""UniFi Network integration: unknown clients, UniFi device health and simple behaviour patterns.

Uses the official local Network API (UniFi Network 9.0+, API key from Settings > Control Plane >
Integrations). When the same key also works on the classic API, clients are enriched with
hostname, vendor, VLAN and SSID.
"""
import time
from datetime import datetime
from urllib.parse import quote

from . import ipam
from .integrations import HttpError, IntegrationError, http_json, resolve_alerts, save_survey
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
SURVEY_REFRESH = 600     # re-read radios, SSIDs and networks for the Optimise tab every 10 minutes
BANDS = {'ng': '2.4 GHz', 'na': '5 GHz', '6e': '6 GHz'}
KINDS = {'uap': 'Access point', 'usw': 'Switch', 'ugw': 'Gateway', 'udm': 'Gateway', 'uxg': 'Gateway'}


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

    def classic(self, site_ref, path):
        """A list from the classic API, or None if this key isn't allowed to use it."""
        try:
            r = self.get(f'/proxy/network/api/s/{quote(site_ref)}/{path}')
        except IntegrationError:
            return None
        data = r.get('data') if isinstance(r, dict) else None
        return data if isinstance(data, list) else None

    def classic_clients(self, site_ref):
        """Richer client details from the classic API, if this key is allowed to use it."""
        data = self.classic(site_ref, 'stat/sta')
        return None if data is None else {str(c.get('mac', '')).lower(): c for c in data}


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
    if classic is not None and now - st.get('survey_at', 0) >= SURVEY_REFRESH:
        st['survey_at'] = now
        data = survey(c, site.get('internalReference') or 'default', classic)
        save_survey(db, 'unifi', data)
        if db.get_setting('ipam_unifi_sync', '1') == '1':
            ipam.sync_unifi(db, data)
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


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def survey(c, site_ref, clients):
    """Radios, switch ports, SSIDs, networks and per-client Wi-Fi quality, trimmed for the Optimise tab."""
    aps, switches, gateways, summaries = [], [], [], {}
    for d in c.classic(site_ref, 'stat/device') or []:
        summaries[str(d.get('mac') or '').lower()] = summary(d)
        base = {
            'mac': d.get('mac'), 'name': d.get('name') or d.get('model') or d.get('mac'), 'model': d.get('model'),
            'type': d.get('type'), 'version': d.get('version'), 'upgradable': bool(d.get('upgradable')),
            'upgrade_to': d.get('upgrade_to_firmware') or '', 'online': d.get('state') == 1,
            'cpu': num((d.get('system-stats') or {}).get('cpu')), 'mem': num((d.get('system-stats') or {}).get('mem')),
        }
        up = d.get('uplink') or {}
        base['uplink'] = {'type': up.get('type'), 'speed': up.get('speed'), 'full_duplex': up.get('full_duplex')}
        stats = {r.get('radio'): r for r in d.get('radio_table_stats') or []}
        radios = []
        for r in d.get('radio_table') or []:
            band = r.get('radio')
            st = stats.get(band, {})
            radios.append({
                'band': BANDS.get(band, band), 'channel': st.get('channel') or r.get('channel'),
                'width': num(r.get('ht')), 'power_mode': r.get('tx_power_mode'), 'tx_power': st.get('tx_power'),
                'utilisation': num(st.get('cu_total')), 'clients': st.get('num_sta') or 0,
                'satisfaction': num(st.get('satisfaction')),
            })
        ports = []
        for pt in d.get('port_table') or []:
            if not pt.get('up'):
                continue
            ports.append({'port': pt.get('port_idx'), 'name': pt.get('name') or f"Port {pt.get('port_idx')}",
                          'speed': pt.get('speed'), 'full_duplex': pt.get('full_duplex', True),
                          'errors': (pt.get('rx_errors') or 0) + (pt.get('tx_errors') or 0),
                          'uplink': bool(pt.get('is_uplink')), 'poe': num(pt.get('poe_power'))})
        if radios:
            aps.append({**base, 'radios': radios, 'clients': d.get('num_sta') or 0,
                        'satisfaction': num(d.get('satisfaction'))})
        if d.get('type') in ('usw', 'udm', 'ugw', 'uxg') or ports:
            entry = {**base, 'ports': ports, 'poe_max': num(d.get('total_max_power'))}
            (switches if d.get('type') == 'usw' else gateways).append(entry)

    networks = []
    for n in c.classic(site_ref, 'rest/networkconf') or []:
        if n.get('purpose') in ('wan', 'remote-user-vpn', 'site-vpn', 'vpn-client'):
            continue
        networks.append({
            'id': n.get('_id'), 'name': n.get('name'), 'purpose': n.get('purpose'),
            'vlan': n.get('vlan') if n.get('vlan_enabled') else None, 'subnet': n.get('ip_subnet'),
            'dhcp': bool(n.get('dhcpd_enabled')), 'dhcp_start': n.get('dhcpd_start'), 'dhcp_stop': n.get('dhcpd_stop'),
            'igmp_snooping': bool(n.get('igmp_snooping')),
            'isolated': bool(n.get('network_isolation_enabled')),
            'gateway': n.get('dhcpd_gateway') if n.get('dhcpd_gateway_enabled') else '',
            'dns': [n[k] for k in ('dhcpd_dns_1', 'dhcpd_dns_2', 'dhcpd_dns_3', 'dhcpd_dns_4')
                    if n.get('dhcpd_dns_enabled') and n.get(k)],
            'domain': n.get('domain_name') or '', 'lease': n.get('dhcpd_leasetime'),
        })
    net_names = {n['id']: n['name'] for n in networks}

    wlans = []
    for w in c.classic(site_ref, 'rest/wlanconf') or []:
        wlans.append({
            'name': w.get('name'), 'enabled': w.get('enabled', True), 'security': w.get('security'),
            'wpa_mode': w.get('wpa_mode'), 'wpa3': bool(w.get('wpa3_support')),
            'wpa3_transition': bool(w.get('wpa3_transition')), 'pmf': w.get('pmf_mode') or 'disabled',
            'network': net_names.get(w.get('networkconf_id'), ''), 'guest': bool(w.get('is_guest')),
            'hidden': bool(w.get('hide_ssid')), 'band': w.get('wlan_band') or 'both',
            'fast_roaming': bool(w.get('fast_roaming_enabled')), 'bss_transition': bool(w.get('bss_transition')),
            'min_rate_2g': bool(w.get('minrate_ng_enabled')), 'l2_isolation': bool(w.get('l2_isolation')),
        })

    wifi = []
    for mac, x in (clients or {}).items():
        attempts = x.get('wifi_tx_attempts') or 0
        wifi.append({
            'mac': mac, 'name': x.get('name') or x.get('hostname') or x.get('oui') or mac, 'vendor': x.get('oui') or '',
            'network': x.get('network') or '', 'wired': bool(x.get('is_wired')), 'essid': x.get('essid') or '',
            'band': BANDS.get(x.get('radio'), x.get('radio')), 'proto': x.get('radio_proto') or '',
            'channel': x.get('channel'), 'signal': x.get('signal'), 'tx_rate': x.get('tx_rate'),
            'satisfaction': num(x.get('satisfaction')), 'ap': x.get('ap_mac') or '',
            'retries': round(100 * (x.get('tx_retries') or 0) / attempts, 1) if attempts > 100 else None,
        })
    reservations = []
    for u in c.classic(site_ref, 'rest/user') or []:
        if u.get('use_fixedip') and u.get('fixed_ip'):
            reservations.append({'mac': str(u.get('mac') or '').lower(), 'ip': u['fixed_ip'],
                                 'name': u.get('name') or u.get('hostname') or '', 'network': net_names.get(u.get('network_id'), ''),
                                 'dns': u.get('local_dns_record') if u.get('local_dns_record_enabled') else ''})
    return {'aps': aps, 'switches': switches, 'gateways': gateways, 'networks': networks, 'wlans': wlans,
            'clients': wifi, 'devices': summaries, 'reservations': reservations}


def temperature(d):
    temps = [num(t.get('value')) for t in d.get('temperatures') or [] if num(t.get('value')) is not None]
    if num(d.get('general_temperature')) is not None:
        temps.append(num(d['general_temperature']))
    return max(temps) if temps else None


def wans(d):
    out = []
    for key in ('wan1', 'wan2', 'wan3'):
        w = d.get(key)
        if isinstance(w, dict) and (w.get('ip') or w.get('up') is not None):
            out.append({'name': w.get('name') or key.upper(), 'ip': w.get('ip') or '', 'up': bool(w.get('up')),
                        'speed': w.get('speed'), 'full_duplex': w.get('full_duplex'),
                        'rx_rate': num(w.get('rx_bytes-r')), 'tx_rate': num(w.get('tx_bytes-r')),
                        'gateway': w.get('gateway') or '', 'dns': w.get('dns') or []})
    return out


def summary(d):
    """The few facts shown on a device card."""
    ports = [pt for pt in d.get('port_table') or [] if not pt.get('is_uplink') or d.get('type') == 'usw']
    st = d.get('speedtest-status') or {}
    return {
        'kind': KINDS.get(d.get('type'), 'Device'), 'version': d.get('version') or '',
        'upgradable': bool(d.get('upgradable')), 'upgrade_to': d.get('upgrade_to_firmware') or '',
        'uptime': d.get('uptime'), 'clients': d.get('num_sta'), 'temp': temperature(d),
        'cpu': num((d.get('system-stats') or {}).get('cpu')), 'mem': num((d.get('system-stats') or {}).get('mem')),
        'ports_up': sum(1 for pt in ports if pt.get('up')), 'ports': len(ports),
        'poe_used': round(sum(num(pt.get('poe_power')) or 0 for pt in ports), 1) if d.get('total_max_power') else None,
        'poe_max': num(d.get('total_max_power')),
        'wan': [{'name': w['name'], 'ip': w['ip'], 'up': w['up']} for w in wans(d)],
        'download': num(st.get('xput_download')), 'upload': num(st.get('xput_upload')), 'latency': num(st.get('latency')),
        'satisfaction': num(d.get('satisfaction')), 'radios': [BANDS.get(r.get('radio'), r.get('radio'))
                                                             for r in d.get('radio_table') or []],
    }


def device_detail(d, clients, devices=()):
    """Everything worth showing about one UniFi device, from the classic API's stat/device entry."""
    mac = str(d.get('mac') or '').lower()
    name_of = lambda c: c.get('name') or c.get('hostname') or c.get('oui') or c.get('mac')  # noqa: E731
    by_port = {}
    for c in clients:
        if str(c.get('sw_mac') or '').lower() == mac and c.get('sw_port') is not None:
            by_port.setdefault(c['sw_port'], []).append({'mac': str(c.get('mac') or '').lower(), 'name': name_of(c)})
    for other in devices:   # other UniFi devices (APs, switches) plugged into this one
        up = other.get('uplink') or {}
        if str(up.get('uplink_mac') or '').lower() == mac and up.get('uplink_remote_port') is not None:
            by_port.setdefault(up['uplink_remote_port'], []).append(
                {'mac': str(other.get('mac') or '').lower(), 'name': other.get('name') or other.get('model'), 'device': True})
    ports = []
    for pt in d.get('port_table') or []:
        ports.append({
            'port': pt.get('port_idx'), 'name': pt.get('name') or f"Port {pt.get('port_idx')}", 'up': bool(pt.get('up')),
            'speed': pt.get('speed'), 'full_duplex': pt.get('full_duplex', True), 'media': pt.get('media') or '',
            'poe': num(pt.get('poe_power')), 'poe_on': bool(pt.get('poe_enable')) and pt.get('poe_mode') != 'off',
            'poe_capable': bool(pt.get('port_poe')), 'rx_rate': num(pt.get('rx_bytes-r')),
            'tx_rate': num(pt.get('tx_bytes-r')), 'errors': (pt.get('rx_errors') or 0) + (pt.get('tx_errors') or 0),
            'uplink': bool(pt.get('is_uplink')), 'clients': by_port.get(pt.get('port_idx'), []),
        })
    stats = {r.get('radio'): r for r in d.get('radio_table_stats') or []}
    radios = []
    for r in d.get('radio_table') or []:
        st = stats.get(r.get('radio'), {})
        radios.append({'band': BANDS.get(r.get('radio'), r.get('radio')), 'channel': st.get('channel') or r.get('channel'),
                       'width': num(r.get('ht')), 'power_mode': r.get('tx_power_mode'), 'tx_power': st.get('tx_power'),
                       'utilisation': num(st.get('cu_total')), 'clients': st.get('num_sta') or 0,
                       'satisfaction': num(st.get('satisfaction'))})
    ssids = [{'essid': v.get('essid'), 'band': BANDS.get(v.get('radio'), v.get('radio')), 'clients': v.get('num_sta') or 0,
              'satisfaction': num(v.get('satisfaction'))} for v in d.get('vap_table') or [] if v.get('essid')]
    wifi = [{'mac': str(c.get('mac') or '').lower(), 'name': name_of(c), 'band': BANDS.get(c.get('radio'), c.get('radio')), 'essid': c.get('essid') or '',
             'signal': c.get('signal'), 'tx_rate': c.get('tx_rate'), 'proto': c.get('radio_proto') or '',
             'satisfaction': num(c.get('satisfaction'))}
            for c in clients if str(c.get('ap_mac') or '').lower() == mac]
    up = d.get('uplink') or {}
    st = d.get('speedtest-status') or {}
    return {
        **summary(d), 'mac': mac, 'name': d.get('name') or d.get('model') or mac, 'model': d.get('model') or '',
        'ip': d.get('ip') or '',
        'serial': d.get('serial') or '', 'online': d.get('state') == 1, 'adopted': d.get('adopted', True),
        'last_seen': d.get('last_seen'), 'rx_rate': num(d.get('rx_bytes-r')), 'tx_rate': num(d.get('tx_bytes-r')),
        'load': (d.get('sys_stats') or {}).get('loadavg_1'),
        'uplink': {'type': up.get('type'), 'speed': up.get('speed'), 'full_duplex': up.get('full_duplex'),
                   'device': up.get('uplink_device_name') or '', 'port': up.get('uplink_remote_port')},
        'speedtest': {'download': num(st.get('xput_download')), 'upload': num(st.get('xput_upload')),
                      'latency': num(st.get('latency')), 'when': st.get('rundate')} if st else None,
        'wans': wans(d), 'ports': ports, 'radios': radios, 'ssids': ssids, 'wifi_clients': wifi,
    }
