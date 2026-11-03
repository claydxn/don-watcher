"""IP address management: VLANs, subnets and addresses you record, merged with what the network reports.

Recorded data (subnets, VLANs, address records) lives in the ipam_* tables. Everything else is observed:
UniFi clients, devices and DHCP reservations, Proxmox guest and node addresses, AdGuard DHCP leases, DNS
rewrites and query clients, and optional ping scans. Each address in a subnet gets one state, the names and
DNS records seen for it, and any conflicts.
"""
import json
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address, ip_interface, ip_network

from . import checks
from .integrations import load_survey

log = logging.getLogger('don_watcher.ipam')

LIST_LIMIT = 4096        # subnets up to this many addresses get every address listed; bigger ones only used ones
SCAN_LIMIT = 1024        # largest subnet a ping scan will sweep
SCAN_EVERY = 6 * 3600
ONLINE = 3600            # seen within the last hour counts as in use now
RECENT = 30 * 86400
KINDS = {'static': 'Static', 'reserved': 'Reserved', 'dhcp': 'DHCP reservation', 'infrastructure': 'Infrastructure'}
STATES = {
    'gateway': 'Gateway', 'static': 'Static', 'reserved': 'Reserved', 'dhcp': 'DHCP reservation',
    'infrastructure': 'Infrastructure', 'reservation': 'DHCP reservation', 'leased': 'DHCP (in use)',
    'unrecorded': 'In use, not recorded', 'recent': 'Recently used', 'free': 'Free',
}
USED = set(STATES) - {'free'}
MAC_RE = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')

_scanning = {}
_lock = threading.Lock()


# ---------------------------------------------------------------- validation helpers

def norm_mac(v):
    v = re.sub(r'[^0-9a-fA-F]', '', str(v or '')).lower()
    if not v:
        return ''
    if len(v) != 12:
        raise ValueError('MAC address must have 12 hex digits')
    return ':'.join(v[i:i + 2] for i in range(0, 12, 2))


def parse_network(v):
    try:
        net = ip_network(str(v or '').strip(), strict=False)
    except ValueError:
        raise ValueError('Enter the subnet in CIDR form, e.g. 192.168.10.0/24') from None
    if net.version != 4:
        raise ValueError('Only IPv4 subnets are supported for now')
    return net


def parse_ip(v, net=None, label='Address'):
    v = str(v or '').strip()
    if not v:
        return ''
    try:
        ip = ip_address(v)
    except ValueError:
        raise ValueError(f'{label} “{v}” is not a valid IP address') from None
    if net is not None and ip not in net:
        raise ValueError(f'{label} {ip} is outside {net}')
    return str(ip)


def ip_list(v, label='DNS server'):
    items = v if isinstance(v, list) else re.split(r'[\s,;]+', str(v or ''))
    return [parse_ip(x, label=label) for x in items if str(x).strip()]


def sort_key(ip):
    try:
        return int(ip_address(ip))
    except ValueError:
        return 0


def load_subnet(row):
    row['dns'] = json.loads(row['dns'] or '[]')
    return row


# ---------------------------------------------------------------- what the network reports

def observations(db, now):
    """ip -> list of sightings, plus ip -> DNS names, from every connected source."""
    obs, dns = {}, {}

    def add(ip, **o):
        try:
            ip = str(ip_address(str(ip).strip()))
        except ValueError:
            return
        obs.setdefault(ip, []).append(o)

    def add_dns(ip, name, source):
        if ip and name:
            try:
                ip = str(ip_address(str(ip).strip()))
            except ValueError:
                return
            dns.setdefault(ip, {})[str(name).rstrip('.').lower()] = source

    for c in db.all("SELECT * FROM unifi_clients WHERE ip != ''"):
        add(c['ip'], source='UniFi client', name=c['alias'] or c['name'] or c['hostname'] or
            (f"{c['vendor']} device" if c['vendor'] else ''), mac=c['mac'], online=bool(c['online']),
            last_seen=c['last_seen'], kind='seen')
    for d in db.all("SELECT * FROM unifi_devices WHERE ip IS NOT NULL AND ip != ''"):
        add(d['ip'], source='UniFi device', name=d['name'], mac=(d['mac'] or '').lower(), online=d['state'] == 'ONLINE',
            last_seen=d['updated'], kind='seen')
    unifi_survey = load_survey(db, 'unifi')[0] or {}
    for r in unifi_survey.get('reservations') or []:
        add(r['ip'], source='UniFi reservation', name=r.get('name') or '', mac=r.get('mac') or '', online=False,
            last_seen=None, kind='reservation')
        add_dns(r['ip'], r.get('dns'), 'UniFi local DNS')

    for g in db.all("SELECT * FROM pve_resources WHERE kind IN ('lxc', 'qemu', 'node')"):
        extra = json.loads(g['extra'] or '{}')
        label = g['name'] if g['kind'] == 'node' else f"{'CT' if g['kind'] == 'lxc' else 'VM'} {g['vmid']} {g['name']}"
        running = g['status'] in ('running', 'online')
        for ip in extra.get('ips') or []:
            add(ip, source='Proxmox', name=label, mac=(extra.get('macs') or {}).get(ip, ''), online=running,
                last_seen=g['updated'] if running else None, kind='seen' if running else 'configured')
    pve_survey = load_survey(db, 'proxmox')[0] or {}
    for n in pve_survey.get('node_ips') or []:
        add(n['address'], source='Proxmox', name=f"{n['node']} ({n['iface']})", mac='', online=True,
            last_seen=now, kind='seen')

    ag = load_survey(db, 'adguard')[0] or {}
    for r in ag.get('rewrites') or []:
        add_dns(r.get('answer'), r.get('domain'), 'AdGuard rewrite')
    for lease in ag.get('leases') or []:
        add(lease['ip'], source='AdGuard DHCP', name=lease.get('hostname') or '', mac=lease.get('mac') or '',
            online=False, last_seen=now, kind='seen')
    for lease in ag.get('static_leases') or []:
        add(lease['ip'], source='AdGuard reservation', name=lease.get('hostname') or '', mac=lease.get('mac') or '',
            online=False, last_seen=None, kind='reservation')
    for c in db.all('SELECT * FROM dns_clients WHERE ip IS NOT NULL'):
        add(c['ip'], source='DNS queries', name=c['name'] or '', mac=c['client'] if MAC_RE.match(c['client'] or '') else '',
            online=bool(c['last_seen'] and now - c['last_seen'] < ONLINE), last_seen=c['last_seen'], kind='seen')

    for s in db.all('SELECT * FROM ipam_scan'):
        if s['alive']:
            add(s['ip'], source='Ping scan', name='', mac='', online=now - s['ts'] < SCAN_EVERY * 2, last_seen=s['ts'],
                kind='seen')
        add_dns(s['ip'], s['ptr'], 'Reverse DNS')
    return obs, dns


# ---------------------------------------------------------------- per-subnet view

def subnet_view(db, subnet, now=None, obs=None, dns=None, unifi_on=None):
    now = now or time.time()
    if obs is None:
        obs, dns = observations(db, now)
    if unifi_on is None:
        unifi_on = bool(db.one("SELECT 1 FROM integrations WHERE type='unifi'"))
    net = ip_network(subnet['cidr'])
    gw = subnet['gateway'] or ''
    pool = None
    if subnet['dhcp_start'] and subnet['dhcp_end']:
        pool = (int(ip_address(subnet['dhcp_start'])), int(ip_address(subnet['dhcp_end'])))
    records = {r['ip']: r for r in db.all('SELECT * FROM ipam_addresses WHERE subnet_id=?', (subnet['id'],))}

    listable = net.num_addresses <= LIST_LIMIT
    if listable:
        candidates = [str(h) for h in (net.hosts() if net.prefixlen < 31 else net)]
    else:
        known = set(records) | {ip for ip in obs if ip_address(ip) in net} | {ip for ip in dns if ip_address(ip) in net}
        if gw:
            known.add(gw)
        candidates = sorted(known, key=sort_key)

    rows = []
    for ip in candidates:
        n = int(ip_address(ip))
        in_pool = bool(pool and pool[0] <= n <= pool[1])
        rec = records.get(ip)
        sightings = obs.get(ip, [])
        seen = [o for o in sightings if o['kind'] == 'seen']
        live = [o for o in seen if o['online'] or (o['last_seen'] and now - o['last_seen'] < ONLINE)]
        last = max((o['last_seen'] for o in seen if o['last_seen']), default=None)
        reserved = [o for o in sightings if o['kind'] == 'reservation']
        if ip == gw:
            state = 'gateway'
        elif rec:
            state = rec['kind'] if rec['kind'] in KINDS else 'static'
        elif reserved:
            state = 'reservation'
        elif live:
            state = 'leased' if in_pool else 'unrecorded'
        elif last and now - last < RECENT:
            state = 'recent'
        elif any(o['kind'] == 'configured' for o in sightings):
            state = 'unrecorded'
        else:
            state = 'free'

        best = (live or seen or reserved or sightings or [{}])[0]
        names = [o['name'] for o in live + seen + reserved + sightings if o.get('name')]
        macs_now = sorted({o['mac'] for o in seen if o.get('mac') and o['last_seen'] and now - o['last_seen'] < 86400})
        issues = []
        if len(macs_now) > 1:
            issues.append(('conflict', f'Used by more than one device in the last day: {", ".join(macs_now)}'))
        if rec and rec['mac'] and macs_now and rec['mac'] not in macs_now:
            issues.append(('conflict', f"Recorded for {rec['mac']} but {', '.join(macs_now)} is using it"))
        if rec and rec['kind'] in ('static', 'infrastructure') and in_pool:
            issues.append(('warn', 'Static address inside the DHCP pool - DHCP could hand it to another device'))
        if state == 'unrecorded':
            issues.append(('info', 'In use outside the DHCP pool but not recorded here'))
        if (rec and rec['kind'] in ('static', 'infrastructure') and rec['mac'] and unifi_on
                and (not last or now - last > RECENT) and (rec['created'] or now) < now - 7 * 86400):
            issues.append(('info', 'Not seen on the network for 30 days - still needed?'))
        rows.append({
            'ip': ip, 'state': state, 'label': STATES[state], 'in_pool': in_pool,
            'name': (rec['hostname'] if rec and rec['hostname'] else '') or (names[0] if names else ''),
            'mac': (rec['mac'] if rec and rec['mac'] else '') or (macs_now[0] if macs_now else best.get('mac') or ''),
            'dns': sorted({*((dns.get(ip) or {}).keys()), *([rec['dns_name']] if rec and rec['dns_name'] else [])}),
            'sources': sorted({o['source'] for o in sightings}), 'last_seen': last, 'online': bool(live),
            'record': rec, 'issues': [{'level': lv, 'text': t} for lv, t in issues],
        })

    usable = net.num_addresses - (2 if net.prefixlen < 31 else 0)
    used_rows = [r for r in rows if r['state'] in USED]
    pool_size = pool[1] - pool[0] + 1 if pool else 0
    pool_used = sum(1 for r in used_rows if r['in_pool'])
    summary = {
        'usable': usable, 'used': len(used_rows), 'free': usable - len(used_rows),
        'pct': round(100 * len(used_rows) / usable, 1) if usable else 0,
        'pool_size': pool_size, 'pool_used': pool_used, 'pool_pct': round(100 * pool_used / pool_size, 1) if pool_size else None,
        'static': sum(1 for r in rows if r['state'] in ('static', 'infrastructure', 'gateway')),
        'reservations': sum(1 for r in rows if r['state'] in ('reservation', 'dhcp')),
        'unrecorded': sum(1 for r in rows if r['state'] == 'unrecorded'),
        'online': sum(1 for r in rows if r['online']), 'listable': listable,
        'first': str(net.network_address + 1) if net.prefixlen < 31 else str(net.network_address),
        'last': str(net.broadcast_address - 1) if net.prefixlen < 31 else str(net.broadcast_address),
        'broadcast': str(net.broadcast_address), 'netmask': str(net.netmask),
    }
    issues = []
    if not gw:
        issues.append({'level': 'info', 'text': 'No gateway recorded for this subnet'})
    if pool_size and summary['pool_pct'] >= 90:
        issues.append({'level': 'warn', 'text': f"DHCP pool {summary['pool_pct']:.0f}% used ({pool_used} of {pool_size})"})
    if summary['pct'] >= 90:
        issues.append({'level': 'warn', 'text': f"Subnet {summary['pct']:.0f}% used"})
    for r in rows:
        for i in r['issues']:
            issues.append({'level': i['level'], 'text': f"{r['ip']}: {i['text']}", 'ip': r['ip']})
    return {'subnet': subnet, 'summary': summary, 'rows': rows, 'issues': issues}


def next_free(view, in_pool=False):
    """First free address, skipping the DHCP pool unless asked, and .0/.1-style edge addresses already handled."""
    for r in view['rows']:
        if r['state'] == 'free' and r['in_pool'] == in_pool:
            return r['ip']
    if not view['summary']['listable']:
        return None
    return next((r['ip'] for r in view['rows'] if r['state'] == 'free'), None)


# ---------------------------------------------------------------- whole-IPAM overview

def overview(db, now=None):
    now = now or time.time()
    obs, dns = observations(db, now)
    unifi_on = bool(db.one("SELECT 1 FROM integrations WHERE type='unifi'"))
    vlans = db.all('SELECT * FROM ipam_vlans ORDER BY vid')
    subnets = [load_subnet(s) for s in db.all('SELECT * FROM ipam_subnets')]
    subnets.sort(key=lambda s: (int(ip_network(s['cidr']).network_address), ip_network(s['cidr']).prefixlen))
    out, issues = [], []
    for s in subnets:
        v = subnet_view(db, s, now, obs, dns, unifi_on)
        counts = {lv: sum(1 for i in v['issues'] if i['level'] == lv) for lv in ('conflict', 'warn', 'info')}
        out.append({**s, 'summary': v['summary'], 'issue_counts': counts})
        issues += [{**i, 'subnet_id': s['id'], 'subnet': s['name'] or s['cidr']} for i in v['issues']
                   if i['level'] in ('conflict', 'warn')]
    nets = [(s, ip_network(s['cidr'])) for s in subnets]
    for i, (a, na) in enumerate(nets):
        for b, nb in nets[i + 1:]:
            if na.overlaps(nb):
                issues.append({'level': 'conflict', 'text': f"{a['cidr']} overlaps {b['cidr']}", 'subnet_id': a['id'],
                               'subnet': a['name'] or a['cidr']})
    for vl in vlans:
        vl['subnets'] = [s['id'] for s in subnets if s['vlan_id'] == vl['id']]
    # Addresses seen on the network that no recorded subnet covers.
    orphans = sorted({ip for ip, items in obs.items()
                      if not ip_address(ip).is_loopback and ip_address(ip).is_private
                      and any(o['kind'] != 'reservation' for o in items)
                      and not any(ip_address(ip) in n for _, n in nets)}, key=sort_key)
    return {'subnets': out, 'vlans': vlans, 'issues': issues, 'orphans': orphans[:200],
            'orphan_count': len(orphans), 'auto_sync': db.get_setting('ipam_unifi_sync', '1') == '1',
            'unifi': unifi_on, 'now': now}


def search(db, q, limit=100):
    q = q.strip().lower()
    if not q:
        return []
    now = time.time()
    obs, dns = observations(db, now)
    unifi_on = bool(db.one("SELECT 1 FROM integrations WHERE type='unifi'"))
    hits = []
    for s in db.all('SELECT * FROM ipam_subnets'):
        s = load_subnet(s)
        for r in subnet_view(db, s, now, obs, dns, unifi_on)['rows']:
            if r['state'] == 'free':
                continue
            hay = ' '.join([r['ip'], r['name'], r['mac'], *r['dns'], (r['record'] or {}).get('description') or '',
                            (r['record'] or {}).get('owner') or '']).lower()
            if q in hay:
                hits.append({**r, 'subnet_id': s['id'], 'subnet': s['name'] or s['cidr']})
                if len(hits) >= limit:
                    return hits
    return hits


# ---------------------------------------------------------------- UniFi import

def sync_unifi(db, survey=None):
    """Create or update subnets and VLANs from UniFi's networks. Names and notes you edit are kept;
    addressing (CIDR, gateway, DNS, DHCP range, VLAN) follows UniFi, which is where it is configured."""
    if survey is None:
        survey = load_survey(db, 'unifi')[0]
    if not survey:
        return {'created': 0, 'updated': 0}
    now = time.time()
    created = updated = 0
    for n in survey.get('networks') or []:
        if not n.get('subnet'):
            continue
        try:
            iface = ip_interface(n['subnet'])
        except ValueError:
            continue
        if iface.version != 4:
            continue
        net = iface.network
        vlan_id = None
        if n.get('vlan'):
            v = db.one('SELECT * FROM ipam_vlans WHERE vid=?', (int(n['vlan']),))
            if v:
                vlan_id = v['id']
            else:
                vlan_id = db.run("INSERT INTO ipam_vlans(vid, name, description, source) VALUES(?, ?, '', 'unifi')",
                                 (int(n['vlan']), n.get('name') or f"VLAN {n['vlan']}"))
        gateway = n.get('gateway') or str(iface.ip)
        dns_servers = n.get('dns') or [gateway]
        start = n.get('dhcp_start') if n.get('dhcp') else ''
        end = n.get('dhcp_stop') if n.get('dhcp') else ''
        tech = (str(net), gateway, json.dumps(dns_servers), n.get('domain') or '', start or '', end or '', vlan_id)
        row = (db.one("SELECT * FROM ipam_subnets WHERE source='unifi' AND source_id=?", (n.get('id'),))
               or db.one('SELECT * FROM ipam_subnets WHERE cidr=?', (str(net),)))
        if row:
            db.run("UPDATE ipam_subnets SET cidr=?, gateway=?, dns=?, domain=?, dhcp_start=?, dhcp_end=?, vlan_id=?, "
                   "source='unifi', source_id=?, updated=? WHERE id=?", (*tech, n.get('id'), now, row['id']))
            updated += 1
        else:
            db.run("INSERT INTO ipam_subnets(cidr, gateway, dns, domain, dhcp_start, dhcp_end, vlan_id, name, "
                   "description, location, source, source_id, created, updated) "
                   "VALUES(?, ?, ?, ?, ?, ?, ?, ?, '', '', 'unifi', ?, ?, ?)",
                   (*tech, n.get('name') or str(net), n.get('id'), now, now))
            created += 1
    return {'created': created, 'updated': updated}


# ---------------------------------------------------------------- ping scan

def scanning(subnet_id):
    with _lock:
        return subnet_id in _scanning


def _ptr(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ''


def scan(db, subnet, ping=None):
    """Ping every address in the subnet (up to SCAN_LIMIT) and look up reverse DNS for the ones that answer."""
    ping = ping or (lambda ip: checks.check_ping({'target': ip, 'timeout': 1})[:2])
    net = ip_network(subnet['cidr'])
    if net.num_addresses > SCAN_LIMIT:
        raise ValueError(f'Scans are limited to subnets of {SCAN_LIMIT} addresses (/22) or smaller')
    with _lock:
        if subnet['id'] in _scanning:
            return False
        _scanning[subnet['id']] = time.time()
    try:
        hosts = [str(h) for h in (net.hosts() if net.prefixlen < 31 else net)]
        with ThreadPoolExecutor(64) as ex:
            results = list(zip(hosts, ex.map(ping, hosts)))
            alive = [(ip, rtt) for ip, (ok, rtt) in results if ok]
            names = dict(zip([ip for ip, _ in alive], ex.map(_ptr, [ip for ip, _ in alive])))
        now = time.time()
        with db.tx() as tx:
            tx.executemany('INSERT INTO ipam_scan(ip, alive, rtt, ptr, ts) VALUES(?, 1, ?, ?, ?) '
                           'ON CONFLICT(ip) DO UPDATE SET alive=1, rtt=excluded.rtt, ptr=excluded.ptr, ts=excluded.ts',
                           [(ip, rtt, names.get(ip) or '', now) for ip, rtt in alive])
            dead = [ip for ip, (ok, _) in results if not ok]
            tx.executemany('UPDATE ipam_scan SET alive=0 WHERE ip=?', [(ip,) for ip in dead])
            tx.execute('UPDATE ipam_subnets SET last_scan=? WHERE id=?', (now, subnet['id']))
        log.info('scanned %s: %d of %d addresses answered', subnet['cidr'], len(alive), len(hosts))
        return True
    finally:
        with _lock:
            _scanning.pop(subnet['id'], None)


def start_scan(db, subnet):
    if ip_network(subnet['cidr']).num_addresses > SCAN_LIMIT:
        raise ValueError(f'Scans are limited to subnets of {SCAN_LIMIT} addresses (/22) or smaller')
    if scanning(subnet['id']):
        return False
    threading.Thread(target=_safe_scan, args=(db, subnet), name='ipam-scan', daemon=True).start()
    return True


def _safe_scan(db, subnet):
    try:
        scan(db, subnet)
    except Exception:
        log.exception('scan of %s failed', subnet['cidr'])


def start_scheduler(db):
    """Re-scan subnets that have scheduled scans turned on every SCAN_EVERY seconds."""
    def loop():
        while True:
            time.sleep(300)
            try:
                for s in db.all('SELECT * FROM ipam_subnets WHERE scan_enabled=1'):
                    if not s['last_scan'] or time.time() - s['last_scan'] > SCAN_EVERY:
                        _safe_scan(db, s)
            except Exception:
                log.exception('IPAM scheduler error')
    threading.Thread(target=loop, name='ipam-scheduler', daemon=True).start()
