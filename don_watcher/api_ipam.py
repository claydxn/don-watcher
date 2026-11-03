"""API routes for the IPAM tab (imported by web.py to register them)."""
import json
import time
from ipaddress import ip_address, ip_network

from . import ipam
from .web import ApiError, as_int, flag, route

ID = r'(\d+)'


def text(body, key, limit=200):
    return str(body.get(key) or '').strip()[:limit]


def get_subnet(db, sid):
    row = db.one('SELECT * FROM ipam_subnets WHERE id=?', (int(sid),))
    if not row:
        raise ApiError(404, 'Subnet not found')
    return ipam.load_subnet(row)


def clean_subnet(db, b, sid=None):
    try:
        net = ipam.parse_network(b.get('cidr'))
        gateway = ipam.parse_ip(b.get('gateway'), net, 'Gateway')
        dns = ipam.ip_list(b.get('dns'))
        start = ipam.parse_ip(b.get('dhcp_start'), net, 'DHCP start')
        end = ipam.parse_ip(b.get('dhcp_end'), net, 'DHCP end')
    except ValueError as e:
        raise ApiError(400, str(e))
    if bool(start) != bool(end):
        raise ApiError(400, 'Give both ends of the DHCP range, or neither')
    if start and int(ip_address(start)) > int(ip_address(end)):
        raise ApiError(400, 'The DHCP range starts after it ends')
    clash = db.one('SELECT id FROM ipam_subnets WHERE cidr=? AND id != ?', (str(net), sid or 0))
    if clash:
        raise ApiError(400, f'{net} is already recorded')
    vlan_id = b.get('vlan_id') or None
    if vlan_id is not None:
        vlan_id = as_int(vlan_id, 1, 10 ** 9, None)
        if not vlan_id or not db.one('SELECT 1 FROM ipam_vlans WHERE id=?', (vlan_id,)):
            raise ApiError(400, 'Unknown VLAN')
    return {'cidr': str(net), 'name': text(b, 'name', 80) or str(net), 'description': text(b, 'description', 500),
            'location': text(b, 'location', 80), 'vlan_id': vlan_id, 'gateway': gateway, 'dns': json.dumps(dns),
            'domain': text(b, 'domain', 120), 'dhcp_start': start, 'dhcp_end': end,
            'scan_enabled': flag(b.get('scan_enabled'))}


# -- overview, search, settings ---------------------------------------------

@route('GET', r'/api/ipam')
def api_ipam(req):
    return ipam.overview(req.db)


@route('GET', r'/api/ipam/search')
def api_ipam_search(req):
    return {'results': ipam.search(req.db, str(req.query.get('q') or '')[:100])}


@route('POST', r'/api/ipam/sync-unifi')
def api_ipam_sync(req):
    if not req.db.one("SELECT 1 FROM integrations WHERE type='unifi'"):
        raise ApiError(400, 'Connect UniFi on the Network tab first')
    result = ipam.sync_unifi(req.db)
    if not result['created'] and not result['updated']:
        raise ApiError(400, 'No networks found yet. UniFi’s network list needs an API key that can read its classic '
                            'API, and is read every 10 minutes after connecting.')
    return result


@route('PUT', r'/api/ipam/settings')
def api_ipam_settings(req):
    req.db.set_setting('ipam_unifi_sync', '1' if flag(req.body.get('auto_sync')) else '0')


# -- subnets ------------------------------------------------------------------

@route('POST', r'/api/ipam/subnets')
def api_ipam_subnet_create(req):
    s = clean_subnet(req.db, req.body)
    now = time.time()
    sid = req.db.run('INSERT INTO ipam_subnets(cidr, name, description, location, vlan_id, gateway, dns, domain, '
                     'dhcp_start, dhcp_end, scan_enabled, created, updated) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (s['cidr'], s['name'], s['description'], s['location'], s['vlan_id'], s['gateway'], s['dns'],
                      s['domain'], s['dhcp_start'], s['dhcp_end'], s['scan_enabled'], now, now))
    return {'id': sid}


@route('GET', rf'/api/ipam/subnets/{ID}')
def api_ipam_subnet(req, sid):
    s = get_subnet(req.db, sid)
    view = ipam.subnet_view(req.db, s)
    vlan = req.db.one('SELECT * FROM ipam_vlans WHERE id=?', (s['vlan_id'],)) if s['vlan_id'] else None
    return {**view, 'vlan': vlan, 'scanning': ipam.scanning(s['id']),
            'can_scan': ip_network(s['cidr']).num_addresses <= ipam.SCAN_LIMIT,
            'next_free': ipam.next_free(view), 'next_free_pool': ipam.next_free(view, in_pool=True)}


@route('PUT', rf'/api/ipam/subnets/{ID}')
def api_ipam_subnet_update(req, sid):
    old = get_subnet(req.db, sid)
    s = clean_subnet(req.db, req.body, old['id'])
    if s['cidr'] != old['cidr']:
        net = ip_network(s['cidr'])
        outside = [r['ip'] for r in req.db.all('SELECT ip FROM ipam_addresses WHERE subnet_id=?', (old['id'],))
                   if ip_address(r['ip']) not in net]
        if outside:
            raise ApiError(400, f"{len(outside)} recorded address(es) would fall outside {net}, e.g. {outside[0]}")
    req.db.run('UPDATE ipam_subnets SET cidr=?, name=?, description=?, location=?, vlan_id=?, gateway=?, dns=?, '
               'domain=?, dhcp_start=?, dhcp_end=?, scan_enabled=?, updated=? WHERE id=?',
               (s['cidr'], s['name'], s['description'], s['location'], s['vlan_id'], s['gateway'], s['dns'],
                s['domain'], s['dhcp_start'], s['dhcp_end'], s['scan_enabled'], time.time(), old['id']))


@route('DELETE', rf'/api/ipam/subnets/{ID}')
def api_ipam_subnet_delete(req, sid):
    req.db.run('DELETE FROM ipam_subnets WHERE id=?', (int(sid),))


@route('POST', rf'/api/ipam/subnets/{ID}/scan')
def api_ipam_scan(req, sid):
    s = get_subnet(req.db, sid)
    try:
        started = ipam.start_scan(req.db, s)
    except ValueError as e:
        raise ApiError(400, str(e))
    return {'started': started}


# -- VLANs --------------------------------------------------------------------

def clean_vlan(db, b, vid_id=None):
    vid = as_int(b.get('vid'), 1, 4094, None)
    if not vid:
        raise ApiError(400, 'VLAN ID must be between 1 and 4094')
    if db.one('SELECT 1 FROM ipam_vlans WHERE vid=? AND id != ?', (vid, vid_id or 0)):
        raise ApiError(400, f'VLAN {vid} is already recorded')
    return vid, text(b, 'name', 80) or f'VLAN {vid}', text(b, 'description', 500)


@route('POST', r'/api/ipam/vlans')
def api_ipam_vlan_create(req):
    return {'id': req.db.run('INSERT INTO ipam_vlans(vid, name, description) VALUES(?, ?, ?)', clean_vlan(req.db, req.body))}


@route('PUT', rf'/api/ipam/vlans/{ID}')
def api_ipam_vlan_update(req, vid_id):
    if not req.db.one('SELECT 1 FROM ipam_vlans WHERE id=?', (int(vid_id),)):
        raise ApiError(404, 'VLAN not found')
    req.db.run('UPDATE ipam_vlans SET vid=?, name=?, description=? WHERE id=?',
               (*clean_vlan(req.db, req.body, int(vid_id)), int(vid_id)))


@route('DELETE', rf'/api/ipam/vlans/{ID}')
def api_ipam_vlan_delete(req, vid_id):
    req.db.run('DELETE FROM ipam_vlans WHERE id=?', (int(vid_id),))


# -- address records ----------------------------------------------------------

def clean_address(db, b, rec_id=None):
    try:
        ip = ipam.parse_ip(b.get('ip'))
        mac = ipam.norm_mac(b.get('mac'))
    except ValueError as e:
        raise ApiError(400, str(e))
    if not ip:
        raise ApiError(400, 'An IP address is required')
    subnets = [s for s in db.all('SELECT * FROM ipam_subnets') if ip_address(ip) in ip_network(s['cidr'])]
    if not subnets:
        raise ApiError(400, f'{ip} isn’t in any recorded subnet. Add the subnet first.')
    subnet = max(subnets, key=lambda s: ip_network(s['cidr']).prefixlen)   # most specific
    net = ip_network(subnet['cidr'])
    if net.prefixlen < 31 and ip_address(ip) in (net.network_address, net.broadcast_address):
        raise ApiError(400, f'{ip} is the {"network" if ip_address(ip) == net.network_address else "broadcast"} address')
    if db.one('SELECT 1 FROM ipam_addresses WHERE subnet_id=? AND ip=? AND id != ?', (subnet['id'], ip, rec_id or 0)):
        raise ApiError(400, f'{ip} is already recorded')
    kind = b.get('kind') if b.get('kind') in ipam.KINDS else 'static'
    return {'subnet_id': subnet['id'], 'ip': ip, 'kind': kind, 'hostname': text(b, 'hostname', 120), 'mac': mac,
            'dns_name': text(b, 'dns_name', 200).rstrip('.').lower(), 'owner': text(b, 'owner', 80),
            'description': text(b, 'description', 500)}


@route('POST', r'/api/ipam/addresses')
def api_ipam_address_create(req):
    a = clean_address(req.db, req.body)
    now = time.time()
    return {'id': req.db.run('INSERT INTO ipam_addresses(subnet_id, ip, kind, hostname, mac, dns_name, owner, description, '
                             'created, updated) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                             (*a.values(), now, now)), 'subnet_id': a['subnet_id']}


@route('PUT', rf'/api/ipam/addresses/{ID}')
def api_ipam_address_update(req, rec_id):
    if not req.db.one('SELECT 1 FROM ipam_addresses WHERE id=?', (int(rec_id),)):
        raise ApiError(404, 'Record not found')
    a = clean_address(req.db, req.body, int(rec_id))
    req.db.run('UPDATE ipam_addresses SET subnet_id=?, ip=?, kind=?, hostname=?, mac=?, dns_name=?, owner=?, '
               'description=?, updated=? WHERE id=?', (*a.values(), time.time(), int(rec_id)))


@route('DELETE', rf'/api/ipam/addresses/{ID}')
def api_ipam_address_delete(req, rec_id):
    req.db.run('DELETE FROM ipam_addresses WHERE id=?', (int(rec_id),))


@route('POST', rf'/api/ipam/subnets/{ID}/adopt')
def api_ipam_adopt(req, sid):
    """Record addresses that are in use but undocumented, using what was discovered about them."""
    s = get_subnet(req.db, sid)
    wanted = {str(ip) for ip in req.body.get('ips') or []}
    now, added = time.time(), 0
    for r in ipam.subnet_view(req.db, s)['rows']:
        if r['state'] != 'unrecorded' or (wanted and r['ip'] not in wanted):
            continue
        # UniFi gear and Proxmox hosts are infrastructure; guests and everything else are static.
        infra = 'UniFi device' in r['sources'] or ('Proxmox' in r['sources'] and not r['name'].startswith(('CT ', 'VM ')))
        kind = 'infrastructure' if infra else 'static'
        try:
            mac = ipam.norm_mac(r['mac'])
        except ValueError:
            mac = ''
        req.db.run('INSERT OR IGNORE INTO ipam_addresses(subnet_id, ip, kind, hostname, mac, dns_name, owner, description, '
                   "created, updated) VALUES(?, ?, ?, ?, ?, ?, '', 'Recorded from discovery', ?, ?)",
                   (s['id'], r['ip'], kind, r['name'][:120], mac, (r['dns'][0] if r['dns'] else '')[:200], now, now))
        added += 1
    return {'added': added}
