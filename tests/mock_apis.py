"""Mock Proxmox VE + UniFi Network APIs (response shapes from the public API docs) for local testing.

POST /mock/<action> mutates state so tests can trigger events.
Run standalone (python tests/mock_apis.py) to point a dev instance at it, or call start() from a test.
"""
import copy
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

TOKEN = 'PVEAPIToken=don-watcher@pve!monitor=11111111-2222-3333-4444-555555555555'
KEY = 'test-unifi-key'
ADGUARD_AUTH = 'Basic ' + __import__('base64').b64encode(b'admin:adguard-test').decode()
# (client IP, allowed domains, blocked domains, share of lookups that hit a blocked domain)
DNS_PROFILE = [
    ('192.168.1.20', ['apple.com', 'icloud.com', 'whatsapp.net', 'bbc.co.uk'], ['doubleclick.net', 'app-measurement.com'], 0.15),
    ('192.168.1.10', ['synology.com', 'pool.ntp.org'], [], 0.0),
    ('192.168.30.15', ['tuya.com', 'pool.ntp.org'], ['a.tuyaeu.com'], 0.1),
    ('192.168.30.16', ['lgtvsdp.com', 'netflix.com'], ['lgtvcommon.com', 'smartshare.lgtvsdp.com', 'ad.lgappstv.com'], 0.6),
    ('192.168.1.150', ['google.com', 'kali.org'], ['malware-c2.example'], 0.3),
]
GiB = 1024 ** 3

NVME_TEXT = """SMART/Health Information (NVMe Log 0x02)
Critical Warning:                   0x00
Temperature:                        41 Celsius
Available Spare:                    100%
Available Spare Threshold:          10%
Percentage Used:                    2%
Data Units Read:                    12,345,678 [6.32 TB]
Data Units Written:                 9,876,543 [5.05 TB]
Host Read Commands:                 123,456,789
Host Write Commands:                98,765,432
Controller Busy Time:               321
Power Cycles:                       42
Power On Hours:                     6,120
Unsafe Shutdowns:                   7
Media and Data Integrity Errors:    0
Error Information Log Entries:      0
"""

INITIAL = {
    'guests': {
        101: dict(type='lxc', name='adguard', status='running', cpu=0.02, maxcpu=1, mem=180e6, maxmem=512e6,
                  disk=1.1 * GiB, maxdisk=4 * GiB, uptime=86400 * 3, netin=1e9, netout=2e9, onboot=1,
                  net0='name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:01:01,ip=192.168.1.53/24,gw=192.168.1.1,type=veth'),
        102: dict(type='lxc', name='don-watcher', status='running', cpu=0.01, maxcpu=1, mem=60e6, maxmem=256e6,
                  disk=0.5 * GiB, maxdisk=2 * GiB, uptime=3600, netin=1e8, netout=1e8, onboot=1),
        103: dict(type='lxc', name='minecraft', status='running', cpu=0.35, maxcpu=4, mem=3.1e9, maxmem=4e9,
                  disk=9 * GiB, maxdisk=16 * GiB, uptime=7200, netin=5e9, netout=9e9, onboot=1),
        104: dict(type='lxc', name='test-box', status='stopped', cpu=0, maxcpu=1, mem=0, maxmem=512e6,
                  disk=0.3 * GiB, maxdisk=8 * GiB, uptime=0, netin=0, netout=0, onboot=0),
        200: dict(type='qemu', name='homeassistant', status='running', cpu=0.08, maxcpu=2, mem=1.6e9, maxmem=4e9,
                  disk=0, maxdisk=32 * GiB, uptime=86400 * 9, netin=3e9, netout=1e9, onboot=1, agent=True),
        201: dict(type='qemu', name='windows', status='running', cpu=0.12, maxcpu=4, mem=6e9, maxmem=8e9,
                  disk=0, maxdisk=64 * GiB, uptime=5000, netin=1e9, netout=1e9, onboot=0, agent=False),
        9000: dict(type='qemu', name='debian-template', status='stopped', template=1, maxcpu=2, maxmem=2e9,
                   disk=0, maxdisk=10 * GiB, onboot=0),
    },
    'node_uptime': 86400 * 20,
    'storage': {'local': (12 * GiB, 94 * GiB), 'local-lvm': (120 * GiB, 350 * GiB), 'nas-backup': (1.6e12, 2e12)},
    'tasks': [],
    'disks': {
        '/dev/sda': dict(model='WDC_WD40EFRX-68N32N0', serial='WD-WCC7K1234567', size=4000787030016, type='hdd',
                         rpm=5400, used='ZFS', vendor='ATA     ', wearout='N/A', health='PASSED', wwn='0x50014ee2b1234567',
                         by_id_link='/dev/disk/by-id/ata-WDC_WD40EFRX-68N32N0_WD-WCC7K1234567', gpt=1,
                         smart=dict(type='ata', health='PASSED', attributes=[
                             dict(id='  1', name='Raw_Read_Error_Rate', flags='POSR-K', value=200, worst=200, threshold=51, fail='-', raw='0', normalized=200),
                             dict(id='  5', name='Reallocated_Sector_Ct', flags='PO--CK', value=200, worst=200, threshold=140, fail='-', raw='0', normalized=200),
                             dict(id='  9', name='Power_On_Hours', flags='-O--CK', value=58, worst=58, threshold=0, fail='-', raw='31234', normalized=58),
                             dict(id='194', name='Temperature_Celsius', flags='-O---K', value=116, worst=104, threshold=0, fail='-', raw='34 (Min/Max 18/46)', normalized=116),
                             dict(id='197', name='Current_Pending_Sector', flags='-O--CK', value=200, worst=200, threshold=0, fail='-', raw='0', normalized=200),
                             dict(id='198', name='Offline_Uncorrectable', flags='----CK', value=100, worst=253, threshold=0, fail='-', raw='0', normalized=100),
                             dict(id='199', name='UDMA_CRC_Error_Count', flags='-O--CK', value=200, worst=200, threshold=0, fail='-', raw='0', normalized=200),
                         ])),
        '/dev/sdb': dict(model='Samsung_SSD_870_EVO_1TB', serial='S6PTNM0R123456', size=1000204886016, type='ssd',
                         rpm=0, used='LVM', vendor='ATA     ', wearout=97, health='PASSED', wwn='0x5002538f12345678', gpt=1,
                         smart=dict(type='ata', health='PASSED', attributes=[
                             dict(id='  5', name='Reallocated_Sector_Ct', flags='PO--CK', value=100, worst=100, threshold=10, fail='-', raw='0', normalized=100),
                             dict(id='  9', name='Power_On_Hours', flags='-O--CK', value=98, worst=98, threshold=0, fail='-', raw='8012', normalized=98),
                             dict(id='177', name='Wear_Leveling_Count', flags='PO--C-', value=97, worst=97, threshold=0, fail='-', raw='12', normalized=97),
                             dict(id='190', name='Airflow_Temperature_Cel', flags='-O--CK', value=69, worst=52, threshold=0, fail='-', raw='31', normalized=69),
                             dict(id='199', name='CRC_Error_Count', flags='-OSRCK', value=100, worst=100, threshold=0, fail='-', raw='0', normalized=100),
                         ])),
        '/dev/nvme0n1': dict(model='Samsung SSD 980 PRO 1TB', serial='S5GXNF0R654321', size=1000204886016, type='nvme',
                             used='ZFS', vendor='', wearout=98, health='PASSED', wwn='eui.002538b111111111', gpt=1,
                             smart=dict(type='text', health='PASSED', text=NVME_TEXT)),
    },
    'classic_devices': [
        dict(mac='f4:e2:00:00:00:01', name='Gateway', model='UCG-Ultra', type='udm', version='4.1.13', upgradable=False,
             state=1, ip='31.108.11.126', serial='F4E200000001', uptime=1209600, num_sta=7, general_temperature=52,
             uplink=dict(type='wire', speed=1000, full_duplex=True), **{'system-stats': {'cpu': '14', 'mem': '62'},
             'speedtest-status': {'latency': 9, 'xput_download': 512.4, 'xput_upload': 98.1, 'rundate': 1793600000},
             'rx_bytes-r': 2500000, 'tx_bytes-r': 400000},
             wan1=dict(name='WAN', ip='31.108.11.126', up=True, speed=1000, full_duplex=True, gateway='31.108.11.1',
                       dns=['1.1.1.1'], **{'rx_bytes-r': 2500000, 'tx_bytes-r': 400000}),
             port_table=[dict(port_idx=1, name='Port 1', up=True, speed=1000, full_duplex=True, rx_errors=0, tx_errors=0),
                         dict(port_idx=2, name='Printer', up=True, speed=100, full_duplex=True, rx_errors=0, tx_errors=0),
                         dict(port_idx=3, name='Port 3', up=False, speed=0),
                         dict(port_idx=5, name='WAN', up=True, speed=1000, full_duplex=True, is_uplink=True)]),
        dict(mac='f4:e2:00:00:00:02', name='Office AP', model='U7-Pro', type='uap', version='7.0.66', upgradable=True,
             upgrade_to_firmware='7.0.83', state=1, num_sta=2, satisfaction=92, ip='192.168.1.2', uptime=432000,
             general_temperature=48,
             vap_table=[dict(essid='Home', radio='na', num_sta=1, satisfaction=96), dict(essid='Home-IoT', radio='ng', num_sta=1, satisfaction=60)],
             uplink=dict(type='wire', speed=1000, full_duplex=True, uplink_mac='f4:e2:00:00:00:03', uplink_remote_port=2,
                         uplink_device_name='Rack switch'), **{'system-stats': {'cpu': '8', 'mem': '40'}},
             radio_table=[dict(radio='ng', channel=3, ht=40, tx_power_mode='auto'),
                          dict(radio='na', channel=36, ht=80, tx_power_mode='auto'),
                          dict(radio='6e', channel=37, ht=160, tx_power_mode='auto')],
             radio_table_stats=[dict(radio='ng', channel=3, tx_power=20, cu_total=62, num_sta=1, satisfaction=80),
                                dict(radio='na', channel=36, tx_power=23, cu_total=18, num_sta=1, satisfaction=98),
                                dict(radio='6e', channel=37, tx_power=23, cu_total=3, num_sta=0, satisfaction=None)]),
        dict(mac='f4:e2:00:00:00:03', name='Rack switch', model='US8P150', type='usw', version='7.1.26', upgradable=False,
             state=1, ip='192.168.1.4', uptime=1209000, num_sta=3, general_temperature=41, total_max_power=150,
             uplink=dict(type='wire', speed=1000, full_duplex=True, uplink_device_name='Gateway', uplink_remote_port=1,
                         uplink_mac='f4:e2:00:00:00:01'),
             **{'system-stats': {'cpu': '6', 'mem': '38'}},
             port_table=[dict(port_idx=1, name='Uplink', up=True, speed=1000, full_duplex=True, is_uplink=True, port_poe=False,
                              **{'rx_bytes-r': 900000, 'tx_bytes-r': 2400000}),
                         dict(port_idx=2, name='Office AP', up=True, speed=1000, full_duplex=True, port_poe=True, poe_enable=True,
                              poe_mode='auto', poe_power='6.2', **{'rx_bytes-r': 800000, 'tx_bytes-r': 1800000}),
                         dict(port_idx=3, name='NAS', up=True, speed=1000, full_duplex=True, port_poe=True, poe_enable=True,
                              poe_mode='auto', poe_power='0.0', **{'rx_bytes-r': 50000, 'tx_bytes-r': 300000}),
                         dict(port_idx=4, name='Port 4', up=False, speed=0, port_poe=True, poe_enable=True, poe_mode='auto'),
                         dict(port_idx=5, name='TV', up=True, speed=100, full_duplex=True, port_poe=True, poe_enable=True,
                              poe_mode='auto', poe_power='0.0', rx_errors=1200, tx_errors=40),
                         dict(port_idx=6, name='Port 6', up=False, speed=0, port_poe=True),
                         dict(port_idx=7, name='Port 7', up=False, speed=0, port_poe=True),
                         dict(port_idx=8, name='Port 8', up=False, speed=0, port_poe=True)]),
    ],
    'networks': [
        dict(_id='net-wan', name='Internet 1', purpose='wan'),
        dict(_id='net-default', name='Default', purpose='corporate', ip_subnet='192.168.1.1/24', dhcpd_enabled=True,
             dhcpd_start='192.168.1.100', dhcpd_stop='192.168.1.254', igmp_snooping=False, dhcpd_dns_enabled=True,
             dhcpd_dns_1='192.168.1.53', dhcpd_dns_2='1.1.1.1', domain_name='home.lan'),
        dict(_id='net-iot', name='IoT', purpose='corporate', vlan_enabled=True, vlan=30, ip_subnet='192.168.30.1/24',
             dhcpd_enabled=True, dhcpd_start='192.168.30.10', dhcpd_stop='192.168.30.11', igmp_snooping=False),
    ],
    'wlans': [
        dict(_id='w1', name='Home', enabled=True, security='wpapsk', wpa_mode='wpa2', wpa3_support=False,
             wpa3_transition=False, pmf_mode='disabled', networkconf_id='net-default', wlan_band='both'),
        dict(_id='w2', name='Home-IoT', enabled=True, security='wpapsk', wpa_mode='wpa2', pmf_mode='optional',
             networkconf_id='net-iot', wlan_band='2g'),
        dict(_id='w3', name='Guest', enabled=True, security='open', is_guest=True, networkconf_id='net-default',
             wlan_band='both', l2_isolation=False),
    ],
    'users': [
        dict(_id='u1', mac='aa:bb:cc:00:00:02', name='NAS', use_fixedip=True, fixed_ip='192.168.1.10',
             network_id='net-default', local_dns_record_enabled=True, local_dns_record='nas.home.lan'),
        dict(_id='u2', mac='aa:bb:cc:00:00:01', name='Phone', use_fixedip=False),
    ],
    'zfs': [
        dict(name='rpool', size=1000e9, alloc=840e9, free=160e9, frag=23, dedup=1.0, health='ONLINE',
             detail=dict(state='ONLINE', scan='none requested', errors='No known data errors', children=[
                 dict(name='rpool', state='ONLINE', read=0, write=0, cksum=0, children=[
                     dict(name='nvme-eui.002538b111111111-part3', state='ONLINE', read=0, write=0, cksum=0)])])),
        dict(name='tank', size=4000e9, alloc=1200e9, free=2800e9, frag=55, dedup=1.0, health='DEGRADED',
             detail=dict(state='DEGRADED', status='One or more devices could not be used because the label is missing '
                         'or invalid.', scan='scrub repaired 0B in 05:12:33 with 0 errors on Sun Oct 25 05:36:34 2026',
                         errors='No known data errors', children=[
                             dict(name='tank', state='DEGRADED', read=0, write=0, cksum=0, children=[
                                 dict(name='mirror-0', state='DEGRADED', read=0, write=0, cksum=0, children=[
                                     dict(name='ata-WDC_WD40EFRX-68N32N0_WD-WCC7K1234567', state='ONLINE', read=0,
                                          write=0, cksum=2),
                                     dict(name='1234567890123456789', state='UNAVAIL', read=0, write=0, cksum=0)])])])),
    ],
    'lvmthin': [dict(lv='data', vg='pve', lv_size=350 * GiB, used=120 * GiB, metadata_size=1 * GiB,
                     metadata_used=0.8 * GiB)],
    # Backups go nightly to a USB drive. Like a real PVEAuditor token, the mock hides backup files from storage
    # listings unless backup_files_visible is set; the history is in the vzdump task logs instead.
    'backup_storages': [dict(storage='usb-backup', type='dir', shared=0, active=1)],
    'storage_config': [dict(storage='local', type='dir', path='/var/lib/vz', content='iso,vztmpl'),
                       dict(storage='usb-backup', type='dir', path='/mnt/usb-backup', content='backup', is_mountpoint='1')],
    'backup_files_visible': False,
    'backups': [dict(vmid=101, age_days=1), dict(vmid=103, age_days=1), dict(vmid=200, age_days=12)],
    'log_fetches': 0,
    'backup_jobs': [dict(id='backup-a1b2', enabled=1, schedule='02:00', all=0)],
    'not_backed_up': [102, 104],
    'clients': [
        dict(mac='aa:bb:cc:00:00:01', name='Phone', ip='192.168.1.20', type='WIRELESS', net='Default', ssid='Home', oui='Apple, Inc.', host='iPhone',
             wifi=dict(radio='na', radio_proto='ax', channel=36, signal=-58, tx_rate=1200000, satisfaction=96, tx_retries=40, wifi_tx_attempts=2000)),
        dict(mac='aa:bb:cc:00:00:02', name='NAS', ip='192.168.1.10', type='WIRED', net='Default', oui='Synology', host='nas',
             wifi=dict(sw_mac='f4:e2:00:00:00:03', sw_port=3)),
        dict(mac='aa:bb:cc:00:00:03', name='', ip='192.168.30.15', type='WIRELESS', net='IoT', ssid='Home-IoT', oui='Espressif Inc.', host='esp-plug-1',
             wifi=dict(radio='ng', radio_proto='n', channel=3, signal=-79, tx_rate=26000, satisfaction=55, tx_retries=600, wifi_tx_attempts=2400)),
        dict(mac='aa:bb:cc:00:00:04', name='Living room TV', ip='192.168.30.16', type='WIRED', net='IoT', oui='LG Electronics', host='lgwebos',
             wifi=dict(sw_mac='f4:e2:00:00:00:03', sw_port=5)),
    ],
    'devices': [
        dict(id='d1', name='Gateway', model='UCG-Ultra', macAddress='f4:e2:00:00:00:01', ipAddress='192.168.1.1', state='ONLINE'),
        dict(id='d2', name='Office AP', model='U7-Pro', macAddress='f4:e2:00:00:00:02', ipAddress='192.168.1.2', state='ONLINE'),
        dict(id='d3', name='Rack switch', model='US 8 PoE 150W', macAddress='f4:e2:00:00:00:03', ipAddress='192.168.1.4', state='ONLINE'),
    ],
}
S = copy.deepcopy(INITIAL)


def resources():
    out = [dict(id='node/pve', type='node', node='pve', status='online', cpu=0.11, maxcpu=8, mem=12e9, maxmem=32e9,
                disk=20 * GiB, maxdisk=94 * GiB, uptime=S['node_uptime'])]
    for vmid, g in S['guests'].items():
        r = dict(id=f"{g['type']}/{vmid}", vmid=vmid, node='pve', **{k: v for k, v in g.items() if k not in ('onboot', 'agent')})
        out.append(r)
    for name, (used, total) in S['storage'].items():
        out.append(dict(id=f'storage/pve/{name}', type='storage', storage=name, node='pve', status='available',
                        disk=used, maxdisk=total, plugintype='dir', shared=0))
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
        action = self.path.rsplit('/', 1)[-1]
        if action == 'guest':
            S['guests'][body['vmid']].update(body['set'])
        elif action == 'node':
            S['node_uptime'] = body['uptime']
        elif action == 'storage':
            S['storage'][body['name']] = tuple(body['value'])
        elif action == 'task':
            S['tasks'].insert(0, dict(upid=f"UPID:pve:{time.time()}", type='vzdump', id=str(body.get('id', '')),
                                      node='pve', starttime=time.time() - 60, endtime=time.time(), status=body['status']))
        elif action == 'client_add':
            S['clients'].append(body)
        elif action == 'client_update':
            next(c for c in S['clients'] if c['mac'] == body['mac']).update(body['set'])
        elif action == 'client_remove':
            S['clients'] = [c for c in S['clients'] if c['mac'] != body['mac']]
        elif action == 'device':
            next(d for d in S['devices'] if d['id'] == body['id'])['state'] = body['state']
        elif action == 'disk':
            d = S['disks'][body['dev']]
            d.update(body.get('set', {}))
            d['smart']['health'] = d['health']
            for aid, raw in body.get('raw', {}).items():
                next(a for a in d['smart']['attributes'] if int(a['id']) == int(aid))['raw'] = str(raw)
            for key, value in body.get('text', {}).items():
                d['smart']['text'] = re.sub(rf'^{re.escape(key)}:.*$', f'{key}: {value}', d['smart']['text'], flags=re.M)
        elif action == 'disk_remove':
            S['disks'].pop(body['dev'])
        elif action == 'dns_add':
            now = time.time()
            S['dns_log'][:0] = [dns_entry(now - i * 1e-5, body['ip'], body['domain'], body.get('blocked', False))
                                for i in range(body.get('count', 1))]
        elif action == 'dns_protection':
            S['dns_protection'] = body['on']
        elif action == 'reset':
            S.clear()
            S.update(copy.deepcopy(INITIAL))
        self.send({'ok': True})

    def do_GET(self):
        p = self.path.split('?')[0]
        if p.startswith('/control/'):
            return self.adguard(p[len('/control'):], parse_qs(self.path.partition('?')[2]))
        if p.startswith('/api2/json'):
            if self.headers.get('Authorization') != TOKEN:
                return self.send({'data': None}, 401)
            p = p[len('/api2/json'):]
            if p == '/version':
                return self.send({'data': {'version': '9.1.2', 'release': '9.1'}})
            if p == '/cluster/resources':
                return self.send({'data': resources()})
            if p == '/cluster/tasks':
                return self.send({'data': S['tasks']})
            if p == '/nodes/pve/status':
                return self.send({'data': {'cpu': 0.11, 'loadavg': ['0.52', '0.61', '0.70'], 'uptime': S['node_uptime'],
                                           'memory': {'used': 12.5e9, 'total': 32e9, 'free': 19.5e9},
                                           'rootfs': {'used': 21 * GiB, 'total': 94 * GiB},
                                           'pveversion': 'pve-manager/9.1.2/abc', 'kversion': 'Linux 6.14.8-2-pve',
                                           'cpuinfo': {'model': 'Intel(R) Core(TM) i5-12500T', 'cpus': 8}}})
            if p == '/nodes/pve/disks/list':
                return self.send({'data': [dict(devpath=dev, **{k: v for k, v in d.items() if k != 'smart'})
                                           for dev, d in S['disks'].items()]})
            if p == '/nodes/pve/disks/smart':
                dev = parse_qs(self.path.partition('?')[2]).get('disk', [''])[0]
                if dev not in S['disks']:
                    return self.send({'data': None, 'message': f'no such disk {dev}'}, 500)
                return self.send({'data': S['disks'][dev]['smart']})
            if p == '/nodes/pve/disks/zfs':
                return self.send({'data': [{k: v for k, v in z.items() if k != 'detail'} for z in S['zfs']]})
            m = re.fullmatch(r'/nodes/pve/disks/zfs/([\w.-]+)', p)
            if m:
                z = next((z for z in S['zfs'] if z['name'] == m[1]), None)
                return self.send({'data': dict(name=m[1], **z['detail'])} if z else {'data': None}, 200 if z else 404)
            if p == '/nodes/pve/disks/lvmthin':
                return self.send({'data': S['lvmthin']})
            if p == '/nodes/pve/storage':
                return self.send({'data': S['backup_storages']})
            if p == '/nodes/pve/storage/usb-backup/content':
                now = time.time()
                return self.send({'data': [dict(volid=f"usb-backup:backup/vzdump-{b['vmid']}.tar.zst", vmid=b['vmid'],
                                                ctime=int(now - b['age_days'] * 86400), size=2 * GiB, format='tar.zst')
                                           for b in S['backups']] if S['backup_files_visible'] else []})
            if p == '/storage':
                return self.send({'data': S['storage_config']})
            if p == '/nodes/pve/tasks':
                return self.send({'data': [{k: v for k, v in t.items() if k != 'log'} for t in backup_tasks()]})
            m = re.fullmatch(r'/nodes/pve/tasks/(.+)/log', p)
            if m:
                S['log_fetches'] += 1
                upid = unquote(m[1])
                t = next((t for t in backup_tasks() if t['upid'] == upid), None)
                return self.send({'data': [{'n': i + 1, 't': line} for i, line in enumerate(t['log'])]} if t
                                 else {'data': None}, 200 if t else 404)
            if p == '/cluster/backup':
                return self.send({'data': S['backup_jobs']})
            if p == '/cluster/backup-info/not-backed-up':
                return self.send({'data': [dict(vmid=v, name=S['guests'][v]['name'], type=S['guests'][v]['type'])
                                           for v in S['not_backed_up']]})
            m = re.fullmatch(r'/nodes/pve/(lxc|qemu)/(\d+)/config', p)
            if m:
                g = S['guests'][int(m[2])]
                return self.send({'data': {'onboot': g.get('onboot', 0), **({'net0': g['net0']} if g.get('net0') else {})}})
            m = re.fullmatch(r'/nodes/pve/qemu/(\d+)/agent/network-get-interfaces', p)
            if m:
                if not S['guests'][int(m[1])].get('agent'):
                    return self.send({'data': None, 'message': 'QEMU guest agent is not running'}, 500)
                return self.send({'data': {'result': [
                    {'name': 'lo', 'hardware-address': '00:00:00:00:00:00', 'ip-addresses': [{'ip-address': '127.0.0.1', 'ip-address-type': 'ipv4'}]},
                    {'name': 'enp6s18', 'hardware-address': 'bc:24:11:00:02:00',
                     'ip-addresses': [{'ip-address': '192.168.1.80', 'ip-address-type': 'ipv4', 'prefix': 24},
                                      {'ip-address': 'fe80::1', 'ip-address-type': 'ipv6'}]}]}})
            if p == '/nodes/pve/network':
                return self.send({'data': [{'iface': 'vmbr0', 'type': 'bridge', 'address': '192.168.1.5', 'cidr': '192.168.1.5/24',
                                            'gateway': '192.168.1.1'}, {'iface': 'enp1s0', 'type': 'eth'}]})
            m = re.fullmatch(r'/nodes/pve/qemu/(\d+)/agent/get-fsinfo', p)
            if m:
                if not S['guests'][int(m[1])].get('agent'):
                    return self.send({'data': None, 'message': 'QEMU guest agent is not running'}, 500)
                return self.send({'data': {'result': [
                    {'name': 'sda1', 'mountpoint': '/', 'type': 'ext4', 'total-bytes': 31 * GiB, 'used-bytes': 11 * GiB},
                    {'name': 'sda15', 'mountpoint': '/boot/efi', 'type': 'vfat', 'total-bytes': 0.1 * GiB, 'used-bytes': 0.01 * GiB},
                    {'name': 'loop0', 'mountpoint': '/snap/core', 'type': 'squashfs', 'total-bytes': 1 * GiB, 'used-bytes': 1 * GiB},
                ]}})
            return self.send({'data': None}, 404)

        if self.headers.get('X-API-KEY') != KEY:
            return self.send({'error': 'unauthorized'}, 401)
        base = '/proxy/network/integration/v1'
        if p == base + '/sites':
            return self.send({'offset': 0, 'limit': 200, 'count': 1, 'totalCount': 1,
                              'data': [{'id': 'site-uuid-1', 'internalReference': 'default', 'name': 'Default'}]})
        if p == base + '/sites/site-uuid-1/clients':
            data = [{'type': c['type'], 'id': 'id-' + c['mac'], 'name': c['name'], 'connectedAt': '2026-11-02T09:00:00Z',
                     'ipAddress': c['ip'], 'macAddress': c['mac'], 'uplinkDeviceId': 'd2' if c['type'] == 'WIRELESS' else 'd1',
                     'access': {'type': 'DEFAULT'}} for c in S['clients']]
            return self.send({'offset': 0, 'limit': 200, 'count': len(data), 'totalCount': len(data), 'data': data})
        if p == base + '/sites/site-uuid-1/devices':
            return self.send({'offset': 0, 'limit': 200, 'count': len(S['devices']), 'totalCount': len(S['devices']), 'data': S['devices']})
        if p == '/proxy/network/api/s/default/stat/sta':
            return self.send({'meta': {'rc': 'ok'}, 'data': [
                {'mac': c['mac'], 'name': c['name'], 'hostname': c.get('host', ''), 'oui': c.get('oui', ''), 'network': c.get('net', ''),
                 'essid': c.get('ssid', ''), 'is_wired': c['type'] == 'WIRED', 'ip': c['ip'],
                 'ap_mac': 'f4:e2:00:00:00:02' if c['type'] == 'WIRELESS' else None, **c.get('wifi', {})}
                for c in S['clients']]})
        if p == '/proxy/network/api/s/default/stat/device':
            return self.send({'meta': {'rc': 'ok'}, 'data': S['classic_devices']})
        m = re.fullmatch(r'/proxy/network/api/s/default/stat/device/([0-9a-f:]{17})', p)
        if m:
            return self.send({'meta': {'rc': 'ok'}, 'data': [d for d in S['classic_devices'] if d['mac'] == m[1]]})
        if p == '/proxy/network/api/s/default/rest/networkconf':
            return self.send({'meta': {'rc': 'ok'}, 'data': S['networks']})
        if p == '/proxy/network/api/s/default/rest/user':
            return self.send({'meta': {'rc': 'ok'}, 'data': S['users']})
        if p == '/proxy/network/api/s/default/rest/wlanconf':
            return self.send({'meta': {'rc': 'ok'}, 'data': S['wlans']})
        return self.send({'error': 'not found'}, 404)


def _adguard(self, p, q):
    if self.headers.get('Authorization') != ADGUARD_AUTH:
        self.send_response(401)
        self.send_header('Content-Length', '0')
        self.end_headers()
        return
    log = S.get('dns_log', [])
    if p == '/status':
        return self.send({'version': 'v0.107.62', 'running': True, 'protection_enabled': S.get('dns_protection', True),
                          'dns_addresses': ['192.168.1.53'], 'dns_port': 53, 'http_port': 80})
    if p == '/stats':
        blocked = [e for e in log if e['reason'].startswith('Filtered')]
        count = lambda items, key: [{k: v} for k, v in sorted(  # noqa: E731
            __import__('collections').Counter(key(e) for e in items).items(), key=lambda x: -x[1])][:10]
        return self.send({'time_units': 'hours', 'num_dns_queries': len(log) * 40, 'num_blocked_filtering': len(blocked) * 40,
                          'num_replaced_safebrowsing': 3, 'num_replaced_parental': 0, 'avg_processing_time': 0.0142,
                          'dns_queries': [800 + (i * 37) % 300 for i in range(24)],
                          'blocked_filtering': [120 + (i * 17) % 90 for i in range(24)],
                          'top_queried_domains': count(log, lambda e: e['question']['name']),
                          'top_blocked_domains': count(blocked, lambda e: e['question']['name']),
                          'top_clients': count(log, lambda e: e['client']),
                          'top_upstreams_responses': [{'https://dns.quad9.net:443/dns-query': len(log) - len(blocked)}]})
    if p == '/rewrite/list':
        return self.send([{'domain': 'pve.home.lan', 'answer': '192.168.1.5'}, {'domain': 'nas.home.lan', 'answer': '192.168.1.10'},
                          {'domain': 'adguard.home.lan', 'answer': '192.168.1.53'}])
    if p == '/dhcp/status':
        return self.send({'enabled': False, 'leases': [], 'static_leases': []})
    if p == '/querylog':
        limit = int((q.get('limit') or ['500'])[0])
        items = log
        if q.get('older_than'):
            cutoff = next((e['ts'] for e in log if e['time'] == q['older_than'][0]), None)
            items = [e for e in items if cutoff is not None and e['ts'] < cutoff]
        if q.get('search'):
            term = q['search'][0]
            items = [e for e in items if e['client'] == term or term in e['question']['name']]
        if (q.get('response_status') or ['all'])[0] == 'filtered':
            items = [e for e in items if e['reason'].startswith('Filtered')]
        page = items[:limit]
        return self.send({'data': [{k: v for k, v in e.items() if k != 'ts'} for e in page],
                          'oldest': page[-1]['time'] if page else ''})
    return self.send({'message': 'not found'}, 404)


H.adguard = _adguard


def backup_tasks():
    """Nightly vzdump jobs for the last 14 nights, built from S['backups'] ages; guest 201 always fails."""
    day = int(time.time() // 86400)
    tasks = []
    for n in range(1, 15):
        end = (day - n) * 86400 + 2 * 3600 + 300
        lines = ['INFO: starting new backup job: vzdump 101 103 200 201 --mode snapshot --storage usb-backup --compress zstd']
        for vmid in (101, 103, 200, 201):
            lines.append(f'INFO: Starting Backup of VM {vmid} ({"qemu" if vmid >= 200 else "lxc"})')
            ok = any(b['vmid'] == vmid and n >= b['age_days'] for b in S['backups'])
            if ok:
                lines += ['INFO: archive file size: 1.2GB', f'INFO: Finished Backup of VM {vmid} (00:00:42)']
            else:
                lines.append(f'ERROR: Backup of VM {vmid} failed - no space left on device' if vmid == 201 else
                             f'INFO: Skipping VM {vmid}: not due')
        lines.append('INFO: Backup job finished with errors')
        tasks.append({'upid': f'UPID:pve:00001234:00005678:{end:08X}:vzdump::root@pam:', 'node': 'pve', 'type': 'vzdump',
                      'id': '', 'user': 'root@pam', 'starttime': end - 300, 'endtime': end, 'status': 'job errors',
                      'log': lines})
    return tasks


def dns_time(t):
    """AdGuard-style RFC 3339 timestamp with nanoseconds."""
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + f'.{int((t % 1) * 1e9):09d}Z'


def dns_entry(t, ip, domain, blocked):
    return {'ts': t, 'time': dns_time(t), 'client': ip, 'client_info': {'name': '', 'whois': {}},
            'question': {'class': 'IN', 'name': domain, 'type': 'A'}, 'reason': 'FilteredBlackList' if blocked else
            'NotFilteredNotFound', 'rules': [{'filter_list_id': 1, 'text': f'||{domain}^'}] if blocked else [],
            'status': 'NOERROR', 'upstream': '' if blocked else 'https://dns.quad9.net:443/dns-query',
            'elapsedMs': '0.4' if blocked else '18.2', 'cached': False}


def dns_seed(now, count=600, step=20):
    out = []
    for i in range(count):
        ip, allowed, blocked, rate = DNS_PROFILE[i % len(DNS_PROFILE)]
        is_blocked = bool(blocked) and (i // len(DNS_PROFILE)) % 100 < rate * 100
        pool = blocked if is_blocked else allowed
        out.append(dns_entry(now - i * step - 0.123, ip, pool[i % len(pool)], is_blocked))
    return out


def start(port=0):
    """Serve in a background thread with fresh state; returns the base URL. port=0 picks a free port."""
    S.clear()
    S.update(copy.deepcopy(INITIAL))
    S['dns_log'] = dns_seed(time.time())
    S['dns_protection'] = True
    srv = ThreadingHTTPServer(('127.0.0.1', port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f'http://127.0.0.1:{srv.server_address[1]}'


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 8091), H).serve_forever()
