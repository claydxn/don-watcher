"""Drive the Proxmox and UniFi pollers directly against mock_apis.py and check the alerts they raise.

Run from the project root: python tests/test_integrations.py
"""
import json
import os
import sys
import tempfile
import time
import types
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import mock_apis  # noqa: E402
from don_watcher import proxmox, proxmox_disks, unifi  # noqa: E402
from don_watcher.db import DB  # noqa: E402
from don_watcher.integrations import Alerter, IntegrationError, clean_config  # noqa: E402

MOCK = mock_apis.start()
db = DB(os.path.join(tempfile.mkdtemp(), 't.db'))
fails = []


def mock(action, **body):
    req = urllib.request.Request(f'{MOCK}/mock/{action}', data=json.dumps(body).encode(), method='POST',
                                 headers={'Content-Type': 'application/json'})
    urllib.request.urlopen(req).read()


def check(name, cond):
    print(('PASS ' if cond else 'FAIL ') + name)
    if not cond:
        fails.append(name)


def active(source):
    return {r['key']: r['title'] for r in db.all('SELECT * FROM alerts WHERE source=? AND ended IS NULL', (source,))}


def events(source, since):
    return [r['title'] for r in db.all('SELECT * FROM alerts WHERE source=? AND started>=? ORDER BY id', (source, since))]


# ---------------- Proxmox ----------------
pcfg = clean_config(proxmox, {'url': MOCK, 'token_id': 'don-watcher@pve!monitor',
                              'secret': '11111111-2222-3333-4444-555555555555', 'cpu_minutes': 0}, {})
print(proxmox.test(pcfg))
try:
    proxmox.test(dict(pcfg, secret='wrong'))
    check('bad token rejected', False)
except IntegrationError as e:
    check(f'bad token rejected ({e})', '401' in str(e))

pctx = types.SimpleNamespace(db=db, cfg=pcfg, alert=Alerter(db, 'proxmox', 'Proxmox', send=False), state={})
proxmox.poll(pctx)
res = {r['rid']: r for r in db.all('SELECT * FROM pve_resources')}
check('resources stored (node, 7 guests, 3 storage)', len(res) == 11)
check('VM with agent has disk from fsinfo (11/31 GiB)', abs(res['qemu/200']['disk'] / res['qemu/200']['maxdisk'] - 11 / 31) < 0.01)
check('VM without agent has unknown disk', res['qemu/201']['disk'] is None)
check('node memory from /status', res['node/pve']['mem'] == 12.5e9)
check('onboot read from config', res['lxc/101']['onboot'] == 1 and res['lxc/104']['onboot'] == 0)
check('no alerts on a healthy first poll', active('proxmox') == {})

time.sleep(1.1)
t0 = time.time()
mock('guest', vmid=101, set={'status': 'stopped', 'cpu': 0, 'uptime': 0})
mock('guest', vmid=103, set={'cpu': 0.97, 'mem': 3.9e9, 'disk': 15.5 * 1024 ** 3})
mock('storage', name='nas-backup', value=[1.9e12, 2e12])
mock('guest', vmid=102, set={'uptime': 30})
mock('task', id=103, status='ERROR: job failed with err -5 - Input/output error')
mock('task', id=101, status='WARNINGS: 1')
proxmox.poll(pctx)
proxmox.poll(pctx)  # memory needs two polls over threshold
a = active('proxmox')
print('   active:', a)
check('stopped guest alert', 'lxc/101:stopped' in a)
check('CPU alert', 'lxc/103:cpu' in a)
check('memory alert (2 polls)', 'lxc/103:mem' in a)
check('disk alert', 'lxc/103:disk' in a)
check('storage alert', 'storage/pve/nas-backup:disk' in a)
ev = events('proxmox', t0)
print('   events:', ev)
check('restart detected', any('don-watcher) restarted' in e for e in ev))
check('failed backup event', any('Backup of guest 103 failed' in e for e in ev))
check('backup warning event', any('guest 101 finished with warnings' in e for e in ev))
check('backup events not duplicated', sum('Backup' in e for e in ev) == 2)

mock('guest', vmid=101, set={'status': 'running', 'cpu': 0.02, 'uptime': 60})
mock('guest', vmid=103, set={'cpu': 0.2, 'mem': 2e9, 'disk': 9 * 1024 ** 3})
proxmox.poll(pctx)
a = active('proxmox')
check('recoveries clear guest alerts', not any(k.startswith(('lxc/101', 'lxc/103')) for k in a))
check('stopped non-onboot guest never alerted', not any('lxc/104' in k for k in a))
m = db.one("SELECT COUNT(*) n, MAX(netin) rate FROM pve_metrics WHERE rid='lxc/103'")
check('metrics recorded every poll for a running guest, with network rate', m['n'] == 4 and m['rate'] == 0)
check('stopped polls record no metrics', db.one("SELECT COUNT(*) n FROM pve_metrics WHERE rid='lxc/101'")['n'] == 2)

# ---------------- Proxmox disks ----------------
HDD, SSD, NVME = 'disk/pve/WD-WCC7K1234567', 'disk/pve/S6PTNM0R123456', 'disk/pve/S5GXNF0R654321'
disks = {r['rid']: proxmox_disks.load(r) for r in db.all('SELECT * FROM pve_disks')}
check('3 disks stored on the first poll', set(disks) == {HDD, SSD, NVME})
check('HDD temperature and power-on hours from attributes', disks[HDD]['temp'] == 34 and disks[HDD]['hours'] == 31234)
check('SSD temperature falls back to attribute 190', disks[SSD]['temp'] == 31)
check('NVMe temperature, hours and media errors from text', disks[NVME]['temp'] == 41
      and disks[NVME]['hours'] == 6120 and disks[NVME]['counters'] == {'Media errors': 0})
check('SSD life left and HDD has none', disks[NVME]['wearout'] == 98 and disks[HDD]['wearout'] is None)
check('healthy disks: no issues, no alerts', not any(d['issues'] for d in disks.values())
      and not any(k.startswith('disk/') for k in active('proxmox')))


def disk_poll():
    pctx.state['disks_at'] = 0   # disks normally poll every 15 minutes
    proxmox.poll(pctx)


t2 = time.time()
mock('disk', dev='/dev/sda', raw={197: 8, 199: 3})
disk_poll()
check('pending sectors raise a SMART error alert', f'{HDD}:smart' in active('proxmox'))
body = db.one('SELECT body FROM alerts WHERE key=? AND ended IS NULL', (f'{HDD}:smart',))['body']
check('alert lists the counters, with the cable hint', 'Pending sectors: 8' in body and 'cable' in body)
check('no follow-up event for the first error', not any('count went up' in e for e in events('proxmox', t2)))
mock('disk', dev='/dev/sda', raw={197: 24})
disk_poll()
check('a rising count sends a follow-up event', any('Pending sectors: 8 → 24' in r['body'] for r in db.all(
    "SELECT body FROM alerts WHERE key LIKE ? AND started >= ?", (f'{HDD}:rise:%', t2))))
mock('disk', dev='/dev/sda', set={'health': 'FAILED'})
disk_poll()
check('FAILED health raises a down alert', f'{HDD}:health' in active('proxmox'))
mock('disk', dev='/dev/nvme0n1', text={'Critical Warning': '0x04', 'Temperature': '72 Celsius'})
mock('disk', dev='/dev/sdb', set={'wearout': 8})
disk_poll()
a = active('proxmox')
check('NVMe critical warning counts as an error', f'{NVME}:smart' in a)
check('hot disk alert', f'{NVME}:temp' in a)
check('low SSD life alert', f'{SSD}:wear' in a)
mock('disk_remove', dev='/dev/sdb')
disk_poll()
check('removed disk raises a missing alert', f'{SSD}:missing' in active('proxmox'))
check('missing disk is kept, marked offline', db.one('SELECT online FROM pve_disks WHERE rid=?', (SSD,))['online'] == 0)
proxmox_disks.forget(db, SSD)
check('forgetting a disk clears its alerts', not any(k.startswith(SSD) for k in active('proxmox')))
mock('disk', dev='/dev/sda', set={'health': 'PASSED'}, raw={197: 0, 199: 0})
mock('disk', dev='/dev/nvme0n1', text={'Critical Warning': '0x00', 'Temperature': '40 Celsius'})
disk_poll()
check('recoveries clear the disk alerts', not any(k.startswith('disk/') for k in active('proxmox')))

# ---------------- UniFi ----------------
ucfg = clean_config(unifi, {'url': MOCK, 'api_key': 'test-unifi-key', 'burst': 2}, {})
print(unifi.test(ucfg))
uctx = types.SimpleNamespace(db=db, cfg=ucfg, alert=Alerter(db, 'unifi', 'UniFi', send=False), state={})
unifi.poll(uctx)
cl = {r['mac']: r for r in db.all('SELECT * FROM unifi_clients')}
check('baseline: 4 clients all known', len(cl) == 4 and all(r['known'] for r in cl.values()))
check('classic API enrichment (vendor, network)', cl['aa:bb:cc:00:00:03']['vendor'] == 'Espressif Inc.' and cl['aa:bb:cc:00:00:03']['network'] == 'IoT')
check('no notifications for baseline', active('unifi') == {})

t1 = time.time()
mock('client_add', mac='de:ad:be:ef:00:01', name='', ip='192.168.1.99', type='WIRELESS', net='Default', ssid='Home', oui='Unknown', host='kali')
unifi.poll(uctx)
ev = events('unifi', t1)
check('new device event', any('New device joined: kali' in e for e in ev))
check('new device stored as unknown', db.one("SELECT known FROM unifi_clients WHERE mac='de:ad:be:ef:00:01'")['known'] == 0)
mock('client_add', mac='0a:11:22:33:44:55', name='', ip='192.168.1.98', type='WIRELESS', net='Default', ssid='Home', oui='', host='')
unifi.poll(uctx)
ev = events('unifi', t1)
check('burst alert after 2 new devices', any('new devices joined in the last 10 minutes' in e for e in ev))
check('private MAC flagged in body', 'randomised' in db.one("SELECT body FROM alerts WHERE key='new:0a:11:22:33:44:55'")['body'])

mock('client_update', mac='aa:bb:cc:00:00:04', set={'net': 'Default', 'ip': '192.168.1.77'})
unifi.poll(uctx)
check('network change alert (IoT TV on main LAN)', 'net:aa:bb:cc:00:00:04' in active('unifi'))
mock('client_update', mac='aa:bb:cc:00:00:04', set={'net': 'IoT'})
unifi.poll(uctx)
check('network change clears', 'net:aa:bb:cc:00:00:04' not in active('unifi'))

db.run("UPDATE unifi_clients SET watch=1 WHERE mac='aa:bb:cc:00:00:02'")
mock('client_remove', mac='aa:bb:cc:00:00:02')
unifi.poll(uctx)
check('watched device: no alert after 1 missed poll', 'offline:aa:bb:cc:00:00:02' not in active('unifi'))
unifi.poll(uctx)
check('watched device offline after 2 polls', 'offline:aa:bb:cc:00:00:02' in active('unifi'))
mock('client_add', mac='aa:bb:cc:00:00:02', name='NAS', ip='192.168.1.10', type='WIRED', net='Default', oui='Synology', host='nas')
unifi.poll(uctx)
check('watched device back online clears', 'offline:aa:bb:cc:00:00:02' not in active('unifi'))

mock('device', id='d2', state='OFFLINE')
unifi.poll(uctx)
check('UniFi AP offline alert', 'device:d2' in active('unifi'))
mock('device', id='d2', state='ONLINE')
unifi.poll(uctx)
check('UniFi AP recovery', 'device:d2' not in active('unifi'))

# unusual hours: pretend a known device has been learning for 15 days with no activity this hour
db.run("UPDATE unifi_clients SET first_seen=?, hours=? WHERE mac='aa:bb:cc:00:00:01'", (time.time() - 15 * 86400, '0' * 168))
unifi.poll(types.SimpleNamespace(db=db, cfg=dict(ucfg, alert_hours=True), alert=uctx.alert, state=uctx.state))
check('unusual hours event', any('unusual time' in e for e in events('unifi', t1)))

print('\nFAILED:' if fails else '\nALL PASSED', fails)
sys.exit(1 if fails else 0)
