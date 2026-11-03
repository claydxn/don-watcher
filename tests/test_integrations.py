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
from don_watcher import adguard, api_ipam, ipam, optimise, proxmox, proxmox_disks, proxmox_survey, unifi  # noqa: E402
from don_watcher.db import DB  # noqa: E402
from don_watcher.integrations import Alerter, IntegrationError, clean_config, load_survey, save_config, save_survey  # noqa: E402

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


# ---------------- Optimise ----------------
save_config(db, 'proxmox', pcfg)
save_config(db, 'unifi', ucfg)
mock('client_add', mac='c8:2b:96:00:00:09', name='', ip='192.168.1.60', type='WIRELESS', net='Default', ssid='Home',
     oui='Shelly Group', host='shellyplug-s')
mock('client_add', mac='ec:71:db:00:00:0a', name='', ip='192.168.1.61', type='WIRED', net='Default', oui='Reolink Innovation', host='reolink-cam')
unifi.poll(uctx)
# Two days of samples for the Windows VM: 4 cores at ~5%, 8 GB at ~20%.
start = time.time() - 48 * 3600
db.run("DELETE FROM pve_metrics WHERE rid='qemu/201'")
for i in range(97):
    db.run('INSERT INTO pve_metrics(rid, ts, cpu, mem, disk) VALUES(?, ?, ?, ?, NULL)',
           ('qemu/201', start + i * 1800, 4 + (i % 3), 19 + (i % 4) * 0.5))
r = optimise.build(db)
ids = {f['id']: f for f in r['findings']}
print('   findings:', len(ids), 'score', r['score'])
check('surveys collected from both integrations', r['sources']['proxmox']['survey_at'] and r['sources']['unifi']['extended'])
check('oversized VM memory suggested down', 'mem-down:qemu/201' in ids and '2304 MiB (2.25 GiB)' in ids['mem-down:qemu/201']['fix'])
check('idle VM cores suggested down to 1', 'cpu-down:qemu/201' in ids and 'use 1 core' in ids['cpu-down:qemu/201']['title'])
check('running guest without start-at-boot', 'onboot:qemu/201' in ids)
check('VM without guest agent', 'agent:qemu/201' in ids)
check('stopped guests listed', 'stopped-guests' in ids)
check('degraded ZFS pool is critical', ids.get('zfs:pve:tank:health', {}).get('severity') == 'critical')
check('ZFS checksum errors reported', 'zfs:pve:tank:errors' in ids)
check('single-disk ZFS pool has no redundancy', 'zfs:pve:rpool:redundancy' in ids)
check('mirrored pool not flagged for redundancy', 'zfs:pve:tank:redundancy' not in ids)
check('ZFS pool over 80% full', 'zfs:pve:rpool:cap' in ids)
check('never-scrubbed pool, recent scrub not flagged', 'zfs:pve:rpool:scrub' in ids and 'zfs:pve:tank:scrub' not in ids)
check('LVM-thin metadata nearly full', 'thin:pve:pve/data:meta' in ids)
check('guests outside backup jobs', 'backup-uncovered' in ids and 'don-watcher' in ids['backup-uncovered']['detail'])
check('stale backup (12 days)', 'backup-stale' in ids and 'homeassistant' in ids['backup-stale']['detail'])
check('in a job but never backed up', 'backup-never' in ids and 'windows' in ids['backup-never']['detail'])
check('USB backup drive seen as attached, not the system disk', 'backup-attached' in ids and 'backup-local' not in ids
      and '/mnt/usb-backup' in ids['backup-attached']['detail'])
psurvey = load_survey(db, 'proxmox')[0]
check('backup files hidden from the read-only token are detected', psurvey['files_hidden'] is True)
check('last backup read from task logs', psurvey['backups']['101']['source'] == 'task log'
      and psurvey['backups']['101']['storage'] == 'usb-backup' and psurvey['backups']['101']['size_text'] == '1.2GB')
check('failed guest has no successful backup in the logs', '201' not in psurvey['backups'])
check('failure reason surfaced for a guest that never backs up', 'no space left on device' in ids['backup-never']['detail'])
check('no "can’t see backups" tip when the task history works', 'backup-unknown' not in ids)
pc = proxmox.Client(pcfg)
fetches = mock_apis.S['log_fetches']
again = proxmox_survey.collect(pc, ['pve'], time.time(), psurvey)
check('task logs already read are not fetched again', mock_apis.S['log_fetches'] == fetches
      and again['backups']['101']['last'] == psurvey['backups']['101']['last'])
mock_apis.S['backup_files_visible'] = True
visible = proxmox_survey.collect(pc, ['pve'], time.time(), psurvey)
check('backup files used when the token can see them', visible['backups']['101']['count'] == 1 and not visible['files_hidden'])
mock_apis.S['backup_files_visible'] = False
mock_apis.S['storage_config'][1] = dict(storage='usb-backup', type='dir', path='/var/lib/vz/dump', content='backup')
save_survey(db, 'proxmox', proxmox_survey.collect(pc, ['pve'], time.time(), psurvey))
check('backups on the system disk still warn', 'backup-local' in {f['id'] for f in optimise.build(db)['findings']})
save_survey(db, 'proxmox', psurvey)
check('IoT device on main network while an IoT VLAN exists', 'iot-on-main' in ids and 'shelly' in ids['iot-on-main']['detail'].lower())
check('camera on main network', 'cams-on-main' in ids)
check('2.4 GHz channel 3 and 40 MHz flagged', 'radio:f4:e2:00:00:00:02:2.4 GHz:ch' in ids and 'radio:f4:e2:00:00:00:02:2.4 GHz:width' in ids)
check('busy channel flagged', 'radio:f4:e2:00:00:00:02:2.4 GHz:busy' in ids)
check('open guest SSID on main network not isolated', 'ssid:Guest:guest' in ids)
check('WPA2-only and PMF-off SSID tips', 'ssid:Home:wpa3' in ids and 'ssid:Home:pmf' in ids)
check('AP firmware update available', 'dev:f4:e2:00:00:00:02:fw' in ids)
check('100 Mb/s switch port', 'sw:f4:e2:00:00:00:01:slow' in ids)
check('tiny IoT DHCP pool nearly full', 'dhcp-full:net-iot' in ids)
check('weak Wi-Fi client', 'weak-clients' in ids and 'esp-plug-1' in ids['weak-clients']['detail'])
check('high retries client', 'retries' in ids)
check('no notification channels', 'no-notifiers' in ids)
check('single-AP setups get no roaming tips', not any(k.endswith(':ft') for k in ids))
check('sizing table has the VM with suggestions', any(x['rid'] == 'qemu/201' and x['mem_suggest'] for x in r['tables']['sizing']))
check('radio, SSID and network tables filled', len(r['tables']['radios']) == 3 and len(r['tables']['wlans']) == 3
      and len(r['tables']['networks']) == 2)
check('findings sorted critical first', r['findings'][0]['severity'] == 'critical')
before = r['score']
optimise.dismiss(db, 'stopped-guests', 'Stopped guests', 0)
r2 = optimise.build(db)
check('dismissed finding is marked and stops counting', next(f for f in r2['findings'] if f['id'] == 'stopped-guests')['dismissed']
      and r2['score'] >= before)
optimise.restore(db, 'stopped-guests')
check('restored finding counts again', not next(f for f in optimise.build(db)['findings'] if f['id'] == 'stopped-guests')['dismissed'])

# ---------------- UniFi device detail ----------------
summ = load_survey(db, 'unifi')[0]['devices']
sw = summ['f4:e2:00:00:00:03']
check('switch card summary: kind, ports and PoE budget', sw['kind'] == 'Switch' and sw['ports'] == 8 and sw['ports_up'] == 4
      and sw['poe_max'] == 150 and sw['poe_used'] == 6.2)
gw = summ['f4:e2:00:00:00:01']
check('gateway card summary: WAN IP and speed test', gw['kind'] == 'Gateway' and gw['wan'][0]['ip'] == '31.108.11.126'
      and gw['download'] == 512.4 and gw['clients'] == 7)
check('AP card summary: radios and clients', summ['f4:e2:00:00:00:02']['radios'] == ['2.4 GHz', '5 GHz', '6 GHz'])
mock('client_update', mac='aa:bb:cc:00:00:02', set={'wifi': {'sw_mac': 'f4:e2:00:00:00:03', 'sw_port': 3}})  # re-added earlier
uc = unifi.Client(ucfg)
uc.site('default')
sta = uc.classic('default', 'stat/sta')
det = unifi.device_detail(uc.classic('default', 'stat/device/f4:e2:00:00:00:03')[0], sta, uc.classic('default', 'stat/device'))
ports = {pt['port']: pt for pt in det['ports']}
check('switch ports list connected devices', [c['name'] for c in ports[3]['clients']] == ['NAS']
      and [c['name'] for c in ports[5]['clients']] == ['Living room TV'])
check('UniFi devices shown on the port they plug into', [c['name'] for c in ports[2]['clients']] == ['Office AP'])
check('switch port speed, PoE and errors', ports[2]['poe'] == 6.2 and ports[5]['speed'] == 100 and ports[5]['errors'] == 1240)
check('switch uplink names the upstream device', det['uplink']['device'] == 'Gateway' and det['uplink']['port'] == 1)
ap = unifi.device_detail(uc.classic('default', 'stat/device/f4:e2:00:00:00:02')[0], sta)
check('AP detail: SSIDs and its Wi-Fi clients', len(ap['ssids']) == 2 and 'Phone' in [c['name'] for c in ap['wifi_clients']])
gwd = unifi.device_detail(uc.classic('default', 'stat/device/f4:e2:00:00:00:01')[0], sta)
check('gateway detail: WAN and speed test', gwd['wans'][0]['gateway'] == '31.108.11.1' and gwd['speedtest']['latency'] == 9)

# ---------------- AdGuard Home ----------------
mock('client_update', mac='aa:bb:cc:00:00:04', set={'ip': '192.168.30.16'})  # moved by the UniFi tests
unifi.poll(uctx)
acfg = clean_config(adguard, {'url': MOCK, 'username': 'admin', 'password': 'adguard-test'}, {})
print(adguard.test(acfg))
try:
    adguard.test(dict(acfg, password='wrong'))
    check('bad AdGuard password rejected', False)
except IntegrationError as e:
    check(f'bad AdGuard password rejected ({e})', '401' in str(e))
actx = types.SimpleNamespace(db=db, cfg=acfg, alert=Alerter(db, 'adguard', 'AdGuard', send=False), state={})
adguard.poll(actx)
dns_total = lambda: db.one('SELECT SUM(total) AS n FROM dns_hourly')['n']  # noqa: E731
check('whole query log read across pages (600 queries)', dns_total() == 600)
keys = {r['client'] for r in db.all('SELECT DISTINCT client FROM dns_hourly')}
check('IP mapped to the UniFi MAC for known devices', 'aa:bb:cc:00:00:01' in keys and '192.168.1.20' not in keys)
check('unknown-to-UniFi client kept by IP', '192.168.1.150' in keys)
tv = db.one("SELECT SUM(total) AS t, SUM(blocked) AS b FROM dns_hourly WHERE client='aa:bb:cc:00:00:04'")
check('TV mostly blocked lookups', tv['b'] > 0.5 * tv['t'])
check('per-domain counts kept', db.one("SELECT SUM(blocked) AS b FROM dns_domains WHERE domain='lgtvcommon.com'")['b'] > 0)
check('device named from UniFi', adguard.device_name(db, 'aa:bb:cc:00:00:01') == 'Phone')
adguard.poll(actx)
check('second poll adds nothing new', dns_total() == 600)
mock('dns_add', ip='192.168.1.20', domain='example.org', count=5)
adguard.poll(actx)
check('only new queries are added', dns_total() == 605)
nas_before = db.one("SELECT SUM(total) AS n FROM dns_hourly WHERE client='aa:bb:cc:00:00:02'")['n']
db.run('INSERT INTO dns_hourly(client, hour, total, blocked) VALUES(?, ?, 7, 1)', ('192.168.1.10', int(time.time() // 3600) - 3))
db.run('INSERT INTO dns_clients(client, ip, name, last_seen) VALUES(?, ?, ?, ?)', ('192.168.1.10', '192.168.1.10', '', time.time()))
adguard.poll(actx)
check('history kept under an IP merges into the MAC', db.one("SELECT SUM(total) AS n FROM dns_hourly WHERE client='aa:bb:cc:00:00:02'")['n']
      == nas_before + 7 and not db.one("SELECT 1 FROM dns_hourly WHERE client='192.168.1.10'"))
survey, _ = load_survey(db, 'adguard')
check('overall stats stored', survey['queries'] > 0 and survey['top_blocked'] and survey['avg_ms'] == 14.2)
mock('dns_protection', on=False)
adguard.poll(actx)
check('protection off raises an alert', 'protection' in active('adguard'))
mock('dns_protection', on=True)
adguard.poll(actx)
check('protection back on clears it', 'protection' not in active('adguard'))
hour = int(time.time() // 3600) - 1
for h in range(hour - 48, hour):
    db.run('INSERT INTO dns_hourly(client, hour, total, blocked) VALUES(?, ?, 50, 2)', ('192.168.1.77', h))
db.run('INSERT INTO dns_hourly(client, hour, total, blocked) VALUES(?, ?, 500, 450)', ('192.168.1.77', hour))
actx.state.pop('spike_hour', None)
adguard.check_spikes(actx, time.time())
check('burst of blocked lookups raises an event', any('450 blocked DNS lookups' in e for e in events('adguard', 0)))
mock('dns_add', ip='192.168.30.16', domain='lgtvcommon.com', blocked=True, count=500)  # a chatty smart TV
adguard.poll(actx)
save_config(db, 'adguard', acfg)
ids = {f['id']: f for f in optimise.build(db)['findings']}
check('Optimise: devices with most lookups blocked', 'dns-heavy-blocked' in ids and 'Living room TV' in ids['dns-heavy-blocked']['detail'])
check('Optimise: devices that never query AdGuard', 'dns-bypass' in ids and 'reolink' in ids['dns-bypass']['detail'])
check('Optimise: no single-client warning when devices are distinct', 'dns-one-client' not in ids)

# ---------------- IPAM ----------------
proxmox.poll(pctx)                                  # picks up guest IPs (config and guest agent)
pctx.state.pop('survey_at', None)
proxmox.poll(pctx)                                  # and the node's bridge address
uctx.state.pop('survey_at', None)
unifi.poll(uctx)                                    # survey + automatic IPAM sync from UniFi
nets = {r['cidr']: ipam.load_subnet(r) for r in db.all('SELECT * FROM ipam_subnets')}
check('UniFi networks imported as subnets', set(nets) == {'192.168.1.0/24', '192.168.30.0/24'})
default, iot = nets['192.168.1.0/24'], nets['192.168.30.0/24']
check('gateway, DNS, domain and DHCP range from UniFi', default['gateway'] == '192.168.1.1'
      and default['dns'] == ['192.168.1.53', '1.1.1.1'] and default['domain'] == 'home.lan'
      and (default['dhcp_start'], default['dhcp_end']) == ('192.168.1.100', '192.168.1.254'))
check('network without DHCP DNS uses its gateway for DNS', iot['dns'] == ['192.168.30.1'])
vlan30 = db.one('SELECT * FROM ipam_vlans WHERE vid=30')
check('VLAN created and linked', vlan30 and iot['vlan_id'] == vlan30['id'] and vlan30['name'] == 'IoT')
db.run("UPDATE ipam_subnets SET name='Main LAN', description='Everything trusted' WHERE id=?", (default['id'],))
ipam.sync_unifi(db)
again = ipam.load_subnet(db.one('SELECT * FROM ipam_subnets WHERE id=?', (default['id'],)))
check('re-sync keeps your names and notes, adds nothing', again['name'] == 'Main LAN'
      and again['description'] == 'Everything trusted' and db.one('SELECT COUNT(*) AS n FROM ipam_subnets')['n'] == 2)

view = ipam.subnet_view(db, again)
rows = {r['ip']: r for r in view['rows']}
check('every usable address listed', len(view['rows']) == 254 and view['summary']['usable'] == 254)
check('used + free adds up', view['summary']['used'] + view['summary']['free'] == 254)
check('gateway marked', rows['192.168.1.1']['state'] == 'gateway')
check('UniFi DHCP reservation with its local DNS record', rows['192.168.1.10']['state'] == 'reservation'
      and 'nas.home.lan' in rows['192.168.1.10']['dns'])
check('Proxmox node address found, with its AdGuard DNS rewrite', rows['192.168.1.5']['state'] == 'unrecorded'
      and 'Proxmox' in rows['192.168.1.5']['sources'] and 'pve.home.lan' in rows['192.168.1.5']['dns'])
check('container static IP from its config', 'Proxmox' in rows['192.168.1.53']['sources']
      and rows['192.168.1.53']['name'].startswith('CT 101'))
check('VM IP from the guest agent', 'Proxmox' in rows['192.168.1.80']['sources'])
check('UniFi devices placed in the subnet', rows['192.168.1.2']['name'] == 'Office AP')
check('free addresses inside the DHCP pool are marked as pool', rows['192.168.1.200']['state'] == 'free'
      and rows['192.168.1.200']['in_pool'])
check('next free address skips used ones and the DHCP pool', ipam.next_free(view) == '192.168.1.3')
check('next free in the pool', ipam.next_free(view, in_pool=True) == '192.168.1.100')

R = lambda body=None, query=None: types.SimpleNamespace(db=db, body=body or {}, query=query or {})  # noqa: E731
def api_error(fn, *args):
    try:
        fn(*args)
    except api_ipam.ApiError as e:
        return e.message
    return ''
check('rejects a gateway outside the subnet', 'outside' in api_error(api_ipam.api_ipam_subnet_create,
      R({'cidr': '10.20.0.0/24', 'gateway': '10.30.0.1'})))
check('rejects a backwards DHCP range', 'starts after' in api_error(api_ipam.api_ipam_subnet_create,
      R({'cidr': '10.20.0.0/24', 'dhcp_start': '10.20.0.200', 'dhcp_end': '10.20.0.100'})))
check('rejects an address in no recorded subnet', 'isn’t in any recorded subnet' in api_error(
      api_ipam.api_ipam_address_create, R({'ip': '172.16.5.5'})))
check('rejects the broadcast address', 'broadcast' in api_error(api_ipam.api_ipam_address_create, R({'ip': '192.168.1.255'})))
created = api_ipam.api_ipam_address_create(R({'ip': '192.168.1.150', 'kind': 'static', 'hostname': 'printer',
                                              'mac': 'AA-BB-CC-DD-EE-FF', 'dns_name': 'Printer.home.lan.'}))
rec = db.one('SELECT * FROM ipam_addresses WHERE id=?', (created['id'],))
check('address record saved, MAC and DNS name normalised', rec['mac'] == 'aa:bb:cc:dd:ee:ff'
      and rec['dns_name'] == 'printer.home.lan' and created['subnet_id'] == default['id'])
check('duplicate record rejected', 'already recorded' in api_error(api_ipam.api_ipam_address_create, R({'ip': '192.168.1.150'})))
api_ipam.api_ipam_address_create(R({'ip': '192.168.1.20', 'kind': 'static', 'mac': '11:22:33:44:55:66', 'hostname': 'old-pc'}))
view = ipam.subnet_view(db, again)
rows = {r['ip']: r for r in view['rows']}
check('static inside the DHCP pool flagged', any('inside the DHCP pool' in i['text'] for i in rows['192.168.1.150']['issues']))
check('recorded MAC differs from the device using it', any(i['level'] == 'conflict' and 'Recorded for 11:22:33:44:55:66'
                                                            in i['text'] for i in rows['192.168.1.20']['issues']))
check('record name wins over discovered name', rows['192.168.1.20']['name'] == 'old-pc')
api_ipam.api_ipam_subnet_create(R({'cidr': '192.168.1.0/25', 'name': 'Overlap test'}))
ov = ipam.overview(db)
check('overlapping subnets reported', any('overlaps' in i['text'] for i in ov['issues']))
check('overview summarises each subnet', all('summary' in x for x in ov['subnets']) and ov['vlans'][0]['vid'] == 30)
db.run("DELETE FROM ipam_subnets WHERE cidr='192.168.1.0/25'")
adopted = api_ipam.api_ipam_adopt(R({}), str(default['id']))
recs = {r['ip']: r for r in db.all('SELECT * FROM ipam_addresses WHERE subnet_id=?', (default['id'],))}
check('Record all documents in-use addresses with discovered details', adopted['added'] >= 5
      and recs['192.168.1.2']['kind'] == 'infrastructure' and recs['192.168.1.5']['kind'] == 'infrastructure'
      and recs['192.168.1.53']['kind'] == 'static' and recs['192.168.1.53']['hostname'].startswith('CT 101')
      and recs['192.168.1.5']['dns_name'] == 'pve.home.lan' and recs['192.168.1.2']['mac'] == 'f4:e2:00:00:00:02')
check('nothing left unrecorded after Record all', ipam.subnet_view(db, again)['summary']['unrecorded'] == 0)
check('search finds DNS names', any(h['ip'] == '192.168.1.10' for h in ipam.search(db, 'nas.home')))
check('search finds MACs', any(h['ip'] == '192.168.1.2' for h in ipam.search(db, 'f4:e2:00:00:00:02')))

ipam._ptr = lambda ip: 'cam.home.lan' if ip == '192.168.30.12' else ''
check('ping scan of the IoT subnet', ipam.scan(db, iot, ping=lambda ip: (ip in ('192.168.30.12', '192.168.30.15'), 2.0)))
rows = {r['ip']: r for r in ipam.subnet_view(db, iot)['rows']}
check('scan finds an unrecorded device, with reverse DNS', rows['192.168.30.12']['state'] == 'unrecorded'
      and 'Ping scan' in rows['192.168.30.12']['sources'] and 'cam.home.lan' in rows['192.168.30.12']['dns'])
check('scan time recorded', db.one('SELECT last_scan FROM ipam_subnets WHERE id=?', (iot['id'],))['last_scan'])
try:
    ipam.scan(db, {'id': 999, 'cidr': '10.0.0.0/16'})
    check('refuses to scan huge subnets', False)
except ValueError:
    check('refuses to scan huge subnets', True)
big = api_ipam.api_ipam_subnet_create(R({'cidr': '10.200.0.0/16', 'name': 'Big'}))
bv = ipam.subnet_view(db, ipam.load_subnet(db.one('SELECT * FROM ipam_subnets WHERE id=?', (big['id'],))))
check('large subnets list only used addresses but count everything', not bv['summary']['listable']
      and bv['summary']['usable'] == 65534 and len(bv['rows']) == 0)
print('\nFAILED:' if fails else '\nALL PASSED', fails)
sys.exit(1 if fails else 0)
