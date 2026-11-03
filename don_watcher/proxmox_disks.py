"""Physical disks on Proxmox nodes: inventory, SMART health and error counters. Polled from proxmox.py."""
import json
import re
from urllib.parse import quote

from .integrations import IntegrationError, resolve_alerts

# ATA attributes that count real faults: any non-zero raw value is shown as an error, and a rise is alerted.
ATA_COUNTERS = {
    5: 'Reallocated sectors',
    187: 'Reported uncorrectable errors',
    197: 'Pending sectors',
    198: 'Offline uncorrectable sectors',
    199: 'Interface CRC errors',
}
# NVMe and SAS drives report as "Name: value" text instead of attributes.
TEXT_COUNTERS = {
    'Media and Data Integrity Errors': 'Media errors',
    'Elements in grown defect list': 'Grown defects',
}
HINTS = {
    'Interface CRC errors': 'usually a loose or faulty cable rather than the disk itself',
    'Pending sectors': 'sectors the disk could not read and is waiting to remap',
}
COLUMNS = ('rid', 'node', 'devpath', 'model', 'serial', 'vendor', 'type', 'size', 'health', 'wearout', 'used',
           'rpm', 'temp', 'hours', 'counters', 'issues', 'smart', 'online', 'first_seen', 'updated')
JSON_COLUMNS = ('counters', 'issues', 'smart')
UPSERT = (f"INSERT INTO pve_disks({', '.join(COLUMNS)}) VALUES({', '.join('?' * len(COLUMNS))}) "
          f"ON CONFLICT(rid) DO UPDATE SET "
          f"{', '.join(f'{c}=excluded.{c}' for c in COLUMNS[1:] if c != 'first_seen')}")
HEALTHY = ('PASSED', 'OK')


def first_int(value):
    m = re.search(r'\d[\d,]*', str(value if value is not None else ''))
    return int(m[0].replace(',', '')) if m else None


def text_fields(text):
    out = {}
    for line in (text or '').splitlines():
        key, sep, value = line.partition(':')
        if sep and key.strip() and value.strip():
            out.setdefault(key.strip(), value.strip())
    return out


def read_smart(smart):
    """Temperature, power-on hours, error counters and failing checks from a /disks/smart reply."""
    temp = hours = None
    counters, failing = {}, []
    if smart.get('type') == 'ata':
        for a in smart.get('attributes') or []:
            aid, raw = first_int(a.get('id')), first_int(a.get('raw'))
            if aid in ATA_COUNTERS and raw is not None:
                counters[ATA_COUNTERS[aid]] = raw
            elif (aid == 194 or (aid == 190 and temp is None)) and raw is not None and raw < 150:
                temp = raw
            elif aid == 9:
                hours = raw
            when = str(a.get('fail') or '-')
            if when not in ('-', ''):
                failing.append(f"{a.get('name')}: {'failing now' if when == 'FAILING_NOW' else 'failed in the past'}")
    else:
        text = smart.get('text') or ''
        f = text_fields(text)
        for key, name in TEXT_COUNTERS.items():
            if first_int(f.get(key)) is not None:
                counters[name] = first_int(f[key])
        temp = first_int(f.get('Temperature') or f.get('Current Drive Temperature'))
        hours = first_int(f.get('Power On Hours'))
        m = re.search(r'power on time, hours:minutes\s+([\d,]+)', text)
        if hours is None and m:
            hours = first_int(m[1])
        try:
            warning = int(f.get('Critical Warning', '0'), 0)
        except ValueError:
            warning = 0
        if warning:
            failing.append(f"NVMe critical warning {f['Critical Warning']}")
        spare, spare_th = first_int(f.get('Available Spare')), first_int(f.get('Available Spare Threshold'))
        if spare is not None and spare_th and spare <= spare_th:
            failing.append(f'Available spare {spare}% is at or below its {spare_th}% threshold')
    return temp, hours, counters, failing


def label(r):
    model = (r['model'] or '').replace('_', ' ')   # Proxmox reports e.g. Samsung_SSD_870_EVO_1TB
    return f"Disk {r['devpath']}" + (f' ({model})' if model else '')


def load(r):
    for c in JSON_COLUMNS:
        r[c] = json.loads(r[c] or ('[]' if c == 'issues' else '{}'))
    return r


def poll(ctx, c, nodes, now):
    """Refresh every disk on the given (online) nodes and raise alerts. Returns an error message or None."""
    db = ctx.db
    prev = {r['rid']: load(r) for r in db.all('SELECT * FROM pve_disks')}
    rows, listed, errors = [], set(), []
    for node in nodes:
        try:
            disks = c.get(f'/nodes/{quote(node)}/disks/list', timeout=60) or []
        except IntegrationError as e:
            errors.append(f'{node}: {e}')
            continue
        listed.add(node)
        for d in disks:
            dev = d.get('devpath') or ''
            ident = re.sub(r'[^\w.-]', '_', str(d.get('serial') or d.get('wwn') or dev.rsplit('/', 1)[-1]))
            try:
                smart = c.get(f'/nodes/{quote(node)}/disks/smart?disk={quote(dev)}', timeout=60) or {}
            except IntegrationError:
                smart = {}
            temp, hours, counters, failing = read_smart(smart)
            health = str(d.get('health') or smart.get('health') or 'UNKNOWN').upper()
            wear = d.get('wearout')
            rid = f'disk/{node}/{ident}'
            row = {
                'rid': rid, 'node': node, 'devpath': dev, 'model': d.get('model') or '',
                'serial': d.get('serial') or '', 'vendor': (d.get('vendor') or '').strip(),
                'type': d.get('type') or 'unknown', 'size': d.get('size'), 'health': health,
                'wearout': int(wear) if str(wear).isdigit() else None, 'used': d.get('used') or '',
                'rpm': d.get('rpm') if isinstance(d.get('rpm'), int) and d.get('rpm') > 1 else None,
                'temp': temp, 'hours': hours, 'counters': counters, 'online': 1,
                'first_seen': (prev.get(rid) or {}).get('first_seen') or now, 'updated': now,
                'smart': {'type': smart.get('type'), 'attributes': smart.get('attributes') or [],
                          'text': smart.get('text') or '', 'wwn': d.get('wwn') or '',
                          'by_id': d.get('by_id_link') or '', 'gpt': d.get('gpt')},
            }
            row['issues'] = ((['SMART overall health check: FAILED'] if health == 'FAILED' else []) + failing
                             + [f'{k}: {v}' for k, v in counters.items() if v])
            rows.append(row)

    seen = {r['rid'] for r in rows}
    missing = [r for rid, r in prev.items() if rid not in seen and r['node'] in listed]
    with db.tx() as tx:
        for row in rows:
            tx.execute(UPSERT, tuple(json.dumps(row[k]) if k in JSON_COLUMNS else row[k] for k in COLUMNS))
        for r in missing:
            tx.execute('UPDATE pve_disks SET online=0 WHERE rid=?', (r['rid'],))

    for row in rows:
        old = prev.get(row['rid'])
        if not (old and old['muted']):
            evaluate(ctx, row, old, now)
    for r in missing:
        if not r['muted'] and r['online']:
            ctx.alert.raise_(f"{r['rid']}:missing", f'{label(r)} has disappeared',
                             f"Serial {r['serial'] or 'unknown'} on node {r['node']} is no longer listed. "
                             'If you removed it on purpose, forget it on the Proxmox tab.')
    return '; '.join(errors) or None


def evaluate(ctx, row, old, now):
    cfg, alert = ctx.cfg, ctx.alert
    rid, name = row['rid'], label(row)
    alert.clear(f'{rid}:missing', f'{name} is back')

    if row['health'] == 'FAILED':
        alert.raise_(f'{rid}:health', f'{name} failed its SMART health check',
                     'The disk itself predicts it will fail. Back up anything on it and plan to replace it.')
    elif row['health'] in HEALTHY:
        alert.clear(f'{rid}:health', f'{name} passes its SMART health check again')

    errors = [i for i in row['issues'] if not i.startswith('SMART overall')]
    was_open = alert.is_active(f'{rid}:smart')
    if errors:
        body = '\n'.join(f"{i} - {HINTS[i.split(':')[0]]}" if i.split(':')[0] in HINTS else i for i in errors)
        alert.raise_(f'{rid}:smart', f'{name} is reporting SMART errors', body, 'warn')
    else:
        alert.clear(f'{rid}:smart', f'{name} no longer reports SMART errors')
    # The open alert only notified once; tell the user again whenever a counter keeps climbing.
    before = (old or {}).get('counters') or {}
    rises = [f'{k}: {before[k]} → {v}' for k, v in row['counters'].items()
             if v is not None and before.get(k) is not None and v > before[k]]
    if rises and was_open:
        alert.event(f'{rid}:rise:{int(now)}', f'{name}: SMART error count went up', '\n'.join(rises), 'warn')

    temp, th = row['temp'], cfg['disk_temp']
    if temp is not None:
        if temp >= th:
            alert.raise_(f'{rid}:temp', f'{name} is running hot at {temp}°C', f'Threshold {th}°C', 'warn')
        elif temp < th - 3:
            alert.clear(f'{rid}:temp', f'{name} has cooled to {temp}°C')

    life, floor = row['wearout'], cfg['disk_life']
    if life is not None and floor:
        if life <= floor:
            alert.raise_(f'{rid}:wear', f'{name} has {life}% of its rated life left',
                         f'Threshold {floor}%. SSDs can keep going past this, but plan a replacement.', 'warn')
        else:
            alert.clear(f'{rid}:wear', f'{name} is back above {floor}% life left')


def forget(db, rid):
    db.run('DELETE FROM pve_disks WHERE rid=?', (rid,))
    resolve_alerts(db, 'proxmox', rid + ':')
