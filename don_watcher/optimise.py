"""Optimise tab: turns what don-watcher has collected into ranked, explained recommendations.

Everything here is read-only analysis of data already in the database (metrics, disks, the Proxmox and
UniFi surveys, monitors). Each finding has a stable id so the user can dismiss it.
"""
import json
import math
import re
import time
from collections import defaultdict
from ipaddress import ip_address

from . import adguard, proxmox, unifi
from .integrations import load_survey

AREAS = {
    'compute': 'Compute', 'storage': 'Storage', 'disks': 'Physical disks', 'backups': 'Backups',
    'network': 'Network & VLANs', 'wifi': 'Wi-Fi', 'devices': 'UniFi devices', 'dns': 'DNS & filtering',
    'monitoring': 'Monitoring',
}
SEVERITY = {'critical': 0, 'warn': 1, 'tip': 2}
PENALTY = {'critical': 20, 'warn': 7, 'tip': 2}
TABLE_AREAS = {'sizing': 'compute', 'nodes': 'compute', 'storage': 'storage', 'pools': 'storage', 'disks': 'disks',
               'backups': 'backups', 'networks': 'network', 'wlans': 'wifi', 'radios': 'wifi', 'weak_clients': 'wifi'}
MiB, GiB, DAY = 1024 ** 2, 1024 ** 3, 86400
WINDOW = 7 * DAY
MIN_HOURS = 24            # sizing advice needs at least a day of samples
TARGET = 0.7              # size memory and CPU so the 95th percentile sits around 70%
HOURS_PER_YEAR = 8766

CAMERAS = re.compile(r'hikvision|dahua|reolink|amcrest|foscam|axis comm|ezviz|uniview|annke|lorex|swann', re.I)
IOT = re.compile(r'espressif|tuya|shelly|itead|sonoff|signify|philips light|lifx|wyze|ring llc|nest labs|ecobee|'
                 r'meross|yeelight|broadlink|sonos|roku|aqara|lumi united|switchbot|govee|wiz connected|ikea|'
                 r'tado|netatmo|eufy|chamberlain|rachio|amazon technologies|lg electronics|vizio|hisense|'
                 r'tcl |nintendo|ecovacs|irobot|bosch|miele|honeywell|resideo|withings|xiaomi|beijing xiaomi', re.I)
IOT_NETWORK = re.compile(r'iot|things|smart|devices|automation', re.I)
GUEST_NETWORK = re.compile(r'guest|visitor', re.I)


# ---------------------------------------------------------------- helpers

def fmt_mem(b):
    if b is None:
        return '?'
    return f"{f'{b / GiB:.2f}'.rstrip('0').rstrip('.')} GiB" if b >= GiB else f'{b / MiB:.0f} MiB'


def fmt_mib(b):
    """A memory size as Proxmox's Memory field takes it (MiB), with GiB alongside when that reads easier."""
    return f'{b // MiB:.0f} MiB' + (f' ({fmt_mem(b)})' if b >= GiB else '')


def fmt_gib(b):
    return '?' if b is None else f'{b / GiB:.0f} GiB' if b >= 10 * GiB else f'{b / GiB:.1f} GiB'


def round_mem(b, floor):
    step = 512 * MiB if b >= 4 * GiB else 256 * MiB
    return max(floor, math.ceil(b / step) * step)


def percentile(values, p):
    if not values:
        return None
    v = sorted(values)
    return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]


def slope_per_day(points):
    """Least-squares slope of (timestamp, value) points, in value units per day."""
    if len(points) < 10:
        return None
    n = len(points)
    mx = sum(t for t, _ in points) / n
    my = sum(v for _, v in points) / n
    den = sum((t - mx) ** 2 for t, _ in points)
    if not den:
        return None
    return sum((t - mx) * (v - my) for t, v in points) / den * DAY


def days_until_full(points, now_pct, limit=100.0):
    rate = slope_per_day(points)
    if rate is None or rate <= 0.05 or now_pct is None:
        return None
    return max(0.0, (limit - now_pct) / rate)


def guest_label(r):
    return f"{'CT' if r['kind'] == 'lxc' else 'VM'} {r['vmid']} ({r['name']})"


def plural(count, word):
    """'1 guest', '3 guests', '2 cores' - count formatted without a trailing .0."""
    c = int(count) if float(count).is_integer() else count
    return f'{c} {word}{"" if c == 1 else "s"}'


def listing(items, limit=8):
    items = list(items)
    more = len(items) - limit
    return ', '.join(items[:limit]) + (f' and {more} more' if more > 0 else '')


class Report:
    def __init__(self):
        self.items = []
        self.tables = {}

    def add(self, area, severity, fid, title, detail, fix='', target=None):
        self.items.append({'id': fid, 'area': area, 'severity': severity, 'title': title, 'detail': detail,
                           'fix': fix, 'target': target})


def integration_cfg(db, itype, mod):
    row = db.one('SELECT * FROM integrations WHERE type=?', (itype,))
    if not row:
        return None
    cfg = dict(mod.DEFAULTS)
    cfg.update(json.loads(row['config'] or '{}'))
    cfg['_enabled'] = bool(row['enabled'])
    return cfg


# ---------------------------------------------------------------- Proxmox: compute and storage

def metric_series(db, since):
    out = defaultdict(lambda: {'ts': [], 'cpu': [], 'mem': [], 'disk': [], 'disk_pts': []})
    for r in db.all('SELECT rid, ts, cpu, mem, disk FROM pve_metrics WHERE ts >= ? ORDER BY ts', (since,)):
        s = out[r['rid']]
        s['ts'].append(r['ts'])
        for k in ('cpu', 'mem', 'disk'):
            if r[k] is not None:
                s[k].append(r[k])
        if r['disk'] is not None:
            s['disk_pts'].append((r['ts'], r['disk']))
    return out


def analyse_compute(rep, db, cfg, now):
    res = db.all('SELECT * FROM pve_resources')
    for r in res:
        r['extra'] = json.loads(r['extra'] or '{}')
    series = metric_series(db, now - WINDOW)
    guests = [r for r in res if r['kind'] in ('lxc', 'qemu') and not r['template']]
    nodes = [r for r in res if r['kind'] == 'node']
    sizing = []

    for g in sorted(guests, key=lambda x: x['vmid'] or 0):
        label, rid, vm = guest_label(g), g['rid'], g['kind'] == 'qemu'
        where = 'Hardware' if vm else 'Resources'
        if g['status'] != 'running':
            continue
        s = series.get(rid) or {'ts': [], 'cpu': [], 'mem': [], 'disk': [], 'disk_pts': []}
        hours = (s['ts'][-1] - s['ts'][0]) / 3600 if len(s['ts']) > 1 else 0
        row = {'rid': rid, 'label': label, 'kind': g['kind'], 'hours': round(hours, 1), 'cores': g['maxcpu'],
               'mem': g['maxmem'], 'disk': g['maxdisk'], 'disk_used': g['disk'],
               'disk_pct': 100 * g['disk'] / g['maxdisk'] if g['disk'] is not None and g['maxdisk'] else None,
               'cpu_p95': None, 'cpu_suggest': None, 'mem_p95': None, 'mem_suggest': None, 'disk_days': None,
               'notes': []}
        sizing.append(row)

        # Disk: current fill is meaningful even without history; growth needs a day of samples.
        if row['disk_pct'] is not None:
            if hours >= MIN_HOURS:
                row['disk_days'] = days_until_full(s['disk_pts'], row['disk_pct'])
            if row['disk_pct'] >= 85:
                new = math.ceil(g['disk'] / TARGET / GiB)
                row['notes'].append(f'grow disk to {new} GiB')
                rep.add('compute', 'warn', f'disk-grow:{rid}', f'{label}: disk is {row["disk_pct"]:.0f}% full',
                        f'{fmt_gib(g["disk"])} of {fmt_gib(g["maxdisk"])} used.',
                        f'{where} → select the disk → Disk Action → Resize, and grow it to about {new} GiB. '
                        + ('Then extend the partition and filesystem inside the VM.' if vm else
                           'Containers pick up the new size straight away.'), rid)
            elif row['disk_days'] is not None and row['disk_days'] < 60:
                rep.add('compute', 'warn' if row['disk_days'] < 21 else 'tip', f'disk-trend:{rid}',
                        f'{label}: disk on course to fill in about {row["disk_days"]:.0f} days',
                        f'Now {row["disk_pct"]:.0f}% full and growing over the last {hours / 24:.0f} days.',
                        'Find what is growing (logs, caches, downloads) or resize the disk before it fills.', rid)
            elif row['disk_pct'] <= 15 and g['maxdisk'] and g['maxdisk'] - (g['disk'] or 0) >= 40 * GiB and not vm:
                row['notes'].append('disk much larger than needed')
                rep.add('compute', 'tip', f'disk-big:{rid}', f'{label}: disk is only {row["disk_pct"]:.0f}% used',
                        f'{fmt_gib(g["disk"])} used of {fmt_gib(g["maxdisk"])}. On thin storage (LVM-thin, ZFS) '
                        'unused space costs nothing, so this only matters on thick storage.',
                        'Proxmox can’t shrink a disk in place. If you rebuild or restore this container, give it a '
                        'smaller disk (restore has a size override).', rid)

        if hours < MIN_HOURS:
            row['notes'].append(f'collecting data ({hours:.0f} of {MIN_HOURS} h)')
            continue

        cores = g['maxcpu'] or 1
        p95, p99 = percentile(s['cpu'], 0.95), percentile(s['cpu'], 0.99)
        if p95 is not None:
            used95, used99 = p95 / 100 * cores, p99 / 100 * cores
            need = max(1, math.ceil(max(used95 / TARGET, used99 / 0.9)))
            row['cpu_p95'], row['cpu_suggest'] = used95, need
            if p95 >= 80:
                more = max(need, int(cores) + 1)
                row['notes'].append(f'raise CPU to {plural(more, "core")}')
                rep.add('compute', 'warn', f'cpu-up:{rid}', f'{label}: CPU is maxed out',
                        f'95% of the time it uses up to {p95:.0f}% of its {plural(cores, "core")}.',
                        f'{where} → Processors → Edit, raise cores to {more}, if the node has headroom.', rid)
            elif cores >= 2 and need <= cores / 2:
                row['notes'].append(f'{plural(need, "core")} is enough')
                rep.add('compute', 'tip', f'cpu-down:{rid}', f'{label}: could use {plural(need, "core")} instead of {cores:g}',
                        f'Busiest 5% of the week it used about {used95:.2f} cores.',
                        f'{where} → Processors → Edit. Idle vCPUs cost little in Proxmox, so this is tidying '
                        'rather than a big win; it mostly helps when the node’s CPUs are oversubscribed.', rid)

        mem = g['maxmem']
        p95m = percentile(s['mem'], 0.95)
        if p95m is not None and mem:
            used = p95m / 100 * mem
            floor = GiB if vm else 256 * MiB
            suggest = round_mem(used / TARGET, floor)
            row['mem_p95'], row['mem_suggest'] = used, suggest
            restart = ('It takes effect after the VM is shut down and started again (unless memory hot-plug is on).'
                       if vm else 'Containers pick up the change immediately.')
            if p95m >= 90:
                up = max(suggest, round_mem(mem * 1.25, floor))
                row['notes'].append(f'raise memory to {fmt_mem(up)}')
                rep.add('compute', 'warn', f'mem-up:{rid}', f'{label}: memory nearly full',
                        f'95% of the time it uses up to {p95m:.0f}% of {fmt_mem(mem)}.'
                        + (' A VM without the balloon driver can look full because Proxmox sees its page cache '
                           'too; check inside the VM first.' if vm else ''),
                        f'{where} → Memory → Edit, raise it to {fmt_mib(up)}. {restart}', rid)
            elif suggest <= mem * 0.6 and mem - suggest >= 512 * MiB:
                row['notes'].append(f'{fmt_mem(suggest)} is enough')
                rep.add('compute', 'tip', f'mem-down:{rid}', f'{label}: could free {fmt_mem(mem - suggest)} of memory',
                        f'Allocated {fmt_mem(mem)}, but 95% of the time it uses at most {fmt_mem(used)}.',
                        f'{where} → Memory → Edit, set {fmt_mib(suggest)}. {restart} Freed memory goes back to '
                        'the host for other guests and the ZFS cache.', rid)

        if not g['onboot']:
            rep.add('compute', 'tip', f'onboot:{rid}', f'{label} won’t start after a host reboot',
                    'It is running now but “Start at boot” is off, so a power cut or kernel update leaves it down.',
                    'Options → Start at boot → Yes. Set the start order there too if other guests depend on it.', rid)
        if vm and not g['extra'].get('agent'):
            rep.add('compute', 'tip', f'agent:{rid}', f'{label}: QEMU guest agent not running',
                    'Without it Proxmox can’t see the VM’s disk usage, can’t freeze the filesystem for consistent '
                    'backups, and shuts the VM down less cleanly.',
                    'Install qemu-guest-agent inside the VM (apt install qemu-guest-agent, or the VirtIO tools on '
                    'Windows), then Options → QEMU Guest Agent → Enabled, and restart the VM.', rid)

    stopped = [g for g in guests if g['status'] != 'running']
    if stopped:
        held = sum(g['maxdisk'] or g['extra'].get('disk_size') or 0 for g in stopped)
        rep.add('compute', 'tip', 'stopped-guests', f'{plural(len(stopped), "stopped guest")} holding {fmt_gib(held)} of disk',
                listing(guest_label(g) for g in stopped) + '.',
                'If any are no longer needed, back them up once and remove them. If they are spares, turning one '
                'into a template (More → Convert to template) makes the intent clear.')

    node_rows = []
    for n in nodes:
        s = series.get(n['rid']) or {'ts': [], 'cpu': [], 'mem': []}
        hours = (s['ts'][-1] - s['ts'][0]) / 3600 if len(s['ts']) > 1 else 0
        running = [g for g in guests if g['node'] == n['name'] and g['status'] == 'running']
        vcpus = sum(g['maxcpu'] or 0 for g in running)
        mem_alloc = sum(g['maxmem'] or 0 for g in running)
        swap = n['extra'].get('swap') or {}
        row = {'rid': n['rid'], 'name': n['name'], 'threads': n['maxcpu'], 'vcpus': vcpus,
               'cpu_p95': percentile(s['cpu'], 0.95) if hours >= MIN_HOURS else None,
               'mem_total': n['maxmem'], 'mem_alloc': mem_alloc,
               'mem_p95': percentile(s['mem'], 0.95) if hours >= MIN_HOURS else None,
               'swap_used': swap.get('used'), 'swap_total': swap.get('total'), 'uptime': n['uptime']}
        node_rows.append(row)
        if n['status'] != 'online':
            continue
        name = f"Node {n['name']}"
        if row['cpu_p95'] is not None and row['cpu_p95'] >= 80:
            rep.add('compute', 'warn', f'node-cpu:{n["rid"]}', f'{name}: CPU busy most of the time',
                    f'95th percentile CPU is {row["cpu_p95"]:.0f}% across {n["maxcpu"]:g} threads, '
                    f'with {vcpus} vCPUs allocated to running guests.',
                    'Find the busiest guests in the sizing table below and trim or move them.', n['rid'])
        if n['maxcpu'] and vcpus / n['maxcpu'] > 4 and (row['cpu_p95'] or 0) >= 50:
            rep.add('compute', 'tip', f'node-vcpu:{n["rid"]}', f'{name}: {vcpus / n["maxcpu"]:.1f} vCPUs per thread',
                    f'{vcpus} vCPUs on {n["maxcpu"]:g} threads while the node is busy. Guests wait for CPU time '
                    'when several are active at once.', 'Lower cores on guests that don’t need them (see the tips '
                    'above).', n['rid'])
        if n['maxmem'] and mem_alloc > n['maxmem']:
            rep.add('compute', 'warn', f'node-memcommit:{n["rid"]}', f'{name}: memory is overcommitted',
                    f'Running guests are allocated {fmt_mem(mem_alloc)} but the node has {fmt_mem(n["maxmem"])}. '
                    'If they all use their share at once the host will swap heavily or kill processes.',
                    'Reduce allocations on guests with spare memory (see the sizing table), or add RAM.', n['rid'])
        if row['mem_p95'] is not None and row['mem_p95'] >= 90:
            rep.add('compute', 'warn', f'node-mem:{n["rid"]}', f'{name}: memory nearly full',
                    f'95th percentile memory use is {row["mem_p95"]:.0f}%. If this node uses ZFS, up to half of RAM '
                    'can be ARC cache, which gives memory back when needed, so check before buying RAM.',
                    'Check with arc_summary on the host. To cap the cache, set zfs_arc_max in '
                    '/etc/modprobe.d/zfs.conf and run update-initramfs -u.', n['rid'])
        if swap.get('total') and (swap.get('used') or 0) > max(GiB, 0.5 * swap['total']):
            rep.add('compute', 'tip', f'node-swap:{n["rid"]}', f'{name}: {fmt_mem(swap["used"])} of swap in use',
                    'Heavy swap use on the host slows every guest.',
                    'Free memory (see above). Many Proxmox hosts also set vm.swappiness=10 so the kernel swaps '
                    'only under real pressure.', n['rid'])
        if n['uptime'] and n['uptime'] > 120 * DAY:
            rep.add('compute', 'tip', f'node-uptime:{n["rid"]}', f'{name} hasn’t rebooted in {n["uptime"] // DAY} days',
                    'Kernel and firmware updates only take effect after a reboot, so a long uptime usually means '
                    'security fixes are waiting.',
                    'Run apt update && apt full-upgrade (or Updates in the web UI), then reboot at a quiet time.',
                    n['rid'])
    rep.tables['sizing'] = sizing
    rep.tables['nodes'] = node_rows
    return series, res


def analyse_storage(rep, db, cfg, series, res, survey, now):
    rows = []
    for s in (r for r in res if r['kind'] == 'storage'):
        pct = 100 * s['disk'] / s['maxdisk'] if s['disk'] is not None and s['maxdisk'] else None
        ser = series.get(s['rid']) or {'ts': [], 'disk_pts': []}
        hours = (ser['ts'][-1] - ser['ts'][0]) / 3600 if len(ser['ts']) > 1 else 0
        days = days_until_full(ser['disk_pts'], pct) if hours >= MIN_HOURS else None
        rows.append({'rid': s['rid'], 'name': s['name'], 'status': s['status'], 'type': s['extra'].get('type'),
                     'used': s['disk'], 'total': s['maxdisk'], 'pct': pct, 'days': days})
        if pct is None or s['status'] != 'available':
            continue
        if days is not None and days < 60 and pct < cfg['storage']:
            rep.add('storage', 'warn' if days < 21 else 'tip', f'pool-trend:{s["rid"]}',
                    f'Storage {s["name"]} on course to fill in about {days:.0f} days',
                    f'Now {pct:.0f}% full ({fmt_gib(s["disk"])} of {fmt_gib(s["maxdisk"])}) and growing.',
                    'Check backups and snapshots kept on it (Datacenter → Backup → retention) and old ISO/template '
                    'files, or add capacity.', s['rid'])
    rep.tables['storage'] = rows

    pools = []
    for z in (survey or {}).get('zfs', []):
        cap = 100 * z['alloc'] / z['size'] if z.get('alloc') is not None and z.get('size') else None
        redundant = bool(z['vdevs']) and all(v['kind'] != 'disk' for v in z['vdevs'])
        pools.append({'name': z['name'], 'node': z['node'], 'kind': 'ZFS', 'health': z['health'], 'pct': cap,
                      'frag': z.get('frag'), 'redundancy': ', '.join(sorted({v['kind'] for v in z['vdevs']})) or '?',
                      'scrub_days': z.get('scrub_days')})
        name, fid = f"ZFS pool {z['name']}", f"zfs:{z['node']}:{z['name']}"
        if z['health'] not in ('ONLINE', '?'):
            rep.add('storage', 'critical', f'{fid}:health', f'{name} is {z["health"]}',
                    (z.get('status') or 'A disk has failed or dropped out of the pool.').strip(),
                    'On the host run zpool status -v ' + z['name'] + ' to see which disk, then replace it with '
                    'zpool replace. Until then the pool has less (or no) protection against another failure.')
        if z.get('leaf_errors'):
            rep.add('storage', 'warn', f'{fid}:errors', f'{name} has logged read/write/checksum errors',
                    f'{z["leaf_errors"]} errors across its disks. {z.get("errors") or ""}'.strip(),
                    f'Run zpool status -v {z["name"]} to see which disk. Checksum errors are often a cable or '
                    f'controller; after fixing the cause, zpool clear {z["name"]} resets the counters.')
        if z['vdevs'] and not redundant:
            rep.add('storage', 'warn', f'{fid}:redundancy', f'{name} has no redundancy',
                    'At least one part of the pool is a single disk, so one disk failure loses the pool’s data.',
                    f'Attach a second disk of at least the same size to make a mirror: zpool attach {z["name"]} '
                    '<existing-disk> <new-disk>. Use /dev/disk/by-id names. Keep backups elsewhere either way.')
        if cap is not None and cap >= 80:
            rep.add('storage', 'warn', f'{fid}:cap', f'{name} is {cap:.0f}% full',
                    'ZFS slows down noticeably above about 80% full, because it struggles to find free space.',
                    'Delete old snapshots (zfs list -t snapshot) and unused volumes, or add capacity.')
        if (z.get('frag') or 0) >= 50:
            rep.add('storage', 'tip', f'{fid}:frag', f'{name} is {z["frag"]}% fragmented',
                    'High fragmentation mostly hurts when the pool is also getting full.',
                    'Keep the pool below 80% full. ZFS has no defrag; rewriting data (send/receive) is the only fix.')
        if z.get('scrub_days') is None or z['scrub_days'] > 40:
            when = 'has never been scrubbed' if z.get('scrub_days') is None else \
                f'was last scrubbed {z["scrub_days"]:.0f} days ago'
            rep.add('storage', 'tip', f'{fid}:scrub', f'{name} {when}',
                    'A scrub reads every block and repairs silent corruption from the redundant copy before you '
                    'need it.', f'Run zpool scrub {z["name"]}. Debian schedules a monthly scrub in '
                    '/etc/cron.d/zfsutils-linux; check it hasn’t been removed.')

    for t in (survey or {}).get('lvmthin', []):
        used = t.get('used')
        pct = 100 * used / t['size'] if used is not None and t.get('size') and used > 1 else (
            100 * used if used is not None and used <= 1 else None)
        meta = 100 * t['meta_used'] / t['meta_size'] if t.get('meta_used') is not None and t.get('meta_size') else None
        pools.append({'name': t['name'], 'node': t['node'], 'kind': 'LVM-thin', 'health': '', 'pct': pct,
                      'frag': None, 'redundancy': '', 'scrub_days': None, 'meta_pct': meta})
        fid = f"thin:{t['node']}:{t['name']}"
        if pct is not None and pct >= 85:
            rep.add('storage', 'warn', f'{fid}:data', f'LVM-thin pool {t["name"]} is {pct:.0f}% full',
                    'Thin pools allow more provisioned space than exists. If the pool fills, guests on it pause or '
                    'corrupt data.', 'Free space (snapshots, old guests) or extend it: lvextend -L +50G ' + t['name'])
        if meta is not None and meta >= 75:
            rep.add('storage', 'critical' if meta >= 90 else 'warn', f'{fid}:meta',
                    f'LVM-thin pool {t["name"]} metadata is {meta:.0f}% full',
                    'When thin pool metadata runs out the pool goes read-only and can be damaged.',
                    'Grow it now: lvextend --poolmetadatasize +1G ' + t['name'])
    rep.tables['pools'] = pools


def analyse_backups(rep, db, res, survey, now):
    guests = {str(r['vmid']): r for r in res if r['kind'] in ('lxc', 'qemu') and not r['template']}
    if survey is None:
        return
    rows = []
    backups = survey.get('backups') or {}
    for vmid, g in sorted(guests.items(), key=lambda x: int(x[0])):
        b = backups.get(vmid)
        rows.append({'label': guest_label(g), 'rid': g['rid'], 'last': b['last'] if b else None,
                     'count': b['count'] if b else 0, 'size': b['size'] if b else 0,
                     'size_text': (b or {}).get('size_text') or '', 'storage': b['storage'] if b else '',
                     'source': (b or {}).get('source') or '',
                     'covered': None if survey.get('not_backed_up') is None else vmid not in survey['not_backed_up']})
    rep.tables['backups'] = rows
    # Backup times come from storage listings and/or task logs. If neither could be read, say so rather than
    # reporting every guest as never backed up.
    can_see = any(r['last'] for r in rows) or survey.get('history_ok')
    if not can_see and rows:
        rep.add('backups', 'tip', 'backup-unknown', 'don-watcher can’t see when guests were last backed up',
                'Proxmox hides backup files from read-only tokens, and the backup task history couldn’t be read either.',
                'Make sure the token has the PVEAuditor role on “/” (it includes the Sys.Audit right needed to read '
                'task logs). Re-run deploy/proxmox-token.sh on the host to reset it.')

    if survey.get('jobs') == 0 or survey.get('jobs_enabled') == 0:
        rep.add('backups', 'critical', 'backup-nojobs', 'No scheduled backup jobs',
                'Nothing backs up your guests automatically. A failed disk or a bad update would lose them.',
                'Datacenter → Backup → Add. Back up all guests nightly in snapshot mode to storage that isn’t the '
                'host’s own disk: a NAS share or a Proxmox Backup Server. Set retention (e.g. keep 7 daily, '
                '4 weekly).')
    elif survey.get('not_backed_up'):
        names = [guest_label(guests[v]) for v in survey['not_backed_up'] if v in guests]
        if names:
            rep.add('backups', 'warn', 'backup-uncovered', f'{plural(len(names), "guest")} not in any backup job',
                    listing(names) + '.',
                    'Datacenter → Backup → edit your job and choose “All” (new guests are then included automatically), '
                    'or add these guests to it.')
    failures = survey.get('task_failures') or {}
    vmid_of = {g['rid']: v for v, g in guests.items()}

    def why(r):
        f = failures.get(vmid_of.get(r['rid']))
        return f' - last attempt failed: {f["error"]}' if f and f['last'] > (r['last'] or 0) else ''

    stale = [r for r in rows if r['last'] and now - r['last'] > 8 * DAY]
    if stale:
        rep.add('backups', 'warn', 'backup-stale', f'{plural(len(stale), "guest")} without a backup in over a week',
                listing(f"{r['label']} ({(now - r['last']) / DAY:.0f} days{why(r)})" for r in stale) + '.',
                'Check the backup job’s schedule and recent task logs (Datacenter → Backup, and the Tasks list).')
    never = [r for r in rows if not r['last'] and r['covered']]
    if never and survey.get('backup_storages') and can_see:
        rep.add('backups', 'warn', 'backup-never', f'{plural(len(never), "guest")} in a backup job but with no backup found',
                listing(r['label'] + why(r) for r in never) + '.',
                'The job may not have run yet, or may be failing for these guests; the reason is in the backup task’s '
                'log (Datacenter → Tasks, or the node’s Task History).')
    stores = survey.get('backup_storages') or []
    used = {r['storage'] for r in rows if r['storage']}
    stores = [x for x in stores if x['id'] in used] or stores   # judge the storages backups actually go to
    if stores and all(x['type'] in ('dir', 'zfspool', 'lvm', 'lvmthin') and not x['shared'] for x in stores):
        names = listing(f"{x['id']} ({x['path']})" if x.get('path') else x['id'] for x in stores)
        if any(x.get('attached') for x in stores):
            rep.add('backups', 'tip', 'backup-attached', 'Backups are on a drive attached to the Proxmox host',
                    f'Backup storage: {names}. A separate drive protects against a failed system disk or a broken '
                    'guest, but not against losing the host itself: theft, fire, a power surge, or ransomware '
                    'that reaches the host.',
                    'Keep a second copy somewhere else for the guests you can’t lose: rotate two drives and keep one '
                    'off-site, sync the backup folder to a NAS or cloud storage, or add a Proxmox Backup Server '
                    'with a remote sync.')
        else:
            rep.add('backups', 'warn', 'backup-local', 'Backups are kept on the Proxmox host’s own disk',
                    f'Backup storage: {names}. If the host’s disk fails or it is lost, the backups go with it.',
                    'Add an external drive, a NAS share (Datacenter → Storage → Add → NFS/SMB with content '
                    '“VZDump backup file”) or a Proxmox Backup Server, and point the job at it. Keep one copy '
                    'off-site for the important guests.')
    failed = db.all("SELECT title, started FROM alerts WHERE source='proxmox' AND substr(key, 1, 7) = 'backup:' "
                    "AND started >= ? ORDER BY started DESC", (now - WINDOW,))
    if failed:
        rep.add('backups', 'warn', 'backup-failed', f'{plural(len(failed), "backup problem")} in the last 7 days',
                listing(f['title'] for f in failed) + '.',
                'Open the failed task in Proxmox (Tasks at the bottom of the web UI) for the reason; full storage '
                'and guests locked by another task are the usual causes.')


def analyse_disks(rep, db, now):
    outlook = []
    for k in db.all('SELECT * FROM pve_disks ORDER BY node, devpath'):
        counters = json.loads(k['counters'] or '{}')
        name = f"{k['devpath']} ({(k['model'] or '').replace('_', ' ') or 'disk'})"
        years = k['hours'] / HOURS_PER_YEAR if k['hours'] else None
        remaining = None
        if k['wearout'] is not None and k['hours'] and k['hours'] > 2000 and k['wearout'] < 99:
            per_year = (100 - k['wearout']) / (k['hours'] / HOURS_PER_YEAR)
            remaining = k['wearout'] / per_year if per_year > 0 else None
        bad_sectors = sum(counters.get(c) or 0 for c in ('Pending sectors', 'Offline uncorrectable sectors',
                                                          'Reported uncorrectable errors', 'Media errors'))
        realloc = (counters.get('Reallocated sectors') or 0) + (counters.get('Grown defects') or 0)
        crc = counters.get('Interface CRC errors') or 0
        issues = json.loads(k['issues'] or '[]')
        crit_warning = any('critical warning' in i or 'Available spare' in i for i in issues)
        verdict, why, sev = 'Good', '', None
        if not k['online']:
            verdict, why, sev = 'Missing', 'no longer seen by the node', 'critical'
        elif k['health'] == 'FAILED':
            verdict, why, sev = 'Replace now', 'SMART health check failed', 'critical'
        elif bad_sectors or crit_warning:
            why = ', '.join(f'{k.lower()}: {v}' for k, v in counters.items()
                            if v and k not in ('Reallocated sectors', 'Interface CRC errors', 'Grown defects'))
            verdict, why, sev = 'Replace soon', why or 'NVMe critical warning or low spare', 'critical'
        elif k['wearout'] is not None and k['wearout'] <= 10:
            verdict, why, sev = 'Replace soon', f"{k['wearout']}% rated life left", 'critical'
        elif realloc:
            verdict, why, sev = 'Plan replacement', f'{realloc} reallocated sectors', 'warn'
        elif k['wearout'] is not None and (k['wearout'] <= 25 or (remaining is not None and remaining < 1)):
            verdict, why, sev = 'Plan replacement', f"{k['wearout']}% rated life left", 'warn'
        elif k['type'] == 'hdd' and years and years >= 7:
            verdict, why, sev = 'Plan replacement', f'{years:.1f} years powered on', 'warn'
        elif k['type'] == 'hdd' and years and years >= 5:
            verdict, why, sev = 'Watch', f'{years:.1f} years powered on, past most warranties', 'tip'
        elif k['wearout'] is not None and k['wearout'] <= 40:
            verdict, why, sev = 'Watch', f"{k['wearout']}% rated life left", 'tip'
        elif k['health'] not in ('PASSED', 'OK'):
            verdict, why = 'Unknown', 'no SMART data'
        outlook.append({'rid': k['rid'], 'devpath': k['devpath'], 'model': (k['model'] or '').replace('_', ' '),
                        'type': k['type'], 'size': k['size'], 'years': years, 'life': k['wearout'],
                        'remaining_years': remaining, 'temp': k['temp'], 'verdict': verdict, 'why': why})
        if k['muted']:
            continue
        if sev:
            fix = {
                'Missing': 'If you removed it, forget it on the Proxmox tab. Otherwise check its cable and power, and '
                           'the host’s dmesg for errors.',
                'Replace now': 'Back up anything on it now, then replace it. If it is part of a ZFS mirror, use '
                               'zpool replace with the new disk.',
                'Replace soon': 'Order a replacement and make sure everything on it is backed up. Disks with '
                                'unreadable sectors often fail outright soon after.',
                'Plan replacement': 'Budget for a replacement in the coming months and keep backups current. A few '
                                    'reallocated sectors can stay stable, so watch whether the count rises.',
                'Watch': 'Nothing to do yet. Keep backups current; don-watcher will alert if errors appear.',
            }[verdict]
            rep.add('disks', sev, f'disk-outlook:{k["rid"]}', f'{name}: {verdict.lower()}', why[0].upper() + why[1:] + '.',
                    fix, k['rid'])
        if crc and k['online']:
            rep.add('disks', 'tip', f'disk-crc:{k["rid"]}', f'{name}: {crc} interface CRC errors',
                    'Data was corrupted between the disk and the controller. This is almost always the SATA cable '
                    'or backplane, not the disk.', 'Reseat or replace the SATA cable. The count never resets, so '
                    'only worry if it keeps rising afterwards.', k['rid'])
        if k['online'] and k['temp'] is not None and (
                (k['type'] == 'hdd' and k['temp'] >= 50) or (k['type'] != 'hdd' and k['temp'] >= 70)):
            rep.add('disks', 'tip', f'disk-warm:{k["rid"]}', f'{name} is running warm at {k["temp"]}°C',
                    'HDDs last longest below about 45°C; NVMe drives throttle above about 70°C.',
                    'Improve airflow over the drives, or fit a heatsink to the NVMe drive.', k['rid'])
    rep.tables['disks'] = outlook


# ---------------------------------------------------------------- UniFi

def ip_count(start, stop):
    try:
        return int(ip_address(stop)) - int(ip_address(start)) + 1
    except ValueError:
        return None


def analyse_unifi(rep, db, survey, now):
    clients = db.all('SELECT * FROM unifi_clients')
    online = [c for c in clients if c['online']]

    def kind(c):
        text = f"{c.get('vendor') or ''} {c.get('hostname') or ''} {c.get('name') or ''}"
        return 'camera' if CAMERAS.search(text) else 'iot' if IOT.search(text) else 'other'

    unknown = [c for c in clients if not c['known']]
    if unknown:
        rep.add('network', 'tip', 'unifi-unapproved', f'{plural(len(unknown), "device")} not yet marked as known',
                listing(c['alias'] or c['name'] or c['hostname'] or c['vendor'] or c['mac'] for c in unknown) + '.',
                'Review them on the Network tab: name the ones you recognise and mark them known. Block anything '
                'you don’t recognise in UniFi.')
    if survey is None:
        return
    networks = survey.get('networks') or []
    lans = [n for n in networks if n.get('purpose') in ('corporate', 'guest', 'vlan-only', None)]
    main = next((n for n in lans if n.get('purpose') == 'corporate' and not n.get('vlan')), lans[0] if lans else None)
    iot_net = next((n for n in lans if IOT_NETWORK.search(n['name'] or '')), None)
    by_net = defaultdict(list)
    for c in online:
        by_net[c['network']].append(c)

    net_rows = []
    for n in networks:
        members = by_net.get(n['name'], [])
        pool = ip_count(n['dhcp_start'], n['dhcp_stop']) if n.get('dhcp') else None
        recent = [c for c in clients if c['network'] == n['name'] and (c['last_seen'] or 0) >= now - DAY]
        net_rows.append({'name': n['name'], 'purpose': n['purpose'], 'vlan': n['vlan'], 'subnet': n['subnet'],
                         'clients': len(members), 'pool': pool, 'dhcp_used': len(recent),
                         'isolated': n.get('isolated'), 'igmp': n.get('igmp_snooping')})
        if pool and len(recent) >= 0.8 * pool:
            rep.add('network', 'warn', f'dhcp-full:{n["id"]}', f'{n["name"]}: DHCP pool nearly used up',
                    f'{len(recent)} devices seen today for a pool of {pool} addresses ({n["dhcp_start"]} – '
                    f'{n["dhcp_stop"]}). New devices may fail to get an address.',
                    'Settings → Networks → ' + n['name'] + ' → widen the DHCP range, or shorten the lease time.')
    rep.tables['networks'] = net_rows

    iot = [c for c in online if kind(c) == 'iot']
    cams = [c for c in online if kind(c) == 'camera']
    name = lambda c: c['alias'] or c['name'] or c['hostname'] or c['vendor'] or c['mac']  # noqa: E731
    if len(lans) <= 1:
        sev = 'warn' if len(iot) + len(cams) >= 5 else 'tip'
        rep.add('network', sev, 'flat-network', 'Everything is on one network',
                f'{len(online)} devices share a single network'
                + (f', including {len(iot)} smart-home/IoT devices' if iot else '')
                + (f' and {plural(len(cams), "camera")}' if cams else '') + '. A compromised gadget can reach your PCs, NAS '
                'and Proxmox host.',
                'Create VLANs in Settings → Networks: one for IoT (block it from reaching the main LAN with a '
                'firewall rule), one for guests, and optionally one for servers. Give the IoT VLAN its own SSID.')
    elif main:
        stray = [c for c in iot if c['network'] == main['name']]
        if stray and iot_net:
            rep.add('network', 'warn', 'iot-on-main', f'{plural(len(stray), "IoT device")} on your main network',
                    listing(name(c) for c in stray) + f' are on {main["name"]}, though you have an '
                    f'{iot_net["name"]} network for them.',
                    f'Join them to the SSID for {iot_net["name"]} (or set their switch port to that network) and '
                    'forget them from the main SSID.')
        elif len(stray) >= 3 and not iot_net:
            rep.add('network', 'tip', 'iot-no-vlan', f'{len(stray)} IoT devices share your main network',
                    listing(name(c) for c in stray) + '.',
                    'Create an IoT network in Settings → Networks with its own SSID, and block it from initiating '
                    'connections to the main LAN.')
        cam_main = [c for c in cams if c['network'] == main['name']]
        if cam_main:
            rep.add('network', 'warn', 'cams-on-main', f'{plural(len(cam_main), "camera")} on your main network',
                    listing(name(c) for c in cam_main) + '. Cheap IP cameras are a common way in and often phone home.',
                    'Put cameras on their own VLAN with internet access blocked, and let only your NVR reach them.')

    wlans = [w for w in survey.get('wlans') or [] if w.get('enabled', True)]
    aps = survey.get('aps') or []
    ap_names = {a['mac']: a['name'] for a in aps}
    wifi_clients = [c for c in survey.get('clients') or [] if not c.get('wired') and c.get('band')]
    rep.tables['wlans'] = [{**w, 'clients': sum(1 for c in wifi_clients if c['essid'] == w['name'])} for w in wlans]

    if len(wlans) >= 4:
        rep.add('wifi', 'warn' if len(wlans) >= 5 else 'tip', 'ssid-count', f'{len(wlans)} SSIDs broadcasting',
                'Every SSID sends its own beacons about 10 times a second on every radio. With many SSIDs that '
                'overhead eats noticeable airtime, especially on 2.4 GHz.',
                'Aim for three or fewer: main, IoT and guest. Combine SSIDs that go to the same network, or limit '
                'some to one band or to specific APs (AP groups).')
    for w in wlans:
        wid = f"ssid:{w['name']}"
        if w['security'] == 'open':
            rep.add('wifi', 'warn' if not w['guest'] else 'tip', f'{wid}:open', f'SSID “{w["name"]}” has no password',
                    'Anyone nearby can join, and traffic on it isn’t encrypted over the air.'
                    + (' It is marked as a guest network, which at least isolates clients.' if w['guest'] else ''),
                    'Use WPA2/WPA3 with a password, or for guests a hotspot portal plus “Client device isolation”.')
        elif w['security'] in ('wpapsk', 'wpaeap') and not w['wpa3'] and not w['wpa3_transition']:
            rep.add('wifi', 'tip', f'{wid}:wpa3', f'SSID “{w["name"]}” is WPA2 only',
                    'WPA3 protects the password against offline guessing and is supported by phones and laptops '
                    'from the last few years.',
                    'Settings → WiFi → ' + w['name'] + ' → Security → WPA2/WPA3 (transition mode keeps older devices '
                    'working). Keep IoT SSIDs on WPA2 if their devices struggle.')
        if w['security'] != 'open' and w['pmf'] == 'disabled' and not w['wpa3']:
            rep.add('wifi', 'tip', f'{wid}:pmf', f'SSID “{w["name"]}”: Protected Management Frames off',
                    'PMF stops anyone nearby from forcibly disconnecting your devices (deauth attacks).',
                    'Set PMF to Optional in the SSID’s advanced settings. WPA3 turns it on automatically.')
        if w['hidden']:
            rep.add('wifi', 'tip', f'{wid}:hidden', f'SSID “{w["name"]}” is hidden',
                    'Hiding an SSID adds no real security (it’s visible in probe traffic) and makes phones '
                    'broadcast its name everywhere they go, looking for it.', 'Unhide it and rely on WPA2/WPA3.')
        if (w['guest'] or GUEST_NETWORK.search(w['name'] or '')) and not w['l2_isolation']:
            net = next((n for n in networks if n['name'] == w['network']), None)
            if not net or (net['purpose'] != 'guest' and not net.get('isolated')):
                rep.add('wifi', 'warn', f'{wid}:guest', f'Guest SSID “{w["name"]}” isn’t isolated',
                        f'It joins {w["network"] or "a normal network"}, so guests can reach your own devices.',
                        'Point it at a network with Guest purpose or Network Isolation, and turn on Client Device '
                        'Isolation for the SSID.')
        if len(aps) >= 2:
            if not w['fast_roaming']:
                rep.add('wifi', 'tip', f'{wid}:ft', f'SSID “{w["name"]}”: fast roaming off',
                        f'With {len(aps)} access points, 802.11r lets phones and laptops hop between them without a '
                        'noticeable drop (handy on calls).',
                        'Enable Fast Roaming in the SSID’s advanced settings. If an old IoT device then fails to '
                        'connect, leave it off on the IoT SSID only.')
            if not w['bss_transition']:
                rep.add('wifi', 'tip', f'{wid}:bss', f'SSID “{w["name"]}”: BSS transition off',
                        'BSS transition lets APs nudge clients toward a better AP instead of clinging to a far one.',
                        'Enable BSS Transition in the SSID’s advanced settings.')
            if not w['min_rate_2g'] and w['band'] in ('both', '2g'):
                rep.add('wifi', 'tip', f'{wid}:minrate', f'SSID “{w["name"]}”: no 2.4 GHz minimum data rate',
                        'Slow, far-away clients hold onto a distant AP at 1 Mb/s, using lots of airtime for '
                        'everyone else.', 'Set a 2.4 GHz minimum data rate of 6–12 Mb/s in the SSID’s advanced '
                        'settings (start low if you have old IoT devices).')

    radios = []
    for a in aps:
        for r in a['radios']:
            radios.append({'ap': a['name'], 'ap_mac': a['mac'], **r})
        rid = f"ap:{a['mac']}"
        up = a.get('uplink') or {}
        if up.get('type') == 'wireless':
            rep.add('wifi', 'tip', f'{rid}:mesh', f'{a["name"]} is meshing wirelessly',
                    'Its backhaul uses airtime on the same radios clients use, roughly halving throughput for '
                    'everything behind it.', 'Run an Ethernet cable to it if you can (a PoE switch can power it '
                    'too). If not, place it where it has a strong signal to its uplink AP.', rid)
        elif up.get('speed') and up['speed'] < 1000:
            rep.add('devices', 'warn', f'{rid}:uplink', f'{a["name"]} uplink is only {up["speed"]} Mb/s',
                    'A modern AP needs a gigabit link; at 100 Mb/s the cable or port is the bottleneck.',
                    'Check the cable (all 8 wires are needed for gigabit) and the switch port it plugs into.', rid)
        if a.get('satisfaction') is not None and a['satisfaction'] < 75 and a['clients']:
            rep.add('wifi', 'warn', f'{rid}:satisfaction', f'{a["name"]}: client experience {a["satisfaction"]:.0f}%',
                    'UniFi’s satisfaction score is low, usually from interference, weak signal or a busy channel.',
                    'See the channel and weak-client tips here; UniFi’s WiFiman or the Radios view shows which.', rid)
    rep.tables['radios'] = radios

    for r in radios:
        rid = f"radio:{r['ap_mac']}:{r['band']}"
        ch = int(r['channel']) if str(r.get('channel') or '').isdigit() else None
        if r['band'] == '2.4 GHz':
            if ch and ch not in (1, 6, 11):
                rep.add('wifi', 'warn', f'{rid}:ch', f'{r["ap"]}: 2.4 GHz on channel {ch}',
                        'Only channels 1, 6 and 11 don’t overlap. Anything in between interferes with both '
                        'neighbours’ channels.', 'Set the 2.4 GHz channel to 1, 6 or 11 (whichever is quietest), '
                        'each AP on a different one.')
            if (r.get('width') or 20) > 20:
                rep.add('wifi', 'warn', f'{rid}:width', f'{r["ap"]}: 2.4 GHz using {r["width"]:.0f} MHz width',
                        '40 MHz on 2.4 GHz covers most of the band, colliding with neighbours and your other APs.',
                        'Set 2.4 GHz channel width to 20 MHz.')
            if len(aps) >= 2 and r.get('power_mode') in ('high', 'auto'):
                rep.add('wifi', 'tip', f'{rid}:power', f'{r["ap"]}: 2.4 GHz at {r["power_mode"]} power',
                        '2.4 GHz travels far. At high power, APs overlap so much that clients stay on a distant AP.',
                        'Set 2.4 GHz transmit power to Low or Medium on APs that are near each other.')
        elif r['band'] == '5 GHz' and (r.get('width') or 0) >= 160 and len(aps) >= 3:
            rep.add('wifi', 'tip', f'{rid}:width', f'{r["ap"]}: 5 GHz using 160 MHz',
                    'With several APs, 160 MHz leaves too few separate channels, so they interfere.',
                    'Use 80 MHz (or 40 MHz in busy flats) and give each AP its own channel.')
        if r.get('utilisation') is not None and r['utilisation'] >= 50:
            rep.add('wifi', 'warn' if r['utilisation'] >= 70 else 'tip', f'{rid}:busy',
                    f'{r["ap"]}: {r["band"]} channel {r.get("channel")} is {r["utilisation"]:.0f}% busy',
                    'Busy airtime means slower speeds and more lag for everyone on that radio. Neighbours’ networks '
                    'count too.', 'Try another channel (UniFi’s RF scan shows the quietest), narrow the channel '
                    'width, or move capable clients to 5/6 GHz.')
    seen = defaultdict(list)
    for r in radios:
        if r.get('channel'):
            seen[(r['band'], str(r['channel']))].append(r['ap'])
    for (band, ch), names in seen.items():
        if len(names) >= 2 and not (band == '2.4 GHz' and len(aps) > 3):
            rep.add('wifi', 'tip', f'cochannel:{band}:{ch}', f'{len(names)} APs share {band} channel {ch}',
                    f'{listing(names)} take turns on the same channel, so they share its capacity.',
                    'Give each AP a different channel (on 2.4 GHz: 1, 6 and 11).')

    if aps:
        counts = [a['clients'] for a in aps if a.get('online', True)]
        if len(counts) >= 2 and max(counts) >= 15 and max(counts) >= 2.5 * (sum(counts) / len(counts)):
            busiest = max(aps, key=lambda a: a['clients'])
            rep.add('wifi', 'tip', 'ap-imbalance', f'{busiest["name"]} carries most of the Wi-Fi clients',
                    f'{busiest["clients"]} clients on it versus {", ".join(str(c) for c in counts)} across APs.',
                    'Lower its transmit power a step, or move it/the others so coverage overlaps less.')

    weak = sorted((c for c in wifi_clients if c.get('signal') is not None and c['signal'] <= -75),
                  key=lambda c: c['signal'])
    rep.tables['weak_clients'] = [{**c, 'ap_name': ap_names.get(c['ap'], c['ap'])} for c in weak[:15]]
    if weak:
        per_ap = defaultdict(int)
        for c in weak:
            per_ap[ap_names.get(c['ap'], 'an AP')] += 1
        gap = max(per_ap.items(), key=lambda x: x[1])
        rep.add('wifi', 'warn' if gap[1] >= 3 else 'tip', 'weak-clients', f'{plural(len(weak), "Wi-Fi device")} with a weak signal',
                listing(f"{c['name']} ({c['signal']} dBm)" for c in weak) + '. Below about -75 dBm, connections '
                'are slow and drop.',
                (f'{gap[1]} of them are on {gap[0]}, which suggests a coverage gap near it; an extra AP or moving '
                 'one helps. ' if gap[1] >= 3 else '') + 'Fixed devices can also be moved, or wired.')
    legacy = [c for c in wifi_clients if c.get('proto') in ('a', 'b', 'g')]
    if legacy:
        rep.add('wifi', 'tip', 'legacy-clients', f'{plural(len(legacy), "device")} using old Wi-Fi standards',
                listing(f"{c['name']} (802.11{c['proto']})" for c in legacy) + '. These slow the radio down for '
                'everyone while they transmit.', 'Replace or wire them, or put them on an SSID limited to 2.4 GHz '
                'only so 5 GHz stays fast.')
    non_iot = [c for c in wifi_clients if not IOT.search(c.get('vendor') or '') and not CAMERAS.search(c.get('vendor') or '')]
    on24 = [c for c in non_iot if c['band'] == '2.4 GHz']
    if len(non_iot) >= 4 and len(on24) >= 0.5 * len(non_iot):
        rep.add('wifi', 'tip', 'band-steering', f'{len(on24)} of {len(non_iot)} phones/laptops are on 2.4 GHz',
                '2.4 GHz is slower and more crowded; most phones and laptops can use 5 GHz.',
                'Enable Band Steering in the SSID’s settings (prefer 5 GHz), or create a 5 GHz-only SSID for '
                'your own devices.')
    retry = [c for c in wifi_clients if (c.get('retries') or 0) >= 20]
    if retry:
        rep.add('wifi', 'tip', 'retries', f'{plural(len(retry), "device")} retransmitting a lot',
                listing(f"{c['name']} ({c['retries']:.0f}% retries)" for c in retry) + '. High retries come from '
                'interference or weak signal.', 'Check the channel utilisation tips; moving the device or AP, or '
                'changing channel, usually fixes it.')

    for d in aps + (survey.get('switches') or []) + (survey.get('gateways') or []):
        did = f"dev:{d['mac']}"
        if d.get('upgradable'):
            rep.add('devices', 'warn', f'{did}:fw', f'{d["name"]}: firmware update available',
                    f'Running {d.get("version") or "?"}' + (f', {d["upgrade_to"]} is available.' if d.get('upgrade_to')
                                                         else '.'),
                    'UniFi Devices → select it → Update, at a quiet time (it restarts). Or enable automatic updates '
                    'in Settings → Control Plane → Updates.', did)
        for metric in ('cpu', 'mem'):
            if (d.get(metric) or 0) >= 90:
                rep.add('devices', 'tip', f'{did}:{metric}', f'{d["name"]}: {metric.upper() if metric == "cpu" else "memory"} '
                        f'at {d[metric]:.0f}%', 'A device running flat out can drop packets or reboot.',
                        'Restart it; if it stays high, check for a firmware update or heavy features (IDS/IPS, '
                        'DPI) you could turn down.', did)
    for sw in (survey.get('switches') or []) + (survey.get('gateways') or []):
        slow = [p for p in sw.get('ports') or [] if p.get('speed') in (10, 100)]
        half = [p for p in sw.get('ports') or [] if p.get('full_duplex') is False]
        noisy = [p for p in sw.get('ports') or [] if (p.get('errors') or 0) >= 1000]
        sid = f"sw:{sw['mac']}"
        if half:
            rep.add('devices', 'warn', f'{sid}:duplex', f'{sw["name"]}: {plural(len(half), "port")} at half duplex',
                    listing(p['name'] for p in half) + '. Half duplex causes collisions and very poor throughput.',
                    'Usually a damaged cable or a port forced to a fixed speed; reseat or replace the cable and set '
                    'the port back to auto-negotiate.', sid)
        if slow:
            rep.add('devices', 'tip', f'{sid}:slow', f'{sw["name"]}: {plural(len(slow), "port")} linked at 100 Mb/s or less',
                    listing(f"{p['name']} ({p['speed']} Mb/s)" for p in slow) + '. Fine for printers and small IoT '
                    'devices, but a PC, NAS or AP should link at 1 Gb/s or more.',
                    'For devices that should be faster, replace the cable (gigabit needs all 8 wires) or try another '
                    'port.', sid)
        if noisy:
            rep.add('devices', 'tip', f'{sid}:errors', f'{sw["name"]}: errors on {plural(len(noisy), "port")}',
                    listing(f"{p['name']} ({p['errors']:,} errors)" for p in noisy) + '.',
                    'Packet errors almost always mean a bad cable or connector. Replace the cable on those ports.', sid)
        used = sum(p.get('poe') or 0 for p in sw.get('ports') or [])
        if sw.get('poe_max') and used >= 0.8 * sw['poe_max']:
            rep.add('devices', 'warn', f'{sid}:poe', f'{sw["name"]}: PoE budget {100 * used / sw["poe_max"]:.0f}% used',
                    f'{used:.0f} W of {sw["poe_max"]:.0f} W. Near the limit, the switch may refuse power to the next '
                    'device or cut power during startup spikes.', 'Move a PoE device to another switch, or use an '
                    'injector for the hungriest one.', sid)


# ---------------------------------------------------------------- AdGuard Home

def analyse_dns(rep, db, survey, unifi_on, now):
    if survey is None:
        return
    if survey.get('protection') is False:
        rep.add('dns', 'warn', 'dns-protection', 'AdGuard protection is turned off',
                'Lookups are answered without filtering, so ads, trackers and known malicious domains get through.',
                'AdGuard Home dashboard → Enable protection. If it was paused on purpose, AdGuard can pause for a '
                'set time instead of indefinitely.')
    if (survey.get('avg_ms') or 0) >= 100:
        rep.add('dns', 'tip', 'dns-slow', f'DNS answers take {survey["avg_ms"]:.0f} ms on average',
                'Every page load waits on DNS first; under about 30 ms feels instant.',
                'AdGuard Home → Settings → DNS settings: choose “Parallel requests” for upstreams, make sure the '
                'cache is on (4 MB or more, with optimistic caching), and prefer an upstream close to you.')
    hour = int(now // 3600)
    rows = db.all('SELECT client, SUM(total) AS total, SUM(blocked) AS blocked FROM dns_hourly WHERE hour > ? '
                  'GROUP BY client', (hour - 24,))
    if not rows:
        return
    total = sum(r['total'] for r in rows) or 1
    busiest = max(rows, key=lambda r: r['total'])
    online = db.all('SELECT * FROM unifi_clients WHERE online=1') if unifi_on else []
    if len(rows) <= 2 and busiest['total'] >= 0.9 * total and len(online) >= 5:
        rep.add('dns', 'tip', 'dns-one-client', 'AdGuard sees all lookups as coming from one device',
                f'{adguard.device_name(db, busiest["client"])} makes {100 * busiest["total"] / total:.0f}% of queries. '
                'Usually your devices ask the router for DNS and the router forwards to AdGuard, so per-device '
                'stats and blocking rules can’t tell them apart.',
                'In UniFi, Settings → Networks → each network → DHCP DNS server: set it to the AdGuard address so '
                'devices query AdGuard directly. Keep the router’s own upstream pointed at AdGuard too.')
        return
    if len(rows) >= 3 and online:
        seen = {r['client'] for r in rows}
        known_ips = {r['ip'] for r in db.all('SELECT ip FROM dns_clients WHERE last_seen > ?', (now - DAY,))}
        silent = [c for c in online if c['mac'] not in seen and c['ip'] not in seen and c['ip'] not in known_ips
                  and (c['connected_at'] or now) < now - 2 * 3600]
        if silent:
            rep.add('dns', 'tip', 'dns-bypass', f'{plural(len(silent), "device")} never asked AdGuard for anything today',
                    listing(c['alias'] or c['name'] or c['hostname'] or c['vendor'] or c['mac'] for c in silent)
                    + '. They may use a hard-coded DNS server (Google and Amazon devices often use 8.8.8.8) or '
                    'DNS-over-HTTPS, which skips your filtering.',
                    'In UniFi, add a firewall or NAT rule that redirects outbound port 53 to AdGuard (or blocks it), '
                    'and turn on AdGuard’s blocked service list for public DoH providers if you want to stop DoH too.')
    heavy = [r for r in rows if r['total'] >= 500 and r['blocked'] >= 0.4 * r['total']]
    if heavy:
        rep.add('dns', 'tip', 'dns-heavy-blocked', f'{plural(len(heavy), "device")} with most lookups blocked',
                listing(f"{adguard.device_name(db, r['client'])} ({100 * r['blocked'] / r['total']:.0f}% of "
                        f"{r['total']:,})" for r in heavy) + ' in the last 24 hours. Usually smart TVs and apps '
                'retrying blocked trackers, but it is worth a look.',
                'Open the device in the Network tab’s DNS section to see what it keeps trying to reach. If something '
                'useful breaks, allow just that domain in AdGuard.')


# ---------------------------------------------------------------- don-watcher itself

def analyse_monitoring(rep, db, pve_cfg, unifi_cfg, adguard_cfg, now):
    monitors = db.all('SELECT * FROM monitors')
    notifiers = db.all('SELECT * FROM notifiers WHERE enabled=1')
    if not notifiers:
        rep.add('monitoring', 'warn', 'no-notifiers', 'No notification channels set up',
                'Alerts only show in this dashboard, so you won’t hear about an outage unless you are looking.',
                'Notifications tab → Add a channel (ntfy, Telegram, Discord or email are quickest), then send a test.')
    if not monitors:
        rep.add('monitoring', 'tip', 'no-monitors', 'No monitors yet',
                'don-watcher isn’t checking any of your services.',
                'Monitors tab → Add: your router, Proxmox web UI, AdGuard DNS and anything you host.')
    down = [m for m in monitors if m['enabled'] and m['status'] == 'down' and m['last_change']
            and now - m['last_change'] > 7 * DAY]
    if down:
        rep.add('monitoring', 'tip', 'long-down', f'{plural(len(down), "monitor")} down for over a week',
                listing(m['name'] for m in down) + '.', 'Fix them, or pause or delete monitors for things you have '
                'retired, so real outages stand out.')
    targets = ' '.join(f"{m['target']}" for m in monitors).lower()
    for cfg, label, fid in ((pve_cfg, 'Proxmox web UI', 'mon-pve'), (unifi_cfg, 'UniFi gateway', 'mon-unifi'),
                            (adguard_cfg, 'AdGuard Home dashboard', 'mon-adguard')):
        if not cfg or not cfg.get('url'):
            continue
        host = re.sub(r'^\w+://', '', cfg['url']).split('/')[0].split(':')[0].lower()
        if host and host not in targets:
            rep.add('monitoring', 'tip', fid, f'No monitor for the {label}',
                    f'don-watcher talks to {host} for the integration, but nothing alerts you if the web interface '
                    'itself stops answering.', f'Monitors tab → Add an HTTP monitor for {cfg["url"]} with “Ignore TLS '
                    'errors” on (self-signed certificate).')
    if not pve_cfg:
        rep.add('monitoring', 'tip', 'connect-pve', 'Connect Proxmox for compute, storage, disk and backup advice',
                'Most of the sizing and replacement advice needs the Proxmox integration.',
                'Proxmox tab → Connect Proxmox VE.')
    if not unifi_cfg:
        rep.add('monitoring', 'tip', 'connect-unifi', 'Connect UniFi for network, VLAN and Wi-Fi advice',
                'The network and wireless advice needs the UniFi integration.', 'Network tab → Connect UniFi Network.')
    if not adguard_cfg:
        rep.add('monitoring', 'tip', 'connect-adguard', 'Connect AdGuard Home for DNS advice',
                'Per-device DNS activity and the DNS checks need the AdGuard Home integration.',
                'Network tab → Connect AdGuard Home.')


# ---------------------------------------------------------------- entry point

def build(db):
    now = time.time()
    rep = Report()
    pve_cfg = integration_cfg(db, 'proxmox', proxmox)
    unifi_cfg = integration_cfg(db, 'unifi', unifi)
    pve_survey, pve_at = load_survey(db, 'proxmox')
    unifi_survey, unifi_at = load_survey(db, 'unifi')
    adguard_cfg = integration_cfg(db, 'adguard', adguard)
    dns_survey, _ = load_survey(db, 'adguard')

    if pve_cfg:
        series, res = analyse_compute(rep, db, pve_cfg, now)
        analyse_storage(rep, db, pve_cfg, series, res, pve_survey, now)
        analyse_backups(rep, db, res, pve_survey, now)
        analyse_disks(rep, db, now)
    if unifi_cfg:
        analyse_unifi(rep, db, unifi_survey, now)
    if adguard_cfg:
        analyse_dns(rep, db, dns_survey, bool(unifi_cfg), now)
    analyse_monitoring(rep, db, pve_cfg, unifi_cfg, adguard_cfg, now)

    hidden = {r['id']: r for r in db.all('SELECT * FROM opt_dismissed') if r['until'] is None or r['until'] > now}
    for f in rep.items:
        f['dismissed'] = f['id'] in hidden
    rep.items.sort(key=lambda f: (f['dismissed'], SEVERITY[f['severity']], list(AREAS).index(f['area'])))
    active = [f for f in rep.items if not f['dismissed']]

    def score(items):
        return max(0, 100 - sum(PENALTY[f['severity']] for f in items))

    areas = {}
    for key, label in AREAS.items():
        items = [f for f in active if f['area'] == key]
        applies = any(f['area'] == key for f in rep.items) or any(
            rep.tables.get(t) for t, a in TABLE_AREAS.items() if a == key)
        areas[key] = {'label': label, 'score': score(items), 'applies': applies,
                      **{s: sum(1 for f in items if f['severity'] == s) for s in SEVERITY}}
    scores = [a['score'] for a in areas.values() if a['applies']]
    return {
        'generated': now, 'score': round(sum(scores) / len(scores)) if scores else 100, 'areas': areas,
        'findings': rep.items, 'tables': rep.tables,
        'sources': {
            'proxmox': {'configured': bool(pve_cfg), 'survey_at': pve_at,
                        'survey_errors': (pve_survey or {}).get('errors') or []},
            'unifi': {'configured': bool(unifi_cfg), 'survey_at': unifi_at,
                      'extended': unifi_survey is not None},
        },
    }


def dismiss(db, fid, title, days):
    until = time.time() + days * DAY if days else None
    db.run('INSERT INTO opt_dismissed(id, title, until) VALUES(?, ?, ?) '
           'ON CONFLICT(id) DO UPDATE SET title=excluded.title, until=excluded.until', (fid, title[:200], until))


def restore(db, fid):
    db.run('DELETE FROM opt_dismissed WHERE id=?', (fid,))
