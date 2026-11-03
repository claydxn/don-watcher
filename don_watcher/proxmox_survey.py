"""Slow-changing Proxmox facts for the Optimise tab: ZFS and LVM-thin pools, and backup coverage.

Collected every SURVEY_REFRESH seconds from proxmox.py and stored whole in the surveys table.
"""
import re
import time
from urllib.parse import quote

from .integrations import IntegrationError

SURVEY_REFRESH = 1800
VDEV_GROUPS = ('logs', 'cache', 'spares', 'special', 'dedup')


def get(c, path, errors, timeout=30):
    try:
        return c.get(path, timeout=timeout)
    except IntegrationError as e:
        errors.append(f'{path}: {e}')
        return None


def vdevs(pool, tree):
    """Top-level vdevs of a zpool status tree as (name, kind, disks); kind is mirror, raidz or disk."""
    nodes = tree.get('children') or []
    if len(nodes) == 1 and nodes[0].get('name') == pool:
        nodes = nodes[0].get('children') or []
    out = []
    for v in nodes:
        name = str(v.get('name') or '')
        if name in VDEV_GROUPS:
            continue
        kind = 'mirror' if name.startswith('mirror') else 'raidz' if name.startswith('raidz') else 'disk'
        out.append({'name': name, 'kind': kind, 'disks': len(v.get('children') or []) or 1})
    return out


def leaf_errors(tree):
    total = 0
    for v in tree.get('children') or []:
        total += sum(int(v.get(k) or 0) for k in ('read', 'write', 'cksum') if str(v.get(k) or '0').isdigit())
        total += leaf_errors(v)
    return total


def scrub_age_days(scan, now):
    """Days since the last scrub finished, parsed from zpool's scan line, or None if never/unknown."""
    m = re.search(r'scrub (?:repaired|canceled).* on (\w{3} \w{3} +\d+ [\d:]+ \d{4})', scan or '')
    if not m:
        return None
    try:
        when = time.mktime(time.strptime(re.sub(' +', ' ', m[1]), '%a %b %d %H:%M:%S %Y'))
    except ValueError:
        return None
    return max(0.0, (now - when) / 86400)


def collect(c, nodes, now):
    errors = []
    zfs, thin, storages, backups = [], [], [], {}
    for node in nodes:
        n = quote(node)
        for p in get(c, f'/nodes/{n}/disks/zfs', errors) or []:
            name = p.get('name')
            detail = get(c, f'/nodes/{n}/disks/zfs/{quote(str(name))}', errors) or {}
            zfs.append({
                'node': node, 'name': name, 'size': p.get('size'), 'alloc': p.get('alloc'),
                'frag': p.get('frag'), 'dedup': p.get('dedup'), 'health': str(p.get('health') or '?').upper(),
                'scan': detail.get('scan') or '', 'errors': detail.get('errors') or '',
                'status': detail.get('status') or '', 'vdevs': vdevs(name, detail),
                'leaf_errors': leaf_errors(detail), 'scrub_days': scrub_age_days(detail.get('scan'), now),
            })
        for t in get(c, f'/nodes/{n}/disks/lvmthin', errors) or []:
            thin.append({'node': node, 'name': f"{t.get('vg')}/{t.get('lv')}", 'size': t.get('lv_size'),
                         'used': t.get('used'), 'meta_size': t.get('metadata_size'),
                         'meta_used': t.get('metadata_used')})
        for s in get(c, f'/nodes/{n}/storage?content=backup&enabled=1', errors) or []:
            sid = s.get('storage')
            if not sid or any(x['id'] == sid for x in storages):
                continue
            storages.append({'id': sid, 'type': s.get('type'), 'shared': bool(s.get('shared'))})
            for item in get(c, f'/nodes/{n}/storage/{quote(sid)}/content?content=backup', errors, 60) or []:
                vmid = str(item.get('vmid') or '')
                if not vmid:
                    continue
                b = backups.setdefault(vmid, {'last': 0, 'count': 0, 'size': 0, 'storage': sid})
                b['count'] += 1
                b['size'] += item.get('size') or 0
                if (item.get('ctime') or 0) > b['last']:
                    b['last'], b['storage'] = item.get('ctime') or 0, sid
    jobs = get(c, '/cluster/backup', errors)
    uncovered = get(c, '/cluster/backup-info/not-backed-up', errors)
    return {
        'zfs': zfs, 'lvmthin': thin, 'backup_storages': storages, 'backups': backups,
        'jobs': len(jobs) if isinstance(jobs, list) else None,
        'jobs_enabled': sum(1 for j in jobs if j.get('enabled', 1)) if isinstance(jobs, list) else None,
        'not_backed_up': [str(g.get('vmid')) for g in uncovered] if isinstance(uncovered, list) else None,
        'errors': errors[:10],
    }
