"""Slow-changing Proxmox facts for the Optimise tab: ZFS and LVM-thin pools, and backup coverage.

Collected every SURVEY_REFRESH seconds from proxmox.py and stored whole in the surveys table.
"""
import re
import time
from urllib.parse import quote

from .integrations import IntegrationError

SURVEY_REFRESH = 1800
VDEV_GROUPS = ('logs', 'cache', 'spares', 'special', 'dedup')
TASK_LOOKBACK = 35 * 86400    # how far back to read backup task history
LOGS_PER_SURVEY = 60          # task logs fetched per survey; history builds up over a few surveys
INTERNAL_PATHS = ('/var/lib/vz',)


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


def parse_vzdump_log(lines, storage):
    """Per-guest outcome of one vzdump task: {vmid: {'ok': bool, 'size': str, 'storage': str, 'error': str}}."""
    out, current = {}, None
    for line in lines:
        text = str(line.get('t') if isinstance(line, dict) else line)
        m = re.search(r'--storage\s+(\S+)', text)
        if m and not storage:
            storage = m[1]
        m = re.search(r'Starting Backup of VM (\d+)', text)
        if m:
            current = m[1]
            out[current] = {'ok': False, 'size': '', 'storage': storage or '', 'error': ''}
            continue
        m = re.search(r'archive file size: (\S+)', text)
        if m and current in out:
            out[current]['size'] = m[1]
        m = re.search(r'Finished Backup of VM (\d+)', text)
        if m and m[1] in out:
            out[m[1]]['ok'] = True
        m = re.search(r'Backup of VM (\d+) failed - (.*)', text)
        if m:
            out.setdefault(m[1], {'ok': False, 'size': '', 'storage': storage or '', 'error': ''})['error'] = m[2][:200]
    return out


def backup_history(c, nodes, previous, now, errors):
    """Last successful backup per guest, from vzdump task logs.

    A read-only (PVEAuditor) token can't see backup files: Proxmox hides them from storage listings unless the token
    has VM.Backup and Datastore.AllocateSpace. Task logs are readable with Sys.Audit, and every backup job logs
    "Finished Backup of VM <id>" for each guest. Logs already read are remembered between surveys.
    """
    history = dict(previous.get('task_backups') or {})
    failures = dict(previous.get('task_failures') or {})
    seen = set(previous.get('seen_tasks') or [])
    still_listed, fetched, ok = [], 0, True
    for node in nodes:
        tasks = get(c, f'/nodes/{quote(node)}/tasks?typefilter=vzdump&source=archive&limit=500'
                       f'&since={int(now - TASK_LOOKBACK)}', errors)
        if tasks is None:
            ok = False
            continue
        for t in sorted(tasks, key=lambda x: x.get('endtime') or 0, reverse=True):
            upid, end = t.get('upid'), t.get('endtime')
            if not upid or not end:
                continue
            if upid in seen:
                still_listed.append(upid)
                continue
            if fetched >= LOGS_PER_SURVEY:
                continue
            fetched += 1
            log = get(c, f'/nodes/{quote(node)}/tasks/{quote(upid, safe="")}/log?limit=50000', errors, 30)
            if log is None:
                continue
            still_listed.append(upid)
            single = str(t.get('id') or '')
            for vmid, r in parse_vzdump_log(log, '').items():
                if not r['ok']:
                    if r['error'] and end > (failures.get(vmid) or {}).get('last', 0):
                        failures[vmid] = {'last': end, 'error': r['error']}
                    continue
                if end > (history.get(vmid) or {}).get('last', 0):
                    history[vmid] = {'last': end, 'storage': r['storage'], 'size': r['size'], 'node': node}
            if single.isdigit() and single not in history and str(t.get('status')) == 'OK':
                history[single] = {'last': end, 'storage': '', 'size': '', 'node': node}
    return history, failures, still_listed, ok


def collect(c, nodes, now, previous=None):
    previous = previous or {}
    errors = []
    zfs, thin, storages, backups, node_ips = [], [], [], {}, []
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
        for iface in get(c, f'/nodes/{n}/network', errors) or []:
            if iface.get('address') and iface.get('type') in ('bridge', 'eth', 'bond', 'vlan', 'OVSBridge', 'OVSIntPort'):
                node_ips.append({'node': node, 'iface': iface.get('iface'), 'address': iface['address'],
                                 'cidr': iface.get('cidr') or '', 'gateway': iface.get('gateway') or ''})
        for t in get(c, f'/nodes/{n}/disks/lvmthin', errors) or []:
            thin.append({'node': node, 'name': f"{t.get('vg')}/{t.get('lv')}", 'size': t.get('lv_size'),
                         'used': t.get('used'), 'meta_size': t.get('metadata_size'),
                         'meta_used': t.get('metadata_used')})
        for s in get(c, f'/nodes/{n}/storage?content=backup&enabled=1', errors) or []:
            sid = s.get('storage')
            if not sid or any(x['id'] == sid for x in storages):
                continue
            storages.append({'id': sid, 'type': s.get('type'), 'shared': bool(s.get('shared')), 'path': '',
                             'attached': False})
            for item in get(c, f'/nodes/{n}/storage/{quote(sid)}/content?content=backup', errors, 60) or []:
                vmid = str(item.get('vmid') or '')
                if not vmid:
                    continue
                b = backups.setdefault(vmid, {'last': 0, 'count': 0, 'size': 0, 'storage': sid, 'source': 'storage'})
                b['count'] += 1
                b['size'] += item.get('size') or 0
                if (item.get('ctime') or 0) > b['last']:
                    b['last'], b['storage'] = item.get('ctime') or 0, sid
    # Where each backup storage lives: a separate mounted disk (USB/external) or the host's own system disk.
    config = {s.get('storage'): s for s in get(c, '/storage', errors) or []}
    for s in storages:
        cfg = config.get(s['id']) or {}
        s['path'] = cfg.get('path') or ''
        s['attached'] = bool(cfg.get('is_mountpoint')) or bool(
            s['path'] and not s['path'].startswith(INTERNAL_PATHS) and s['type'] == 'dir')

    visible = sum(b['count'] for b in backups.values())
    history, failures, seen_tasks, history_ok = backup_history(c, nodes, previous, now, errors)
    for vmid, h in history.items():
        b = backups.get(vmid)
        if not b:
            backups[vmid] = {'last': h['last'], 'count': None, 'size': None, 'size_text': h['size'],
                             'storage': h['storage'], 'source': 'task log'}
        elif h['last'] > b['last']:
            b.update(last=h['last'], storage=h['storage'] or b['storage'], source='task log')

    jobs = get(c, '/cluster/backup', errors)
    uncovered = get(c, '/cluster/backup-info/not-backed-up', errors)
    return {
        'zfs': zfs, 'lvmthin': thin, 'backup_storages': storages, 'backups': backups, 'node_ips': node_ips,
        'task_backups': history, 'task_failures': failures, 'seen_tasks': seen_tasks, 'history_ok': history_ok,
        'files_hidden': bool(storages) and visible == 0 and bool(history),
        'jobs': len(jobs) if isinstance(jobs, list) else None,
        'jobs_enabled': sum(1 for j in jobs if j.get('enabled', 1)) if isinstance(jobs, list) else None,
        'not_backed_up': [str(g.get('vmid')) for g in uncovered] if isinstance(uncovered, list) else None,
        'errors': errors[:10],
    }
