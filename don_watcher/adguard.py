"""AdGuard Home integration: overall DNS stats plus per-device allowed/blocked lookups from the query log.

The query log is read incrementally each poll and rolled up into hourly per-device counts and daily
per-device/per-domain counts, so the Network tab can show what each device looks up over several days
without keeping every query.
"""
import base64
import re
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import quote

from .integrations import IntegrationError, http_json, save_survey

LABEL = 'AdGuard'
DEFAULTS = {
    'url': '', 'username': '', 'password': '', 'verify_tls': False, 'interval': 60, 'retention_days': 7,
    'alert_protection': True, 'alert_spikes': True, 'spike_min': 300, 'notify': True,
}
SECRETS = ('password',)
REQUIRED = ('url',)
RANGES = {'interval': (15, 3600), 'retention_days': (1, 30), 'spike_min': (50, 100000)}
CHOICES = {}

PAGE = 500
MAX_PAGES = 20            # read at most 10,000 new queries per poll
FIRST_BACKFILL = 6 * 3600  # on the first poll, only take the last few hours of history
BLOCKED = {'FilteredBlackList', 'FilteredSafeBrowsing', 'FilteredParental', 'FilteredInvalid',
           'FilteredBlockedService'}
REASONS = {
    'NotFilteredNotFound': 'Allowed', 'NotFilteredWhiteList': 'Allowed by allowlist', 'NotFilteredError': 'Error',
    'FilteredBlackList': 'Blocked by filter', 'FilteredSafeBrowsing': 'Blocked: safe browsing',
    'FilteredParental': 'Blocked: parental control', 'FilteredInvalid': 'Blocked: invalid',
    'FilteredSafeSearch': 'Safe search', 'FilteredBlockedService': 'Blocked service',
    'Rewrite': 'Rewritten', 'RewriteEtcHosts': 'Rewritten (hosts)', 'RewriteRule': 'Rewritten (rule)',
}


class Client:
    def __init__(self, cfg):
        self.base = cfg['url'].rstrip('/')
        self.headers = {}
        if cfg.get('username'):
            token = base64.b64encode(f"{cfg['username']}:{cfg.get('password', '')}".encode()).decode()
            self.headers['Authorization'] = f'Basic {token}'
        self.verify = cfg['verify_tls']

    def get(self, path, timeout=15):
        return http_json(self.base + '/control' + path, self.headers, self.verify, timeout)


def test(cfg):
    c = Client(cfg)
    st = c.get('/status') or {}
    if 'version' not in st and 'protection_enabled' not in st:
        raise IntegrationError('connected, but this doesn’t look like AdGuard Home - check the URL')
    stats = c.get('/stats') or {}
    return (f"Connected to AdGuard Home {st.get('version', '?')}: {stats.get('num_dns_queries', 0):,} queries, "
            f"{stats.get('num_blocked_filtering', 0):,} blocked in its stats window. "
            f"Protection is {'on' if st.get('protection_enabled') else 'OFF'}.")


def parse_time(s):
    """AdGuard timestamps carry nanoseconds, which datetime can't parse; trim to microseconds."""
    s = re.sub(r'(\.\d{6})\d+', r'\1', str(s or '')).replace('Z', '+00:00')
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def is_blocked(reason):
    return reason in BLOCKED


def entry(e):
    """A trimmed query-log entry for display."""
    q = e.get('question') or {}
    reason = e.get('reason') or ''
    rules = e.get('rules') or []
    return {
        'time': parse_time(e.get('time')), 'client': e.get('client') or '',
        'name': (e.get('client_info') or {}).get('name') or '',
        'domain': str(q.get('name') or q.get('unicode_name') or '').rstrip('.').lower(), 'type': q.get('type') or '',
        'blocked': is_blocked(reason), 'reason': REASONS.get(reason, reason), 'status': e.get('status') or '',
        'rule': (rules[0].get('text') if rules else e.get('rule')) or '', 'upstream': e.get('upstream') or '',
        'ms': round(float(e.get('elapsedMs') or 0), 1), 'cached': bool(e.get('cached')),
    }


def read_log(c, since):
    """Query-log entries newer than `since` (newest first), paging back until reaching it."""
    out, older = [], None
    for _ in range(MAX_PAGES):
        r = c.get(f'/querylog?limit={PAGE}' + (f'&older_than={quote(older)}' if older else ''), timeout=30) or {}
        data = r.get('data') or []
        for e in data:
            t = parse_time(e.get('time'))
            if t is None:
                continue
            if t <= since:
                return out
            out.append((t, e))
        older = r.get('oldest')
        if len(data) < PAGE or not older:
            return out
    return out


def ip_to_mac(db):
    """Map IPs to UniFi MACs so DNS history follows a device across DHCP address changes."""
    try:
        rows = db.all("SELECT mac, ip FROM unifi_clients WHERE ip != '' ORDER BY last_seen")
    except Exception:
        return {}
    return {r['ip']: r['mac'] for r in rows}


def merge_ip_history(db, macs, now):
    """Fold history kept under an IP into the device's MAC once UniFi knows who has that IP.

    Happens on first setup (AdGuard polled before UniFi) and for devices UniFi hadn't seen yet. Only recently
    active IPs are merged, so an address handed to a different device long ago isn't misattributed.
    """
    for r in db.all('SELECT client, ip FROM dns_clients WHERE last_seen > ?', (now - 86400,)):
        mac = macs.get(r['client'])
        if not mac or mac == r['client']:
            continue
        old = r['client']
        with db.tx() as tx:
            tx.execute('INSERT INTO dns_hourly(client, hour, total, blocked) SELECT ?, hour, total, blocked FROM dns_hourly '
                       'WHERE client=? ON CONFLICT(client, hour) DO UPDATE SET total=total+excluded.total, '
                       'blocked=blocked+excluded.blocked', (mac, old))
            tx.execute('INSERT INTO dns_domains(client, day, domain, total, blocked, last_seen) '
                       'SELECT ?, day, domain, total, blocked, last_seen FROM dns_domains WHERE client=? '
                       'ON CONFLICT(client, day, domain) DO UPDATE SET total=total+excluded.total, '
                       'blocked=blocked+excluded.blocked, last_seen=MAX(last_seen, excluded.last_seen)', (mac, old))
            tx.execute('INSERT INTO dns_clients(client, ip, name, last_seen) SELECT ?, ip, name, last_seen FROM dns_clients '
                       "WHERE client=? ON CONFLICT(client) DO UPDATE SET ip=excluded.ip, "
                       "name=COALESCE(NULLIF(excluded.name, ''), name), last_seen=MAX(last_seen, excluded.last_seen)",
                       (mac, old))
            for table in ('dns_hourly', 'dns_domains', 'dns_clients'):
                tx.execute(f'DELETE FROM {table} WHERE client=?', (old,))


def poll(ctx):
    db, cfg, alert, st = ctx.db, ctx.cfg, ctx.alert, ctx.state
    c = Client(cfg)
    now = time.time()
    status = c.get('/status') or {}
    stats = c.get('/stats') or {}

    if cfg['alert_protection']:
        if status.get('running') is False:
            alert.raise_('running', 'AdGuard Home DNS is not running', 'Devices using it for DNS can’t resolve names.')
        else:
            alert.clear('running', 'AdGuard Home DNS is running again')
        if status.get('protection_enabled') is False:
            alert.raise_('protection', 'AdGuard protection is turned off',
                         'Ads, trackers and malicious domains are not being blocked.', 'warn')
        elif status.get('protection_enabled'):
            alert.clear('protection', 'AdGuard protection is back on')

    last = float(db.get_setting('adguard_last') or 0) or now - FIRST_BACKFILL
    entries = read_log(c, last)
    macs = ip_to_mac(db)
    merge_ip_history(db, macs, now)
    hourly = defaultdict(lambda: [0, 0])
    domains = defaultdict(lambda: [0, 0, 0.0])
    names = {}
    newest = last
    for t, e in entries:
        newest = max(newest, t)
        ip = e.get('client') or ''
        if not ip:
            continue
        key = macs.get(ip, ip)
        names[key] = (ip, (e.get('client_info') or {}).get('name') or '', max(t, names.get(key, ('', '', 0))[2]))
        blocked = is_blocked(e.get('reason'))
        h = hourly[(key, int(t // 3600))]
        h[0] += 1
        h[1] += blocked
        domain = str((e.get('question') or {}).get('name') or '').rstrip('.').lower()
        if domain:
            d = domains[(key, int(t // 86400), domain)]
            d[0] += 1
            d[1] += blocked
            d[2] = max(d[2], t)
    with db.tx() as tx:
        tx.executemany('INSERT INTO dns_hourly(client, hour, total, blocked) VALUES(?, ?, ?, ?) '
                       'ON CONFLICT(client, hour) DO UPDATE SET total=total+excluded.total, '
                       'blocked=blocked+excluded.blocked', [(k, h, v[0], v[1]) for (k, h), v in hourly.items()])
        tx.executemany('INSERT INTO dns_domains(client, day, domain, total, blocked, last_seen) VALUES(?, ?, ?, ?, ?, ?) '
                       'ON CONFLICT(client, day, domain) DO UPDATE SET total=total+excluded.total, '
                       'blocked=blocked+excluded.blocked, last_seen=MAX(last_seen, excluded.last_seen)',
                       [(k, day, dom, v[0], v[1], v[2]) for (k, day, dom), v in domains.items()])
        tx.executemany('INSERT INTO dns_clients(client, ip, name, last_seen) VALUES(?, ?, ?, ?) '
                       "ON CONFLICT(client) DO UPDATE SET ip=excluded.ip, name=COALESCE(NULLIF(excluded.name, ''), name), "
                       'last_seen=MAX(last_seen, excluded.last_seen)',
                       [(k, ip, name, seen) for k, (ip, name, seen) in names.items()])
    db.set_setting('adguard_last', repr(newest))

    if now - st.get('pruned', 0) > 3600:
        st['pruned'] = now
        keep = now - cfg['retention_days'] * 86400
        db.run('DELETE FROM dns_hourly WHERE hour < ?', (int(keep // 3600),))
        db.run('DELETE FROM dns_domains WHERE day < ?', (int(keep // 86400),))
        db.run('DELETE FROM dns_clients WHERE last_seen < ?', (keep,))

    if cfg['alert_spikes']:
        check_spikes(ctx, now)

    rewrites = optional(c, '/rewrite/list') or []
    dhcp = optional(c, '/dhcp/status') or {}
    save_survey(db, 'adguard', {
        'rewrites': [{'domain': r.get('domain'), 'answer': r.get('answer')} for r in rewrites if isinstance(r, dict)],
        'dhcp_enabled': bool(dhcp.get('enabled')),
        'leases': [{'ip': x.get('ip'), 'mac': str(x.get('mac') or '').lower(), 'hostname': x.get('hostname') or ''}
                   for x in dhcp.get('leases') or []],
        'static_leases': [{'ip': x.get('ip'), 'mac': str(x.get('mac') or '').lower(), 'hostname': x.get('hostname') or ''}
                          for x in dhcp.get('static_leases') or []],
        'version': status.get('version'), 'protection': status.get('protection_enabled'),
        'running': status.get('running'), 'time_units': stats.get('time_units') or 'hours',
        'queries': stats.get('num_dns_queries') or 0, 'blocked': stats.get('num_blocked_filtering') or 0,
        'safebrowsing': stats.get('num_replaced_safebrowsing') or 0, 'parental': stats.get('num_replaced_parental') or 0,
        'avg_ms': round(float(stats.get('avg_processing_time') or 0) * 1000, 1),
        'series_queries': stats.get('dns_queries') or [], 'series_blocked': stats.get('blocked_filtering') or [],
        'top_queried': top_list(stats.get('top_queried_domains')), 'top_blocked': top_list(stats.get('top_blocked_domains')),
        'top_clients': top_list(stats.get('top_clients')), 'top_upstreams': top_list(stats.get('top_upstreams_responses')),
    })
    return {'version': status.get('version'), 'protection': status.get('protection_enabled'),
            'new_queries': len(entries)}


def optional(c, path):
    """An endpoint that may be missing or forbidden on some setups; None instead of failing the poll."""
    try:
        return c.get(path)
    except IntegrationError:
        return None


def top_list(items, limit=15):
    """AdGuard returns top lists as [{name: count}, ...]; flatten to [[name, count], ...]."""
    out = []
    for item in items or []:
        if isinstance(item, dict):
            out.extend([str(k), v] for k, v in item.items())
    return out[:limit]


def check_spikes(ctx, now):
    """Pattern: a device suddenly making far more blocked lookups than it usually does (adware, malware)."""
    db, cfg, alert, st = ctx.db, ctx.cfg, ctx.alert, ctx.state
    hour = int(now // 3600) - 1          # the last complete hour
    if st.get('spike_hour') == hour:
        return
    st['spike_hour'] = hour
    week = hour - 7 * 24
    for r in db.all('SELECT client, blocked FROM dns_hourly WHERE hour=? AND blocked >= ?', (hour, cfg['spike_min'])):
        base = db.one('SELECT AVG(blocked) AS avg, COUNT(*) AS n FROM dns_hourly WHERE client=? AND hour >= ? AND hour < ?',
                      (r['client'], week, hour))
        usual = base['avg'] or 0
        if base['n'] < 24 or r['blocked'] < 5 * max(usual, 1):
            continue
        name = device_name(db, r['client'])
        alert.event(f"spike:{r['client']}:{hour}", f'{name} made {r["blocked"]:,} blocked DNS lookups in an hour',
                    f'It usually makes about {usual:.0f} an hour. A sudden burst can mean adware, malware or a '
                    'misbehaving app; check its DNS activity on the Network tab.', 'warn', once=True)


def device_name(db, key):
    """Best name for a DNS client key (a MAC when UniFi knows the device, otherwise an IP)."""
    try:
        u = db.one('SELECT alias, name, hostname, vendor FROM unifi_clients WHERE mac=? OR ip=? '
                   'ORDER BY mac=? DESC, last_seen DESC LIMIT 1', (key, key, key))
    except Exception:
        u = None
    if u and (u['alias'] or u['name'] or u['hostname']):
        return u['alias'] or u['name'] or u['hostname']
    d = db.one('SELECT ip, name FROM dns_clients WHERE client=?', (key,))
    if d and d['name']:
        return d['name']
    if u and u['vendor']:
        return f"{u['vendor']} device"
    return (d or {}).get('ip') or key
