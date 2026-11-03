"""HTTP server: JSON API under /api, static dashboard and public status page."""
import json
import logging
import os
import re
import threading
import time
from collections import defaultdict
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__, auth, checks, notify

log = logging.getLogger('don_watcher.web')

STATIC = os.path.join(os.path.dirname(__file__), 'static')
COOKIE = 'don_watcher_session'
BEATS = 40
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
CONTENT_TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
                 '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png'}
PAGES = {'/': 'index.html', '/status': 'status.html'}
HOST_RE = re.compile(r'^[A-Za-z0-9_.:\[\]%-]+$')
STATUS_RE = re.compile(r'^\d{3}(-\d{3})?(\s*,\s*\d{3}(-\d{3})?)*$')

ROUTES = []


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def route(method, pattern, public=False):
    def deco(fn):
        ROUTES.append((method, re.compile(pattern), fn, public))
        return fn
    return deco


class LoginLimiter:
    def __init__(self, limit=10, window=600):
        self.limit, self.window = limit, window
        self.hits = defaultdict(list)
        self.lock = threading.Lock()

    def blocked(self, ip):
        now = time.time()
        with self.lock:
            self.hits[ip] = [t for t in self.hits[ip] if now - t < self.window]
            return len(self.hits[ip]) >= self.limit

    def fail(self, ip):
        with self.lock:
            self.hits[ip].append(time.time())

    def reset(self, ip):
        with self.lock:
            self.hits.pop(ip, None)


limiter = LoginLimiter()


class Handler(BaseHTTPRequestHandler):
    server_version = f'don-watcher/{__version__}'
    sys_version = ''
    db = None
    engine = None
    integrations = None

    def log_message(self, fmt, *args):
        log.debug('%s %s', self.address_string(), fmt % args)

    def do_GET(self):
        self._handle('GET')

    def do_POST(self):
        self._handle('POST')

    def do_PUT(self):
        self._handle('PUT')

    def do_DELETE(self):
        self._handle('DELETE')

    # -- plumbing ---------------------------------------------------------

    def _handle(self, method):
        url = urlparse(self.path)
        self.query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        self.cookies_out = []
        self._authed = None
        if not url.path.startswith('/api/'):
            if method == 'GET':
                return self._static(url.path)
            return self._json({'error': 'Method not allowed'}, 405)
        path = unquote(url.path)   # route parameters such as MAC addresses arrive URL-encoded
        for m, rx, fn, public in ROUTES:
            match = rx.fullmatch(path)
            if not match or m != method:
                continue
            try:
                if not public and not self.authed():
                    raise ApiError(401, 'Not signed in')
                self.body = self._read_body(method)
                result = fn(self, *match.groups())
                return self._json({'ok': True} if result is None else result)
            except ApiError as e:
                return self._json({'error': e.message}, e.status)
            except Exception:
                log.exception('error handling %s %s', method, url.path)
                return self._json({'error': 'Internal server error'}, 500)
        self._json({'error': 'Not found'}, 404)

    def _read_body(self, method):
        if method == 'GET':
            return {}
        # Requiring JSON blocks cross-site form posts (CSRF) on top of the SameSite cookie.
        if not self.headers.get('Content-Type', '').startswith('application/json'):
            raise ApiError(415, 'Expected a JSON body')
        length = int(self.headers.get('Content-Length') or 0)
        if length > 1_000_000:
            raise ApiError(413, 'Body too large')
        raw = self.rfile.read(length) if length else b''
        try:
            body = json.loads(raw or b'{}')
        except ValueError:
            raise ApiError(400, 'Invalid JSON')
        if not isinstance(body, dict):
            raise ApiError(400, 'Expected a JSON object')
        return body

    def _common_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', CSP)

    def _json(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        for c in self.cookies_out:
            self.send_header('Set-Cookie', c)
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def _static(self, path):
        name = PAGES.get(path)
        if name is None and path.startswith('/static/'):
            name = path[len('/static/'):]
        if not name or not re.fullmatch(r'[\w-]+\.\w+', name) or not os.path.isfile(os.path.join(STATIC, name)):
            return self._json({'error': 'Not found'}, 404)
        with open(os.path.join(STATIC, name), 'rb') as f:
            data = f.read()
        self.send_response(200)
        self.send_header('Content-Type', CONTENT_TYPES.get(os.path.splitext(name)[1], 'application/octet-stream'))
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-cache')
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        c = SimpleCookie(self.headers.get('Cookie', ''))
        return c[COOKIE].value if COOKIE in c else None

    def authed(self):
        if self._authed is None:
            self._authed = auth.valid_session(self.db, self.token())
        return self._authed

    def set_session(self, token):
        secure = '; Secure' if self.headers.get('X-Forwarded-Proto') == 'https' else ''
        age = auth.SESSION_TTL if token else 0
        self.cookies_out.append(f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}')


# -- helpers --------------------------------------------------------------

def site_title(db):
    return db.get_setting('title') or 'don-watcher'


def pct(up, total):
    return round(100.0 * up / total, 3) if total else None


def get_monitor(db, mid):
    m = db.one('SELECT * FROM monitors WHERE id=?', (mid,))
    if not m:
        raise ApiError(404, 'Monitor not found')
    return m


def as_int(v, lo, hi, default):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return min(max(v, lo), hi)


def flag(v):
    return 1 if v in (True, 1, '1', 'true', 'on') else 0


def clean_monitor(b):
    mtype = b.get('type')
    if mtype not in checks.TYPES:
        raise ApiError(400, 'Unknown monitor type')
    name = str(b.get('name') or '').strip()[:100]
    if not name:
        raise ApiError(400, 'Name is required')
    target = str(b.get('target') or '').strip()
    if mtype == 'http':
        u = urlparse(target)
        if u.scheme not in ('http', 'https') or not u.netloc:
            raise ApiError(400, 'URL must start with http:// or https://')
    elif not HOST_RE.match(target) or target.startswith('-'):
        raise ApiError(400, 'Enter a hostname or IP address')
    dns_server = str(b.get('dns_server') or '').strip() if mtype == 'dns' else ''
    if dns_server and (not HOST_RE.match(dns_server) or dns_server.startswith('-')):
        raise ApiError(400, 'DNS server must be an IP address or hostname')
    record_type = str(b.get('record_type') or 'A').upper()
    if record_type not in checks.QTYPES:
        raise ApiError(400, 'Record type must be A or AAAA')
    port = None
    if mtype == 'tcp' or dns_server:
        port = as_int(b.get('port'), 0, 99999, 0 if mtype == 'tcp' else 53)
        if not 1 <= port <= 65535:
            raise ApiError(400, 'Port must be between 1 and 65535')
    expected = str(b.get('expected_status') or '200-399').strip()
    if not STATUS_RE.match(expected):
        raise ApiError(400, 'Accepted status codes look like "200-299" or "200, 301, 401"')
    method = str(b.get('method') or 'GET').upper()
    if method not in ('GET', 'HEAD', 'POST'):
        raise ApiError(400, 'Method must be GET, HEAD or POST')
    interval = as_int(b.get('interval'), 20, 86400, 60)
    return {
        'name': name, 'type': mtype, 'target': target, 'port': port,
        'interval': interval,
        'timeout': min(as_int(b.get('timeout'), 1, 60, 10), interval),
        'retries': as_int(b.get('retries'), 0, 10, 1),
        'method': method, 'expected_status': expected,
        'keyword': str(b.get('keyword') or '')[:200],
        'invert_keyword': flag(b.get('invert_keyword')),
        'ignore_tls': flag(b.get('ignore_tls')),
        'public': flag(b.get('public')),
        'notify': flag(b.get('notify', True)),
        'grp': str(b.get('grp') or '').strip()[:60],
        'dns_server': dns_server, 'record_type': record_type,
    }


def clean_notifier(b):
    ntype = b.get('type')
    if ntype not in notify.FIELDS:
        raise ApiError(400, 'Unknown channel type')
    name = str(b.get('name') or '').strip()[:100]
    if not name:
        raise ApiError(400, 'Name is required')
    raw = b.get('config') if isinstance(b.get('config'), dict) else {}
    config = {k: str(raw.get(k) or '').strip() for k in notify.FIELDS[ntype]}
    missing = [k for k in notify.REQUIRED[ntype] if not config[k]]
    if missing:
        raise ApiError(400, f'Missing: {", ".join(missing)}')
    if 'url' in config and not urlparse(config['url']).scheme in ('http', 'https'):
        raise ApiError(400, 'URL must start with http:// or https://')
    return {'name': name, 'type': ntype, 'config': config, 'enabled': flag(b.get('enabled', True))}


def monitor_summaries(db):
    now = time.time()
    today = int(now // 86400)
    monitors = db.all('SELECT * FROM monitors ORDER BY name COLLATE NOCASE')
    last24 = {r['monitor_id']: r for r in db.all(
        'SELECT monitor_id, SUM(ok) AS up, COUNT(*) AS total, AVG(CASE WHEN ok THEN latency END) AS avg '
        'FROM checks WHERE ts >= ? GROUP BY monitor_id', (now - 86400,))}

    def days(n):
        return {r['monitor_id']: r for r in db.all(
            'SELECT monitor_id, SUM(up) AS up, SUM(total) AS total FROM daily '
            'WHERE day > ? GROUP BY monitor_id', (today - n,))}

    d7, d30 = days(7), days(30)
    beats = defaultdict(list)
    for r in db.all('SELECT monitor_id, ts, ok, latency, message FROM ('
                    '  SELECT *, ROW_NUMBER() OVER (PARTITION BY monitor_id ORDER BY ts DESC) AS rn'
                    '  FROM checks WHERE ts >= ?) WHERE rn <= ? ORDER BY ts', (now - 86400, BEATS)):
        beats[r['monitor_id']].append([r['ts'], r['ok'], r['latency'], r['message']])
    empty = {'up': 0, 'total': 0, 'avg': None}
    for m in monitors:
        mid = m['id']
        a, b, c = last24.get(mid, empty), d7.get(mid, empty), d30.get(mid, empty)
        m['uptime'] = {'24h': pct(a['up'], a['total']), '7d': pct(b['up'], b['total']),
                       '30d': pct(c['up'], c['total'])}
        m['avg_latency'] = a['avg']
        m['beats'] = beats[mid]
    return monitors


def close_incidents(db, mid):
    db.run('UPDATE incidents SET ended=? WHERE monitor_id=? AND ended IS NULL', (time.time(), mid))


# -- auth -----------------------------------------------------------------

@route('GET', r'/api/session', public=True)
def api_session(req):
    return {'authenticated': req.authed(), 'title': site_title(req.db), 'version': __version__}


@route('POST', r'/api/login', public=True)
def api_login(req):
    ip = req.client_address[0]
    if limiter.blocked(ip):
        raise ApiError(429, 'Too many attempts - try again in a few minutes')
    stored = req.db.get_setting('password')
    if not stored or not auth.verify_password(str(req.body.get('password') or ''), stored):
        limiter.fail(ip)
        time.sleep(0.5)
        raise ApiError(401, 'Wrong password')
    limiter.reset(ip)
    req.set_session(auth.new_session(req.db))


@route('POST', r'/api/logout', public=True)
def api_logout(req):
    if req.token():
        auth.end_session(req.db, req.token())
    req.set_session('')


@route('POST', r'/api/password')
def api_password(req):
    if not auth.verify_password(str(req.body.get('current') or ''), req.db.get_setting('password')):
        raise ApiError(400, 'Current password is wrong')
    new = str(req.body.get('new') or '')
    if len(new) < 8:
        raise ApiError(400, 'Use at least 8 characters')
    auth.set_password(req.db, new)  # signs out every other session
    req.set_session(auth.new_session(req.db))


@route('GET', r'/api/settings')
def api_get_settings(req):
    return {'title': site_title(req.db)}


@route('PUT', r'/api/settings')
def api_put_settings(req):
    req.db.set_setting('title', str(req.body.get('title') or '').strip()[:80] or 'don-watcher')


# -- monitors -------------------------------------------------------------

@route('GET', r'/api/monitors')
def api_monitors(req):
    return {'monitors': monitor_summaries(req.db), 'now': time.time()}


@route('POST', r'/api/monitors')
def api_create_monitor(req):
    m = clean_monitor(req.body)
    cols = ', '.join(m)
    marks = ', '.join('?' * len(m))
    mid = req.db.run(f'INSERT INTO monitors({cols}, created) VALUES({marks}, ?)', (*m.values(), time.time()))
    req.engine.poke()
    return {'id': mid}


@route('GET', r'/api/monitors/(\d+)')
def api_monitor(req, mid):
    get_monitor(req.db, mid)
    m = next(x for x in monitor_summaries(req.db) if x['id'] == int(mid))
    hours = as_int(req.query.get('hours'), 1, 24 * 30, 24)
    bucket = max(60, hours * 3600 // 240)
    points = req.db.all(
        'SELECT CAST(ts / ? AS INTEGER) * ? AS t, AVG(CASE WHEN ok THEN latency END) AS latency, '
        'MIN(ok) AS ok, COUNT(*) AS n FROM checks WHERE monitor_id=? AND ts >= ? GROUP BY 1 ORDER BY 1',
        (bucket, bucket, mid, time.time() - hours * 3600))
    incidents = req.db.all('SELECT * FROM incidents WHERE monitor_id=? ORDER BY started DESC LIMIT 20', (mid,))
    return {'monitor': m, 'points': points, 'bucket': bucket, 'incidents': incidents}


@route('PUT', r'/api/monitors/(\d+)')
def api_update_monitor(req, mid):
    get_monitor(req.db, mid)
    m = clean_monitor(req.body)
    sets = ', '.join(f'{k}=?' for k in m)
    req.db.run(f'UPDATE monitors SET {sets}, next_check=NULL, cert_checked=NULL WHERE id=?', (*m.values(), mid))
    req.engine.poke()


@route('DELETE', r'/api/monitors/(\d+)')
def api_delete_monitor(req, mid):
    req.db.run('DELETE FROM monitors WHERE id=?', (mid,))


@route('POST', r'/api/monitors/(\d+)/pause')
def api_pause(req, mid):
    get_monitor(req.db, mid)
    req.db.run("UPDATE monitors SET enabled=0, status='paused', fail_count=0, last_change=? WHERE id=?",
               (time.time(), mid))
    close_incidents(req.db, mid)


@route('POST', r'/api/monitors/(\d+)/resume')
def api_resume(req, mid):
    get_monitor(req.db, mid)
    req.db.run("UPDATE monitors SET enabled=1, status='pending', fail_count=0, next_check=NULL, "
               "last_change=? WHERE id=?", (time.time(), mid))
    req.engine.poke()


@route('POST', r'/api/monitors/(\d+)/check')
def api_check_now(req, mid):
    if not get_monitor(req.db, mid)['enabled']:
        raise ApiError(409, 'Monitor is paused')
    req.engine.check_now(int(mid))


@route('GET', r'/api/incidents')
def api_incidents(req):
    return {'incidents': req.db.all(
        'SELECT i.*, m.name FROM incidents i JOIN monitors m ON m.id = i.monitor_id '
        'ORDER BY i.started DESC LIMIT 200'), 'now': time.time()}


# -- notification channels ------------------------------------------------

@route('GET', r'/api/notifiers')
def api_notifiers(req):
    rows = req.db.all('SELECT * FROM notifiers ORDER BY name COLLATE NOCASE')
    for r in rows:
        r['config'] = json.loads(r['config'])
    return {'notifiers': rows}


@route('POST', r'/api/notifiers')
def api_create_notifier(req):
    n = clean_notifier(req.body)
    return {'id': req.db.run('INSERT INTO notifiers(name, type, config, enabled) VALUES(?, ?, ?, ?)',
                             (n['name'], n['type'], json.dumps(n['config']), n['enabled']))}


@route('PUT', r'/api/notifiers/(\d+)')
def api_update_notifier(req, nid):
    n = clean_notifier(req.body)
    req.db.run('UPDATE notifiers SET name=?, type=?, config=?, enabled=? WHERE id=?',
               (n['name'], n['type'], json.dumps(n['config']), n['enabled'], nid))


@route('DELETE', r'/api/notifiers/(\d+)')
def api_delete_notifier(req, nid):
    req.db.run('DELETE FROM notifiers WHERE id=?', (nid,))


@route('POST', r'/api/notifiers/test')
def api_test_notifier(req):
    n = clean_notifier(req.body)
    try:
        notify.send(n['type'], n['config'], {'kind': 'test', 'time': time.time()})
    except Exception as e:
        raise ApiError(502, f'Sending failed: {checks.describe(e)}')


# -- public status page ---------------------------------------------------

@route('GET', r'/api/public/status', public=True)
def api_public_status(req):
    now = time.time()
    today = int(now // 86400)
    monitors = req.db.all('SELECT id, name, grp, status, last_change FROM monitors WHERE public=1 '
                          'ORDER BY grp COLLATE NOCASE, name COLLATE NOCASE')
    by_day = defaultdict(dict)
    for r in req.db.all('SELECT d.monitor_id, d.day, d.up, d.total FROM daily d '
                        'JOIN monitors m ON m.id = d.monitor_id WHERE m.public=1 AND d.day > ?', (today - 90,)):
        by_day[r['monitor_id']][r['day']] = [r['up'], r['total']]
    out = []
    for m in monitors:
        days = [by_day[m['id']].get(d) for d in range(today - 89, today + 1)]
        up = sum(d[0] for d in days if d)
        total = sum(d[1] for d in days if d)
        out.append({'name': m['name'], 'group': m['grp'], 'status': m['status'],
                    'since': m['last_change'], 'uptime': pct(up, total), 'days': days})
    incidents = req.db.all(
        'SELECT m.name, i.started, i.ended FROM incidents i JOIN monitors m ON m.id = i.monitor_id '
        'WHERE m.public=1 AND i.started >= ? ORDER BY i.started DESC LIMIT 20', (now - 14 * 86400,))
    return {'title': site_title(req.db), 'today': today, 'now': now, 'monitors': out, 'incidents': incidents}


def serve(db, engine, integrations, host, port):
    from . import api_integrations  # noqa: F401  (registers the integration routes)
    from . import api_ipam  # noqa: F401  (registers the IPAM routes)
    Handler.db = db
    Handler.engine = engine
    Handler.integrations = integrations
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    log.info('don-watcher %s listening on http://%s:%d', __version__, host, port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
