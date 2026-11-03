"""Integrations framework: polling loop, alert bookkeeping and a small JSON HTTP client.

Each integration module (proxmox.py, unifi.py) provides:
  LABEL, DEFAULTS, SECRETS, REQUIRED, RANGES, CHOICES  - config schema
  test(cfg) -> str                                      - one-off connection check
  poll(ctx) -> dict                                     - one polling pass; returns metadata for the UI
"""
import json
import logging
import ssl
import threading
import time
import types
import urllib.error
import urllib.request
from collections import defaultdict

from . import __version__, checks, notify

log = logging.getLogger('don_watcher.integrations')

FAILS_BEFORE_ALERT = 2
METRIC_RETENTION = 7 * 86400
ALERT_RETENTION = 90 * 86400


class IntegrationError(Exception):
    """An expected failure talking to an integration; the message is shown to the user."""


class HttpError(IntegrationError):
    HINTS = {401: 'authentication failed - check the API token, key or password',
             403: 'permission denied for this token',
             404: 'endpoint not found',
             500: 'server error',
             595: 'Proxmox could not reach the node'}

    def __init__(self, code):
        self.code = code
        super().__init__(f'HTTP {code}: {self.HINTS.get(code, "request failed")}')


def http_json(url, headers=None, verify=True, timeout=10):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={'Accept': 'application/json',
                                               'User-Agent': f'don-watcher/{__version__}', **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raise HttpError(e.code) from None
    except Exception as e:
        raise IntegrationError(checks.describe(e)) from None
    try:
        return json.loads(raw or b'null')
    except ValueError:
        raise IntegrationError('the response was not JSON - is the URL right?') from None


def clean_config(mod, raw, existing):
    """Validate a config dict against a module's schema. Blank secrets keep their saved value."""
    out = {}
    for key, default in mod.DEFAULTS.items():
        v = raw.get(key, existing.get(key, default))
        if key in mod.SECRETS and not v:
            v = existing.get(key, '')
        if isinstance(default, bool):
            v = v in (True, 1, '1', 'true', 'on')
        elif isinstance(default, int):
            lo, hi = mod.RANGES.get(key, (0, 1_000_000))
            try:
                v = min(max(int(v), lo), hi)
            except (TypeError, ValueError):
                v = default
        else:
            v = str(v or '').strip()
            if key in mod.CHOICES and v not in mod.CHOICES[key]:
                v = default
        out[key] = v
    for key in mod.REQUIRED:
        if not out[key]:
            raise ValueError(f'{key.replace("_", " ")} is required')
    if not out['url'].startswith(('http://', 'https://')):
        raise ValueError('URL must start with https:// (or http://)')
    return out


def save_config(db, itype, cfg, enabled=True):
    db.run('INSERT INTO integrations(type, config, enabled) VALUES(?, ?, ?) '
           'ON CONFLICT(type) DO UPDATE SET config=excluded.config, enabled=excluded.enabled, '
           "last_poll=NULL, status='pending', last_error=''",
           (itype, json.dumps(cfg), int(enabled)))


def save_survey(db, source, data):
    db.run('INSERT INTO surveys(source, data, updated) VALUES(?, ?, ?) '
           'ON CONFLICT(source) DO UPDATE SET data=excluded.data, updated=excluded.updated',
           (source, json.dumps(data), time.time()))


def load_survey(db, source):
    row = db.one('SELECT * FROM surveys WHERE source=?', (source,))
    return (json.loads(row['data']), row['updated']) if row else (None, None)


def resolve_alerts(db, source, prefix):
    """Silently close open alerts whose key starts with prefix (e.g. a guest was muted or deleted)."""
    db.run('UPDATE alerts SET ended=? WHERE source=? AND ended IS NULL AND substr(key, 1, ?) = ?',
           (time.time(), source, len(prefix), prefix))


class Alerter:
    def __init__(self, db, source, label, send=True):
        self.db, self.source, self.label, self.send = db, source, label, send

    def is_active(self, key):
        return self.db.one('SELECT id FROM alerts WHERE source=? AND key=? AND ended IS NULL',
                           (self.source, key))

    def raise_(self, key, title, body='', level='down'):
        """Open an alert unless one with this key is already open. Notifies once."""
        if self.is_active(key):
            return False
        self.db.run('INSERT INTO alerts(source, key, level, title, body, started) VALUES(?, ?, ?, ?, ?, ?)',
                    (self.source, key, level, title, body, time.time()))
        self._notify(level, title, body)
        return True

    def clear(self, key, title, body=''):
        """Close an open alert and send a recovery notification."""
        row = self.is_active(key)
        if not row:
            return False
        self.db.run('UPDATE alerts SET ended=? WHERE id=?', (time.time(), row['id']))
        self._notify('up', title, body)
        return True

    def event(self, key, title, body='', level='info', notify_=True, once=False):
        """Record a one-off event. once=True skips it if an event with this key already exists."""
        if once and self.db.one('SELECT 1 FROM alerts WHERE source=? AND key=?', (self.source, key)):
            return False
        now = time.time()
        self.db.run('INSERT INTO alerts(source, key, level, title, body, started, ended) '
                    'VALUES(?, ?, ?, ?, ?, ?, ?)', (self.source, key, level, title, body, now, now))
        if notify_:
            self._notify(level, title, body)
        return True

    def _notify(self, level, title, body):
        log.info('[%s] %s', self.label, title)
        if self.send:
            notify.dispatch(self.db, {'kind': 'alert', 'level': level, 'source': self.label,
                                      'title': title, 'body': body, 'time': time.time()})


class Integrations:
    def __init__(self, db, modules):
        self.db = db
        self.modules = modules
        self.state = {name: {} for name in modules}   # per-integration scratch state kept between polls
        self._fails = defaultdict(int)
        self._running = set()
        self._lock = threading.Lock()
        self._wake = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, name='integrations', daemon=True).start()

    def poke(self):
        self._wake.set()

    def merged(self, row):
        cfg = dict(self.modules[row['type']].DEFAULTS)
        cfg.update(json.loads(row['config'] or '{}'))
        return cfg

    def _loop(self):
        last_prune = 0
        while True:
            try:
                now = time.time()
                for row in self.db.all('SELECT * FROM integrations WHERE enabled=1'):
                    if row['type'] not in self.modules:
                        continue
                    if row['last_poll'] is None or now - row['last_poll'] >= self.merged(row)['interval']:
                        self._spawn(row['type'])
                if now - last_prune > 3600:
                    self.db.run('DELETE FROM pve_metrics WHERE ts < ?', (now - METRIC_RETENTION,))
                    self.db.run('DELETE FROM alerts WHERE ended IS NOT NULL AND ended < ?', (now - ALERT_RETENTION,))
                    last_prune = now
            except Exception:
                log.exception('integration scheduler error')
            self._wake.wait(2)
            self._wake.clear()

    def _spawn(self, itype):
        with self._lock:
            if itype in self._running:
                return
            self._running.add(itype)
        threading.Thread(target=self._run, args=(itype,), name=f'poll-{itype}', daemon=True).start()

    def _run(self, itype):
        mod = self.modules[itype]
        try:
            row = self.db.one('SELECT * FROM integrations WHERE type=?', (itype,))
            if not row:
                return
            cfg = self.merged(row)
            alerter = Alerter(self.db, itype, mod.LABEL, cfg.get('notify', True))
            ctx = types.SimpleNamespace(db=self.db, cfg=cfg, alert=alerter, state=self.state[itype])
            try:
                meta = mod.poll(ctx) or {}
            except Exception as e:
                if isinstance(e, IntegrationError):
                    msg = str(e)
                else:
                    log.exception('%s poll failed', mod.LABEL)
                    msg = checks.describe(e)
                self._fails[itype] += 1
                self.db.run("UPDATE integrations SET status='error', last_poll=?, last_error=? WHERE type=?",
                            (time.time(), msg, itype))
                if self._fails[itype] >= FAILS_BEFORE_ALERT:
                    alerter.raise_('api', f'{mod.LABEL} API unreachable', msg)
                return
            self._fails[itype] = 0
            self.db.run("UPDATE integrations SET status='ok', last_poll=?, last_error='', meta=? WHERE type=?",
                        (time.time(), json.dumps(meta), itype))
            alerter.clear('api', f'{mod.LABEL} API reachable again')
        except Exception:
            log.exception('%s integration error', mod.LABEL)
        finally:
            with self._lock:
                self._running.discard(itype)
