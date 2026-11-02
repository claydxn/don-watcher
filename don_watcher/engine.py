"""Scheduler: runs due monitors on a thread pool and tracks up/down state and incidents."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import checks, notify

log = logging.getLogger('don_watcher.engine')

RETRY_DELAY = 20          # seconds between retries while a monitor is failing but not yet down
CERT_WARN_DAYS = 14
CERT_RECHECK = 6 * 3600

DAILY_UPSERT = """
INSERT INTO daily(monitor_id, day, up, total, latency_sum, latency_n) VALUES(?, ?, ?, 1, ?, ?)
ON CONFLICT(monitor_id, day) DO UPDATE SET
    up = up + excluded.up, total = total + 1,
    latency_sum = latency_sum + excluded.latency_sum, latency_n = latency_n + excluded.latency_n
"""


class Engine:
    def __init__(self, db, retention_days=30, workers=32):
        self.db = db
        self.retention = retention_days * 86400
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='check')
        self._running = set()
        self._lock = threading.Lock()
        self._wake = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, name='scheduler', daemon=True).start()

    def poke(self):
        self._wake.set()

    def check_now(self, mid):
        with self._lock:
            if mid in self._running:
                return
            self._running.add(mid)
        self.pool.submit(self._execute, mid)

    def _loop(self):
        last_prune = 0
        while True:
            try:
                now = time.time()
                due = self.db.all('SELECT id FROM monitors WHERE enabled=1 '
                                  'AND (next_check IS NULL OR next_check <= ?)', (now,))
                for m in due:
                    self.check_now(m['id'])
                if now - last_prune > 3600:
                    self._prune(now)
                    last_prune = now
            except Exception:
                log.exception('scheduler error')
            self._wake.wait(1)
            self._wake.clear()

    def _execute(self, mid):
        try:
            m = self.db.one('SELECT * FROM monitors WHERE id=?', (mid,))
            if not m:
                return
            ok, ms, msg = checks.run(m)
            self._record(m, ok, ms, msg)
            if (ok and m['type'] == 'http' and m['target'].lower().startswith('https://')
                    and not m['ignore_tls'] and time.time() - (m['cert_checked'] or 0) > CERT_RECHECK):
                self._check_cert(m)
        except Exception:
            log.exception('check of monitor %s failed', mid)
        finally:
            with self._lock:
                self._running.discard(mid)

    def _record(self, m, ok, ms, msg):
        now = time.time()
        event = None
        with self.db.tx() as c:
            cur = c.execute('SELECT * FROM monitors WHERE id=?', (m['id'],)).fetchone()
            if cur is None:
                return
            c.execute('INSERT INTO checks(monitor_id, ts, ok, latency, message) VALUES(?, ?, ?, ?, ?)',
                      (m['id'], now, int(ok), ms, None if ok else msg))
            timed = ok and ms is not None
            c.execute(DAILY_UPSERT, (m['id'], int(now // 86400), int(ok), ms if timed else 0, int(timed)))
            if not cur['enabled']:
                return  # paused while the check was in flight

            prev = cur['status']
            fails = 0 if ok else cur['fail_count'] + 1
            status = prev
            if ok:
                status = 'up'
                if prev == 'down':
                    c.execute('UPDATE incidents SET ended=? WHERE monitor_id=? AND ended IS NULL', (now, m['id']))
                    event = {'kind': 'up', 'duration': now - (cur['last_change'] or now)}
            elif fails > cur['retries'] and prev != 'down':
                status = 'down'
                c.execute('INSERT INTO incidents(monitor_id, started, reason) VALUES(?, ?, ?)', (m['id'], now, msg))
                event = {'kind': 'down'}

            retrying = not ok and status != 'down'
            next_check = now + (min(cur['interval'], RETRY_DELAY) if retrying else cur['interval'])
            c.execute('UPDATE monitors SET status=?, fail_count=?, last_check=?, next_check=?, '
                      'last_latency=?, last_message=?, last_change=? WHERE id=?',
                      (status, fails, now, next_check, ms, msg,
                       now if status != prev else cur['last_change'], m['id']))

        if event:
            log.info('%s is %s: %s', cur['name'], status.upper(), msg)
            if cur['notify']:
                notify.dispatch(self.db, dict(event, monitor=cur['name'], target=checks.display_target(cur),
                                              message=msg, time=now))

    def _check_cert(self, m):
        now = time.time()
        try:
            expiry = checks.cert_expiry(m['target'], m['timeout'])
        except Exception as e:
            log.debug('cert check for %s failed: %s', m['name'], e)
            expiry = None
        warned = m['cert_warned']
        days = None
        if expiry:
            days = int((expiry - now) // 86400)
            if days >= CERT_WARN_DAYS:
                warned = 0
            elif not warned:
                warned = 1
                if m['notify']:
                    notify.dispatch(self.db, {'kind': 'cert', 'monitor': m['name'], 'target': m['target'],
                                              'days': days, 'message': f'Certificate expires in {days} days',
                                              'time': now})
        self.db.run('UPDATE monitors SET cert_expiry=?, cert_checked=?, cert_warned=? WHERE id=?',
                    (expiry, now, warned, m['id']))

    def _prune(self, now):
        self.db.run('DELETE FROM checks WHERE ts < ?', (now - self.retention,))
        self.db.run('DELETE FROM sessions WHERE expires < ?', (now,))
