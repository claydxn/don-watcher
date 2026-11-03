"""SQLite storage: one connection per thread, WAL mode, autocommit unless inside tx()."""
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS monitors (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL,
    target          TEXT NOT NULL,
    port            INTEGER,
    interval        INTEGER NOT NULL DEFAULT 60,
    timeout         INTEGER NOT NULL DEFAULT 10,
    retries         INTEGER NOT NULL DEFAULT 1,
    method          TEXT NOT NULL DEFAULT 'GET',
    expected_status TEXT NOT NULL DEFAULT '200-399',
    keyword         TEXT NOT NULL DEFAULT '',
    invert_keyword  INTEGER NOT NULL DEFAULT 0,
    ignore_tls      INTEGER NOT NULL DEFAULT 0,
    enabled         INTEGER NOT NULL DEFAULT 1,
    public          INTEGER NOT NULL DEFAULT 0,
    notify          INTEGER NOT NULL DEFAULT 1,
    grp             TEXT NOT NULL DEFAULT '',
    dns_server      TEXT NOT NULL DEFAULT '',
    record_type     TEXT NOT NULL DEFAULT 'A',
    status          TEXT NOT NULL DEFAULT 'pending',
    fail_count      INTEGER NOT NULL DEFAULT 0,
    last_check      REAL,
    next_check      REAL,
    last_change     REAL,
    last_latency    REAL,
    last_message    TEXT NOT NULL DEFAULT '',
    cert_expiry     REAL,
    cert_checked    REAL,
    cert_warned     INTEGER NOT NULL DEFAULT 0,
    created         REAL
);

CREATE TABLE IF NOT EXISTS checks (
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    ts         REAL NOT NULL,
    ok         INTEGER NOT NULL,
    latency    REAL,
    message    TEXT
);
CREATE INDEX IF NOT EXISTS checks_monitor_ts ON checks(monitor_id, ts);
CREATE INDEX IF NOT EXISTS checks_ts ON checks(ts);

-- Per-day rollup (UTC day number) so long-range uptime never scans raw checks.
CREATE TABLE IF NOT EXISTS daily (
    monitor_id  INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    day         INTEGER NOT NULL,
    up          INTEGER NOT NULL DEFAULT 0,
    total       INTEGER NOT NULL DEFAULT 0,
    latency_sum REAL NOT NULL DEFAULT 0,
    latency_n   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (monitor_id, day)
);

CREATE TABLE IF NOT EXISTS incidents (
    id         INTEGER PRIMARY KEY,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    started    REAL NOT NULL,
    ended      REAL,
    reason     TEXT
);
CREATE INDEX IF NOT EXISTS incidents_monitor ON incidents(monitor_id, started);

CREATE TABLE IF NOT EXISTS notifiers (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    type    TEXT NOT NULL,
    config  TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1
);

-- Proxmox / UniFi integrations: one row per type.
CREATE TABLE IF NOT EXISTS integrations (
    type       TEXT PRIMARY KEY,
    config     TEXT NOT NULL DEFAULT '{}',
    enabled    INTEGER NOT NULL DEFAULT 1,
    status     TEXT NOT NULL DEFAULT 'pending',
    last_poll  REAL,
    last_error TEXT NOT NULL DEFAULT '',
    meta       TEXT NOT NULL DEFAULT '{}'
);

-- Integration alerts. Stateful alerts stay open (ended NULL) until cleared; one-off events
-- (a new device joined, a backup failed) are stored with ended = started.
CREATE TABLE IF NOT EXISTS alerts (
    id      INTEGER PRIMARY KEY,
    source  TEXT NOT NULL,
    key     TEXT NOT NULL,
    level   TEXT NOT NULL,
    title   TEXT NOT NULL,
    body    TEXT NOT NULL DEFAULT '',
    started REAL NOT NULL,
    ended   REAL
);
CREATE INDEX IF NOT EXISTS alerts_source ON alerts(source, started);
CREATE INDEX IF NOT EXISTS alerts_key ON alerts(source, key, ended);

CREATE TABLE IF NOT EXISTS pve_resources (
    rid      TEXT PRIMARY KEY,          -- e.g. node/pve, lxc/101, qemu/200, storage/pve/local
    kind     TEXT NOT NULL,
    node     TEXT,
    vmid     INTEGER,
    name     TEXT,
    status   TEXT,
    cpu      REAL,
    maxcpu   REAL,
    mem      REAL,
    maxmem   REAL,
    disk     REAL,
    maxdisk  REAL,
    uptime   INTEGER,
    netin    REAL,
    netout   REAL,
    onboot   INTEGER,
    template INTEGER NOT NULL DEFAULT 0,
    extra    TEXT NOT NULL DEFAULT '{}',
    updated  REAL,
    muted    INTEGER NOT NULL DEFAULT 0,
    cpu_th   REAL,
    mem_th   REAL,
    disk_th  REAL
);
CREATE TABLE IF NOT EXISTS pve_metrics (
    rid    TEXT NOT NULL,
    ts     REAL NOT NULL,
    cpu    REAL,
    mem    REAL,
    disk   REAL,
    netin  REAL,
    netout REAL
);
CREATE INDEX IF NOT EXISTS pve_metrics_rid_ts ON pve_metrics(rid, ts);
CREATE INDEX IF NOT EXISTS pve_metrics_ts ON pve_metrics(ts);
CREATE TABLE IF NOT EXISTS pve_disks (
    rid        TEXT PRIMARY KEY,        -- disk/<node>/<serial>
    node       TEXT NOT NULL,
    devpath    TEXT,
    model      TEXT,
    serial     TEXT,
    vendor     TEXT,
    type       TEXT,                    -- hdd, ssd, nvme, usb, unknown
    size       REAL,
    health     TEXT,                    -- SMART overall health: PASSED, OK, FAILED, UNKNOWN
    wearout    INTEGER,                 -- SSD rated life left, %
    used       TEXT,
    rpm        INTEGER,
    temp       INTEGER,
    hours      INTEGER,
    counters   TEXT NOT NULL DEFAULT '{}',
    issues     TEXT NOT NULL DEFAULT '[]',
    smart      TEXT NOT NULL DEFAULT '{}',
    online     INTEGER NOT NULL DEFAULT 1,
    muted      INTEGER NOT NULL DEFAULT 0,
    first_seen REAL,
    updated    REAL
);

CREATE TABLE IF NOT EXISTS unifi_clients (
    mac           TEXT PRIMARY KEY,
    name          TEXT NOT NULL DEFAULT '',
    alias         TEXT NOT NULL DEFAULT '',
    hostname      TEXT NOT NULL DEFAULT '',
    vendor        TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    network       TEXT NOT NULL DEFAULT '',
    usual_network TEXT NOT NULL DEFAULT '',
    ssid          TEXT NOT NULL DEFAULT '',
    wired         INTEGER NOT NULL DEFAULT 0,
    uplink        TEXT NOT NULL DEFAULT '',
    online        INTEGER NOT NULL DEFAULT 0,
    known         INTEGER NOT NULL DEFAULT 0,
    watch         INTEGER NOT NULL DEFAULT 0,
    connected_at  REAL,
    first_seen    REAL,
    last_seen     REAL,
    hours         TEXT NOT NULL DEFAULT ''   -- 168 chars, '1' = seen online in that hour of the week
);
CREATE TABLE IF NOT EXISTS unifi_devices (
    id      TEXT PRIMARY KEY,
    name    TEXT,
    model   TEXT,
    mac     TEXT,
    ip      TEXT,
    state   TEXT,
    updated REAL
);

-- AdGuard Home query log, rolled up. client is a UniFi MAC when the IP maps to one, otherwise the IP.
CREATE TABLE IF NOT EXISTS dns_hourly (
    client  TEXT NOT NULL,
    hour    INTEGER NOT NULL,           -- unix time // 3600
    total   INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (client, hour)
);
CREATE INDEX IF NOT EXISTS dns_hourly_hour ON dns_hourly(hour);
CREATE TABLE IF NOT EXISTS dns_domains (
    client    TEXT NOT NULL,
    day       INTEGER NOT NULL,         -- unix time // 86400
    domain    TEXT NOT NULL,
    total     INTEGER NOT NULL DEFAULT 0,
    blocked   INTEGER NOT NULL DEFAULT 0,
    last_seen REAL,
    PRIMARY KEY (client, day, domain)
);
CREATE INDEX IF NOT EXISTS dns_domains_day ON dns_domains(day);
CREATE TABLE IF NOT EXISTS dns_clients (
    client    TEXT PRIMARY KEY,
    ip        TEXT,
    name      TEXT NOT NULL DEFAULT '',
    last_seen REAL
);

-- IPAM: what you record. Observed addresses come from the integrations and ipam_scan.
CREATE TABLE IF NOT EXISTS ipam_vlans (
    id          INTEGER PRIMARY KEY,
    vid         INTEGER NOT NULL UNIQUE,
    name        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'manual'
);
CREATE TABLE IF NOT EXISTS ipam_subnets (
    id           INTEGER PRIMARY KEY,
    cidr         TEXT NOT NULL UNIQUE,
    name         TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    location     TEXT NOT NULL DEFAULT '',
    vlan_id      INTEGER REFERENCES ipam_vlans(id) ON DELETE SET NULL,
    gateway      TEXT NOT NULL DEFAULT '',
    dns          TEXT NOT NULL DEFAULT '[]',
    domain       TEXT NOT NULL DEFAULT '',
    dhcp_start   TEXT NOT NULL DEFAULT '',
    dhcp_end     TEXT NOT NULL DEFAULT '',
    scan_enabled INTEGER NOT NULL DEFAULT 0,
    last_scan    REAL,
    source       TEXT NOT NULL DEFAULT 'manual',  -- manual or unifi
    source_id    TEXT,
    created      REAL,
    updated      REAL
);
CREATE TABLE IF NOT EXISTS ipam_addresses (
    id          INTEGER PRIMARY KEY,
    subnet_id   INTEGER NOT NULL REFERENCES ipam_subnets(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'static',  -- static, reserved, dhcp, infrastructure
    hostname    TEXT NOT NULL DEFAULT '',
    mac         TEXT NOT NULL DEFAULT '',
    dns_name    TEXT NOT NULL DEFAULT '',
    owner       TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created     REAL,
    updated     REAL,
    UNIQUE (subnet_id, ip)
);
CREATE TABLE IF NOT EXISTS ipam_scan (
    ip    TEXT PRIMARY KEY,
    alive INTEGER NOT NULL DEFAULT 0,
    rtt   REAL,
    ptr   TEXT NOT NULL DEFAULT '',
    ts    REAL
);

-- Slow-changing facts gathered by the integrations for the Optimise tab, one JSON blob per source.
CREATE TABLE IF NOT EXISTS surveys (
    source  TEXT PRIMARY KEY,
    data    TEXT NOT NULL DEFAULT '{}',
    updated REAL
);
-- Optimise recommendations the user has hidden. until NULL = for good.
CREATE TABLE IF NOT EXISTS opt_dismissed (
    id    TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    until REAL
);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires REAL NOT NULL);
"""

# Columns added after the first release: (table, column, definition). Applied if missing.
MIGRATIONS = [
    ('monitors', 'dns_server', "TEXT NOT NULL DEFAULT ''"),
    ('monitors', 'record_type', "TEXT NOT NULL DEFAULT 'A'"),
]


class DB:
    def __init__(self, path):
        self.path = path
        self._local = threading.local()
        self.conn().executescript(SCHEMA)
        for table, column, definition in MIGRATIONS:
            if column not in {r['name'] for r in self.all(f'PRAGMA table_info({table})')}:
                self.run(f'ALTER TABLE {table} ADD COLUMN {column} {definition}')

    def conn(self):
        c = getattr(self._local, 'conn', None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('PRAGMA synchronous=NORMAL')
            c.execute('PRAGMA foreign_keys=ON')
            self._local.conn = c
        return c

    def all(self, sql, args=()):
        return [dict(r) for r in self.conn().execute(sql, args)]

    def one(self, sql, args=()):
        r = self.conn().execute(sql, args).fetchone()
        return dict(r) if r else None

    def run(self, sql, args=()):
        return self.conn().execute(sql, args).lastrowid

    @contextmanager
    def tx(self):
        c = self.conn()
        c.execute('BEGIN IMMEDIATE')
        try:
            yield c
        except BaseException:
            c.execute('ROLLBACK')
            raise
        c.execute('COMMIT')

    def get_setting(self, key, default=None):
        r = self.one('SELECT value FROM settings WHERE key=?', (key,))
        return r['value'] if r else default

    def set_setting(self, key, value):
        self.run('INSERT INTO settings(key, value) VALUES(?, ?) '
                 'ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))
