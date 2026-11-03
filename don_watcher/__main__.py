"""Entry point: `python3 -m don_watcher [serve|set-password]`.

Configuration comes from environment variables:
  DON_WATCHER_HOST            bind address (default 0.0.0.0)
  DON_WATCHER_PORT            port (default 8888)
  DON_WATCHER_DATA            data directory holding don-watcher.db (default ./data)
  DON_WATCHER_RETENTION_DAYS  days of raw check history to keep (default 30)
  DON_WATCHER_LOG_LEVEL       DEBUG, INFO, WARNING (default INFO)
"""
import argparse
import getpass
import json
import logging
import os
import secrets
import sys

from . import adguard, auth, integrations, ipam, proxmox, unifi
from .db import DB

MODULES = {'proxmox': proxmox, 'unifi': unifi, 'adguard': adguard}


def main():
    p = argparse.ArgumentParser(prog='don-watcher', description='Self-hosted uptime monitor')
    sub = p.add_subparsers(dest='cmd')
    sub.add_parser('serve', help='run the server (default)')
    sp = sub.add_parser('set-password', help='set the admin password')
    sp.add_argument('--random', action='store_true', help='generate a password and print it')
    sp.add_argument('--if-unset', action='store_true', help='do nothing if a password already exists')
    si = sub.add_parser('set-integration', help='configure an integration from JSON on stdin')
    si.add_argument('type', choices=sorted(MODULES))
    args = p.parse_args()

    logging.basicConfig(level=os.environ.get('DON_WATCHER_LOG_LEVEL', 'INFO').upper(),
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    data = os.environ.get('DON_WATCHER_DATA', 'data')
    os.makedirs(data, exist_ok=True)
    db_path = os.path.join(data, 'don-watcher.db')
    legacy = os.path.join(data, 'upwatch.db')  # file name before the rebrand
    if not os.path.exists(db_path) and os.path.exists(legacy):
        for suffix in ('', '-wal', '-shm'):
            if os.path.exists(legacy + suffix):
                os.replace(legacy + suffix, db_path + suffix)
    db = DB(db_path)

    if args.cmd == 'set-password':
        if args.if_unset and db.get_setting('password'):
            return
        if args.random:
            pw = secrets.token_urlsafe(12)
            print(pw)
        else:
            pw = getpass.getpass('New admin password: ')
            if pw != getpass.getpass('Repeat: '):
                sys.exit('Passwords do not match')
            if len(pw) < 8:
                sys.exit('Use at least 8 characters')
        auth.set_password(db, pw)
        return

    if args.cmd == 'set-integration':
        row = db.one('SELECT config FROM integrations WHERE type=?', (args.type,))
        existing = json.loads(row['config']) if row else {}
        try:
            raw = json.loads(sys.stdin.buffer.read().decode('utf-8-sig'))
            cfg = integrations.clean_config(MODULES[args.type], raw, existing)
        except ValueError as e:
            sys.exit(f'Invalid config: {e}')
        integrations.save_config(db, args.type, cfg)
        print(f'{args.type} integration saved')
        return

    from .engine import Engine
    from .web import serve

    if not db.get_setting('password'):
        pw = secrets.token_urlsafe(12)
        auth.set_password(db, pw)
        logging.warning('No admin password was set - generated one: %s', pw)

    engine = Engine(db, retention_days=int(os.environ.get('DON_WATCHER_RETENTION_DAYS', 30)))
    engine.start()
    manager = integrations.Integrations(db, MODULES)
    manager.start()
    ipam.start_scheduler(db)
    serve(db, engine, manager, os.environ.get('DON_WATCHER_HOST', '0.0.0.0'), int(os.environ.get('DON_WATCHER_PORT', 8888)))


if __name__ == '__main__':
    main()
