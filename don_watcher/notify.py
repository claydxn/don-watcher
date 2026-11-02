"""Notification channels: Discord, Slack, Telegram, ntfy, Gotify, email and plain webhooks."""
import base64
import json
import logging
import smtplib
import ssl
import threading
import time
import urllib.request
from email.message import EmailMessage

from . import __version__

log = logging.getLogger('don_watcher.notify')

FIELDS = {
    'discord': ['url'],
    'slack': ['url'],
    'telegram': ['bot_token', 'chat_id'],
    'ntfy': ['url', 'token'],
    'gotify': ['url', 'token'],
    'email': ['host', 'port', 'security', 'username', 'password', 'sender', 'recipients'],
    'webhook': ['url'],
}
REQUIRED = {
    'discord': ['url'],
    'slack': ['url'],
    'telegram': ['bot_token', 'chat_id'],
    'ntfy': ['url'],
    'gotify': ['url', 'token'],
    'email': ['host', 'recipients'],
    'webhook': ['url'],
}
ICON = {'down': '\U0001F534', 'up': '\U0001F7E2', 'cert': '\U0001F7E0', 'warn': '\U0001F7E0',
        'info': '\U0001F535', 'test': '\U0001F514'}
NTFY_TAGS = {'down': 'rotating_light', 'up': 'white_check_mark', 'cert': 'warning', 'warn': 'warning',
             'info': 'information_source', 'test': 'bell'}


def fmt_duration(sec):
    sec = int(sec)
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f'{d}d {h}h'
    if h:
        return f'{h}h {m}m'
    return f'{m}m {s}s' if m else f'{s}s'


def render(e):
    kind, name = e['kind'], e.get('monitor', '')
    if kind == 'alert':  # Proxmox / UniFi integrations supply their own wording
        return e['title'], e.get('body', '')
    if kind == 'down':
        return f'{name} is DOWN', f"{e['target']}\nReason: {e['message']}"
    if kind == 'up':
        return f'{name} is back UP', f"{e['target']}\nWas down for {fmt_duration(e['duration'])}"
    if kind == 'cert':
        return f"{name}: TLS certificate expires in {e['days']} days", e['target']
    return 'don-watcher test notification', 'If you can read this, the channel works.'


def _post(url, data, headers):
    req = urllib.request.Request(url, data=data, method='POST',
                                 headers={'User-Agent': f'don-watcher/{__version__}', **headers})
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()


def _post_json(url, payload, headers=None):
    _post(url, json.dumps(payload).encode(), {'Content-Type': 'application/json', **(headers or {})})


def _header_safe(s):
    try:
        s.encode('latin-1')
        return s
    except UnicodeEncodeError:
        return '=?UTF-8?B?' + base64.b64encode(s.encode()).decode() + '?='


def send(ntype, cfg, event):
    title, body = render(event)
    kind = event.get('level') or event['kind']
    icon = ICON[kind]
    if ntype == 'webhook':
        _post_json(cfg['url'], dict(event, title=title, text=body))
    elif ntype == 'discord':
        _post_json(cfg['url'], {'content': f'{icon} **{title}**\n{body}'})
    elif ntype == 'slack':
        _post_json(cfg['url'], {'text': f'{icon} *{title}*\n{body}'})
    elif ntype == 'telegram':
        _post_json(f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage",
                   {'chat_id': cfg['chat_id'], 'text': f'{icon} {title}\n{body}',
                    'disable_web_page_preview': True})
    elif ntype == 'ntfy':
        headers = {'Title': _header_safe(title), 'Tags': NTFY_TAGS[kind],
                   'Priority': 'high' if kind in ('down', 'warn') else 'default'}
        if cfg.get('token'):
            headers['Authorization'] = f"Bearer {cfg['token']}"
        _post(cfg['url'], body.encode(), headers)
    elif ntype == 'gotify':
        _post_json(cfg['url'].rstrip('/') + '/message',
                   {'title': title, 'message': body, 'priority': 8 if kind == 'down' else 5},
                   {'X-Gotify-Key': cfg['token']})
    elif ntype == 'email':
        _send_email(cfg, f'{icon} {title}', body)
    else:
        raise ValueError(f'Unknown notifier type {ntype}')


def _send_email(cfg, subject, body):
    security = cfg.get('security') or 'starttls'
    port = int(cfg.get('port') or (465 if security == 'ssl' else 587))
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = cfg.get('sender') or cfg.get('username') or 'don-watcher@localhost'
    msg['To'] = cfg['recipients']
    msg.set_content(f"{body}\n\n{time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    ctx = ssl.create_default_context()
    if security == 'ssl':
        smtp = smtplib.SMTP_SSL(cfg['host'], port, timeout=20, context=ctx)
    else:
        smtp = smtplib.SMTP(cfg['host'], port, timeout=20)
    with smtp:
        if security == 'starttls':
            smtp.starttls(context=ctx)
        if cfg.get('username'):
            smtp.login(cfg['username'], cfg.get('password', ''))
        smtp.send_message(msg)


def dispatch(db, event):
    """Fan an event out to every enabled channel in the background."""
    channels = db.all('SELECT * FROM notifiers WHERE enabled=1')
    if not channels:
        return

    def work():
        for n in channels:
            try:
                send(n['type'], json.loads(n['config']), event)
            except Exception as e:
                log.warning('notification via %r failed: %s', n['name'], e)

    threading.Thread(target=work, name='notify', daemon=True).start()
