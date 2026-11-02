"""Probe implementations. Each returns (ok, latency_ms, message)."""
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from . import __version__

TYPES = ('http', 'tcp', 'ping', 'dns')
USER_AGENT = f'don-watcher/{__version__} (self-hosted uptime monitor)'
MAX_BODY = 1024 * 1024


def run(m):
    fn = {'http': check_http, 'tcp': check_tcp, 'ping': check_ping, 'dns': check_dns}[m['type']]
    try:
        return fn(m)
    except Exception as e:  # any probe failure is a "down" result, never a crash
        return False, None, describe(e)


def display_target(m):
    if m['type'] == 'tcp':
        return f"{m['target']}:{m['port']}"
    if m['type'] == 'dns' and m['dns_server']:
        return f"{m['target']} @ {m['dns_server']}"
    return m['target']


def describe(e):
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        e = e.reason
    if isinstance(e, (socket.timeout, TimeoutError, subprocess.TimeoutExpired)):
        msg = 'Timed out'
    elif isinstance(e, ConnectionRefusedError):
        msg = 'Connection refused'
    elif isinstance(e, socket.gaierror):
        msg = 'DNS lookup failed'
    elif isinstance(e, ssl.SSLCertVerificationError):
        msg = f'TLS certificate error: {e.verify_message}'
    elif isinstance(e, ssl.SSLError):
        msg = f'TLS error: {e.reason or e}'
    elif isinstance(e, OSError) and e.strerror:
        msg = e.strerror
    else:
        msg = str(e) or type(e).__name__
    return msg[:200]


def status_ok(code, spec):
    for part in (spec or '200-399').split(','):
        part = part.strip()
        if '-' in part:
            lo, hi = part.split('-', 1)
            if int(lo) <= code <= int(hi):
                return True
        elif part and int(part) == code:
            return True
    return False


def check_http(m):
    ctx = ssl.create_default_context()
    if m['ignore_tls']:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(m['target'], method=m['method'] or 'GET',
                                 headers={'User-Agent': USER_AGENT, 'Accept': '*/*'})
    t0 = time.perf_counter()
    try:
        resp = urllib.request.urlopen(req, timeout=m['timeout'], context=ctx)
    except urllib.error.HTTPError as e:
        resp = e  # non-2xx still carries a status we may accept (e.g. 401)
    ms = (time.perf_counter() - t0) * 1000
    with resp:
        code = resp.getcode()
        body = b''
        if m['keyword'] and m['method'] != 'HEAD':
            try:
                body = resp.read(MAX_BODY)
            except Exception:
                pass
    if not status_ok(code, m['expected_status']):
        return False, ms, f'HTTP {code}'
    if m['keyword']:
        found = m['keyword'] in body.decode('utf-8', 'replace')
        if found and m['invert_keyword']:
            return False, ms, f'Keyword "{m["keyword"]}" found'
        if not found and not m['invert_keyword']:
            return False, ms, f'Keyword "{m["keyword"]}" not found'
    return True, ms, f'HTTP {code}'


def check_tcp(m):
    port = int(m['port'] or 0)
    t0 = time.perf_counter()
    with socket.create_connection((m['target'], port), timeout=m['timeout']):
        pass
    return True, (time.perf_counter() - t0) * 1000, f'Port {port} open'


def check_ping(m):
    t = int(m['timeout'])
    if sys.platform == 'win32':
        cmd = ['ping', '-n', '1', '-w', str(t * 1000), m['target']]
    else:
        cmd = ['ping', '-n', '-c', '1', '-W', str(t), m['target']]
    t0 = time.perf_counter()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=t + 5)
    except FileNotFoundError:
        return False, None, 'ping is not installed'
    ms = (time.perf_counter() - t0) * 1000
    out = p.stdout
    if p.returncode != 0 or 'ttl=' not in out.lower():
        last = [ln.strip() for ln in (out + p.stderr).splitlines() if ln.strip()]
        reason = next((ln for ln in last if 'unreachable' in ln.lower() or 'unknown host' in ln.lower()), '')
        return False, None, reason[:200] or 'No reply'
    match = re.search(r'time[=<]\s*([\d.]+)\s*ms', out)
    return True, float(match.group(1)) if match else ms, 'Reply received'


def check_dns(m):
    rtype = m['record_type'] or 'A'
    server = (m['dns_server'] or '').strip()
    t0 = time.perf_counter()
    if server:
        rcode, addrs = dns_query(server, int(m['port'] or 53), m['target'], rtype, m['timeout'])
        ms = (time.perf_counter() - t0) * 1000
        if rcode:
            return False, ms, f'{server} answered {RCODES.get(rcode, f"RCODE {rcode}")}'
    else:
        family = socket.AF_INET6 if rtype == 'AAAA' else socket.AF_INET
        addrs = [i[4][0] for i in socket.getaddrinfo(m['target'], None, family)]
        ms = (time.perf_counter() - t0) * 1000
    addrs = sorted(set(addrs))
    if not addrs:
        return False, ms, f'No {rtype} records'
    expected = m['keyword'].strip()
    if expected and expected not in addrs:
        return False, ms, f'Resolved to {", ".join(addrs)} (expected {expected})'[:200]
    return True, ms, ', '.join(addrs[:4])


RCODES = {1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}
QTYPES = {'A': 1, 'AAAA': 28}


def _skip_name(data, off):
    while True:
        length = data[off]
        if length == 0:
            return off + 1
        if length & 0xC0 == 0xC0:  # compression pointer
            return off + 2
        off += length + 1


def dns_query(server, port, name, rtype, timeout):
    """Ask one DNS server directly over UDP. Returns (rcode, [addresses])."""
    qtype = QTYPES[rtype]
    tid = secrets.token_bytes(2)
    qname = b''.join(bytes([len(label)]) + label
                     for label in name.rstrip('.').encode('idna').split(b'.')) + b'\0'
    packet = tid + struct.pack('>HHHHH', 0x0100, 1, 0, 0, 0) + qname + struct.pack('>HH', qtype, 1)
    family = socket.AF_INET6 if ':' in server else socket.AF_INET
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.sendto(packet, (server, port))
        while True:
            s.settimeout(max(0.01, deadline - time.monotonic()))
            data, _ = s.recvfrom(4096)
            if data[:2] == tid:
                break
    flags, qdcount, ancount = struct.unpack('>HHH', data[2:8])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qdcount):
        off = _skip_name(data, off) + 4
    addrs = []
    af = socket.AF_INET6 if qtype == 28 else socket.AF_INET
    for _ in range(ancount):
        off = _skip_name(data, off)
        atype, _cls, _ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
        off += 10
        if atype == qtype:
            addrs.append(socket.inet_ntop(af, data[off:off + rdlen]))
        off += rdlen  # CNAMEs etc. are skipped; the final A/AAAA answers follow them
    return rcode, addrs


def cert_expiry(url, timeout):
    """Unix time the TLS certificate of an https:// URL expires."""
    u = urlparse(url)
    ctx = ssl.create_default_context()
    with socket.create_connection((u.hostname, u.port or 443), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=u.hostname) as t:
            cert = t.getpeercert()
    return ssl.cert_time_to_seconds(cert['notAfter'])
