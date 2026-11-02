"""Single admin password + server-side sessions."""
import hashlib
import hmac
import secrets
import time

ITERATIONS = 240_000
SESSION_TTL = 30 * 86400


def hash_password(pw):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, ITERATIONS)
    return f'pbkdf2_sha256${ITERATIONS}${salt.hex()}${digest.hex()}'


def verify_password(pw, stored):
    try:
        _, iterations, salt, digest = stored.split('$')
        calc = hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(calc.hex(), digest)
    except (ValueError, AttributeError):
        return False


def set_password(db, pw):
    db.set_setting('password', hash_password(pw))
    db.run('DELETE FROM sessions')


def _key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_session(db):
    token = secrets.token_urlsafe(32)
    db.run('INSERT INTO sessions(token, expires) VALUES(?, ?)', (_key(token), time.time() + SESSION_TTL))
    return token


def valid_session(db, token):
    if not token:
        return False
    r = db.one('SELECT expires FROM sessions WHERE token=?', (_key(token),))
    return bool(r and r['expires'] > time.time())


def end_session(db, token):
    db.run('DELETE FROM sessions WHERE token=?', (_key(token),))
