"""Auth helpers: TOTP (RFC 6238), lockouts, audit log, 2FA store. Stdlib only."""
import os, time, hmac, hashlib, secrets, base64, struct, json, threading, datetime, urllib.parse
try:
    from zoneinfo import ZoneInfo; ET = ZoneInfo(os.environ.get('TZ') or 'UTC')
except Exception: ET = None

CONFIG = os.environ.get('CONFIG_DIR', '/config')
TOTP_FILE = lambda: os.path.join(CONFIG, 'totp.json')
LOG_FILE = lambda: os.path.join(CONFIG, 'auth.log')
L = threading.RLock()

# ---- TOTP ----
def new_secret(): return base64.b32encode(secrets.token_bytes(20)).decode()
def hotp(secret, counter):
    k = base64.b32decode(secret + '=' * (-len(secret) % 8))
    d = hmac.new(k, struct.pack('>Q', counter), hashlib.sha1).digest()
    o = d[-1] & 15
    return '%06d' % ((struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 1000000)
def totp_match(secret, code, now=None):
    """Return matched time-step (within +/-1) or None."""
    code = ''.join(code.split())
    if len(code) != 6 or not code.isdigit(): return None
    t = int((now if now is not None else time.time()) // 30)
    hit = None
    for s in (t - 1, t, t + 1):
        if hmac.compare_digest(hotp(secret, s), code): hit = s
    return hit
def otpauth_uri(secret, user, issuer='Sage GL Viewer'):
    lab = urllib.parse.quote('%s:%s' % (issuer, user))
    return 'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30' % (lab, secret, urllib.parse.quote(issuer))

def qr_svg(text):
    import qrcodegen
    q = qrcodegen.QrCode.encode_text(text, qrcodegen.QrCode.Ecc.MEDIUM)
    n, b = q.get_size(), 4
    parts = ['M%d,%dh1v1h-1z' % (x + b, y + b) for y in range(n) for x in range(n) if q.get_module(x, y)]
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="260" height="260" shape-rendering="crispEdges">'
            '<rect width="100%%" height="100%%" fill="#fff"/><path d="%s" fill="#000"/></svg>') % (n + 2 * b, n + 2 * b, ''.join(parts))

# ---- store ----
def _all():
    try:
        with open(TOTP_FILE()) as f: d = json.load(f)
    except FileNotFoundError: return {'users': {}}
    if 'users' not in d: d = {'users': {'_legacy': d}}   # old single-user format
    return d
def load(user):
    """Per-user TOTP record (keyed by lowercase email) or None."""
    return _all()['users'].get(user.lower())
def save(user, rec, create=False):
    with L:
        d = _all()
        if create and user.lower() in d['users']: raise FileExistsError('2FA already enrolled')
        d['users'][user.lower()] = rec; _write(d)
def _write(d):
    p = TOTP_FILE(); tmp = p + '.tmp'
    with L:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f: json.dump(d, f)
        os.chmod(tmp, 0o600); os.replace(tmp, p)
def hash_rc(c): return hashlib.sha256(('sage-gl-rc:' + c.replace('-', '').upper()).encode()).hexdigest()
def new_recovery():
    a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    return ['%s-%s' % tuple(''.join(secrets.choice(a) for _ in range(5)) for _ in range(2)) for _ in range(8)]

def verify_second(user, code):
    """Check user's TOTP (no reuse) or a recovery code (consumed). Returns 'totp'/'recovery'/None."""
    with L:
        d = load(user)
        if not d: return None
        s = totp_match(d['secret'], code)
        if s is not None:
            if s <= d.get('last_step', -1): return None     # reuse within window
            d['last_step'] = s; save(user, d); return 'totp'
        h = hash_rc(code.strip())
        for i, x in enumerate(d.get('recovery', [])):
            if hmac.compare_digest(x, h):
                d['recovery'].pop(i); save(user, d); return 'recovery'
        return None

# ---- lockouts ----
IP_MAX, IP_WIN = 5, 900
G_MAX, G_WIN, G_LOCK = 10, 1800, 1800
FAILS = {}; GFAILS = []; STATE = {'glock': 0}
def locked(ip, now=None):
    now = now or time.time()
    with L:
        FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < IP_WIN]
        if STATE['glock'] > now: return 'account'
        if len(FAILS[ip]) >= IP_MAX: return 'ip'
        return None
def fail(ip, now=None):
    now = now or time.time()
    with L:
        FAILS.setdefault(ip, []).append(now)
        GFAILS[:] = [t for t in GFAILS if now - t < G_WIN] + [now]
        if len(GFAILS) >= G_MAX and STATE['glock'] <= now:
            STATE['glock'] = now + G_LOCK; GFAILS.clear(); audit(ip, 'ACCOUNT_LOCKED_30MIN')
        elif len(FAILS[ip]) == IP_MAX: audit(ip, 'IP_LOCKED_15MIN')
def clear(ip):
    with L: FAILS.pop(ip, None)

def audit(ip, outcome):
    ts = datetime.datetime.now(ET).strftime('%Y-%m-%d %H:%M:%S %Z') if ET else time.strftime('%Y-%m-%d %H:%M:%S')
    line = '%s ip=%s %s\n' % (ts, ip, outcome)
    print('AUTH ' + line.strip(), flush=True)
    try:
        with L:
            fd = os.open(LOG_FILE(), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, 'a') as f: f.write(line)
    except OSError as e: print('audit log write failed: %s' % e, flush=True)
