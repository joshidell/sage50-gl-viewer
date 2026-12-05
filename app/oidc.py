"""Google OIDC (authorization code + PKCE), stdlib only. id_token verified via Google tokeninfo."""
import os, json, time, base64, hashlib, secrets, urllib.parse, urllib.request

CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '')
CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '')
HD = os.environ.get('ALLOWED_HD', 'example.com').lower()
ALLOWED = {e.strip().lower() for e in os.environ.get('ALLOWED_EMAILS', '').split(',') if e.strip()}
AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_URL = os.environ.get('GOOGLE_TOKEN_URL', 'https://oauth2.googleapis.com/token')
TOKENINFO_URL = os.environ.get('GOOGLE_TOKENINFO_URL', 'https://oauth2.googleapis.com/tokeninfo')
ISS = ('accounts.google.com', 'https://accounts.google.com')

class Denied(Exception):
    """Login refused; str(e) is a log reason, .email the identity if known."""
    def __init__(self, reason, email=''): super().__init__(reason); self.email = email

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def start(redirect_uri):
    """Return (url, flow) where flow = {state, nonce, verifier, redirect_uri, exp}."""
    f = {'state': secrets.token_urlsafe(32), 'nonce': secrets.token_urlsafe(32),
         'verifier': secrets.token_urlsafe(64), 'redirect_uri': redirect_uri, 'exp': time.time() + 600}
    q = {'client_id': CLIENT_ID, 'response_type': 'code', 'scope': 'openid email profile',
         'redirect_uri': redirect_uri, 'state': f['state'], 'nonce': f['nonce'],
         'code_challenge': b64u(hashlib.sha256(f['verifier'].encode()).digest()),
         'code_challenge_method': 'S256', 'hd': HD, 'prompt': 'select_account'}
    return AUTH_URL + '?' + urllib.parse.urlencode(q), f

def _post(url, data):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(),
                                 headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=15) as r: return json.load(r)

def finish(code, flow):
    """Exchange code, verify id_token, enforce policy. Returns lowercase email or raises Denied."""
    try:
        tok = _post(TOKEN_URL, {'code': code, 'client_id': CLIENT_ID, 'client_secret': CLIENT_SECRET,
                                'redirect_uri': flow['redirect_uri'], 'grant_type': 'authorization_code',
                                'code_verifier': flow['verifier']})
    except Exception as e: raise Denied('TOKEN_EXCHANGE_FAILED %s' % type(e).__name__)
    idt = tok.get('id_token')
    if not idt: raise Denied('NO_ID_TOKEN')
    try:
        with urllib.request.urlopen(TOKENINFO_URL + '?' + urllib.parse.urlencode({'id_token': idt}), timeout=15) as r:
            c = json.load(r)
    except Exception as e: raise Denied('TOKENINFO_FAILED %s' % type(e).__name__)
    return check_claims(c, flow)

def check_claims(c, flow, now=None):
    now = now or time.time()
    email = str(c.get('email', '')).lower()
    if c.get('aud') != CLIENT_ID: raise Denied('BAD_AUD', email)
    if c.get('iss') not in ISS: raise Denied('BAD_ISS', email)
    try: exp = int(c.get('exp', 0))
    except Exception: exp = 0
    if exp < now: raise Denied('TOKEN_EXPIRED', email)
    if not secrets.compare_digest(str(c.get('nonce', '')), flow['nonce']): raise Denied('BAD_NONCE', email)
    if str(c.get('email_verified', '')).lower() != 'true': raise Denied('EMAIL_NOT_VERIFIED', email)
    if str(c.get('hd', '')).lower() != HD: raise Denied('WRONG_DOMAIN hd=%s' % c.get('hd', ''), email)
    if email not in ALLOWED: raise Denied('NOT_ALLOWLISTED', email)
    return email
