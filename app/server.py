"""Sage 50 GL viewer - read-only. Stdlib only."""
import os, json, time, hmac, hashlib, secrets, datetime, html, threading, urllib.parse, traceback
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
import sagegl, xlsx, ssl, oidc

DATA = os.environ.get('DATA_DIR', '/data')
PORT = int(os.environ.get('PORT', '30400'))
USER = os.environ.get('APP_USER', 'admin')
PWHASH = os.environ.get('PASSWORD_HASH', '')   # pbkdf2_sha256$iters$salt_hex$hash_hex
import auth
def flag(n, d): return os.environ.get(n, d).strip().lower() in ('1', 'true', 'yes', 'on')
LOCAL_PW = flag('LOCAL_PASSWORD_LOGIN', 'false') and bool(PWHASH)
REQUIRE_TOTP = flag('REQUIRE_TOTP', 'false')
GOOGLE = bool(oidc.CLIENT_ID and oidc.CLIENT_SECRET)
TLS_PORT = int(os.environ.get('TLS_PORT', '0') or 0)          # 0 = no TLS listener (dev)
HTTP_MODE = os.environ.get('HTTP_MODE', 'app' if not TLS_PORT else 'redirect')   # app | redirect | off
TLS_DIR = os.environ.get('TLS_DIR', os.path.join(auth.CONFIG, 'tls'))
# Allowed public base URLs, e.g. https://sage-gl.example.com:30401 ; Host header picks one.
PUBLIC_URLS = [u.strip().rstrip('/') for u in os.environ.get('PUBLIC_URLS', '').split(',') if u.strip()]
SECURE = bool(TLS_PORT) or flag('COOKIE_SECURE', 'false')
OAUTH = {}
SESS_TTL, IDLE = 8 * 3600, 1800
PEND_TTL, PEND_TRIES = 300, 5
SESSIONS = {}; PENDING = {}; LOCK = threading.Lock()

def check_pw(u, p):
    if not PWHASH: return False
    _, it, salt, h = PWHASH.split('$')
    d = hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), int(it)).hex()
    return hmac.compare_digest(d, h) & hmac.compare_digest(u.encode(), USER.encode())

def sess_valid(s, now):
    return bool(s) and now - s['created'] < SESS_TTL and now - s['last'] < IDLE

CSS = """.dnote{background:#fff7e6;color:#7a4b00;border:1px solid #f5d38a;border-radius:6px;padding:6px 10px;font-size:13px}
:root{--bg:#f6f7f9;--fg:#1c2330;--mut:#667085;--card:#fff;--line:#e4e7ec;--head:#f2f4f7;--stripe:#fafbfc;--acc:#2563eb;--hdr:#111827;--ok:#067647;--err:#b42318}
span.mut{color:var(--mut);font-size:.9em}
[data-theme=dark]{--bg:#0f1218;--fg:#e6e8ec;--mut:#98a2b3;--card:#171b23;--line:#2a303b;--head:#1e232d;--stripe:#1a1e27;--acc:#60a5fa;--hdr:#0b0d12;--ok:#4ade80;--err:#f87171}
*{box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;margin:0;background:var(--bg);color:var(--fg);font-size:14px;line-height:1.45}
header{background:var(--hdr);color:#fff;padding:8px 14px;display:flex;flex-wrap:nowrap;white-space:nowrap;gap:10px;font-size:14px;align-items:center;position:sticky;top:0;z-index:5}
header a{color:#e5e7eb;text-decoration:none}header a:hover{color:#fff}header .co{font-weight:600;color:#fff}header .cc{font:12px ui-monospace,monospace;color:#9ca3af;margin-left:4px}header .sw{font-size:12px;border:1px solid #374151;border-radius:6px;padding:2px 8px;color:#cbd5e1}header [data-tgl]{padding:2px 6px;font-size:13px;line-height:1}header .lo{background:none;border:0;color:#cbd5e1;padding:2px 4px;cursor:pointer;font-size:13px}header .lo:hover{color:#fff;text-decoration:underline}header .who{color:#cbd5e1}nav.sec{display:flex;gap:2px;margin-left:4px}nav.sec a{padding:5px 8px;border-radius:6px}nav.sec a.on{background:var(--acc);color:#0b1220;font-weight:700}nav.sec a:not(.on):hover{background:#1f2937}.crumbs{font-size:13px;margin:0 0 10px}.sp{flex:1}
main{padding:20px;max-width:1300px;margin:0 auto}h2{font-weight:600;letter-spacing:-.01em;margin:.2em 0 .6em}a{color:var(--acc)}
.cards{display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));max-width:1100px;margin-top:14px}.card{display:flex;flex-direction:column;gap:12px;padding:20px;background:var(--card);border:1px solid var(--line);border-radius:14px;color:var(--fg);text-decoration:none;box-shadow:0 1px 3px rgba(0,0,0,.06);transition:transform .15s,box-shadow .15s,border-color .15s}.card:hover{transform:translateY(-3px);box-shadow:0 10px 24px rgba(0,0,0,.14);border-color:var(--acc);text-decoration:none}.badge{width:48px;height:48px;border-radius:12px;display:grid;place-items:center;font-weight:800;font-size:18px;color:#fff;background:linear-gradient(135deg,var(--acc),#7c3aed)}.cbody{display:flex;flex-direction:column;gap:4px}.cbody b{font-size:18px}.code{font-family:ui-monospace,monospace;font-size:12px;color:var(--mut)}.cmeta{display:flex;flex-wrap:wrap;gap:4px 12px;font-size:13px;color:var(--mut);margin-top:4px}.cta{margin-top:auto;font-weight:600;color:var(--acc)}.stmt{max-width:760px}.stmt td{padding:6px 12px}.stmt .sh td{font-weight:700;padding-top:14px;border-bottom:1px solid var(--line);background:var(--head)}.stmt .sa td:first-child{padding-left:28px}.stmt .ss td{font-weight:600;border-top:1px solid var(--line)}.stmt .st td{font-weight:800;border-top:2px solid var(--fg);font-size:15px}.stmt a{color:inherit}.stmt a:hover{color:var(--acc)}.tw.long{max-height:none;overflow:visible}.summ{position:sticky;top:44px;z-index:4;display:flex;flex-wrap:wrap;gap:6px 22px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 16px;margin:8px 0;box-shadow:0 2px 6px rgba(0,0,0,.08)}.tw{overflow:auto;max-height:75vh;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:13.5px}td,th{padding:7px 12px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--head);font-weight:600;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.03em;z-index:1}
tbody tr:nth-child(even){background:var(--stripe)}tbody tr:hover{background:color-mix(in srgb,var(--acc) 8%,transparent)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;font-feature-settings:"tnum"}tfoot td{background:var(--head);font-weight:700;border-top:2px solid var(--line);color:var(--fg)}.cb{font-weight:800;font-size:1.05em;color:var(--fg)}
.box{background:var(--card);border:1px solid var(--line);padding:20px;border-radius:10px;max-width:520px}.err{color:var(--err)}.ok{color:var(--ok)}form.inline{display:inline}
form{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 12px}input,select,button{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
button{cursor:pointer}header button{background:transparent;color:#e5e7eb;border-color:#374151}.meta{color:var(--mut)}dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;max-width:700px}dt{color:var(--mut)}dd{margin:0}
a.gbtn{display:inline-block;background:#1a73e8;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600}
@media(max-width:640px){main{padding:12px}td,th{padding:6px 8px}header{padding:8px 12px}}"""
DETAIL_JS = "(function(){var tb=document.getElementById('rows');if(!tb)return;var more=document.getElementById('more'),prog=document.getElementById('prog');\nvar busy=false,next=+tb.dataset.next,n=+tb.dataset.n,co=tb.dataset.co;\nfunction fm(v){return v?v.toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}):''}\nfunction td(t,c){var e=document.createElement('td');if(c)e.className=c;e.textContent=t;return e}\nfunction load(){if(busy||next>=n||want)return;busy=true;fetch(tb.dataset.src+'&offset='+next,{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(j){add(j);busy=false;if(!(j.done||next>=n))check()}).catch(function(){busy=false;if(more)more.textContent='Could not load more rows - scroll to retry.'})}\nfunction add(j){\nvar f=document.createDocumentFragment();j.rows.forEach(function(r){var tr=document.createElement('tr');tr.appendChild(td(r[0]));\nvar c=document.createElement('td'),a=document.createElement('a');a.href='/c/'+co+'/entry?po='+r[1]+'&back='+encodeURIComponent(location.pathname+location.search);a.textContent=r[2]||'(no ref)';c.appendChild(a);tr.appendChild(c);\ntr.appendChild(td(r[3]));tr.appendChild(td(fm(r[4]),'n'));tr.appendChild(td(fm(r[5]),'n'));tr.appendChild(td(r[6]===0?'0.00':fm(r[6]),'n'));f.appendChild(tr)});\ntb.appendChild(f);next=j.next;if(prog)prog.textContent=Math.min(next,n)+' of '+n+' rows shown';\nif(j.done||next>=n){var ft=tb.parentNode.querySelector('tfoot');if(ft)ft.hidden=false;if(more)more.remove();io&&io.disconnect()}}\nfunction check(){if(more&&more.getBoundingClientRect().top<window.innerHeight+1500)load()}\nvar io=('IntersectionObserver' in window&&more)?new IntersectionObserver(function(es){if(es[0].isIntersecting)load()},{rootMargin:'1500px'}):null;if(io)io.observe(more);\nvar want=(history.state&&history.state.n)||0,wy=(history.state&&history.state.y)||0;if('scrollRestoration' in history)history.scrollRestoration='manual';\nvar st=null;function save(){try{history.replaceState({n:next,y:window.scrollY},'')}catch(e){}}\nfunction restore(){if(next<want&&next<n){busy=false;fetchTo();return}window.scrollTo(0,wy);want=0;save()}\nfunction fetchTo(){busy=true;fetch(tb.dataset.src+'&offset='+next+'&limit='+Math.min(5000,want-next),{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(j){add(j);restore()})}\nwindow.addEventListener('scroll',function(){if(!want){check();clearTimeout(st);st=setTimeout(save,150)}},{passive:true});\ndocument.addEventListener('click',function(ev){if(ev.target.closest&&ev.target.closest('#rows a'))save()},true);window.addEventListener('pagehide',save);\nif(want>next)fetchTo();else if(want){restore()}else check()})();".encode()
THEME_SRC = (b"(function(){var d=document.documentElement,t=null;try{t=localStorage.getItem('theme')}catch(e){}"
 b"if(t!=='dark'&&t!=='light')t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';d.dataset.theme=t;"
 b"document.addEventListener('DOMContentLoaded',function(){var b=document.querySelectorAll('[data-tgl]');"
 b"for(var i=0;i<b.length;i++)b[i].addEventListener('click',function(){var n=d.dataset.theme=='dark'?'light':'dark';"
 b"d.dataset.theme=n;try{localStorage.setItem('theme',n)}catch(e){}})})})();")
THEME_JS = '<script src="/theme.js?v=3"></script>'  # external file: CSP forbids inline scripts

NAMES = json.loads(os.environ.get('USER_NAMES', '{}') or '{}')   # optional {"email": "Short name"}
def short_name(email):
    e = (email or '').strip().lower()
    return NAMES.get(e) or (e.split('@')[0] if '@' in e else e)

def page(title, body, nav=True, comp=None, csrf='', who='', active=None, crumbs=None):
    n = ''
    if comp: title = '%s · %s' % (title, sagegl.display_name(comp))
    tb = '<button type=button data-tgl title="Light/dark mode" aria-label="Toggle light/dark mode">&#9680;</button>'
    if nav:
        c = ''
        if comp:
            qc = urllib.parse.quote(comp)
            c = '<span class=co title="%s">%s</span><a class=sw href="/" title="Switch company">Switch &#8644;</a><nav class=sec aria-label=Sections>%s</nav>' % (
                html.escape(comp), html.escape(sagegl.display_name(comp)), ''.join('<a href="/c/%s/%s"%s>%s</a>' % (qc, v, ' class=on aria-current=page' if v == active else '', t)
                for v, t in (('tb', 'Trial Balance'), ('pl', 'Profit &amp; Loss'), ('bs', 'Balance Sheet'), ('detail', 'Detail'), ('chart', 'Chart'))))
        if comp and sagegl.note(comp):
            body = '<p class=dnote role=note><b>Note:</b> %s</p>' % html.escape(sagegl.note(comp)) + body
        if crumbs:
            body = '<nav class=crumbs aria-label=Breadcrumb>%s</nav>' % ' <span class=mut>&rsaquo;</span> '.join(
                ('<a href="%s">%s</a>' % (html.escape(u), html.escape(t))) if u else '<span aria-current=page>%s</span>' % html.escape(t) for t, u in crumbs) + body
        n = '<header><a href="/"><b>Sage GL</b></a>%s<span class=sp></span><span class=who title="%s">%s</span>%s<form class=inline method=post action=/logout style="margin:0"><input type=hidden name=csrf value="%s"><button class=lo>Log out</button></form></header>' % (c, html.escape(who), html.escape(short_name(who)), tb, html.escape(csrf))
    else:
        n = '<div style="position:fixed;top:10px;right:12px">%s</div>' % tb
    return ('<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=color-scheme content="light dark"><title>%s · Sage GL</title>%s<style>%s</style></head><body>%s<main>%s</main></body></html>' % (html.escape(title), THEME_JS, CSS, n, body)).encode()

def money(v): return '' if not v else '{:,.2f}'.format(v)

def table(headers, rows, numcols=(), foot=None, raw=()):
    """raw: column indexes whose cell value is already-safe HTML."""
    h = ''.join('<th%s>%s</th>' % (' class=n' if i in numcols else '', html.escape(x)) for i, x in enumerate(headers))
    def cell(i, v):
        if isinstance(v, tuple): v = v[1]; return '<td class=n>%s</td>' % '{:,.2f}'.format(v)
        if i in numcols: return '<td class=n>%s</td>' % ('' if v is None else '0.00' if (i == len(headers) - 1 and v == 0) else money(v))
        return '<td>%s</td>' % (v if i in raw else html.escape(str(v)))
    b = ''.join('<tr>%s</tr>' % ''.join(cell(i, v) for i, v in enumerate(r)) for r in rows)
    def fcell(i, v):
        if i in numcols:
            if v is None: return '<td class=n></td>'
            if isinstance(v, tuple): return '<td class="n cb">%s</td>' % ('{:,.2f}'.format(v[1]))
            return '<td class=n>%s</td>' % (money(v) or '0.00')
        return '<td>%s</td>' % html.escape(str(v))
    frows = foot if foot and isinstance(foot[0], list) else ([foot] if foot else [])
    f = '<tfoot>%s</tfoot>' % ''.join('<tr>%s</tr>' % ''.join(fcell(i, v) for i, v in enumerate(r)) for r in frows) if frows else ''
    return '<div class=tw><table><thead><tr>%s</tr></thead><tbody>%s</tbody>%s</table></div>' % (h, b, f)

def stmt(rows, link):
    """rows: (kind, label, amount, account|None); kind h=heading a=account s=subtotal t=total. link(acc)->url."""
    out = []
    for k, lab, v, acc in rows:
        if k == 'h': out.append('<tr class=sh><td colspan=2>%s</td></tr>' % html.escape(lab)); continue
        amt = '' if v is None else ('{:,.2f}'.format(v) if v >= 0 else '(%s)' % '{:,.2f}'.format(-v))
        if acc: amt = '<a href="%s">%s</a>' % (html.escape(link(acc)), amt)
        out.append('<tr class=%s><td>%s</td><td class=n>%s</td></tr>' % ({'a': 'sa', 's': 'ss', 't': 'st'}[k], html.escape(lab), amt))
    return '<div class="tw stmt"><table><tbody>%s</tbody></table></div>' % ''.join(out)

JOURNALS = {0: 'General Journal', 1: 'Cash Receipts', 2: 'Cash Disbursements', 3: 'Sales / Invoice', 4: 'Purchases / Bill', 5: 'Payroll', 6: 'Inventory Adjustment', 7: 'Assembly', 8: 'Cost of Goods Sold'}

def pdate(s, default):
    try: return datetime.date.fromisoformat(s)
    except Exception: return default

class H(BaseHTTPRequestHandler):
    server_version = 'sage-gl'
    def log_message(self, fmt, *a): print('%s %s' % (self.address_string(), fmt % a), flush=True)
    def ip(self): return self.client_address[0]
    def redirect(self, loc, headers=None):
        hl = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        self.send(303, b'', headers=[('Location', loc)] + hl)
    csrf = ''
    def pg(self, title, body, **kw): return page(title, body, csrf=self.csrf, who=self.who() if self.csrf else '', **kw)
    def cookies(self):
        c = SimpleCookie()
        try: c.load(self.headers.get('Cookie', ''))
        except Exception: pass
        return {k: v.value for k, v in c.items()}
    def session(self):
        t = self.cookies().get('sgl'); now = time.time()
        with LOCK:
            s = SESSIONS.get(t)
            if sess_valid(s, now):
                s['last'] = now; self.sess = s; return t
            if s: SESSIONS.pop(t, None); auth.audit(self.ip(), 'SESSION_EXPIRED')
        return None
    def pending(self):
        t = self.cookies().get('sglp')
        with LOCK:
            p = PENDING.get(t)
            if p and p['exp'] > time.time(): return t, p
            PENDING.pop(t, None)
        return None, None
    def same_origin(self):
        host = self.headers.get('Host', '')
        for h in ('Origin', 'Referer'):
            v = self.headers.get(h)
            if v: return v != 'null' and urllib.parse.urlparse(v).netloc == host
        return True   # neither header sent: rely on token + SameSite=Strict
    def ck(self, name, val, age):
        # Lax (not Strict): the Google callback is a cross-site top-level redirect; CSRF tokens protect POSTs.
        return '%s=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=%d%s' % (name, val, age, '; Secure' if SECURE else '')
    def unck(self, name): return self.ck(name, '', 0)
    def base(self):
        """Public base URL matching the Host we were reached on (from allowlist), else None."""
        host = self.headers.get('Host', '').lower()
        for u in PUBLIC_URLS:
            if urllib.parse.urlparse(u).netloc.lower() == host: return u
        return None
    def who(self): return (getattr(self, 'sess', None) or {}).get('email', '-')
    def start_session(self, email, how):
        auth.clear(self.ip())
        st = secrets.token_urlsafe(32); now = time.time()
        with LOCK: SESSIONS[st] = {'created': now, 'last': now, 'csrf': secrets.token_urlsafe(32), 'email': email}
        auth.audit(self.ip(), 'LOGIN_SUCCESS email=%s (%s)' % (email, how))
        return st

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        f = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(min(n, 4096)).decode(errors='replace')).items()}
        ip, path = self.ip(), self.path
        tok = f.get('csrf', '')
        if path == '/login': exp = self.cookies().get('sglc', '')
        elif path in ('/login/code', '/login/enroll'): exp = (self.pending()[1] or {}).get('csrf', '')
        elif path == '/logout': exp = (SESSIONS.get(self.cookies().get('sgl')) or {}).get('csrf', '')
        else: return self.send(405, b'method not allowed', 'text/plain')
        if not self.same_origin() or not exp or not hmac.compare_digest(tok, exp):
            auth.audit(ip, 'CSRF_REJECTED path=%s' % path)
            return self.send(403, self.pg('Forbidden', '<div class=box><p class=err>Request rejected (CSRF check failed). <a href="/login">Start over</a></p></div>', nav=False))
        if path == '/logout':
            t = self.cookies().get('sgl')
            with LOCK: s = SESSIONS.pop(t, None) or {}
            auth.audit(ip, 'LOGOUT email=%s' % s.get('email', '-'))
            return self.redirect('/login', {'Set-Cookie': self.unck('sgl')})
        lk = auth.locked(ip)
        if lk:
            auth.audit(ip, 'BLOCKED_LOCKED_%s' % lk.upper())
            return self.send(429, self.login_html('Too many failed attempts. Try again later.'), headers={'Retry-After': '900'})
        if path == '/login':
            if not LOCAL_PW:
                auth.audit(ip, 'LOCAL_LOGIN_DISABLED_ATTEMPT')
                return self.send(403, self.login_html('Password login is disabled. Use Sign in with Google.'))
            if not check_pw(f.get('username', ''), f.get('password', '')):
                auth.fail(ip); auth.audit(ip, 'FAIL_PASSWORD'); time.sleep(1)
                return self.send(401, self.login_html('Invalid username or password.'))
            if not REQUIRE_TOTP:
                st = self.start_session(USER, 'password')
                return self.redirect('/', {'Set-Cookie': self.ck('sgl', st, SESS_TTL)})
            return self.begin_second(USER, 'PASSWORD_OK')
        # second step
        t, p = self.pending()
        if not p: return self.redirect('/login')
        code = f.get('code', '').strip()
        if path == '/login/enroll':
            if not p['enroll'] or auth.load(p['user']): return self.redirect('/login')
            ok = auth.totp_match(p['enroll'], code) is not None
        else:
            if p['enroll']: return self.redirect('/login/enroll')
            ok = auth.verify_second(p['user'], code)
        if not ok:
            auth.fail(ip); p['tries'] += 1
            auth.audit(ip, 'FAIL_CODE email=%s%s' % (p['user'], ' (enroll)' if path == '/login/enroll' else ''))
            time.sleep(1)
            if p['tries'] >= PEND_TRIES:
                with LOCK: PENDING.pop(t, None)
                auth.audit(ip, 'CODE_ATTEMPTS_EXCEEDED')
                return self.send(401, self.login_html('Too many wrong codes. Log in again.'), headers={'Set-Cookie': self.unck('sglp')})
            return self.send(401, self.code_html(p, 'Invalid or already-used code.') if path == '/login/code' else self.enroll_html(p, 'Code did not match. Try again.'))
        extra = ''
        if path == '/login/enroll':
            rc = auth.new_recovery()
            try:
                st = auth.totp_match(p['enroll'], code)
                auth.save(p['user'], {'secret': p['enroll'], 'recovery': [auth.hash_rc(c) for c in rc], 'last_step': st, 'enrolled': time.time()}, create=True)
            except Exception as e:
                auth.audit(ip, 'ENROLL_SAVE_FAILED email=%s' % p['user'])
                return self.send(500, self.pg('Error', '<div class=box><p class=err>Could not save 2FA settings: %s</p></div>' % html.escape(type(e).__name__), nav=False))
            auth.audit(ip, 'ENROLL_COMPLETE email=%s' % p['user'])
            extra = rc; ok = 'enroll'
        with LOCK: PENDING.pop(t, None)
        st = self.start_session(p['user'], '%s+%s' % (p['first'], ok))
        hdr = [('Set-Cookie', self.ck('sgl', st, SESS_TTL)), ('Set-Cookie', self.unck('sglp'))]
        if extra:
            li = ''.join('<li><code>%s</code></li>' % c for c in extra)
            body = page('Recovery codes', '<div class=box><h2>2FA enabled</h2><p><b>Save these 8 recovery codes now.</b> Each works once in place of an authenticator code. They will never be shown again.</p><ul>%s</ul><p><a href="/">Continue</a></p></div>' % li, nav=False)
            return self.send(200, body, headers=hdr)
        self.send_response(303); self.send_header('Location', '/'); self.send_header('Content-Length', '0')
        for k, v in hdr: self.send_header(k, v)
        self.send_header('Cache-Control', 'no-store'); self.end_headers()

    def begin_second(self, user, first):
        p = {'exp': time.time() + PEND_TTL, 'csrf': secrets.token_urlsafe(32), 'tries': 0, 'user': user, 'first': first,
             'enroll': None if auth.load(user) else auth.new_secret()}
        t = secrets.token_urlsafe(32)
        with LOCK: PENDING[t] = p
        auth.audit(self.ip(), '%s email=%s %s' % (first, user, 'ENROLL_PENDING' if p['enroll'] else 'CODE_PENDING'))
        return self.redirect('/login/enroll' if p['enroll'] else '/login/code', {'Set-Cookie': self.ck('sglp', t, PEND_TTL)})

    def denied(self, msg, code=403):
        return self.send(code, page('Access denied', '<div class=box><h2>Access denied</h2><p class=err>%s</p><p><a href="/login">Back to sign-in</a></p></div>' % html.escape(msg), nav=False),
                         headers={'Set-Cookie': self.unck('sglo')})

    def auth_start(self):
        ip = self.ip(); b = self.base()
        if not GOOGLE or not b: return self.denied('Google sign-in is not configured for this address.', 404)
        lk = auth.locked(ip)
        if lk:
            auth.audit(ip, 'BLOCKED_LOCKED_%s' % lk.upper())
            return self.denied('Too many failed attempts. Try again later.', 429)
        url, f = oidc.start(b + '/auth/callback')
        with LOCK:
            now = time.time()
            for k in [k for k, v in OAUTH.items() if v['exp'] < now]: OAUTH.pop(k, None)
            if len(OAUTH) > 500: OAUTH.clear()
            OAUTH[f['state']] = f
        return self.redirect(url, {'Set-Cookie': self.ck('sglo', f['state'], 600)})

    def auth_callback(self, q):
        ip = self.ip()
        lk = auth.locked(ip)
        if lk:
            auth.audit(ip, 'BLOCKED_LOCKED_%s' % lk.upper())
            return self.denied('Too many failed attempts. Try again later.', 429)
        st, ck = q.get('state', ''), self.cookies().get('sglo', '')
        with LOCK: f = OAUTH.pop(st, None) if st else None
        if not f or not ck or not hmac.compare_digest(st, ck) or f['exp'] < time.time() or f['redirect_uri'] != (self.base() or '') + '/auth/callback':
            auth.fail(ip); auth.audit(ip, 'GOOGLE_BAD_STATE')
            return self.denied('Sign-in session expired or invalid. Please try again.', 400)
        if q.get('error') or not q.get('code'):
            auth.audit(ip, 'GOOGLE_ERROR %s' % q.get('error', 'no_code')[:60])
            return self.denied('Google sign-in was cancelled or failed.', 400)
        try:
            email = oidc.finish(q['code'], f)
        except oidc.Denied as e:
            auth.fail(ip); auth.audit(ip, 'GOOGLE_DENIED email=%s reason=%s' % (e.email or '-', e)); time.sleep(1)
            if str(e) in ('NOT_ALLOWLISTED',) or str(e).startswith('WRONG_DOMAIN') or str(e) == 'EMAIL_NOT_VERIFIED':
                return self.denied('The Google account %s is not allowed to use this app. Only approved @%s accounts can sign in; ask the administrator for access.' % (e.email or '(unknown)', oidc.HD))
            return self.denied('Google sign-in could not be verified. Please try again.')
        if REQUIRE_TOTP:
            r = self.begin_second(email, 'GOOGLE_OK')
            return r
        s = self.start_session(email, 'google')
        return self.redirect('/', [('Set-Cookie', self.ck('sgl', s, SESS_TTL)), ('Set-Cookie', self.unck('sglo'))])

    def send(self, code, body, ctype='text/html; charset=utf-8', headers=None):
        hl = list(headers.items()) if isinstance(headers, dict) else (headers or [])
        self.send_response(code)
        self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Frame-Options', 'DENY'); self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'")
        self.send_header('Pragma', 'no-cache')
        if SECURE: self.send_header('Strict-Transport-Security', 'max-age=31536000')
        for k, v in hl: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def login_get(self):
        c = self.cookies().get('sglc') or secrets.token_urlsafe(32)
        self.lcsrf = c
        return self.send(200, self.login_html(), headers={'Set-Cookie': self.ck('sglc', c, 3600)})
    def login_html(self, msg=''):
        c = getattr(self, 'lcsrf', None) or self.cookies().get('sglc', '')
        g = ('<p><a class=gbtn href="/auth/start">Sign in with Google</a></p><p style="color:#666;font-size:13px">Use your @%s Google account. Access is limited to approved users.</p>' % html.escape(oidc.HD)) if GOOGLE and self.base() else '<p class=err>Google sign-in is not available at this address.</p>'
        lf = ('<hr><form method=post action=/login><input type=hidden name=csrf value="%s">'
              '<p><input name=username placeholder=Username autocomplete=username required></p><p><input name=password type=password placeholder=Password autocomplete=current-password required></p>'
              '<button>Log in</button></form>' % html.escape(c)) if LOCAL_PW else ''
        return page('Login', '<div class=box><h2>Sage 50 GL Viewer</h2><p class=err>%s</p>%s%s</div>' % (html.escape(msg), g, lf), nav=False)
    def code_html(self, p, msg=''):
        return page('Verify', '<div class=box><h2>Two-factor code</h2><p class=err>%s</p><form method=post action=/login/code><input type=hidden name=csrf value="%s">'
                    '<p><input name=code inputmode=numeric autocomplete=one-time-code placeholder="6-digit code or recovery code" autofocus required></p><button>Verify</button></form></div>' % (html.escape(msg), html.escape(p['csrf'])), nav=False)
    def enroll_html(self, p, msg=''):
        s = p['enroll']; key = ' '.join(s[i:i + 4] for i in range(0, len(s), 4))
        return page('Set up 2FA', '<div class=box><h2>Set up two-factor authentication</h2><p>Scan this QR code with your authenticator app (Google Authenticator, 1Password, Authy, etc.), then enter the 6-digit code to confirm.</p>'
                    '<div>%s</div><p>Manual key: <code>%s</code></p><p class=err>%s</p><form method=post action=/login/enroll><input type=hidden name=csrf value="%s">'
                    '<p><input name=code inputmode=numeric autocomplete=one-time-code placeholder="6-digit code" autofocus required></p><button>Confirm</button></form></div>'
                    % (auth.qr_svg(auth.otpauth_uri(s, p['user'])), key, html.escape(msg), html.escape(p['csrf'])), nav=False)

    def do_GET_pre(self, path):
        if path in ('/login/code', '/login/enroll'):
            t, p = self.pending()
            if not p: return self.redirect('/login')
            if p['enroll']:
 
                if auth.load(p['user']):
                    with LOCK: PENDING.pop(t, None)
                    return self.redirect('/login')
                return self.send(200, self.enroll_html(p))
            return self.send(200, self.code_html(p))
        return False

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == '/health': return self.send(200, b'ok', 'text/plain')
        if u.path == '/theme.js': return self.send(200, THEME_SRC, 'application/javascript; charset=utf-8')
        if u.path == '/detail.js': return self.send(200, DETAIL_JS, 'application/javascript; charset=utf-8')
        if u.path == '/login': return self.login_get()
        if u.path == '/auth/start': return self.auth_start()
        if u.path == '/auth/callback': return self.auth_callback(q)
        r = self.do_GET_pre(u.path)
        if r is not False: return r
        if not self.session(): return self.redirect('/login')
        self.csrf = self.sess['csrf']
        try:
            return self.route(u.path, q)
        except sagegl.Refused as e:
            return self.send(403, self.pg('Refused', '<p class=err>%s</p>' % html.escape(str(e))))
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, TimeoutError):
            self.close_connection = True; return   # browser went away; don't try to write an error page to a dead socket
        except Exception as e:
            traceback.print_exc()
            return self.send(500, self.pg('Error', '<p class=err>Could not read company data: %s</p>' % html.escape(str(e))))

    def route(self, path, q):
        comps = sagegl.list_companies(DATA)
        if path == '/':
            if not comps:
                return self.send(200, self.pg('Companies', '<div class=box><h2>No companies mounted yet</h2><p>The read-only data folder <code>/data</code> is empty. Once a copy of the Sage 50 company folders is mounted there, they will appear here.</p></div>'))
            cards = ''
            for c in comps:
                dn = sagegl.display_name(c); ini = ''.join(w[0] for w in dn.split()[:2]).upper() or c[:2].upper()
                st = sagegl.cached_company(os.path.join(DATA, c)).stats()
                meta = ('<div class=cmeta><span>%s &ndash; %s</span><span>%s accounts</span><span>%s journal lines</span></div>' % (
                    st['first'], st['last'], '{:,}'.format(st['accounts']), '{:,}'.format(st['rows']))) if st else '<div class=cmeta><span>Loading ledger&hellip;</span></div>'
                if sagegl.note(c): meta += '<div class="cmeta dnote">%s</div>' % html.escape(sagegl.note(c))
                cards += '<a class=card href="/c/%s/tb"><span class=badge>%s</span><span class=cbody><b>%s</b><span class=code>%s</span>%s</span><span class=cta>Open books &rarr;</span></a>' % (
                    urllib.parse.quote(c), html.escape(ini), html.escape(dn), html.escape(c), meta)
            return self.send(200, self.pg('Companies', '<h2>Pick a company</h2><p class=mut>Read-only general ledger viewer</p><div class=cards>%s</div>' % cards))
        parts = path.strip('/').split('/')
        if len(parts) < 3 or parts[0] != 'c': return self.send(404, self.pg('Not found', '<p>Not found</p>'))
        name = urllib.parse.unquote(parts[1]); view = parts[2]
        if name not in comps: return self.send(404, self.pg('Not found', '<p>Unknown company</p>'))
        co = sagegl.cached_company(os.path.join(DATA, name)); xl = q.get('format') == 'xlsx'
        if view in ('detail', 'detailrows', 'tb', 'entry', 'pl', 'bs') and not co.ready():
            threading.Thread(target=co.warm, daemon=True).start()   # no-op wait if prewarm is already decoding
            return self.send(200, self.pg('Loading', '<meta http-equiv=refresh content=5><div class=box><h2>Loading %s&hellip;</h2><p>The general ledger is being read into memory (about a minute after a restart). This page refreshes on its own.</p></div>' % html.escape(sagegl.display_name(name)), comp=name))
        today = datetime.date.today(); qs = urllib.parse.urlencode(dict(q, format='xlsx'))
        if view == 'chart':
            rows = [[a['account_id'], a['description'], a['type_name'], 'Yes' if a['inactive'] else ''] for a in co.chart()]
            hd = ['Account ID', 'Description', 'Type', 'Inactive']
            if xl: return self.xl('%s Chart' % name, hd, rows)
            return self.send(200, self.pg('Chart', '<h2>Chart of Accounts</h2><p><a href="?%s">Export to Excel</a></p>%s' % (qs, table(hd, rows)), comp=name, active='chart', crumbs=[(sagegl.display_name(name), '/c/%s/tb' % urllib.parse.quote(name)), ('Chart of Accounts', None)]))
        if view in ('detail', 'detailrows'):
            accts = co.chart(); acc = q.get('account') or (accts[0]['account_id'] if accts else '')
            s = pdate(q.get('start'), today - datetime.timedelta(days=90)); e = pdate(q.get('end'), today)
            CH = 500
            if view == 'detailrows':   # JSON chunk for infinite scroll
                try: off = max(0, int(q.get('offset', '0')))
                except ValueError: off = 0
                try: lim = min(5000, max(1, int(q.get('limit', CH))))
                except ValueError: lim = CH
                D = co.detail(acc, s, e, off, lim)
                body = json.dumps({'rows': [[r['date'].isoformat(), r['post_order'], r['reference'], r['description'], r['debit'], r['credit'], r['balance']] for r in D['rows']],
                                   'next': off + len(D['rows']), 'n': D['n'], 'done': D['last_page']}).encode()
                return self.send(200, body, 'application/json')
            D = co.detail(acc, s, e, *(() if xl else (0, CH)))
            rows, n = D['rows'], D['n']
            data = [[r['date'].isoformat() if not xl else r['date'], r['reference'], r['description'], r['debit'], r['credit'], r['balance']] for r in rows]
            hd = ['Date', 'Reference', 'Description', 'Debit', 'Credit', 'Balance']
            ok = abs(D['opening'] + D['debits'] - D['credits'] - D['closing']) < 0.005
            if xl:
                return self.xl('%s %s' % (name, acc), hd, [[s, '', 'Opening balance', '', '', D['opening']]] + data +
                               [['', '', 'Total for period', D['debits'], D['credits'], ''], [e, '', 'Closing balance', '', '', D['closing']]])
            selfurl = '/c/%s/detail?%s' % (urllib.parse.quote(name), urllib.parse.urlencode(dict(account=acc, start=s, end=e)))
            bq = html.escape(urllib.parse.quote(selfurl, safe=''))
            an = next((a['description'] for a in accts if a['account_id'] == acc), '')
            for d, r in zip(data, rows):
                d[1] = '<a href="/c/%s/entry?po=%s&amp;back=%s">%s</a>' % (urllib.parse.quote(name), r['post_order'], bq, html.escape(r['reference'] or '(no ref)')); d[2] = html.escape(str(d[2]))
            data.insert(0, [s.isoformat(), '', '<b>Opening balance</b>', None, None, ('z', D['opening'])])
            done = D['last_page']
            foot = [['', '', 'TOTAL %s to %s (%d rows)' % (s, e, n), D['debits'], D['credits'], ('z', D['closing'])],
                    [e.isoformat(), '', 'Closing balance', None, None, ('z', D['closing'])]]
            opts = ''.join('<option value="%s"%s>%s - %s</option>' % (html.escape(a['account_id']), ' selected' if a['account_id'] == acc else '', html.escape(a['account_id']), html.escape(a['description'])) for a in accts)
            form = '<form>Account <select name=account>%s</select> From <input type=date name=start value=%s> To <input type=date name=end value=%s> <button>Show</button></form>' % (opts, s, e)
            m0 = lambda v: '{:,.2f}'.format(v)
            summ = ('<div class=summ><span>Opening (%s) <b>%s</b></span><span>Debits <b>%s</b></span><span>Credits <b>%s</b></span>'
                    '<span>Closing (%s) <b class=cb>%s</b></span><span>%s</span><span class=mut id=prog>%s</span></div>') % (
                s, m0(D['opening']), m0(D['debits']), m0(D['credits']), e, m0(D['closing']),
                '<span class=ok>Opening + debits &minus; credits = closing</span>' if ok else '<span class=err>Does not tie</span>',
                '%d of %d rows shown' % (len(rows), n))
            note = ('<p class=mut>Income/expense account: opening balance starts at the fiscal year start (%s), matching the Trial Balance.</p>' % s.replace(month=1, day=1)) if D['pl'] else \
                   ("<p class=mut>Retained earnings: opening includes prior years' net income closed at fiscal year start, matching the Trial Balance.</p>" if D['re'] else '')
            src = '/c/%s/detailrows?%s' % (urllib.parse.quote(name), urllib.parse.urlencode(dict(account=acc, start=s, end=e)))
            tbl = table(hd, data, (3, 4, 5), foot, raw=(1, 2)).replace('<div class=tw>', '<div class="tw long">', 1)
            if not done: tbl = tbl.replace('<tfoot>', '<tfoot hidden>', 1)
            tbl = tbl.replace('<tbody>', '<tbody id=rows data-src="%s" data-next=%d data-n=%d data-co="%s">' % (html.escape(src), len(rows), n, html.escape(urllib.parse.quote(name))), 1)
            qs = urllib.parse.urlencode(dict(account=acc, start=s, end=e, format='xlsx'))
            return self.send(200, self.pg('Detail', '<h2>Account Transaction Detail</h2>%s%s%s<p>%d rows &middot; <a href="?%s">Export to Excel</a></p>%s%s<script src="/detail.js?v=2"></script>' % (
                form, summ, note, n, qs, tbl, '' if done else '<div id=more class=mut style="padding:12px">Loading more rows&hellip;</div>'), comp=name, active='detail',
                crumbs=[(sagegl.display_name(name), '/c/%s/tb' % urllib.parse.quote(name)), ('Account Detail', None if not acc else selfurl), ('%s %s' % (acc, an), None)]))
        if view in ('pl', 'bs'):
            ld = co.last_date() or today; qc = urllib.parse.quote(name)
            cy = today if ld.year >= today.year else datetime.date(ld.year, 12, 31)   # books stop before this year: default to last year with data
            if view == 'pl':
                s = pdate(q.get('start'), cy.replace(month=1, day=1)); e = pdate(q.get('end'), min(cy, today))
                P = co.profit_loss(s, e); sec, tt = P['sections'], P['totals']
                lk = lambda acc: '/c/%s/detail?%s' % (qc, urllib.parse.urlencode(dict(account=acc, start=s, end=e)))
                rows = []
                for t, lab in ((21, 'Income'), (23, 'Cost of Sales'), (24, 'Expenses')):
                    if not sec[t] and t == 23: continue
                    rows.append(('h', lab, None, None)); rows += [('a', '%s  %s' % (a, d), v, a) for a, d, v in sec[t]]
                    rows.append(('s', 'Total %s' % lab, tt[t], None))
                    if t == 23: rows.append(('s', 'Gross Profit', P['gross'], None))
                rows.append(('t', 'Net Income', P['net'], None))
                if xl: return self.xl('%s PL %s to %s' % (name, s, e), ['Line', 'Amount'], [[l, v if v is not None else ''] for k, l, v, a in rows])
                form = '<form>From <input type=date name=start value=%s> To <input type=date name=end value=%s> <button>Show</button></form>' % (s, e)
                return self.send(200, self.pg('Profit & Loss', '<h2>Profit &amp; Loss</h2><p class=mut>%s to %s</p>%s<p>Net income <b>%s</b> &middot; <a href="?%s">Export to Excel</a></p>%s' % (
                    s, e, form, '{:,.2f}'.format(P['net']), urllib.parse.urlencode(dict(start=s, end=e, format='xlsx')), stmt(rows, lk)), comp=name, active='pl',
                    crumbs=[(sagegl.display_name(name), '/c/%s/tb' % qc), ('Profit & Loss', None)]))
            a = pdate(q.get('as_of'), min(cy, today)); fy = pdate(q.get('fy_start'), a.replace(month=1, day=1))
            B = co.balance_sheet(a, fy); G, T = B['groups'], B['totals']
            lk = lambda acc: '/c/%s/detail?%s' % (qc, urllib.parse.urlencode(dict(account=acc, start=fy, end=a)))
            rows = [('h', 'ASSETS', None, None)]
            for g in ('Current Assets', 'Fixed Assets', 'Other Assets'):
                if G[g]: rows += [('h', g, None, None)] + [('a', '%s  %s' % (x, d), v, x) for x, d, v in G[g]] + [('s', 'Total ' + g, T[g], None)]
            rows += [('t', 'Total Assets', B['assets'], None), ('h', 'LIABILITIES AND EQUITY', None, None)]
            for g in ('Current Liabilities', 'Long Term Liabilities'):
                if G[g]: rows += [('h', g, None, None)] + [('a', '%s  %s' % (x, d), v, x) for x, d, v in G[g]] + [('s', 'Total ' + g, T[g], None)]
            rows += [('s', 'Total Liabilities', B['liabilities'], None), ('h', 'Equity', None, None)] + [('a', '%s  %s' % (x, d), v, x) for x, d, v in G['Equity']]
            rows += [('a', 'Net Income (%s to %s)' % (fy, a), B['net_income'], None), ('s', 'Total Equity', B['equity'], None),
                     ('t', 'Total Liabilities & Equity', round(B['liabilities'] + B['equity'], 2), None)]
            if xl: return self.xl('%s BS %s' % (name, a), ['Line', 'Amount'], [[l, v if v is not None else ''] for k, l, v, x in rows])
            ok = abs(B['diff']) < 0.005
            st = '<span class=ok>In balance: assets = liabilities + equity</span>' if ok else '<span class=err>OUT OF BALANCE by %s</span>' % '{:,.2f}'.format(B['diff'])
            form = '<form>As of <input type=date name=as_of value=%s> Fiscal year start <input type=date name=fy_start value=%s> <button>Show</button></form>' % (a, fy)
            return self.send(200, self.pg('Balance Sheet', '<h2>Balance Sheet as of %s</h2>%s<p>%s &middot; <a href="?%s">Export to Excel</a></p>%s' % (
                a, form, st, urllib.parse.urlencode(dict(as_of=a, fy_start=fy, format='xlsx')), stmt(rows, lk)), comp=name, active='bs',
                crumbs=[(sagegl.display_name(name), '/c/%s/tb' % qc), ('Balance Sheet', None)]))
        if view == 'tb':
            a = pdate(q.get('as_of'), today); fy = pdate(q.get('fy_start'), a.replace(month=1, day=1))
            rows = co.trial_balance(a, fy)
            data = [[r['account_id'], r['description'], r['type_name'], r['debit'], r['credit']] for r in rows]
            td, tc = round(sum(r['debit'] for r in rows), 2), round(sum(r['credit'] for r in rows), 2)
            hd = ['Account ID', 'Description', 'Type', 'Debit', 'Credit', 'Balance']
            for d in data: d.append(round(d[3] - d[4], 2))
            foot = ['', 'TOTAL', '', td, tc, round(td - tc, 2)]
            if xl: return self.xl('%s TB %s' % (name, a), hd, data + [foot])
            st = '<span class=ok>In balance</span>' if abs(td - tc) < 0.005 else '<span class=err>OUT OF BALANCE by %s</span>' % money(td - tc)
            form = '<form>As of <input type=date name=as_of value=%s> Fiscal year start <input type=date name=fy_start value=%s> <button>Show</button></form>' % (a, fy)
            return self.send(200, self.pg('Trial Balance', '<h2>Trial Balance as of %s</h2>%s<p>%s &middot; <a href="?%s">Export to Excel</a></p>%s' % (a, form, st, qs, table(hd, data, (3, 4, 5), foot)), comp=name, active='tb', crumbs=[(sagegl.display_name(name), None), ('Trial Balance', None)]))
        if view == 'entry':
            try: po = int(q.get('po', ''))
            except ValueError: return self.send(400, self.pg('Bad request', '<p>Bad entry id</p>', comp=name))
            hdr, rows = co.entry(po)
            if not rows: return self.send(404, self.pg('Not found', '<p>Entry not found</p>', comp=name))
            j = rows[0].get('journal'); d = rows[0]['date']
            data = [[r['account_id'], r['account_name'], r['description'], r['amount'] if r['amount'] > 0 else 0.0, -r['amount'] if r['amount'] < 0 else 0.0] for r in rows]
            hd = ['Account ID', 'Account', 'Line description', 'Debit', 'Credit']
            td, tc = round(sum(x[3] for x in data), 2), round(sum(x[4] for x in data), 2)
            foot = ['', 'TOTAL', '', td, tc]
            if xl: return self.xl('%s entry %s' % (name, po), hd, data + [foot])
            h = hdr or {}
            kv = ''.join('<dt>%s</dt><dd>%s</dd>' % (k, html.escape(str(v))) for k, v in (
                ('Date', d.isoformat()), ('Source', JOURNALS.get(j, 'Journal %s' % j)), ('Reference', h.get('reference') or ''),
                ('Vendor / customer / memo', h.get('description') or ''), ('Post order', po)))
            st = '<span class=ok>Balanced</span>' if abs(td - tc) < 0.005 else '<span class=err>Not balanced (%s)</span>' % money(td - tc)
            back = q.get('back', ''); pfx = '/c/%s/detail?' % urllib.parse.quote(name)
            if not back.startswith(pfx) or any(ch in back for ch in '\r\n<>"'): back = ''
            ba = urllib.parse.parse_qs(back[len(pfx):]).get('account', [''])[0] if back else ''
            an = next((a['description'] for a in co.chart() if a['account_id'] == ba), '')
            cr = [(sagegl.display_name(name), '/c/%s/tb' % urllib.parse.quote(name))]
            cr += [('Account Detail', back), ('%s %s' % (ba, an), back)] if back else [('Trial Balance', '/c/%s/tb' % urllib.parse.quote(name))]
            cr.append(('Entry #%s' % (h.get('reference') or po), None))
            bl = ('<a href="%s">&larr; Back to Account Detail (%s)</a>' % (html.escape(back), html.escape(ba))) if back else '<a href="/c/%s/tb">&larr; Trial Balance</a>' % urllib.parse.quote(name)
            return self.send(200, self.pg('Entry', ('<h2>Journal entry %s</h2><p>' + bl.replace('%', '%%') + ' &middot; %s &middot; <a href="?%s">Export to Excel</a></p><dl class=kv>%s</dl><br>%s') % (html.escape(h.get('reference') or str(po)), st, qs, kv, table(hd, data, (3, 4), foot)), comp=name, active='detail' if back else None, crumbs=cr))
        self.send(404, self.pg('Not found', '<p>Not found</p>'))

    def xl(self, title, hd, rows):
        body = xlsx.build(title, hd, rows)
        fn = ''.join(c if c.isalnum() or c in '-_' else '_' for c in title) + '.xlsx'
        self.send(200, body, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', {'Content-Disposition': 'attachment; filename="%s"' % fn})

class Redir(BaseHTTPRequestHandler):
    """Plain-HTTP listener: send everyone to the matching HTTPS URL."""
    server_version = 'sage-gl'
    def log_message(self, fmt, *a): print('http %s %s' % (self.address_string(), fmt % a), flush=True)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == '/health': b = b'ok'; self.send_response(200)
        else:
            host = self.headers.get('Host', '').split(':')[0].lower()
            tgt = PUBLIC_URLS[0] if PUBLIC_URLS else ''
            for x in PUBLIC_URLS:   # 100.x / ts names -> ts.net URL, LAN IP / other -> first URL
                if host.startswith('100.') and 'ts.net' in x: tgt = x
                if urllib.parse.urlparse(x).hostname == host: tgt = x
            b = b''; self.send_response(308); self.send_header('Location', tgt + (u.path if u.path.startswith('/') else '/'))
        self.send_header('Content-Length', str(len(b))); self.send_header('Cache-Control', 'no-store'); self.end_headers(); self.wfile.write(b)
    do_POST = do_HEAD = do_GET

class TLSServer(ThreadingHTTPServer):
    def __init__(self, addr, h, ctx):
        super().__init__(addr, h); self.ctx = ctx
    def get_request(self):
        sock, a = self.socket.accept()
        sock.settimeout(30)
        return sock, a
    def finish_request(self, sock, a):   # handshake in worker thread so a slow client can't block accept()
        try: s = self.ctx.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError): sock.close(); return
        return super().finish_request(s, a)

def tls_contexts():
    """One SSLContext per cert dir under TLS_DIR (each with fullchain.pem/privkey.pem); SNI picks by name."""
    import glob
    ctxs = {}
    for d in sorted(glob.glob(os.path.join(TLS_DIR, '*'))):
        fc, pk = os.path.join(d, 'fullchain.pem'), os.path.join(d, 'privkey.pem')
        if not (os.path.exists(fc) and os.path.exists(pk)): continue
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.load_cert_chain(fc, pk)
        names = set()
        try:
            info = ssl._ssl._test_decode_cert(fc)
            names = {v.lower() for k, v in info.get('subjectAltName', ()) if k == 'DNS'}
        except Exception as e: print('cert parse %s: %s' % (d, e), flush=True)
        ctxs[d] = (c, names, os.path.getmtime(fc))
        print('TLS cert %s names=%s' % (os.path.basename(d), sorted(names)), flush=True)
    return ctxs

def build_main_ctx():
    state = {'ctxs': tls_contexts()}
    if not state['ctxs']: raise SystemExit('no TLS certs in %s' % TLS_DIR)
    main = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); main.minimum_version = ssl.TLSVersion.TLSv1_2
    first = next(iter(state['ctxs'].values()))[0]
    d0 = next(iter(state['ctxs']))
    main.load_cert_chain(os.path.join(d0, 'fullchain.pem'), os.path.join(d0, 'privkey.pem'))
    def sni(sock, name, _):
        n = (name or '').lower()
        for c, names, _m in state['ctxs'].values():
            if n in names: sock.context = c; return None
    main.sni_callback = sni
    def reloader():   # pick up renewed certs without restart
        while True:
            time.sleep(3600)
            try:
                cur = {d: m for d, (_c, _n, m) in state['ctxs'].items()}
                new = {d: os.path.getmtime(os.path.join(d, 'fullchain.pem')) for d in cur if os.path.exists(os.path.join(d, 'fullchain.pem'))}
                if new != cur: state['ctxs'] = tls_contexts(); print('TLS certs reloaded', flush=True)
            except Exception as e: print('TLS reload failed: %s' % e, flush=True)
    threading.Thread(target=reloader, daemon=True).start()
    return main

def prewarm():   # decode every company in the background at startup so the first page open is fast
    for c in sagegl.list_companies(DATA):
        t = time.time()
        try: sagegl.cached_company(os.path.join(DATA, c)).warm(); print('prewarm %s %.1fs' % (c, time.time() - t), flush=True)
        except Exception as e: print('prewarm %s failed: %s' % (c, e), flush=True)

if __name__ == '__main__':
    threading.Thread(target=prewarm, daemon=True).start()
    auth.audit('-', 'SERVER_START google=%s local_pw=%s totp=%s tls=%s http=%s' % (GOOGLE, LOCAL_PW, REQUIRE_TOTP, TLS_PORT, HTTP_MODE))
    if TLS_PORT:
        srv = TLSServer(('0.0.0.0', TLS_PORT), H, build_main_ctx())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print('sage-gl HTTPS on %d urls=%s' % (TLS_PORT, PUBLIC_URLS), flush=True)
    if HTTP_MODE == 'off':
        while True: time.sleep(3600)
    print('sage-gl HTTP on %d mode=%s, data=%s' % (PORT, HTTP_MODE, DATA), flush=True)
    ThreadingHTTPServer(('0.0.0.0', PORT), Redir if HTTP_MODE == 'redirect' else H).serve_forever()
