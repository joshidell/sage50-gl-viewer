"""Sage 50 / Peachtree GL-only reader. Opens ONLY allow-listed GL files."""
import os, json, datetime, threading, bisect
from btrieve import BtrieveFile, BtrieveError
import ddf

ALLOWED = {'GLRECOVER.DAT', 'CHART.DAT', 'JRNLHDR.DAT', 'JRNLROW.DAT', 'COMPANY.DAT',
           'FILE.DDF', 'FIELD.DDF', 'INDEX.DDF'}
DENY_WORDS = ('EMP', 'PAY', 'CUST', 'VEND', 'BANK', 'TAX', 'W2', '1099', 'ADDR',
              'CONTACT', 'CHECK', 'ACH', 'DIRECT', 'PERSON', 'SSN', 'CREDIT')

class Refused(Exception):
    pass

def guard(name):
    n = os.path.basename(name).upper()
    if n not in ALLOWED or any(w in n for w in DENY_WORDS):
        raise Refused('Refusing to open non-GL file: %s' % n)
    return n

# Logical field -> candidate DDF field names (first match wins); override via /config/mapping.json
FIELDS = {
 'CHART':   {'gl_index': ['GLAcntNumber', 'AccountNumber'], 'account_id': ['AccountID', 'GLAccountID'],
             'description': ['AccountDescription', 'Description'], 'type': ['AccountType', 'Type'],
             'inactive': ['AccountIsInactive', 'Inactive']},
 'JRNLHDR': {'post_order': ['PostOrder'], 'date': ['TransactionDate', 'TrxDate', 'Date'],
             'reference': ['Reference'], 'description': ['Description', 'TrxName'],
             'journal': ['JrnlKey_Journal', 'JournalEx', 'Journal']},
 'JRNLROW': {'post_order': ['PostOrder'], 'gl_index': ['GLAcntNumber', 'AccountNumber'],
             'amount': ['Amount'], 'description': ['RowDescription', 'Description'],
             'date': ['RowDate', 'TransactionDate'], 'include_gl': ['IncludeInGL']},
}
# Built-in layouts (type, offset, size, dec) taken from a full Peachtree DDF; used only when a
# company's FIELD.DDF lacks the field (some installs ship incomplete DDFs).
DEFAULT_LAYOUT = {
 'CHART':   {'gl_index': (15, 66, 4, 0), 'account_id': (11, 0, 16, 0), 'description': (11, 18, 31, 0),
             'type': (14, 16, 2, 0), 'inactive': (14, 49, 1, 0)},
 'JRNLHDR': {'post_order': (15, 37, 4, 0), 'date': (3, 17, 4, 0), 'reference': (11, 92, 21, 0),
             'description': (11, 41, 31, 0), 'journal': (14, 7, 2, 0)},
 'JRNLROW': {'post_order': (14, 4, 4, 0), 'gl_index': (1, 0, 4, 0), 'amount': (5, 53, 20, 19),
             'description': (11, 155, 161, 0), 'date': (3, 36, 4, 0), 'include_gl': (1, 41, 4, 0)},
}
# Peachtree account type codes (verify on real copy): 21+ = income/COGS/expense
PL_TYPE_MIN = 21
TYPE_NAMES = {0: 'Cash', 1: 'Accounts Receivable', 2: 'Inventory', 4: 'Other Current Assets',
              5: 'Fixed Assets', 6: 'Accumulated Depreciation', 8: 'Other Assets',
              10: 'Accounts Payable', 12: 'Other Current Liabilities', 14: 'Long Term Liabilities',
              16: 'Equity-doesn\'t close', 18: 'Equity-Retained Earnings', 19: 'Equity-gets closed',
              21: 'Income', 23: 'Cost of Sales', 24: 'Expenses'}

# Records recovered from a Sage backup for damaged JRNLHDR/JRNLROW pages (read-only sidecar file).
# Format: b'GLRECOV1' then repeated [table byte H/W][u32 length][raw record], gzip-compressed.
RECOVER_KEY = {'JRNLHDR': lambda r, row: ('po', row(r).get('post_order')), 'JRNLROW': lambda r, row: ('g', bytes(r[328:344]))}
def load_recovered(path, table):
    if not path: return []
    import gzip, struct
    raw = gzip.decompress(open(path, 'rb').read())
    if raw[:8] != b'GLRECOV1': raise BtrieveError('bad GLRECOVER.DAT')
    want = b'H' if table == 'JRNLHDR' else b'W'; out = []; o = 8
    while o < len(raw):
        t = raw[o:o + 1]; n = struct.unpack_from('<I', raw, o + 1)[0]; rec = raw[o + 5:o + 5 + n]; o += 5 + n
        if t == want: out.append(rec)
    return out

# Per-company notes shown in the picker and on statements
def _companies_config():
    """Optional /config/companies.json: {"display": {"folder": "Name"}, "notes": {"folder": "text"}}."""
    p = os.path.join(os.environ.get('CONFIG_DIR', '/config'), 'companies.json')
    try: return json.load(open(p))
    except Exception: return {}

NOTES = _companies_config().get('notes', {})
def note(code): return NOTES.get(code, '')

class Company:
    def __init__(self, folder, mapping_file='/config/mapping.json'):
        self.folder = folder
        self.name = os.path.basename(folder)
        self.mapping = json.load(open(mapping_file)) if os.path.isfile(mapping_file) else {}
        self._cache = {}
        self._lock = threading.RLock()   # one decode at a time; concurrent requests wait instead of decoding again
        self._idx = None

    def _path(self, fname):
        guard(fname)
        for f in os.listdir(self.folder):
            if f.upper() == fname: return os.path.join(self.folder, f)
        return None

    def files_present(self):
        return {f: self._path(f) is not None for f in ('CHART.DAT', 'JRNLHDR.DAT', 'JRNLROW.DAT', 'COMPANY.DAT', 'FILE.DDF', 'FIELD.DDF')}

    def _schema(self):
        if 'schema' not in self._cache:
            for f in ('FILE.DDF', 'FIELD.DDF'): guard(f)
            self._cache['schema'] = ddf.load(self.folder)
        return self._cache['schema']

    def _table(self, table):
        if table in self._cache: return self._cache[table]
        path = self._path(table + '.DAT')
        if not path: raise BtrieveError('%s.DAT not found' % table)
        tdef = self._schema().get(table) or {'fields': {}}
        cols = {}
        for logical, cands in FIELDS[table].items():
            cands = self.mapping.get(table, {}).get(logical, []) + cands  # mapping overrides first
            for c in cands:
                hit = next((k for k in tdef['fields'] if k.lower() == c.lower()), None)
                if hit: cols[logical] = tdef['fields'][hit]; break
            else:
                cols[logical] = tuple(DEFAULT_LAYOUT[table][logical])
        bf = BtrieveFile(path)
        def row(rec):
            return {k: ddf.decode(rec, *v) for k, v in cols.items()}
        def valid(rec):
            try:
                r = row(rec)
            except Exception:
                return False
            d = r.get('date')
            if 'date' in cols and not (isinstance(d, datetime.date) and 1980 <= d.year <= 2100): return False
            if table == 'CHART' and not r.get('account_id'): return False
            return True
        recs = bf.records(valid)
        nrec = 0
        if table in RECOVER_KEY:
            extra = load_recovered(self._path('GLRECOVER.DAT'), table)
            if extra:
                kf = RECOVER_KEY[table]; have = {kf(r, row) for r in recs}
                for r in extra:
                    if valid(r) and kf(r, row) not in have: recs.append(r); have.add(kf(r, row)); nrec += 1
        rows = [row(r) for r in recs]
        self._cache[table] = rows
        self._cache[table + '_check'] = dict(bf.check_count(recs[:len(recs) - nrec]), recovered=nrec)
        return rows

    # ---- public GL API ----
    def chart(self):
        out = []
        for r in self._table('CHART'):
            t = r.get('type')
            out.append({'gl_index': r.get('gl_index'), 'account_id': r.get('account_id'),
                        'description': r.get('description') or '',
                        'type': t, 'type_name': TYPE_NAMES.get(t, str(t)),
                        'inactive': bool(r.get('inactive'))})
        return sorted(out, key=lambda a: str(a['account_id']))

    def _acct_by_index(self):
        return {a['gl_index'] if a['gl_index'] is not None else a['account_id']: a for a in self.chart()}

    def _index(self):
        """Decode once, then keep only compact per-account lists (sorted by date, post order) with running sums."""
        if self._idx is not None: return self._idx
        with self._lock:
            if self._idx is not None: return self._idx
            hdr = {h['post_order']: h for h in self._table('JRNLHDR')}
            accts = self._acct_by_index()
            by_acct = {}; by_po = {}
            for r in self._table('JRNLROW'):
                po = r.get('post_order'); h = hdr.get(po, {})
                if r.get('include_gl') == 0 or (r.get('gl_index') == 0 and 0 not in accts and not r.get('amount')):
                    continue   # IncludeInGL=0: inventory/job/payroll memo rows that never post to the GL
                a = accts.get(r.get('gl_index'), {})
                d = h.get('date') or r.get('date')
                if not isinstance(d, datetime.date) or r.get('amount') is None: continue
                acc = a.get('account_id', '?%s' % r.get('gl_index'))
                ln = (d, po or 0, acc, float(r['amount']), r.get('description') or '')   # unrounded; totals are rounded, not lines
                by_acct.setdefault(acc, []).append(ln); by_po.setdefault(po, []).append(ln)
            idx = {}
            for acc, L in by_acct.items():
                L.sort(key=lambda x: (x[0], x[1])); run = 0.0; cum = []
                for x in L: run += x[3]; cum.append(run)
                idx[acc] = (L, [x[0] for x in L], cum)
            self._idx = {'acct': idx, 'po': by_po, 'hdr': hdr}
            self.checks_cache = {t: self._cache.get(t + '_check') for t in ('CHART', 'JRNLHDR', 'JRNLROW')}
            self._cache.pop('JRNLROW', None); self._cache.pop('JRNLHDR', None)   # free the big raw row dicts
            return self._idx

    def _line(self, ln):
        d, po, acc, amt, desc = ln; h = self._idx['hdr'].get(po, {})
        return {'date': d, 'post_order': po, 'reference': h.get('reference') or '',
                'description': desc or h.get('description') or '', 'account_id': acc,
                'amount': round(amt, 2), 'journal': h.get('journal')}

    def lines(self):
        """Journal lines joined to headers: date, ref, desc, account_id, amount (+debit/-credit)."""
        return [self._line(x) for L, _d, _c in self._index()['acct'].values() for x in L]

    def entry(self, post_order):
        """All rows of one journal header (read-only drill-down)."""
        ix = self._index()
        rows = [self._line(x) for x in ix['po'].get(post_order, [])]
        hdr = ix['hdr'].get(post_order)
        names = {a['account_id']: a['description'] for a in self.chart()}
        for l in rows: l['account_name'] = names.get(l['account_id'], '')
        return hdr, rows

    def detail(self, account_id, start, end, offset=0, limit=None):
        """Ledger for one account. Returns dict: opening (as of start), debits/credits/closing over the FULL range,
        n rows, and the requested page of rows with running balances. Income/expense accounts (type >= 21)
        restart at the fiscal year start (Jan 1 of the start date's year), like the Trial Balance."""
        L, dates, cum = self._index()['acct'].get(account_id, ([], [], []))
        a = next((x for x in self.chart() if x['account_id'] == account_id), {})
        pl = isinstance(a.get('type'), int) and a['type'] >= PL_TYPE_MIN
        c = lambda k: cum[k - 1] if k > 0 else 0.0          # sum of first k lines
        fy = start.replace(month=1, day=1)
        base = c(bisect.bisect_left(dates, fy)) if pl else 0.0
        re_acct = next((x['account_id'] for x in self.chart() if x.get('type') == 18), None)
        if account_id == re_acct:   # like the Trial Balance: prior years' net income is closed into retained earnings
            types = {x['account_id']: x.get('type') for x in self.chart()}
            for acc2, (L2, d2, c2) in self._index()['acct'].items():
                t2 = types.get(acc2)
                if isinstance(t2, int) and t2 >= PL_TYPE_MIN:
                    k = bisect.bisect_left(d2, fy); base -= c2[k - 1] if k else 0.0
        i = bisect.bisect_left(dates, start); j = bisect.bisect_right(dates, end)
        opening = c(i) - base
        per = L[i:j]; dr = sum(x[3] for x in per if x[3] > 0); cr = -sum(x[3] for x in per if x[3] < 0)
        lo = min(j, i + offset); hi = j if limit is None else min(j, lo + limit)
        res = []
        for k in range(lo, hi):
            l = self._line(L[k]); am = l['amount']
            res.append(dict(l, debit=am if am > 0 else 0.0, credit=-am if am < 0 else 0.0, balance=round(cum[k] - base, 2)))
        return {'opening': round(opening, 2), 'debits': round(dr, 2), 'credits': round(cr, 2),
                'closing': round(c(j) - base, 2), 'n': j - i, 'rows': res, 'pl': pl, 're': account_id == re_acct,
                'page_open': round(c(lo) - base, 2), 'page_close': round(c(hi) - base, 2), 'last_page': hi >= j}

    def stats(self):
        """Cheap card facts once the ledger is loaded; None while loading."""
        if self._idx is None: return None
        if 'stats' not in self._cache:
            A = self._idx['acct']; ds = [v[1] for v in A.values() if v[1]]
            self._cache['stats'] = {'accounts': len(self.chart()), 'rows': sum(len(v[0]) for v in A.values()),
                                    'first': min(d[0] for d in ds).strftime('%b %Y') if ds else '-', 'last': max(d[-1] for d in ds).strftime('%b %Y') if ds else '-'}
        return self._cache['stats']

    def last_date(self):
        ds = [v[1][-1] for v in self._index()['acct'].values() if v[1]]
        return max(ds) if ds else None

    def activity(self, s, e):
        """Net (debit +, credit -) per account for s..e inclusive."""
        out = {}
        for acc, (L, dates, cum) in self._index()['acct'].items():
            i = bisect.bisect_left(dates, s); j = bisect.bisect_right(dates, e)
            if j > i: out[acc] = cum[j - 1] - (cum[i - 1] if i else 0.0)
        return out

    def profit_loss(self, s, e):
        """Sections by account type (21 income, 23 cost of sales, 24 expenses); amounts positive in natural sign."""
        act = self.activity(s, e); ch = {a['account_id']: a for a in self.chart()}
        sec = {21: [], 23: [], 24: []}
        for acc, v in act.items():
            a = ch.get(acc, {}); t = a.get('type')
            if isinstance(t, int) and t >= PL_TYPE_MIN:
                t = t if t in sec else 24
                v = -v if t == 21 else v
                if abs(v) >= 0.005: sec[t].append((acc, a.get('description', ''), round(v, 2)))
        for t in sec: sec[t].sort()
        tot = {t: round(sum(x[2] for x in sec[t]), 2) for t in sec}
        return {'sections': sec, 'totals': tot, 'gross': round(tot[21] - tot[23], 2), 'net': round(tot[21] - tot[23] - tot[24], 2)}

    def balance_sheet(self, as_of, fy_start):
        ch = {a['account_id']: a for a in self.chart()}
        groups = {'Current Assets': (0, 1, 2, 4), 'Fixed Assets': (5, 6), 'Other Assets': (8,),
                  'Current Liabilities': (10, 12), 'Long Term Liabilities': (14,), 'Equity': (16, 18, 19)}
        out = {k: [] for k in groups}; ni = 0.0
        for r in self.trial_balance(as_of, fy_start):
            v = r['debit'] - r['credit']; t = ch.get(r['account_id'], {}).get('type')
            if isinstance(t, int) and t >= PL_TYPE_MIN: ni -= v; continue
            g = next((k for k, ts in groups.items() if t in ts), 'Other Assets' if (t or 0) < 10 else 'Equity')
            out[g].append((r['account_id'], r['description'], round(v if g.endswith('Assets') else -v, 2)))
        ni = round(ni, 2)
        tot = {k: round(sum(x[2] for x in v), 2) for k, v in out.items()}
        A = round(tot['Current Assets'] + tot['Fixed Assets'] + tot['Other Assets'], 2)
        Lb = round(tot['Current Liabilities'] + tot['Long Term Liabilities'], 2)
        E = round(tot['Equity'] + ni, 2)
        return {'groups': out, 'totals': tot, 'net_income': ni, 'assets': A, 'liabilities': Lb, 'equity': E, 'diff': round(A - Lb - E, 2)}

    def ready(self): return self._idx is not None

    def warm(self):
        self.chart(); self._index()

    def trial_balance(self, as_of, fy_start):
        tot = {}; re_carry = 0.0
        types = {a['account_id']: a for a in self.chart()}
        for acc, (L, dates, cum) in self._index()['acct'].items():
            j = bisect.bisect_right(dates, as_of)
            if not j: continue
            a = types.get(acc, {})
            pl = isinstance(a.get('type'), int) and a['type'] >= PL_TYPE_MIN
            if pl:
                i = bisect.bisect_left(dates, fy_start); before = cum[i - 1] if i else 0.0
                re_carry += before; v = cum[j - 1] - before
            else: v = cum[j - 1]
            tot[acc] = tot.get(acc, 0.0) + v
        re_acct = next((k for k, a in types.items() if a.get('type') == 18), None)
        if re_carry and re_acct: tot[re_acct] = tot.get(re_acct, 0.0) + re_carry
        rows = []
        for k in sorted(tot, key=str):
            v = round(tot[k], 2)
            if abs(v) < 0.005: continue
            a = types.get(k, {})
            rows.append({'account_id': k, 'description': a.get('description', ''), 'type_name': a.get('type_name', ''),
                         'debit': v if v > 0 else 0.0, 'credit': -v if v < 0 else 0.0})
        return rows

    def checks(self):
        self._index(); return self.checks_cache

_CO = {}; _CO_LOCK = threading.Lock()
def cached_company(folder):
    """Reuse a decoded company until any of its .DAT/.DDF files change (big books take ~20 s to decode)."""
    sig = tuple(sorted((f, os.path.getmtime(os.path.join(folder, f)), os.path.getsize(os.path.join(folder, f)))
                       for f in os.listdir(folder) if f.upper().endswith(('.DAT', '.DDF'))))
    hit = _CO.get(folder)
    if hit and hit[0] == sig: return hit[1]
    with _CO_LOCK:
        hit = _CO.get(folder)
        if hit and hit[0] == sig: return hit[1]
        c = Company(folder); _CO[folder] = (sig, c); return c

# Display names, in picker order; unknown folders follow alphabetically under their folder name
DISPLAY = list(_companies_config().get('display', {}).items())
def display_name(code):
    return dict(DISPLAY).get(code, code)

def list_companies(root):
    if not os.path.isdir(root): return []
    out = []
    for d in sorted(os.listdir(root)):
        p = os.path.join(root, d)
        if os.path.isdir(p) and not d.startswith('.'):
            names = {f.upper() for f in os.listdir(p)}
            if 'CHART.DAT' in names or 'JRNLROW.DAT' in names: out.append(d)
    order = [c for c, _ in DISPLAY]
    return sorted(out, key=lambda d: (order.index(d) if d in order else len(order), d))
