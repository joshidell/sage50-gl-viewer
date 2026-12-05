"""Read-only Btrieve / Pervasive PSQL v9+ file reader (no engine; open(path,'rb') only).

Format notes (verified on a real Sage 50 company copy):
  * FCR ("FC") at page 0 and a shadow copy; the copy with the higher usage
    counter (u16 @6) is current. Page size u16 @0x2A, fixed record length
    u16 @0x16 (0 => fully variable/compressed record), slot length u16 @0x18,
    record count u32 @0x1C.
  * Shadow paging: Page Allocation Table pages ("PP" at bytes 3..4) come in
    pairs; the one with the higher usage counter (u16 @6) is current. Its
    6-byte entries from 0x14 (u32 physical page, u16 type) list the current
    physical pages. Stale page copies are ignored.
  * Normal pages: u32 logical page number, 2-byte type ('D\0' data,
    'V\0' variable, 0x80 index).
  * Data slot: u16 usage + 8-byte system stamp + fixed record (fixed files).
    For variable files the slot starts with a pointer (u32 V-page, u16 index).
  * V page: offset table at page end (u16 per index, counting back from end).
    Fragment = next pointer (u32 page, u16 index; ffffffff/ffff = end) + data.
  * Compressed records: alternating runs, starting with a literal run:
    [u16 n][n bytes] then [u16 n][byte to repeat n times], ...
"""
import struct

class BtrieveError(Exception):
    pass

def _u16(b, o): return struct.unpack_from('<H', b, o)[0]
def _u32(b, o): return struct.unpack_from('<I', b, o)[0]
PAGE_SIZES = (512, 1024, 1536, 2048, 2560, 3072, 3584, 4096, 8192, 16384)

def decompress(z):
    out = bytearray(); i = 0; lit = True
    while i + 2 <= len(z):
        n = _u16(z, i); i += 2
        if lit: out += z[i:i + n]; i += n
        else:
            if i >= len(z): break
            out += bytes([z[i]]) * n; i += 1
        lit = not lit
    return bytes(out)

class BtrieveFile:
    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as f:          # read-only, never 'r+'/'w'
            self.raw = f.read()
        r = self.raw
        if len(r) < 512 or r[:2] != b'FC':
            raise BtrieveError('not a Btrieve v6+ file')
        self.page_size = ps = _u16(r, 0x2A)
        if ps not in PAGE_SIZES:
            raise BtrieveError('unrecognised page size %r' % ps)
        self.n_pages = n = len(r) // ps
        fcrs = [self.page(i) for i in range(min(n, 8)) if self.page(i)[:2] == b'FC']
        f = max(fcrs, key=lambda b: _u16(b, 6))
        self.record_len, self.slot_len = _u16(f, 0x16), _u16(f, 0x18)
        self.n_records = _u16(f, 0x1C) | (_u16(f, 0x1A) << 16)   # record count: low word @0x1C, high word @0x1A
        if not self.slot_len: raise BtrieveError('bad slot length')
        pats = [i for i in range(n) if self.page(i)[3:5] == b'PP']
        cur = set(); primary = {}; extra = {}
        for a, b in zip(pats[0::2], pats[1::2]):
            span = max(1, min(b - a, 2))            # a PAT copy is 1 page (8K) or 2 pages (4K)
            act = a if _u16(self.page(a), 6) >= _u16(self.page(b), 6) else b
            buf = b''.join(self.page(act + k) for k in range(span) if act + k < n)
            ents = []
            for o in range(0x14, len(buf) - 5, 6):
                p = _u32(buf, o)
                if 0 < p < n: cur.add(p); ents.append(((o - 0x14) // 6, p))
            # entry j of this PAT maps logical page base+j; find base from the pages themselves
            from collections import Counter
            c = Counter(_u32(self.page(p), 0) - j for j, p in ents if self.page(p)[4:6] in (b'D\x00', b'V\x00'))
            base = c.most_common(1)[0][0] if c else None
            for j, p in ents:
                pg = self.page(p); key = (_u32(pg, 0), pg[4:6])
                if base is not None and key[0] == base + j: primary[key] = p
                else: extra.setdefault(key, p)
        if not cur: raise BtrieveError('no page allocation table found')
        self.current = cur
        self.logical = dict(primary); self.logical.update(extra)
        # Some PATs lag behind the newest shadow copy of a page; prefer the copy with the
        # highest usage counter (u16 @6) for each logical data/variable page.
        best = {}
        for p in range(1, n):
            pg = self.page(p); t = bytes(pg[4:6])
            if t not in (b'D\x00', b'V\x00'): continue
            k = (_u32(pg, 0), t); u = _u16(pg, 6)
            if k not in best or u > best[k][0]: best[k] = (u, p)
        for k, (u, p) in best.items():
            q = self.logical.get(k)
            if q is None or _u16(self.page(q), 6) < u:
                if q is not None: cur.discard(q)
                self.logical[k] = p; cur.add(p)

    def page(self, i): return self.raw[i * self.page_size:(i + 1) * self.page_size]

    def _fragment(self, lp, idx):
        p = self.logical.get((lp, b'V\x00'))
        if p is None: return None
        pg = self.page(p); ps = self.page_size
        if 2 * (idx + 1) > ps: return None
        o = _u16(pg, ps - 2 * (idx + 1))
        if o == 0xffff or o >= ps: return None
        offs = []; k = 0
        while 2 * (k + 1) < ps and k < 4096:
            x = _u16(pg, ps - 2 * (k + 1)); offs.append(x)
            if x != 0xffff and (x == 0 or x >= ps - 2 * (k + 1) - 2): break   # free-space pointer ends table
            k += 1
        ends = [x for x in offs if x != 0xffff and x > o]
        return pg[o:min(ends) if ends else ps - 2 * len(offs)]

    def _vrecord(self, lp, idx):
        out = b''; seen = set()
        while (lp, idx) not in seen and len(seen) < 10000:
            seen.add((lp, idx))
            fr = self._fragment(lp, idx)
            if fr is None or len(fr) < 6: return None
            out += fr[6:]; lp, idx = _u32(fr, 0), _u16(fr, 4)
            if lp == 0xffffffff: break
        return out

    def raw_records(self):
        ps, sl, rl = self.page_size, self.slot_len, self.record_len
        for p in sorted(self.current):
            pg = self.page(p)
            if pg[4:6] != b'D\x00': continue
            for o in range(8, ps - sl + 1, sl):
                s = pg[o:o + sl]
                if rl:
                    rec = s[10:10 + rl]
                    if rec.strip(b'\x00') and rec.strip(b'\xff'): yield rec
                else:
                    lp, idx = _u32(s, 0), _u16(s, 4)
                    if lp in (0, 0xffffffff): continue
                    v = self._vrecord(lp, idx)
                    if v: yield decompress(v)

    def records(self, validator=None, header_sizes=None):
        return [r for r in self.raw_records() if not validator or validator(r)]

    def check_count(self, recs):
        return {'fcr_records': self.n_records, 'extracted': len(recs),
                'match': self.n_records == len(recs)}
