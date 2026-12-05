"""Parse Pervasive DDF dictionaries (FILE.DDF / FIELD.DDF) -> field layouts.
Standard DDF layouts:
  FILE.DDF : Xf$Id u16, Xf$Name char20, Xf$Loc char64, Xf$Flags u8
  FIELD.DDF: Xe$Id u16, Xe$File u16, Xe$Name char20, Xe$DataType u8,
             Xe$Offset u16, Xe$Size u16, Xe$Dec u8, Xe$Flags u16
"""
import os, struct, datetime
from btrieve import BtrieveFile

def _s(b): return b.split(b'\x00')[0].decode('latin-1').strip()

def _find(folder, name):
    for f in os.listdir(folder):
        if f.lower() == name.lower(): return os.path.join(folder, f)
    return None

def load(folder):
    """Return {TABLE_NAME_UPPER: {'loc':..., 'fields': {name: (type, off, size, dec)}}}"""
    fp, ep = _find(folder, 'FILE.DDF'), _find(folder, 'FIELD.DDF')
    if not fp or not ep: return {}
    files = {}
    ff = BtrieveFile(fp)
    for r in ff.records(lambda r: len(r) >= 86 and 32 <= r[2] < 127):
        fid = struct.unpack_from('<H', r, 0)[0]
        files[fid] = {'name': _s(r[2:22]).upper(), 'loc': _s(r[22:86]), 'fields': {}}
    ef = BtrieveFile(ep)
    for r in ef.records(lambda r: len(r) >= 32 and 32 <= r[4] < 127):
        _, fid = struct.unpack_from('<HH', r, 0)
        name = _s(r[4:24]); dt = r[24]
        off, size = struct.unpack_from('<HH', r, 25); dec = r[29]
        if fid in files and size and dt < 32:
            files[fid]['fields'][name] = (dt, off, size, dec)
    return {v['name']: v for v in files.values()}

def decode(rec, ftype, off, size, dec):
    b = rec[off:off + size]
    if len(b) < size: return None
    if ftype in (0, 11): return _s(b)                     # string / zstring
    if ftype == 10: return b[1:1 + b[0]].decode('latin-1').strip() if b else ''
    if ftype in (1, 14, 15):                               # integer / autoinc / unsigned
        return int.from_bytes(b, 'little', signed=(ftype == 1))
    if ftype == 2:                                         # float
        return struct.unpack('<d' if size == 8 else '<f', b)[0]
    if ftype == 3:                                         # btrieve date: day, month, year
        d, m, y = b[0], b[1], struct.unpack_from('<H', b, 2)[0]
        try: return datetime.date(y, m, d)
        except ValueError: return None
    if ftype in (5, 6):                                    # BCD decimal / money
        nib = ''.join('%02x' % x for x in b)
        sign = -1 if nib[-1] in 'bd' else 1
        try: v = int(nib[:-1])
        except ValueError: return None
        return sign * v / (10 ** (dec if ftype == 5 else 2))
    if ftype == 7: return bool(b[0])
    return None
