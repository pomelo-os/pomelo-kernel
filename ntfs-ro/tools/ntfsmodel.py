#!/usr/bin/env python3
"""Independent NTFS image writer for the ntfs-ro tests.

Starts from an image made by mkntfs (valid $Boot, $LogFile, $AttrDef, $UpCase, $Secure ... written by
ntfs-3g's own tool) and adds files the way Windows would lay them out, using nothing from the Rust crate:
resident and non-resident files, fragmented files, $ATTRIBUTE_LIST with extension records, sparse and
LZNT1-compressed files, named streams, hard links, DOS short names, symlink/junction/WSL reparse points,
and directories whose $INDEX_ALLOCATION B+tree has several levels.

  ntfsmodel.py OUT.img MANIFEST.txt [--cluster N] [--sector N] [--mb N]

Validation is done by tools/check-oracles.sh (ntfsinfo, ntfsls, ntfscat, ntfsfix from ntfs-3g).
"""
import os, struct, subprocess, sys

U16 = lambda s: s.encode("utf-16-le")


def fnv_segments(segs):
    """FNV-1a 64 over [bytes | int zero-run length]; XOR with 0 keeps the state, so a run is one multiply by P^n."""
    h, n = 0xcbf29ce484222325, 0
    P = 0x100000001b3
    for seg in segs:
        if isinstance(seg, int):
            h = (h * pow(P, seg, 1 << 64)) & 0xffffffffffffffff
            n += seg
        else:
            n += len(seg)
            for b in seg:
                h = ((h ^ b) * P) & 0xffffffffffffffff
    return h, n


def fnv(data):
    return fnv_segments([data])[0]


def ft(unix, ns=0):
    return (unix + 11644473600) * 10000000 + ns // 100


def pad8(b):
    return b + bytes((-len(b)) % 8)


def encode_runs(runs):
    """runs: [(lcn or None, length)] -> mapping pairs."""
    out, prev = bytearray(), 0
    for lcn, ln in runs:
        ls = max(1, (ln.bit_length() + 8) // 8)
        if lcn is None:
            out.append(ls)
            out += ln.to_bytes(ls, "little")
        else:
            d = lcn - prev
            prev = lcn
            os_ = 1
            while not (-(1 << (8 * os_ - 1)) <= d < (1 << (8 * os_ - 1))):
                os_ += 1
            out.append(ls | (os_ << 4))
            out += ln.to_bytes(ls, "little")
            out += d.to_bytes(os_, "little", signed=True)
    out.append(0)
    return bytes(out)


# ---------------------------------------------------------------- LZNT1 compressor (independent of the decoder)
def lznt1_chunk(chunk):
    out, i, n = bytearray(), 0, len(chunk)
    table = {}
    while i < n:
        flags, group = 0, bytearray()
        for bit in range(8):
            if i >= n:
                break
            pos = i
            ob = 4
            while (1 << ob) < pos:
                ob += 1
            lb = 16 - ob
            maxlen = min((1 << lb) + 2, n - i)
            best = (0, 0)
            key = bytes(chunk[i:i + 3])
            for cand in table.get(key, [])[-16:]:
                off = i - cand
                if off > (1 << ob):
                    continue
                l = 0
                while l < maxlen and chunk[cand + l] == chunk[i + l]:
                    l += 1
                if l > best[0]:
                    best = (l, off)
            if best[0] >= 3:
                l, off = best
                flags |= 1 << bit
                group += struct.pack("<H", ((off - 1) << lb) | (l - 3))
                for k in range(l):
                    if i + k + 3 <= n:
                        table.setdefault(bytes(chunk[i + k:i + k + 3]), []).append(i + k)
                i += l
            else:
                group.append(chunk[i])
                if i + 3 <= n:
                    table.setdefault(key, []).append(i)
                i += 1
        out.append(flags)
        out += group
    return bytes(out)


def lznt1(data):
    out = bytearray()
    for p in range(0, len(data), 4096):
        chunk = data[p:p + 4096]
        comp = lznt1_chunk(chunk)
        if len(comp) < len(chunk):
            out += struct.pack("<H", 0x8000 | 0x3000 | (len(comp) - 1)) + comp
        else:
            out += struct.pack("<H", 0x3000 | (len(chunk) - 1)) + chunk if len(chunk) == 4096 else struct.pack("<H", 0x8000 | 0x3000 | (len(comp) - 1)) + comp
    return bytes(out) + b"\0\0"


class Ntfs:
    def __init__(self, path, mft_records=2400):
        self.path = path
        self.img = bytearray(open(path, "rb").read())
        b = self.img
        self.bps = struct.unpack_from("<H", b, 11)[0]
        self.cs = b[13] * self.bps
        self.total = struct.unpack_from("<Q", b, 40)[0] * self.bps // self.cs
        self.mft_lcn = struct.unpack_from("<Q", b, 48)[0]
        sz = lambda v: v * self.cs if v > 0 else 1 << -v
        self.rs = sz(struct.unpack_from("<b", b, 64)[0])
        self.bs = sz(struct.unpack_from("<b", b, 68)[0])
        self.mft_runs = [(self.mft_lcn, 0)]
        rec0 = self._raw_rec0()
        self.mft_runs = self.runs_of(self.parse_attrs(rec0), 0x80)
        self.mft_size = 0
        # bitmap of clusters, upcase table
        self.bm_runs = self.runs_of(self.parse_attrs(self.read_rec(6)), 0x80)
        self.bm = bytearray(self.read_runs(self.bm_runs))[: (self.total + 7) // 8]
        up = self.read_runs(self.runs_of(self.parse_attrs(self.read_rec(10)), 0x80))
        self.upcase = struct.unpack("<%dH" % (len(up) // 2), up)
        self.next_rec = 27
        self.dirs = {5: []}
        self.dirinfo = {5: dict(parent=5)}
        self.expected = {}   # record -> content bytes (files)
        self.tree = {5: {}}  # dir rec -> {name: ("d", rec) | ("f", rec) | ("l", target)}
        self.now = 1700000000
        self.grow_mft(mft_records)
        # root's existing entries (system files): from $INDEX_ROOT and every block of $INDEX_ALLOCATION
        root = self.parse_attrs(self.read_rec(5))

        def scan(buf, pos, end):
            while pos < end:
                ref, ln, kl, fl = struct.unpack_from("<QHHH", buf, pos)
                if not fl & 2:
                    self.dirs[5].append((bytes(buf[pos + 16:pos + 16 + kl]), ref))
                if fl & 2:
                    break
                pos += ln
        for ty, name, raw in root:
            if ty == 0x90:
                v = raw[struct.unpack_from("<H", raw, 20)[0]:]
                scan(v, 16 + struct.unpack_from("<I", v, 16)[0], 16 + struct.unpack_from("<I", v, 20)[0])
        old_runs = self.runs_of(root, 0xa0, named=True)
        for lcn, ln in old_runs:
            data = bytes(self.img[lcn * self.cs:(lcn + ln) * self.cs])
            for o in range(0, len(data), self.bs):
                blk = self.unfix(bytearray(data[o:o + self.bs]))
                if blk[:4] == b"INDX":
                    eo, il = struct.unpack_from("<II", blk, 24)
                    scan(blk, 24 + eo, 24 + il)
            for c in range(lcn, lcn + ln):
                self.bm[c // 8] &= ~(1 << (c % 8)) & 0xff

    # ---- raw MFT access
    def _raw_rec0(self):
        off = self.mft_lcn * self.cs
        return self.unfix(bytearray(self.img[off:off + self.rs]))

    def unfix(self, rec):
        ofs, cnt = struct.unpack_from("<HH", rec, 4)
        for i in range(1, cnt):
            rec[i * 512 - 2:i * 512] = rec[ofs + 2 * i:ofs + 2 * i + 2]
        return rec

    def fix(self, rec, usn=0x0101):
        ofs, cnt = struct.unpack_from("<HH", rec, 4)
        rec[ofs:ofs + 2] = struct.pack("<H", usn)
        for i in range(1, cnt):
            rec[ofs + 2 * i:ofs + 2 * i + 2] = rec[i * 512 - 2:i * 512]
            rec[i * 512 - 2:i * 512] = struct.pack("<H", usn)
        return rec

    def runs_abs(self, runs):
        """[(lcn, len)] (no holes) -> byte list helper"""
        return runs

    def read_runs(self, runs):
        return b"".join(bytes(self.img[l * self.cs:(l + n) * self.cs]) for l, n in runs if l is not None)

    def rec_off(self, n):
        pos = n * self.rs
        for lcn, ln in self.mft_runs:
            if pos < ln * self.cs:
                return lcn * self.cs + pos
            pos -= ln * self.cs
        raise IndexError(n)

    def read_rec(self, n):
        o = self.rec_off(n)
        return self.unfix(bytearray(self.img[o:o + self.rs]))

    def write_rec(self, n, rec):
        o = self.rec_off(n)
        self.img[o:o + self.rs] = self.fix(bytearray(rec))

    def parse_attrs(self, rec):
        out, off = [], struct.unpack_from("<H", rec, 20)[0]
        while struct.unpack_from("<I", rec, off)[0] != 0xffffffff:
            ty, ln = struct.unpack_from("<II", rec, off)
            raw = bytes(rec[off:off + ln])
            nl, no = raw[9], struct.unpack_from("<H", raw, 10)[0]
            out.append((ty, raw[no:no + 2 * nl], raw))
            off += ln
        return out

    def runs_of(self, attrs, ty, named=False):
        for t, name, raw in attrs:
            if t == ty and (bool(name) == named) and raw[8]:
                mo = struct.unpack_from("<H", raw, 32)[0]
                m, i, lcn, out = raw[mo:], 0, 0, []
                while m[i]:
                    ls, os_ = m[i] & 15, m[i] >> 4
                    ln = int.from_bytes(m[i + 1:i + 1 + ls], "little")
                    if os_:
                        lcn += int.from_bytes(m[i + 1 + ls:i + 1 + ls + os_], "little", signed=True)
                        out.append((lcn, ln))
                    else:
                        out.append((None, ln))
                    i += 1 + ls + os_
                return out
        return []

    # ---- clusters
    def used(self, c):
        return self.bm[c // 8] >> (c % 8) & 1

    def take(self, c):
        self.bm[c // 8] |= 1 << (c % 8)

    def alloc(self, n, contiguous=True, start=64):
        got, c = [], start
        while len(got) < n:
            while self.used(c):
                c += 1
                assert c < self.total, "volume full"
                if contiguous:
                    got = []
            if contiguous and got and c != got[-1] + 1:
                got = []
            got.append(c)
            self.take(c)
            c += 1 if contiguous else 2  # leave a gap: fragmented
        return got

    def to_runs(self, clusters):
        runs = []
        for c in clusters:
            if runs and runs[-1][0] + runs[-1][1] == c:
                runs[-1] = (runs[-1][0], runs[-1][1] + 1)
            else:
                runs.append((c, 1))
        return runs

    def write_clusters(self, clusters, data):
        for k, c in enumerate(clusters):
            chunk = data[k * self.cs:(k + 1) * self.cs]
            self.img[c * self.cs:(c + 1) * self.cs] = chunk + bytes(self.cs - len(chunk))

    # ---- attributes
    def a_res(self, ty, name, value, inst, resflags=0, flags=0):
        nm = U16(name)
        vo = 0x18 + len(nm)
        vo += (-vo) % 8
        ln = vo + len(value)
        ln += (-ln) % 8
        h = struct.pack("<IIBBHHHIHBB", ty, ln, 0, len(nm) // 2, 0x18 if nm else 0, flags, inst, len(value), vo, resflags, 0)
        return (h + nm).ljust(vo, b"\0") + value + bytes(ln - vo - len(value))

    def a_non(self, ty, name, runs, size, init, alloc, inst, flags=0, start_vcn=0, comp_unit=0, comp_size=None, end_vcn=None):
        nm = U16(name)
        hdr = 0x48 if (comp_unit or flags & 0x8001) else 0x40
        mapping = encode_runs(runs)
        mo = hdr + len(nm)
        mo += (-mo) % 8
        ln = mo + len(mapping)
        ln += (-ln) % 8
        total = sum(n for _, n in runs)
        ev = start_vcn + total - 1 if end_vcn is None else end_vcn
        h = struct.pack("<IIBBHHHQQHBBIQQQ", ty, ln, 1, len(nm) // 2, hdr if nm else 0, flags, inst, start_vcn, ev, mo, comp_unit, 0, 0, alloc, size, init)
        if hdr == 0x48:
            h += struct.pack("<Q", comp_size if comp_size is not None else alloc)
        return (h + nm).ljust(mo, b"\0") + mapping + bytes(ln - mo - len(mapping))

    def std_info(self, flags, t):
        v = struct.pack("<QQQQIIIIIIQQ", ft(t, 123456700), ft(t + 1, 5), ft(t + 2, 0), ft(t + 3, 900), flags, 0, 0, 0, 0, 0x100, 0, 0)
        return v

    def fname(self, parent, seq, name, ns, flags, alloc, size, t, reparse=0):
        nm = U16(name)
        return struct.pack("<QQQQQQQIIBB", parent | (seq << 48), ft(t, 123456700), ft(t + 1, 5), ft(t + 2, 0), ft(t + 3, 900), alloc, size, flags, reparse, len(nm) // 2, ns) + nm

    def record(self, num, seq, flags, links, attrs, base=0):
        rec = bytearray(self.rs)
        usa_cnt = self.rs // 512 + 1
        first = 48 + 2 * usa_cnt
        first += (-first) % 8
        struct.pack_into("<4sHHQHHHHIIQHHI", rec, 0, b"FILE", 48, usa_cnt, 0, seq, links, first, flags, 0, self.rs, base, 0, 0, num)
        # layout: bytes_in_use @24, next attr id @40, record number @44
        off = first
        for a in sorted(attrs, key=lambda x: struct.unpack_from("<I", x, 0)[0]):
            rec[off:off + len(a)] = a
            off += len(a)
        struct.pack_into("<I", rec, off, 0xffffffff)
        off += 8
        assert off <= self.rs, "record overflow (%d)" % off
        struct.pack_into("<I", rec, 24, off)
        struct.pack_into("<H", rec, 40, 16)
        return rec

    # ---- MFT growth
    def grow_mft(self, count):
        rec0 = self.read_rec(0)
        attrs = self.parse_attrs(rec0)
        old_clusters = sum(n for _, n in self.mft_runs)
        need = -(-count * self.rs // self.cs)
        add = need - old_clusters
        end = self.mft_runs[-1][0] + self.mft_runs[-1][1]
        if add > 0 and all(end + i < self.total and not self.used(end + i) for i in range(add)):
            for c in range(end, end + add):
                self.take(c)
                self.img[c * self.cs:(c + 1) * self.cs] = bytes(self.cs)
            self.mft_runs = self.mft_runs[:-1] + [(self.mft_runs[-1][0], self.mft_runs[-1][1] + add)]
        elif add > 0:  # not adjacent: append a second run
            cl = self.alloc(add)
            for c in cl:
                self.img[c * self.cs:(c + 1) * self.cs] = bytes(self.cs)
            self.mft_runs = self.mft_runs + self.to_runs(cl)
        self.mft_records = count
        size = count * self.rs
        new = []
        for ty, name, raw in attrs:
            if ty == 0x80:
                raw = self.a_non(0x80, "", self.mft_runs, size, size, sum(n for _, n in self.mft_runs) * self.cs, struct.unpack_from("<H", raw, 14)[0])
            if ty == 0xb0:
                # in-use bitmap: records 0..23 used; data size grows, stays inside its cluster
                runs = self.runs_of([(ty, name, raw)] + [], 0xb0) if False else None
                mo = struct.unpack_from("<H", raw, 32)[0]
                m = raw[mo:]
                ls, os_ = m[0] & 15, m[0] >> 4
                self.mft_bm_lcn = int.from_bytes(m[1 + ls:1 + ls + os_], "little", signed=True)
                nb = -(-count // 8)
                nb += (-nb) % 8
                raw = bytearray(raw)
                struct.pack_into("<QQ", raw, 48, nb, nb)
                raw = bytes(raw)
            new.append(raw)
        self.rec0_attrs = new
        self.mft_size = size
        self.mft_inuse = set(range(27))
        self._rewrite_rec0()
        # zero-filled records: write blank FILE headers so the mirror/tools see valid empty records
        for n in range(27, count):
            r = bytearray(self.rs)
            fa = 48 + 2 * (self.rs // 512 + 1)
            fa += (-fa) % 8
            struct.pack_into("<4sHHQHHHHIIQHHI", r, 0, b"FILE", 48, self.rs // 512 + 1, 0, 1, 0, fa, 0, fa + 8, self.rs, 0, 0, 0, n)
            struct.pack_into("<I", r, fa, 0xffffffff)
            self.write_rec(n, r)

    def _rewrite_rec0(self):
        rec0 = self.read_rec(0)
        flags = struct.unpack_from("<H", rec0, 22)[0]
        seq = struct.unpack_from("<H", rec0, 16)[0]
        r = self.record(0, seq, flags, 1, self.rec0_attrs)
        struct.pack_into("<H", r, 40, struct.unpack_from("<H", rec0, 40)[0])
        self.write_rec(0, r)

    def alloc_rec(self):
        n = self.next_rec
        self.next_rec += 1
        assert n < self.mft_records
        self.mft_inuse.add(n)
        return n

    # ---- high-level API
    def _register(self, parent, name, kind, rec, short=None, seq=1, size=0, alloc=0, fl=0, t=None, reparse=0):
        t = t or self.now
        flags = fl | (0x10000000 if kind == "d" else 0)
        key = self.fname(parent, 1, name, 1 if short else 3, flags, alloc, size, t, reparse)
        keys = [key]
        entries = [(key, rec | (seq << 48))]
        if short:
            sk = self.fname(parent, 1, short, 2, flags, alloc, size, t, reparse)
            keys.append(sk)
            entries.append((sk, rec | (seq << 48)))
        self.dirs[parent].extend(entries)
        return keys

    def add_file(self, parent, name, data=b"", mode="auto", short=None, streams=None, frags=None, flags=0, t=None, hole_pattern=None):
        """mode: auto | res | normal | frag | attrlist | compressed | sparse."""
        t = t or self.now
        rec = self.alloc_rec()
        n = len(data)
        cs = self.cs
        attrs, extra = [], []
        dosflags = 0x20 | flags
        if mode == "auto":
            mode = "res" if n <= 600 else "normal"
        inst = 3
        fn_size = n
        alloc = 0
        if mode == "res":
            attrs.append(self.a_res(0x80, "", data, 1))
        elif mode in ("normal", "frag", "attrlist"):
            nc = -(-n // cs)
            cl = self.alloc(nc, contiguous=(mode == "normal"), start=64 if mode == "normal" else 700) if nc else []
            self.write_clusters(cl, data)
            runs = self.to_runs(cl)
            alloc = nc * cs
            if mode == "attrlist":
                # split runs into extension records of 40 runs each
                pieces = [runs[i:i + 40] for i in range(0, len(runs), 40)]
                vcn, ents = 0, []
                for pi, piece in enumerate(pieces):
                    erec = self.alloc_rec()
                    ln = sum(l for _, l in piece)
                    if pi == 0:
                        a = self.a_non(0x80, "", piece, n, n, alloc, 4, start_vcn=0, end_vcn=ln - 1 if len(pieces) > 1 else None)
                        a = bytearray(a)
                        struct.pack_into("<Q", a, 24, sum(l for p in pieces[:1] for _, l in p) - 1) if len(pieces) > 1 else None
                    else:
                        a = self.a_non(0x80, "", piece, n, n, alloc, 4 + pi, start_vcn=vcn)
                        a = bytearray(a)
                        struct.pack_into("<QQQ", a, 40, 0, 0, 0)  # only the first extent carries sizes
                    struct.pack_into("<Q", a, 24, vcn + ln - 1)
                    if pi:
                        struct.pack_into("<H", a, 14, 4 + pi)
                    else:
                        struct.pack_into("<H", a, 14, 4)
                    r = self.record(erec, 1, 1, 0, [bytes(a)], base=rec | (1 << 48))
                    self.write_rec(erec, r)
                    ents.append((0x80, "", vcn, erec, 4 + pi if pi else 4))
                    vcn += ln
                self._attrlist_ents = ents
                extra = ents
            else:
                attrs.append(self.a_non(0x80, "", runs, n, n, alloc, 1) if nc else self.a_res(0x80, "", b"", 1))
        elif mode == "sparse":
            # data: list of ("hole", nbytes) / ("data", bytes) segments, cluster aligned except the tail
            segs = data
            runs, buf, size = [], bytearray(), 0
            for kind, v in segs:
                if kind == "hole":
                    runs.append((None, v // cs))
                    size += v
                else:
                    nc = -(-len(v) // cs)
                    cl = self.alloc(nc)
                    self.write_clusters(cl, v)
                    runs.extend(self.to_runs(cl))
                    size += len(v)
                    buf += v
            alloc = -(-size // cs) * cs
            unit = 16 * cs
            alloc = -(-alloc // unit) * unit
            tail = alloc // cs - sum(l for _, l in runs)
            if tail > 0:
                runs.append((None, tail))
            real = sum(l for lc, l in runs if lc is not None) * cs
            attrs.append(self.a_non(0x80, "", runs, size, size, alloc, 1, flags=0x8000, comp_unit=4, comp_size=real))
            dosflags |= 0x200
            n = size
            fn_size = size
            data = ("sparse", segs)
        elif mode == "compressed":
            unit = 16 * cs
            runs, size = [], n
            real = 0
            for p in range(0, n, unit):
                piece = data[p:p + unit]
                piece = piece + bytes(unit - len(piece)) if len(piece) < unit and False else piece
                full = piece.ljust(unit, b"\0") if False else piece
                if not any(piece):
                    runs.append((None, 16))
                    continue
                comp = lznt1(piece)
                ncl = -(-len(comp) // cs)
                if len(piece) == unit and ncl < 16:
                    cl = self.alloc(ncl)
                    self.write_clusters(cl, comp)
                    runs.extend(self.to_runs(cl))
                    runs.append((None, 16 - ncl))
                    real += ncl
                else:
                    ncl = 16
                    cl = self.alloc(16)
                    self.write_clusters(cl, piece)
                    runs.extend(self.to_runs(cl))
                    real += 16
            alloc = -(-n // unit) * unit
            # merge adjacent holes
            merged = []
            for r in runs:
                if merged and merged[-1][0] is None and r[0] is None:
                    merged[-1] = (None, merged[-1][1] + r[1])
                else:
                    merged.append(r)
            attrs.append(self.a_non(0x80, "", merged, n, n, alloc, 1, flags=0x0001, comp_unit=4, comp_size=real * cs))
            dosflags |= 0x800
        inst = 5
        for sname, sdata in (streams or {}).items():
            attrs.append(self.a_res(0x80, sname, sdata, inst))
            inst += 1
        attrs.append(self.a_res(0x10, "", self.std_info(dosflags, t), 0))
        keys = self._register(parent, name, "f", rec, short, size=fn_size, alloc=alloc, fl=dosflags & 0xffff, t=t)
        for i, k in enumerate(keys):
            attrs.append(self.a_res(0x30, "", k, 2 + i * 0 + (10 + i), resflags=1))
        if extra:
            # attribute list: STD_INFO, FILE_NAME(s), DATA extents
            al = bytearray()
            def ent(ty, nm, vcn, ref, inst_id):
                e = struct.pack("<IHBBQQH", ty, 0, len(nm), 26, vcn, ref, inst_id) + bytes(2)
                e = e[:26] + U16(nm)
                e += bytes((-len(e)) % 8)
                return struct.pack("<I", ty) + struct.pack("<H", len(e)) + e[6:]
            al += ent(0x10, "", 0, rec | (1 << 48), 0)
            for i, k in enumerate(keys):
                al += ent(0x30, "", 0, rec | (1 << 48), 10 + i)
            for ty, nm, vcn, erec, iid in extra:
                al += ent(ty, nm, vcn, erec | (1 << 48), iid)
            attrs.append(self.a_res(0x20, "", bytes(al), 1))
        r = self.record(rec, 1, 1, 1, attrs)
        self.write_rec(rec, r)
        self.tree[parent][name] = ("f", rec)
        self.expected[rec] = data
        self.recinfo = getattr(self, "recinfo", {})
        self.recinfo[rec] = dict(t=t, links=1, flags=dosflags)
        return rec

    def hardlink(self, rec, parent, name):
        r = self.read_rec(rec)
        attrs = [raw for ty, nm, raw in self.parse_attrs(r) if ty != 0xffffffff]
        links = struct.unpack_from("<H", r, 18)[0] + 1
        info = self.recinfo[rec]
        key = self.fname(parent, 1, name, 1, info["flags"], 0, 0, info["t"])
        used_ids = [struct.unpack_from("<H", a, 14)[0] for a in attrs]
        attrs.append(self.a_res(0x30, "", key, max(used_ids) + 1, resflags=1))
        nr = self.record(rec, 1, struct.unpack_from("<H", r, 22)[0], links, attrs)
        self.write_rec(rec, nr)
        self.dirs[parent].append((key, rec | (1 << 48)))
        self.tree[parent][name] = ("f", rec)
        self.recinfo[rec]["links"] = links

    def mkdir(self, parent, name, short=None, t=None):
        t = t or self.now
        rec = self.alloc_rec()
        self.dirs[rec] = []
        self.tree[rec] = {}
        self.tree[parent][name] = ("d", rec)
        keys = self._register(parent, name, "d", rec, short, t=t)
        self.dirinfo[rec] = dict(parent=parent, name=name, t=t, short=short)
        attrs = [self.a_res(0x10, "", self.std_info(0, t), 0)] + [self.a_res(0x30, "", k, 2 + i, resflags=1) for i, k in enumerate(keys)] + [self._empty_index_root(rec)]
        self.write_rec(rec, self.record(rec, 1, 3, 1, attrs))
        return rec

    def reparse(self, parent, name, tag, data, is_dir=False, t=None):
        t = t or self.now
        rec = self.alloc_rec()
        rp = struct.pack("<IHH", tag, len(data), 0) + data
        dflags = 0x400 | (0x10 if is_dir else 0x20)
        keys = self._register(parent, name, "d" if is_dir else "f", rec, None, fl=0x400, t=t, reparse=tag)
        attrs = [self.a_res(0x10, "", self.std_info(dflags, t), 0), self.a_res(0x30, "", keys[0], 2, resflags=1),
                 self.a_res(0xc0, "", rp, 3)]
        if is_dir:
            self.dirs[rec] = []
            self.tree[rec] = {}
            self.dirinfo[rec] = dict(parent=parent, name=name, t=t, short=None, reparse=attrs)
            self.dirinfo[rec]["link"] = True
            self.tree[parent][name] = ("l", None)
            self.reparse_dirs = getattr(self, "reparse_dirs", [])
            self.reparse_dirs.append(rec)
            self.write_rec(rec, self.record(rec, 1, 3, 1, attrs + [self._empty_index_root(rec)]))
            del self.dirs[rec]
        else:
            attrs.append(self.a_res(0x80, "", b"", 1))
            self.write_rec(rec, self.record(rec, 1, 1, 1, attrs))
            self.tree[parent][name] = ("l", None)
        return rec

    def _empty_index_root(self, rec):
        end = struct.pack("<QHHHH", 0, 16, 0, 2, 0)
        v = struct.pack("<IIIBBBB", 0x30, 1, self.bs, max(1, self.bs // self.cs), 0, 0, 0) + struct.pack("<IIIBBBB", 16, 16 + len(end), 16 + len(end), 0, 0, 0, 0) + end
        return self.a_res(0x90, "$I30", v, 4)

    def symlink(self, parent, name, target_nt, relative, print_name=None, expected=None):
        sub = U16(target_nt)
        prn = U16(print_name or target_nt)
        data = struct.pack("<HHHHI", 0, len(sub), len(sub), len(prn), 1 if relative else 0) + sub + prn
        rec = self.reparse(parent, name, 0xA000000C, data)
        return rec

    def junction(self, parent, name, target_nt, expected=None):
        sub = U16(target_nt)
        prn = U16(target_nt[4:] if target_nt.startswith("\\??\\") else target_nt)
        data = struct.pack("<HHHH", 0, len(sub), len(sub) + 2, len(prn)) + sub + b"\0\0" + prn
        return self.reparse(parent, name, 0xA0000003, data, is_dir=True)

    def wsl_symlink(self, parent, name, target):
        return self.reparse(parent, name, 0xA000001D, struct.pack("<I", 2) + target.encode())

    def opaque(self, parent, name, tag=0x9000601A):
        return self.reparse(parent, name, tag, b"\0" * 16)

    # ---- indexes
    def collkey(self, key):
        n = key[64]
        units = struct.unpack("<%dH" % n, key[66:66 + 2 * n])
        return tuple(self.upcase[u] if u < len(self.upcase) else u for u in units)

    def entry_bytes(self, key, ref, child=None, last=False):
        if last:
            e = struct.pack("<QHHHH", 0, 16 + (8 if child is not None else 0), 0, 2 | (1 if child is not None else 0), 0)
            return e + (struct.pack("<Q", child) if child is not None else b"")
        body = struct.pack("<QHHHH", ref, 0, len(key), 1 if child is not None else 0, 0) + key
        body = pad8(body)
        if child is not None:
            body += struct.pack("<Q", child)
        return body[:8] + struct.pack("<H", len(body)) + body[10:]

    def build_index(self, entries, maxper):
        entries = sorted(entries, key=lambda e: self.collkey(e[0]))
        unit = self.cs if self.bs >= self.cs else 512
        per = self.bs // unit
        nodes = []  # each: (list of (key, ref, child_vcn), leaf)

        def new_node(ents, leaf):
            nodes.append((ents, leaf))
            return (len(nodes) - 1) * per

        if len(entries) <= 3:
            ents = [self.entry_bytes(k, r) for k, r in entries] + [self.entry_bytes(b"", 0, last=True)]
            return b"".join(ents), 0, [], False
        # level 0
        chunks, seps, i, rem = [], [], 0, len(entries)
        while rem:
            take = min(maxper, rem)
            if rem - take == 1:
                take -= 1
            chunks.append(entries[i:i + take])
            i += take
            rem -= take
            if rem:
                seps.append(entries[i])
                i += 1
                rem -= 1
        children = [new_node([(k, r, None) for k, r in c], True) for c in chunks]
        while len(children) > 1:
            new_children, new_seps, ci = [], [], 0
            while ci < len(children):
                take = min(maxper + 1, len(children) - ci)
                if len(children) - ci - take == 1:
                    take -= 1
                grp = children[ci:ci + take]
                ents = [(k, r, c) for (k, r), c in zip(seps[ci:ci + take - 1], grp[:-1])] + [(None, None, grp[-1])]
                new_children.append(new_node(ents, False))
                ci += take
                if ci < len(children):
                    new_seps.append(seps[ci - 1])
            children, seps = new_children, new_seps
        top = children[0]
        root = self.entry_bytes(b"", 0, child=top, last=True)
        blocks = []
        for vcn_i, (ents, leaf) in enumerate(nodes):
            blocks.append(self.indx_block(vcn_i * per, ents, leaf))
        return root, per, blocks, True

    def indx_block(self, vcn, ents, leaf):
        body = b""
        for k, r, ch in ents:
            body += self.entry_bytes(k, r, ch) if k is not None else self.entry_bytes(b"", 0, ch, last=True)
        if ents[-1][0] is not None:
            body += self.entry_bytes(b"", 0, last=True)
        blk = bytearray(self.bs)
        usa_cnt = self.bs // 512 + 1
        first = 40 + 2 * usa_cnt
        first += (-first) % 8
        struct.pack_into("<4sHHQQ", blk, 0, b"INDX", 40, usa_cnt, 0, vcn)
        eo = first - 24
        struct.pack_into("<IIIB", blk, 24, eo, eo + len(body), self.bs - 24, 0 if leaf else 1)
        blk[first:first + len(body)] = body
        assert first + len(body) <= self.bs
        return self.fix(blk, 0x0202)

    def finish(self, maxper=5):
        # directory indexes
        for d, ents in self.dirs.items():
            rec = self.read_rec(d)
            attrs = self.parse_attrs(rec)
            keep = [raw for ty, nm, raw in attrs if ty not in (0x90, 0xa0, 0xb0)]
            root, per, blocks, large = self.build_index(ents, maxper)
            ids = [struct.unpack_from("<H", a, 14)[0] for a in keep] or [0]
            nxt = max(ids) + 1
            hdr = struct.pack("<IIIBBBB", 0x30, 1, self.bs, max(1, self.bs // self.cs) if self.bs >= self.cs else self.bs // 512, 0, 0, 0)
            ih = struct.pack("<IIIBBBB", 16, 16 + len(root), 16 + len(root), 1 if large else 0, 0, 0, 0)
            new = keep + [self.a_res(0x90, "$I30", hdr + ih + root, nxt)]
            if blocks:
                cl = self.alloc(-(-len(blocks) * self.bs // self.cs))
                data = b"".join(blocks)
                self.write_clusters(cl, data)
                size = len(blocks) * self.bs
                new.append(self.a_non(0xa0, "$I30", self.to_runs(cl), size, size, len(cl) * self.cs, nxt + 1))
                bits = bytearray(-(-len(blocks) // 8))
                for i in range(len(blocks)):
                    bits[i // 8] |= 1 << (i % 8)
                bits += bytes((-len(bits)) % 8)
                new.append(self.a_res(0xb0, "$I30", bytes(bits), nxt + 2))
            flags = struct.unpack_from("<H", rec, 22)[0]
            seq = struct.unpack_from("<H", rec, 16)[0]
            links = struct.unpack_from("<H", rec, 18)[0]
            self.write_rec(d, self.record(d, seq, flags, links, new))
        # cluster bitmap, mft bitmap, mirror
        pos = 0
        for lcn, ln in self.bm_runs:
            chunk = bytes(self.bm[pos:pos + ln * self.cs])
            self.img[lcn * self.cs:lcn * self.cs + len(chunk)] = chunk
            pos += ln * self.cs
        bm = bytearray(-(-self.mft_records // 8))
        for n in self.mft_inuse:
            bm[n // 8] |= 1 << (n % 8)
        self.img[self.mft_bm_lcn * self.cs:self.mft_bm_lcn * self.cs + len(bm)] = bm
        mirr = self.runs_of(self.parse_attrs(self.read_rec(1)), 0x80)
        o = mirr[0][0] * self.cs
        mirror_records = max(4, sum(l for _, l in mirr) * self.cs // self.rs) if False else sum(l for _, l in mirr) * self.cs // self.rs
        for n in range(min(mirror_records, 64)):
            q = self.rec_off(n)
            self.img[o + n * self.rs:o + (n + 1) * self.rs] = self.img[q:q + self.rs]
        open(self.path, "wb").write(self.img)

    # ---- expected content digests (for the ntfs-3g oracle, which hashes with sha256)
    def sha_lines(self):
        import hashlib
        out = []

        def digest(segs):
            h, n = hashlib.sha256(), 0
            for seg in segs:
                if isinstance(seg, int):
                    left = seg
                    while left:
                        c = min(left, 1 << 20)
                        h.update(bytes(c))
                        left -= c
                else:
                    h.update(seg)
                n += seg if isinstance(seg, int) else len(seg)
            return h.hexdigest(), n

        def walk(d, rel):
            for name in sorted(self.tree[d], key=lambda n: n.encode()):
                kind, rec = self.tree[d][name]
                path = rel + "/" + name
                if kind == "d":
                    walk(rec, path)
                elif kind == "f":
                    data = self.expected[rec]
                    segs = [v for k, v in data[1]] if isinstance(data, tuple) else [data]
                    dg, n = digest(segs)
                    out.append("%s %d %s" % (dg, n, path))
        walk(5, "")
        # named streams
        for rec, info in getattr(self, "stream_expect", {}).items():
            pass
        return out

    # ---- expected manifest
    def manifest(self, readlink):
        lines = []

        def walk(d, rel):
            for name in sorted(self.tree[d], key=lambda n: n.encode()):
                kind, rec = self.tree[d][name]
                path = rel + "/" + name
                if kind == "d":
                    lines.append("MANIFEST D " + path)
                    walk(rec, path)
                elif kind == "l":
                    lines.append("MANIFEST L %s -> %s" % (path, readlink[path]))
                else:
                    data = self.expected[rec]
                    segs = [(v if k == "data" else v) for k, v in data[1]] if isinstance(data, tuple) else [data]
                    h, n = fnv_segments(segs)
                    lines.append("MANIFEST F %d %016x %s" % (n, h, path))
        walk(5, "")
        return lines


def main():
    out, man = sys.argv[1], sys.argv[2]
    cluster = int(arg("--cluster", 4096))
    sector = int(arg("--sector", 512))
    small = "--small" in sys.argv
    mb = int(arg("--mb", 24 if small else 96))
    if os.path.exists(out):
        os.remove(out)
    with open(out, "wb") as f:
        f.truncate(mb << 20)
    subprocess.run(["mkntfs", "-F", "-f", "-Q", "-L", "MODELVOL", "-s", str(sector), "-c", str(cluster), out], check=True, capture_output=True)
    fs = Ntfs(out)
    import random
    rnd = random.Random(11)
    links = {}
    cs = fs.cs
    root = 5
    fs.add_file(root, "empty.txt", b"")
    fs.add_file(root, "tiny.txt", b"hello ntfs\n")
    fs.add_file(root, "Mixed Case.TXT", rnd.randbytes(500), short="MIXEDC~1.TXT")
    fs.add_file(root, "résumé-日本語-🍊.txt", rnd.randbytes(3000))
    fs.add_file(root, "n" * 255, rnd.randbytes(40))
    d = fs.mkdir(root, "sizes")
    for s in sorted({1, 511, 512, 513, 600, 601, cs - 1, cs, cs + 1, 3 * cs + 7, 100000, 1000003}):
        fs.add_file(d, "size-%d.bin" % s, rnd.randbytes(s), mode="res" if s <= 600 else "normal")
    d = fs.mkdir(root, "streams")
    rec = fs.add_file(d, "with-ads.txt", b"main stream", streams={"alt": b"alternate data", "second": b"2"})
    fs.hardlink(rec, d, "hardlink.txt")
    fs.add_file(d, "dos-short-name-long-file.dat", rnd.randbytes(2000), short="DOS-SH~1.DAT")
    d = fs.mkdir(root, "big-dir")   # index spills into multi-level $INDEX_ALLOCATION
    for i in range(60 if small else 420):
        fs.add_file(d, "file number %04d with a longish name.txt" % i, rnd.randbytes(i % 40), mode="res")
    d = fs.mkdir(root, "fragments")
    fs.add_file(d, "frag-150.bin", rnd.randbytes(150 * cs), mode="frag")
    fs.add_file(d, "attrlist-400.bin", rnd.randbytes(400 * cs - 17), mode="attrlist")
    d = fs.mkdir(root, "special")
    fs.add_file(d, "sparse.bin", [("hole", 20 * cs), ("data", rnd.randbytes(2 * cs)), ("hole", 40 * cs), ("data", rnd.randbytes(cs // 2))], mode="sparse")
    huge = [("hole", (1 << 24) if small else 5 * (1 << 30)), ("data", rnd.randbytes(1000))]  # 5 GiB hole: data past 4 GiB
    fs.add_file(d, "huge-sparse.bin", huge, mode="sparse")
    text = (b"The quick brown fox jumps over the lazy dog. " * 200 + rnd.randbytes(300)) * 12
    if cs <= 4096:  # Windows (and ntfs-3g) only compress on clusters of up to 4 KiB
        fs.add_file(d, "compressed.txt", text, mode="compressed")
        fs.add_file(d, "compressed-mixed.bin", text[:20000] + rnd.randbytes(70000) + bytes(70000) + text[:5000], mode="compressed")
    links["/special/sym-abs"] = "/dir/target.txt"
    fs.symlink(d, "sym-abs", "\\??\\C:\\dir\\target.txt", False, "C:\\dir\\target.txt")
    links["/special/sym-rel"] = "..\\tiny.txt".replace("\\", "/")
    fs.symlink(d, "sym-rel", "..\\tiny.txt", True)
    links["/special/junction"] = "/Users/data"
    fs.junction(d, "junction", "\\??\\C:\\Users\\data")
    links["/special/wsl-link"] = "../tiny.txt"
    fs.wsl_symlink(d, "wsl-link", "../tiny.txt")
    fs.opaque(d, "onedrive-placeholder.txt")
    links["/special/onedrive-placeholder.txt"] = "-"
    fs.reparse(d, "wof-compressed.bin", 0x80000017, bytes(8))   # Windows Overlay Filter: unreadable by design
    links["/special/wof-compressed.bin"] = "-"
    enc = fs.add_file(d, "efs-encrypted.bin", b"secret", flags=0x4000)
    fs.tree[d]["efs-encrypted.bin"] = ("l", None)
    links["/special/efs-encrypted.bin"] = "-"
    fs.finish(maxper=4 if small else 5)
    free = sum(1 for c in range(fs.total) if not fs.used(c))
    open(man + ".info", "w").write("total_clusters %d\nfree_clusters %d\n" % (fs.total, free))
    lines = fs.manifest(links)
    # opaque reparse files are reported as links by the model: drop them (the manifest tool prints them as Opaque)
    open(man + ".sha", "w").write("\n".join(fs.sha_lines()) + "\n")
    open(man, "w").write("\n".join(lines) + "\n")


def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


if __name__ == "__main__":
    main()
