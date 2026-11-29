#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""pixelcheck.py <png> : is there a desktop on this screenshot?  Prints 'W H nonblack% colours' and exits 0 when it looks like a
desktop (at least 25% non-black pixels and more than 40 distinct colours), 1 otherwise.  Plain PNG (8 bit RGB/RGBA, no interlace)."""
import struct, sys, zlib
def load(path):
    d = open(path, "rb").read()
    assert d[:8] == b"\x89PNG\r\n\x1a\n"
    pos, idat, w = 8, b"", None
    while pos < len(d):
        n, t = struct.unpack(">I4s", d[pos:pos + 8]); body = d[pos + 8:pos + 8 + n]; pos += 12 + n
        if t == b"IHDR": w, h, bd, ct, _, _, il = struct.unpack(">IIBBBBB", body)
        elif t == b"IDAT": idat += body
    assert bd == 8 and il == 0 and ct in (2, 6)
    bpp = 3 if ct == 2 else 4
    raw = zlib.decompress(idat); stride = w * bpp; prev = bytearray(stride); rows = []; p = 0
    for _ in range(h):
        f = raw[p]; line = bytearray(raw[p + 1:p + 1 + stride]); p += 1 + stride
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0; b = prev[i]; c = prev[i - bpp] if i >= bpp else 0
            if f == 1: line[i] = (line[i] + a) & 255
            elif f == 2: line[i] = (line[i] + b) & 255
            elif f == 3: line[i] = (line[i] + ((a + b) >> 1)) & 255
            elif f == 4:
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                pr = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 255
        rows.append(line); prev = line
    return w, h, bpp, rows
try:
    w, h, bpp, rows = load(sys.argv[1])
except Exception as e:
    print("unreadable", e); sys.exit(1)
cols = set(); nb = tot = 0
for y in range(0, h, 4):
    r = rows[y]
    for x in range(0, w, 4):
        px = bytes(r[x * bpp:x * bpp + 3]); tot += 1
        if px != b"\0\0\0": nb += 1
        cols.add(px)
pct = 100.0 * nb / max(tot, 1)
print(f"{w}x{h} nonblack={pct:.0f}% colours={len(cols)}")
sys.exit(0 if pct >= 25 and len(cols) > 40 else 1)
