#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""esp-cmdline.py <disk.img> [new command line]  - show or replace \\EFI\\pomelo\\cmdline.txt on the ESP (first GPT partition,
FAT32) of a raw disk image, in place.  The same edit a user does by hand with the disk attached to another machine.
Only handles a file that fits in its existing cluster chain's first cluster (always true for a command line)."""
import struct, sys
img = sys.argv[1]
f = open(img, "r+b")
f.seek(512); hdr = f.read(92)
assert hdr[:8] == b"EFI PART", "no GPT"
ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
f.seek(ent_lba * 512); first = f.read(esz)
start = struct.unpack_from("<Q", first, 32)[0] * 512
f.seek(start); bs = f.read(512)
bps, spc, rsv, nfat = struct.unpack_from("<HBHB", bs, 11)
fatsz = struct.unpack_from("<I", bs, 36)[0]; rootc = struct.unpack_from("<I", bs, 44)[0]
data0 = start + (rsv + nfat * fatsz) * bps; csz = bps * spc
def clus(c): return data0 + (c - 2) * csz
def fat(c):
    f.seek(start + rsv * bps + c * 4); return struct.unpack("<I", f.read(4))[0] & 0x0fffffff
def find(dirc, want):
    c = dirc
    while c < 0x0ffffff8:
        f.seek(clus(c)); d = f.read(csz)
        for o in range(0, csz, 32):
            e = d[o:o + 32]
            if e[0] == 0: return None
            if e[0] == 0xe5 or e[11] == 0x0f: continue
            if e[:11].decode("latin1").strip().upper().replace(" ", "") == want.upper().replace(".", "").replace(" ", "") or \
               (e[:8].decode("latin1").strip() + "." + e[8:11].decode("latin1").strip()).strip(".").upper() == want.upper():
                return (c, o, struct.unpack("<H", e[20:22])[0] << 16 | struct.unpack("<H", e[26:28])[0], struct.unpack("<I", e[28:32])[0])
        c = fat(c)
    return None
d = rootc
for part in ["EFI", "POMELO"]:
    r = find(d, part); assert r, part + " not found"; d = r[2]
r = find(d, "CMDLINE.TXT"); assert r, "cmdline.txt not found"
dc, off, fc, size = r
if len(sys.argv) < 3:
    f.seek(clus(fc)); print(f.read(size).decode().strip()); sys.exit(0)
new = sys.argv[2].encode() + b"\n"; assert len(new) <= csz
f.seek(clus(fc)); f.write(new + b"\0" * (csz - len(new)))
f.seek(clus(dc) + off + 28); f.write(struct.pack("<I", len(new)))
f.close(); print("cmdline.txt now:", sys.argv[2])
