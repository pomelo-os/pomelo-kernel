#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Patch a flattened device tree: the things the Raspberry Pi firmware fills in at boot, for QEMU runs.

usage: arm64-dtb-patch.py IN.dtb OUT.dtb [--memory START:SIZE]... [--bootargs STR] [--set PATH PROP VALUE]...
                          [--stdout ALIASORPATH] [--initrd START:END]

On a real Pi the firmware patches /memory, /chosen (bootargs from cmdline.txt, initramfs addresses) and the
board-specific nodes itself; QEMU's raspi machines hand over the DTB as given.  Used by tools/arm64-pi-test.py.
--set PATH PROP VALUE: VALUE is a string ("okay") or, with a leading '#', a list of 32-bit cells ("#0 0x1000").
No dtc needed: the tree is parsed and rewritten here.
"""
import argparse
import struct
import sys


class Node:
    def __init__(self, name):
        self.name, self.props, self.kids = name, {}, []

    def find(self, path):
        n = self
        for part in [p for p in path.split("/") if p]:
            n = next((k for k in n.kids if k.name == part or k.name.split("@")[0] == part), None)
            if n is None:
                return None
        return n


def parse(b):
    magic, total, off_s, off_str, off_rsv, ver, lc, boot, sz_str, sz_s = struct.unpack(">10I", b[:40])
    if magic != 0xD00DFEED:
        sys.exit("not a device tree")
    rsv = []
    p = off_rsv
    while True:
        a, s = struct.unpack(">QQ", b[p:p + 16])
        p += 16
        if a == 0 and s == 0:
            break
        rsv.append((a, s))
    p = off_s
    stack, root = [], None
    cstr = lambda o: b[o:b.index(b"\0", o)].decode()
    while True:
        t = struct.unpack(">I", b[p:p + 4])[0]
        p += 4
        if t == 1:
            n = cstr(p)
            p = (p + len(n) + 1 + 3) & ~3
            node = Node(n)
            if stack:
                stack[-1].kids.append(node)
            else:
                root = node
            stack.append(node)
        elif t == 2:
            stack.pop()
        elif t == 3:
            ln, no = struct.unpack(">II", b[p:p + 8])
            p += 8
            stack[-1].props[cstr(off_str + no)] = b[p:p + ln]
            p = (p + ln + 3) & ~3
        elif t == 9:
            return root, rsv, boot
        elif t != 4:
            sys.exit("bad token")


def serialize(root, rsv, boot):
    strs, offs, out = b"", {}, bytearray()

    def name(s):
        nonlocal strs
        if s not in offs:
            offs[s] = len(strs)
            strs += s.encode() + b"\0"
        return offs[s]

    def pad(x):
        return x + b"\0" * (-len(x) % 4)

    def emit(n):
        out.extend(struct.pack(">I", 1) + pad(n.name.encode() + b"\0"))
        for k, v in n.props.items():
            out.extend(struct.pack(">III", 3, len(v), name(k)) + pad(v))
        for c in n.kids:
            emit(c)
        out.extend(struct.pack(">I", 2))

    emit(root)
    out.extend(struct.pack(">I", 9))
    rsvb = b"".join(struct.pack(">QQ", a, s) for a, s in rsv) + bytes(16)
    off_rsv = 40
    off_s = off_rsv + len(rsvb)
    off_str = off_s + len(out)
    total = off_str + len(strs)
    hdr = struct.pack(">10I", 0xD00DFEED, total, off_s, off_str, off_rsv, 17, 16, boot, len(strs), len(out))
    return hdr + rsvb + bytes(out) + strs


def cells(root, n):
    return struct.unpack(">I", root.props.get("#address-cells", struct.pack(">I", 2)))[0], \
        struct.unpack(">I", root.props.get("#size-cells", struct.pack(">I", 1)))[0]


def pack(v, ncells):
    return b"".join(struct.pack(">I", (v >> (32 * (ncells - 1 - i))) & 0xFFFFFFFF) for i in range(ncells))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp")
    ap.add_argument("out")
    ap.add_argument("--memory", action="append", default=[])
    ap.add_argument("--bootargs")
    ap.add_argument("--stdout")
    ap.add_argument("--initrd")
    ap.add_argument("--set", nargs=3, action="append", default=[], metavar=("PATH", "PROP", "VALUE"))
    a = ap.parse_args()
    root, rsv, boot = parse(open(a.inp, "rb").read())
    ac, sc = cells(root, root)
    if a.memory:
        mem = next((k for k in root.kids if k.name.split("@")[0] == "memory"), None)
        if mem is None:
            mem = Node("memory@0")
            mem.props["device_type"] = b"memory\0"
            root.kids.append(mem)
        mem.props["reg"] = b"".join(pack(int(x.split(":")[0], 0), ac) + pack(int(x.split(":")[1], 0), sc) for x in a.memory)
    chosen = root.find("/chosen")
    if chosen is None:
        chosen = Node("chosen")
        root.kids.append(chosen)
    if a.bootargs is not None:
        chosen.props["bootargs"] = a.bootargs.encode() + b"\0"
    if a.stdout:
        chosen.props["stdout-path"] = a.stdout.encode() + b"\0"
    if a.initrd:
        s, e = (int(x, 0) for x in a.initrd.split(":"))
        chosen.props["linux,initrd-start"] = pack(s, 2)
        chosen.props["linux,initrd-end"] = pack(e, 2)
    for path, prop, val in a.set:
        n = root.find(path)
        if n is None:
            sys.exit(f"{path}: no such node")
        n.props[prop] = b"".join(struct.pack(">I", int(x, 0)) for x in val[1:].split()) if val.startswith("#") else val.encode() + b"\0"
    open(a.out, "wb").write(serialize(root, rsv, boot))


if __name__ == "__main__":
    main()
