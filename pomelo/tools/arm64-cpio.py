#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack a directory into a cpio "newc" archive (what the aarch64 kernel unpacks as initramfs).

usage: arm64-cpio.py DIR OUT.cpio

Regular files, directories and symlinks only; owner and group are root; the mode comes from the file system
(so `chmod +x` on the host decides what is executable).  Entry order is sorted so the output is reproducible.
"""
import os
import stat
import sys


def entry(out, ino, mode, nlink, mtime, data, name):
    nm = name.encode() + b"\0"
    hdr = "070701" + "".join(
        "%08x" % v for v in (ino, mode, 0, 0, nlink, mtime, len(data), 0, 0, 0, 0, len(nm), 0)
    )
    out.append(hdr.encode() + nm)
    out.append(b"\0" * (-(110 + len(nm)) % 4))
    out.append(data)
    out.append(b"\0" * (-len(data) % 4))


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, dest = sys.argv[1], sys.argv[2]
    out = []
    ino = 1
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        rel = os.path.relpath(dirpath, root)
        if rel != ".":
            st = os.lstat(dirpath)
            entry(out, ino, stat.S_IFDIR | (st.st_mode & 0o7777), 2, 0, b"", rel)
            ino += 1
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            name = os.path.normpath(os.path.join(rel, f))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                entry(out, ino, stat.S_IFLNK | 0o777, 1, 0, os.readlink(p).encode(), name)
            elif stat.S_ISREG(st.st_mode):
                with open(p, "rb") as fh:
                    entry(out, ino, stat.S_IFREG | (st.st_mode & 0o7777), 1, 0, fh.read(), name)
            else:
                continue
            ino += 1
    entry(out, 0, 0, 1, 0, b"", "TRAILER!!!")
    with open(dest, "wb") as fh:
        fh.write(b"".join(out))


main()
