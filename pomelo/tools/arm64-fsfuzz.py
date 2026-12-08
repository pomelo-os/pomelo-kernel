#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""Corrupt file system images against the arm64 kernel (ext2 and NTFS readers).

usage: arm64-fsfuzz.py --image Image --fs ext2|ntfs [--iterations N] [--seed S] [--jobs J] [--keep DIR]

A good image is made with mke2fs -d / mkntfs (a tree with directories, symlinks, long names, small and large and
sparse files); each iteration copies it, flips and rewrites bytes in the sectors that hold something (superblock,
group descriptors, bitmaps, inodes / MFT records, directories, indirect blocks), boots the kernel on it in QEMU with
`ktest m33 only=mount<fs>` and lets the guest mount, walk, read and unmount it three times.  A mutant FAILS when the
kernel panics, hangs (no result before the time-out), or the guest reports a hang / a memory leak.  The mutant is
kept in --keep for replay.  The mutations are deterministic for a given --seed.
"""
import argparse, importlib.util, os, random, re, shutil, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ut", os.path.join(ROOT, "tools", "arm64-user-test.py"))
ut = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ut)

INTERESTING = [0, 1, 2, 0x7F, 0x80, 0xFF, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x1000, 0x10000, 0x40000000]


def make_ext2(path, block):
    d = tempfile.mkdtemp(prefix="fsfuzz-tree-")
    try:
        os.makedirs(os.path.join(d, "a/b/c/d"))
        for i in range(40):
            with open(os.path.join(d, "a", "f%03d" % i), "wb") as f:
                f.write(bytes([i]) * (i * 700))
        with open(os.path.join(d, "hello.txt"), "w") as f:
            f.write("hello from ext2\n")
        with open(os.path.join(d, "a/b/long" + "n" * 200), "w") as f:
            f.write("long name\n")
        os.symlink("hello.txt", os.path.join(d, "fast"))
        os.symlink("x" * 100 + "/" + "y" * 100, os.path.join(d, "slow"))
        os.symlink("a", os.path.join(d, "a/b/up"))
        with open(os.path.join(d, "big.bin"), "wb") as f:  # direct + indirect + double indirect + holes
            f.truncate(24 << 20)
            for n in range(0, 24 << 8, 41):
                f.seek(n * 4096)
                f.write(n.to_bytes(8, "little") * 512)
        os.mkfifo(os.path.join(d, "fifo"))
        with open(path, "wb") as f:
            f.truncate(32 << 20)
        mk = shutil.which("mke2fs") or "/sbin/mke2fs"
        subprocess.run([mk, "-q", "-t", "ext2", "-b", str(block), "-d", d, "-F", path], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def ext2_inode_offset(data, path):
    """Byte offset of the inode of `path` in an ext2 image made by make_ext2 (4 KiB blocks, one group is enough
    for the first inodes; groups are followed through the descriptor table)."""
    import struct
    sb = data[1024:2048]
    bs = 1024 << struct.unpack_from("<I", sb, 24)[0]
    ipg, isz, first = struct.unpack_from("<I", sb, 40)[0], struct.unpack_from("<H", sb, 88)[0], struct.unpack_from("<I", sb, 20)[0]

    def inode_off(ino):
        g, i = divmod(ino - 1, ipg)
        gd = (first + 1) * bs + g * 32
        table = struct.unpack_from("<I", data, gd + 8)[0]
        return table * bs + i * isz

    ino = 2
    for part in [p for p in path.split("/") if p]:
        o = inode_off(ino)
        blk = struct.unpack_from("<I", data, o + 40)[0]
        pos, found = blk * bs, None
        while pos < blk * bs + bs:
            e_ino, rec, nl = struct.unpack_from("<IHB", data, pos)
            if e_ino and data[pos + 8:pos + 8 + nl] == part.encode():
                found = e_ino
                break
            pos += rec
        ino = found
    return inode_off(ino)


def interesting_sectors(img, lim=24 << 20):
    sec = []
    with open(img, "rb") as f:
        n = 0
        while n < lim:
            b = f.read(512)
            if not b:
                break
            if b.count(0) != len(b):
                sec.append((n, n < (2 << 20) or b[:4] in (b"FILE", b"INDX", b"RCRD", b"BAAD")))
            n += 512
    return sec


def mutate(rng, base, allsec):
    sectors = [x for x, _ in allsec]
    meta = [x for x, m in allsec if m] or sectors  # metadata-like sectors get most of the hits
    b = bytearray(base)
    for _ in range(1 + rng.randrange(6)):
        if rng.random() < 0.25:
            o = rng.choice([0, 512, 1024, 1536, 2048, 4096, 8192]) + rng.randrange(512)  # boot / super / descriptors
        else:
            o = rng.choice(meta if rng.random() < 0.8 else sectors) + rng.randrange(512)
        if o + 16 > len(b):
            continue
        k = rng.randrange(8)
        if k == 0:
            b[o] ^= 1 << rng.randrange(8)
        elif k == 1:
            b[o] = rng.randrange(256)
        elif k == 2:
            v = rng.choice(INTERESTING)
            b[o & ~3:(o & ~3) + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        elif k == 3:
            v = rng.choice(INTERESTING + [0xFFFFFFFFFFFFFFFF, 1 << 63, 1 << 62, 1 << 40])
            b[o & ~7:(o & ~7) + 8] = (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        elif k == 4:
            v = rng.choice(INTERESTING) & 0xFFFF
            b[o & ~1:(o & ~1) + 2] = v.to_bytes(2, "little")
        elif k == 5:
            n = rng.choice([16, 64, 128, 512])
            b[o:o + n] = bytes(min(n, len(b) - o))
        elif k == 6:
            s2 = rng.choice(sectors)
            n = rng.choice([32, 128, 512])
            b[o:o + n] = b[s2:s2 + n][:min(n, len(b) - o)]
        else:
            for _ in range(8):
                p = o + rng.randrange(64)
                if p < len(b):
                    b[p] = rng.randrange(256)
    return bytes(b)


def boot(image, cpio, img, timeout, tag):
    argv = [ut.QEMU, "-machine", "virt,gic-version=3", "-cpu", "max", "-smp", "2", "-m", "512M", "-nodefaults",
            "-display", "none", "-serial", "stdio", "-no-reboot", "-kernel", image, "-initrd", cpio,
            "-append", "init=/init arm64.log_unimpl -- " + tag,
            "-drive", f"file={img},if=none,id=d0,format=raw,readonly=on", "-device", "virtio-blk-device,drive=d0"]
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = []
    th = threading.Thread(target=lambda: [out.append(c) for c in iter(lambda: os.read(p.stdout.fileno(), 65536), b"")], daemon=True)
    th.start()
    timed_out = False
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        p.wait()
    th.join(5)
    return b"".join(out).decode(errors="replace").replace("\r", ""), timed_out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--fs", choices=["ext2", "ntfs"], required=True)
    ap.add_argument("--iterations", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--keep", default=None)
    ap.add_argument("--regress", action="store_true", help="ext2: boot on a fixed list of corrupt superblocks (each was a kernel panic before the fix)")
    ap.add_argument("--replay", default=None, help="boot once on this saved mutant and print the guest log")
    a = ap.parse_args()
    if a.regress:
        # offsets are inside the superblock at byte 1024 of an ext2 image
        cases = [("log_block_size = 0xffffffff (shift overflow)", 24, 0xFFFFFFFF, 4), ("blocks_per_group = 0 (divide by zero)", 32, 0, 4),
                 ("inodes_per_group = 0", 40, 0, 4), ("inode_size = 0 (empty inode slice)", 88, 0, 2), ("inode_size = 64000", 88, 64000, 2),
                 ("first_data_block > blocks_count", 20, 0xFFFFFFFF, 4), ("blocks_count = 0", 4, 0, 4)]
        base = os.path.join(tempfile.mkdtemp(prefix="fsfuzz-reg-"), "base.img")
        make_ext2(base, 4096)
        data = bytearray(open(base, "rb").read())
        # inode fields: size (4), size_high (108), flags (32), i_block (40..100)
        big, hello, adir = (ext2_inode_offset(data, n) for n in ("big.bin", "hello.txt", "a/b"))
        inodes = [("big.bin: size 2^63-1 (offset beyond the triple indirect tree)", big, [(4, 0xFFFFFFFF, 4), (108, 0x7FFFFFFF, 4)]),
                  ("hello.txt: extent flag, header with 65535 entries", hello,
                   [(32, 0x80000, 4), (40, 0xF30A, 2), (42, 0xFFFF, 2), (44, 4, 2), (46, 0, 2), (4, 4096, 4)]),
                  ("directory a/b: size 0xffffffff (4 GiB allocation)", adir, [(4, 0xFFFFFFFF, 4)])]
        case = ut.Case("fsfuzz-ext2", "m33 only=mountext2", smp=2)
        cpio = ut.build_rootfs(case)
        bad = 0
        for name, off, val, n in cases + [(a, b, c, 0) for a, b, c in inodes]:
            m = bytearray(data)
            if isinstance(val, list):  # (inode offset, [(field offset, value, size)...])
                for fo, fv, fs in val:
                    m[off + fo:off + fo + fs] = fv.to_bytes(fs, "little")
            else:
                m[1024 + off:1024 + off + n] = val.to_bytes(n, "little")
            img = base + ".mut"
            open(img, "wb").write(m)
            text, to = boot(a.image, cpio, img, a.timeout, "m33 only=mountext2")
            ok = (not to) and "PANIC" not in text and re.search(r"^ktest: SUMMARY \d+ passed, 0 failed$", text, re.M) is not None
            print(f"fsfuzz: regression [{name}]: {'ok' if ok else 'FAIL'}", flush=True)
            bad += not ok
        return 1 if bad else 0
    if a.replay:
        case = ut.Case("fsfuzz-" + a.fs, "m33 only=mount" + a.fs, smp=2)
        text, to = boot(a.image, ut.build_rootfs(case), a.replay, a.timeout, "m33 only=mount" + a.fs)
        print("\n".join(l for l in text.split("\n") if re.search(r"PANIC|panicked|^attempt|mountfuzz|SUMMARY|ext2:|ntfs:", l)))
        print("timed out" if to else "finished")
        return 0
    work = tempfile.mkdtemp(prefix="fsfuzz-")
    keep = a.keep or os.path.join(work, "bad")
    os.makedirs(keep, exist_ok=True)
    case = ut.Case("fsfuzz-" + a.fs, "m33 only=mount" + a.fs, smp=2)
    cpio = ut.build_rootfs(case)
    base = os.path.join(work, "base.img")
    if a.fs == "ext2":
        make_ext2(base, 4096 if a.seed % 2 == 0 else 1024)
    else:
        shutil.copy(ut.make_ntfs(case), base)
    sectors = interesting_sectors(base)
    data = open(base, "rb").read()
    print(f"fsfuzz: {a.fs} base image {len(data) >> 20} MiB, {len(sectors)} non-empty sectors, seed {a.seed}, {a.iterations} iterations, {a.jobs} jobs", flush=True)
    lock = threading.Lock()
    stats = {"ok": 0, "mount_failed": 0, "fail": 0}
    nxt = [0]

    def worker(w):
        img = os.path.join(work, f"m{w}.img")
        while True:
            with lock:
                i = nxt[0]
                nxt[0] += 1
            if i >= a.iterations:
                return
            m = mutate(random.Random(a.seed * 1000003 + i), data, sectors)
            with open(img, "wb") as f:
                f.write(m)
            text, to = boot(a.image, cpio, img, a.timeout, "m33 only=mount" + a.fs)
            panic = re.search(r"PANIC|panicked", text) is not None
            res = re.search(r"mountfuzz %s: (.*)" % a.fs, text)
            summ = re.search(r"^ktest: SUMMARY (\d+) passed, (\d+) failed$", text, re.M)
            bad = to or panic or not summ or int(summ.group(2)) != 0 or "HANG" in text
            with lock:
                if bad:
                    stats["fail"] += 1
                    shutil.copy(img, os.path.join(keep, f"{a.fs}-s{a.seed}-i{i}.img"))
                    with open(os.path.join(keep, f"{a.fs}-s{a.seed}-i{i}.log"), "w") as f:
                        f.write(text)
                    why = ("panic: " + (re.search(r"panicked at ([^\n]*)\n([^\n]*)", text).group(0).replace("\n", " ") if panic and re.search(r"panicked at ([^\n]*)\n([^\n]*)", text) else "") if panic else ("timeout" if to else "no summary / failed check"))
                    print(f"fsfuzz: FAIL iteration {i}: {why}  (kept {keep}/{a.fs}-s{a.seed}-i{i}.img)", flush=True)
                else:
                    stats["ok"] += 1
                    if res and "r0=0x100" in res.group(1):
                        stats["mount_failed"] += 1

    ths = [threading.Thread(target=worker, args=(w,)) for w in range(a.jobs)]
    t0 = time.time()
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    print(f"fsfuzz: {a.fs}: {a.iterations} mutants in {time.time() - t0:.0f} s: {stats['ok']} clean "
          f"({stats['mount_failed']} of them refused at mount), {stats['fail']} FAILED", flush=True)
    shutil.rmtree(work, ignore_errors=True) if not stats["fail"] and not a.keep else None
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
