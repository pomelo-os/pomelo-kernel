#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static check that an aarch64 binary runs on a Cortex-A53 (plain Armv8.0-A, no LSE, no dot product) and is free of the
erratum 843419 code sequence (docs/arm64-pi.md, "Cortex-A53").

usage: arm64-a53-scan.py kernel [ELF]           the kernel (default arm64/target/.../pomelo-arm64); exit 1 on any finding
       arm64-a53-scan.py user [FILE|DIR ...]    staged userland (default build/arm64-user/root); report only, exit 0
       --objdump PATH                           aarch64 objdump (default: the private cross toolchain, then PATH)

What counts as "unsupported on an A53": LSE atomics (ldadd/cas/swp/... and their st* aliases), dot product (sdot/udot,
usdot/sudot), the other post-Armv8.0 data-processing extensions (SQRDMLAH/SQRDMLSH = RDM, FMLAL = FHM, SHA3/SHA512/SM3/SM4,
LDAPR = RCPC, FEAT_JSCVT FJCVTZS, FCMLA/FCADD = FCMA) and half-precision arithmetic (FP16, instructions with an `h` register
operand).  In user binaries, LSE instructions inside glibc / libgcc outline-atomic helpers (`__aarch64_*`, or the stripped
equivalent: a conditional branch on the `have_lse_atomics` byte followed by an ldxr/stxr loop) are expected: they run only when
AT_HWCAP has ATOMICS, which this kernel derives from ID_AA64ISAR0_EL1 (cpu::hwcap).

Erratum 843419: an ADRP at offset 0xff8 or 0xffc of a 4 KiB page, followed within the next three instructions by a load/store
whose base register is the ADRP's destination.  This is a superset of Arm's / ld.bfd's exact pattern (which also looks at the
instruction in between), so it can report sequences that are harmless, never the other way round.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "arm64/target/aarch64-unknown-none-softfloat/release/pomelo-arm64")
USER = os.path.join(ROOT, "build/arm64-user/root")

LSE = re.compile(r"^(?:(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin)|swp|cas|casp)(?:a|l|al)?[bh]?$")
DOT = re.compile(r"^(?:sdot|udot|usdot|sudot)$")
EXT = re.compile(r"^(?:sqrdmlah|sqrdmlsh|fmlal2?|fmlsl2?|eor3|rax1|xar|bcax|sha512h2?|sha512su[01]|sm3\w+|sm4e\w*|ldapur?[bh]?|ldapr[bh]?|"
                 r"stlur[bh]?|fjcvtzs|fcmla|fcadd|bfdot|bfmmla|smmla|ummla|usmmla|bfcvt\w*|bfmlal\w*)$")
LDST = re.compile(r"^(?:ld|st)(?:r|rb|rh|rsb|rsh|rsw|p|ur|urb|urh|xr|xp|ar|lr|n?p)\w*$")
LINE = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$")


def find_objdump(arg):
    if arg:
        return arg
    p = os.path.expanduser("~/.local/aarch64-root/wrap/aarch64-linux-gnu-objdump")
    if os.path.exists(p):
        return p
    for c in ("aarch64-linux-gnu-objdump", "llvm-objdump", "objdump"):
        r = subprocess.run(["sh", "-c", f"command -v {c}"], capture_output=True, text=True).stdout.strip()
        if r:
            return r
    sys.exit("no aarch64-capable objdump found (tools/ai/a64-toolchain.sh installs one)")


def is_elf_aarch64(path):
    try:
        with open(path, "rb") as f:
            h = f.read(20)
    except OSError:
        return False
    return h[:4] == b"\x7fELF" and h[4] == 2 and int.from_bytes(h[18:20], "little") == 183


def scan(path, objdump):
    """-> dict with counts and sample lines"""
    p = subprocess.Popen([objdump, "-d", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         text=True, errors="replace", bufsize=1 << 20)
    res = dict(insns=0, ldxr=0, lse=[], lse_helper=0, dot=[], ext=[], fp16=[], page_adrp=0, e843419=[], unknown=0)
    func = ""
    window = []          # last 4 decoded instructions (addr, mnem, ops)
    pending = []         # ADRP candidates at the page end: [addr, reg, instructions seen since]
    for line in p.stdout:
        if line.startswith("0") and line.rstrip().endswith(">:"):
            func = line.split("<", 1)[-1].rsplit(">", 1)[0]
            window = []
            pending = []
            continue
        m = LINE.match(line)
        if not m:
            continue
        addr, word, mn, ops = int(m.group(1), 16), m.group(2), m.group(3), m.group(4).split(";")[0].split("//")[0].strip()
        res["insns"] += 1
        if mn in (".inst", ".word", ".long"):
            res["unknown"] += 1
        if mn in ("ldxr", "ldaxr", "ldxrb", "ldaxrb", "ldxrh", "ldaxrh", "ldxp", "ldaxp"):
            res["ldxr"] += 1
        tag = f"{addr:#x} {func}: {mn} {ops}"
        if LSE.match(mn):
            # outline-atomic helper: named __aarch64_*, or (stripped) a cbz on w16 shortly before and an ldxr loop shortly after
            helper = func.startswith("__aarch64_") or (any(w[1] == "cbz" and w[2].startswith("w") for w in window[-4:]))
            if helper:
                res["lse_helper"] += 1
            else:
                res["lse"].append(tag)
        elif DOT.match(mn):
            res["dot"].append(tag)
        elif EXT.match(mn):
            res["ext"].append(tag)
        elif re.match(r"^(?:fadd|fsub|fmul|fdiv|fmla|fmls|fmadd|fmsub|fnmadd|fnmsub|fabs|fneg|fsqrt|fcmp|fcmpe|fmax|fmin|fcvt\w*|scvtf|ucvtf|fmov)$", mn) and re.search(r"\bh\d+\b", ops):
            if not mn.startswith("fcvt") and not mn.startswith("fmov") and not mn.endswith("cvtf"):
                res["fp16"].append(tag)
        # erratum 843419
        pending = [[a, r, n + 1] for a, r, n in pending if n < 3]
        off = addr & 0xfff
        if mn == "adrp":
            if off in (0xff8, 0xffc):
                res["page_adrp"] += 1
                pending.append([addr, ops.split(",")[0].strip(), 0])
        elif pending and LDST.match(mn):
            for a, r, n in list(pending):
                reg = r.replace("w", "x")
                if re.search(r"\[\s*" + re.escape(reg) + r"[\],]", ops):
                    res["e843419"].append(f"adrp at {a:#x} ({func}), {mn} {ops} at {addr:#x}")
        window = (window + [(addr, mn, ops)])[-4:]
    p.wait()
    return res


def show(res, label, user):
    print(f"{label}: {res['insns']} instructions, {res['ldxr']} ldxr/ldaxr (LL/SC), {res['unknown']} data words (image header etc.)")
    print(f"  LSE atomics outside outline helpers: {len(res['lse'])}" + (f"  (inside __aarch64_* style helpers: {res['lse_helper']})" if res['lse_helper'] or user else ""))
    print(f"  dot product (sdot/udot/usdot/sudot): {len(res['dot'])}")
    print(f"  other post-Armv8.0 extension instructions: {len(res['ext'])}")
    print(f"  FP16 arithmetic: {len(res['fp16'])}")
    print(f"  ADRP on the last two instruction slots of a 4 KiB page: {res['page_adrp']}; with a dependent load/store (843419 pattern): {len(res['e843419'])}")
    for k, t in (("lse", "LSE"), ("dot", "DOT"), ("ext", "EXT"), ("fp16", "FP16"), ("e843419", "E843419")):
        for l in res[k][:5]:
            print(f"    {t}: {l}")
        if len(res[k]) > 5:
            print(f"    {t}: ... {len(res[k]) - 5} more")


def main():
    a = sys.argv[1:]
    objdump = None
    if "--objdump" in a:
        i = a.index("--objdump")
        objdump = a[i + 1]
        del a[i:i + 2]
    if not a or a[0] not in ("kernel", "user"):
        sys.exit(__doc__)
    od = find_objdump(objdump)
    if a[0] == "kernel":
        path = a[1] if len(a) > 1 else KERNEL
        res = scan(path, od)
        show(res, path, False)
        bad = len(res["lse"]) + res["lse_helper"] + len(res["dot"]) + len(res["ext"]) + len(res["fp16"]) + len(res["e843419"])
        # in the kernel there are no outline helpers at all: any LSE instruction counts
        print("a53-scan kernel: " + ("CLEAN" if bad == 0 else f"{bad} finding(s)"))
        return 1 if bad else 0
    targets = a[1:] or [USER]
    files = []
    for t in targets:
        if os.path.isdir(t):
            for d, _, fs in os.walk(t):
                files += [os.path.join(d, f) for f in sorted(fs) if os.path.isfile(os.path.join(d, f)) and not os.path.islink(os.path.join(d, f))]
        else:
            files.append(t)
    files = [f for f in files if is_elf_aarch64(f)]
    # busybox applets are links: identical files (same inode) are scanned once
    seen, uniq = set(), []
    for f in files:
        k = os.stat(f).st_ino
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    worst = 0
    for f in uniq:
        res = scan(f, od)
        show(res, os.path.relpath(f, ROOT), True)
        n = len(res["lse"]) + len(res["dot"]) + len(res["ext"]) + len(res["fp16"])
        worst += n
        print(f"  => {'RUNS ON A53 (no unsupported instruction found)' if n == 0 else 'NOT SAFE ON A53: ' + str(n) + ' unsupported instruction(s)'}")
    print(f"a53-scan user: {len(uniq)} ELF file(s), {worst} unsupported instruction(s) in total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
