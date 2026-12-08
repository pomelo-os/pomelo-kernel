#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cortex-A53 as an explicitly tested target (docs/arm64-pi.md, "Cortex-A53").

usage: arm64-a53-test.py [--image build/arm64/Image] [--only SUBSTRING] [--list] [--no-scan] [-v]

Static part (no QEMU): tools/arm64-a53-scan.py kernel -- no LSE / dot product / other post-Armv8.0 instruction in the kernel ELF
and no erratum 843419 sequence.

QEMU part, always `-cpu cortex-a53` (software emulation: QEMU's A53 model has no LSE and no dot product, so an LSE instruction
executed anywhere is a SIGILL / exception, not a silent pass):
    virt-smp4-gic3, virt-smp4-gic2, virt-smp8-gic3   ktest m11 (MIDR, HWCAP vs ID registers, cache and topology files, glibc
                                                     outline atomics) on 4 and 8 cores, PSCI start of the secondaries
    raspi3b-smp4                                     the same on QEMU raspi3b with the real Pi 3 device tree (spin table)
    virt-m1, virt-m2, virt-m4                        userland subset (syscalls, processes, memory) on 4 A53 cores
    raspi3b-m1                                       userland subset on raspi3b
Every case also checks the kernel's own boot report (`cpu: 4x Cortex-A53 r0p4 ...`, errata lines, no heterogeneity warning).
Logs: build/arm64/logs/a53-<case>.log.   Run through the shared lock:  flock make.lock make test-arm64-a53
"""
import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.path.join(ROOT, "scripts", "qemu-aarch64.sh")
LOGS = os.path.join(ROOT, "build", "arm64", "logs")
WORK = os.path.join(ROOT, "build", "arm64-a53")
KTEST = os.path.join(ROOT, "build", "arm64", "user", "ktest")
ATOMICS = os.path.join(WORK, "a53-atomics")
TIMEOUT = float(os.environ.get("ARM64_A53_TEST_TIMEOUT", "600"))

spec = importlib.util.spec_from_file_location("arm64_pi_test", os.path.join(ROOT, "tools", "arm64-pi-test.py"))
pi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pi)


class Case:
    def __init__(self, name, machine, smp, group, extra_args="", gic=3, mem="1G"):
        self.name, self.machine, self.smp, self.group, self.extra_args, self.gic, self.mem = name, machine, smp, group, extra_args, gic, mem


def cases():
    return [
        Case("virt-smp4-gic3", "virt", 4, "m11", "a53"),
        Case("virt-smp4-gic2", "virt", 4, "m11", "a53", gic=2),
        Case("virt-smp8-gic3", "virt", 8, "m11", "a53"),
        Case("raspi3b-smp4", "raspi3b", 4, "m11", "a53"),
        Case("virt-m1", "virt", 4, "m1"),
        Case("virt-m2", "virt", 4, "m2"),
        Case("virt-m4", "virt", 4, "m4"),
        Case("raspi3b-m1", "raspi3b", 4, "m1"),
    ]


def rootfs(case):
    d = os.path.join(WORK, "rootfs-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "tmp"))
    os.makedirs(os.path.join(d, "bin"))
    shutil.copy(KTEST, os.path.join(d, "init"))
    os.chmod(os.path.join(d, "init"), 0o755)
    shutil.copy(ATOMICS, os.path.join(d, "bin", "a53-atomics"))
    os.chmod(os.path.join(d, "bin", "a53-atomics"), 0o755)
    cpio = os.path.join(WORK, case.name + ".cpio")
    subprocess.run([os.path.join(ROOT, "tools", "arm64-initramfs.sh"), d, cpio], check=True, stdout=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)
    return cpio


def run_case(c, image):
    t0 = time.monotonic()
    os.makedirs(LOGS, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    cpio = rootfs(c)
    append = f"init=/init arm64.log_unimpl -- {c.group} {c.extra_args}".strip()
    if c.machine == "virt":
        argv = [QEMU, "-machine", f"virt,gic-version={c.gic}", "-cpu", "cortex-a53", "-smp", str(c.smp), "-m", c.mem, "-nodefaults",
                "-display", "none", "-serial", "stdio", "-no-reboot", "-kernel", image, "-initrd", cpio, "-append", append]
    else:
        dtb = os.path.join(WORK, c.name + ".dtb")
        pi.patch_dtb("bcm2710-rpi-3-b.dtb", dtb, mem="0:0x40000000", bootargs=append, stdout="serial1:115200n8")
        argv = [QEMU, "-machine", "raspi3b", "-cpu", "cortex-a53", "-display", "none", "-monitor", "none", "-no-reboot", "-kernel", image,
                "-dtb", dtb, "-serial", "stdio", "-serial", "null", "-initrd", cpio]
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []

    def reader():
        while True:
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                break
            chunks.append(data)

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    try:
        proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        chunks.append(b"\n[a53-test: time-out]\n")
    th.join(5)
    text = b"".join(chunks).decode(errors="replace").replace("\r", "")
    with open(os.path.join(LOGS, "a53-" + c.name + ".log"), "w") as f:
        f.write("$ " + " ".join(argv) + "\n" + text + f"\n[qemu exit status: {proc.returncode}]\n")
    errs = []
    n = c.smp
    for pat in (rf"^smp: {n} of {n} cpus online", rf"^cpu: {n}x Cortex-A53 r0p4 \(MIDR_EL1 0x410fd034, implementer 0x41 part 0xd03\)",
                r"^cpu: L1 Instruction cache 32 KiB, 64 B line", r"^cpu: L1 Data cache 32 KiB, 64 B line", r"^cpu: L2 Unified cache \d+ KiB, 64 B line",
                r"^cpu: ISA from ID_AA64ISAR0_EL1 0x[0-9a-f]+: lse no dotprod no ", r"^cpu: erratum 835769 ", r"^cpu: erratum 843419 ",
                r"^arm64: init \(pid 1\) exited, wait status 0x0", r"^ktest: SUMMARY \d+ passed, 0 failed"):
        if not re.search(pat, text, re.M):
            errs.append("missing: " + pat)
    if re.search(r"^cpu: WARNING|^cpu: erratum (819472|824069|826319|827319)", text, re.M):
        errs.append("a53 r0p4 reported a heterogeneity warning or an erratum of older revisions")
    for l in re.findall(r"^ktest: .*: FAIL$", text, re.M):
        errs.append(l)
    if re.search(r"PANIC|exception: sync", text.split("arm64: starting", 1)[-1]):
        errs.append("kernel panic or unexpected exception")
    if c.group == "m11":
        for pat in (r"ktest: m11: glibc outline atomics program exits 0 with correct totals: ok", r"a53atomics: .*__aarch64_have_lse_atomics=0",
                    r"a53atomics: ok \(helpers took the ldxr/stxr path\)", r"ktest: m11: the CPU is a Cortex-A53"):
            if not re.search(pat, text):
                errs.append("missing: " + pat)
    return c, errs, time.monotonic() - t0, len(re.findall(r"^ktest: .*: ok$", text, re.M)), text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=os.path.join(ROOT, "build", "arm64", "Image"))
    ap.add_argument("--only", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--no-scan", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    cs = [c for c in cases() if a.only in c.name]
    if a.list:
        print("\n".join(c.name for c in cs))
        return 0
    failed = 0
    if not a.no_scan:
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "arm64-a53-scan.py"), "kernel"])
        print(f"[{'FAIL' if r.returncode else ' ok '}] kernel-scan")
        failed += bool(r.returncode)
    for need in (KTEST,):
        if not os.path.exists(need):
            sys.exit(f"{need} missing: make arm64-utest")
    if not os.path.exists(ATOMICS):
        os.makedirs(WORK, exist_ok=True)
        cc = os.path.expanduser("~/.local/aarch64-root/wrap/aarch64-linux-gnu-gcc")
        subprocess.run([cc, "-O2", "-march=armv8-a", "-moutline-atomics", "-static", "-pthread",
                        os.path.join(ROOT, "tools", "arm64-a53", "a53-atomics.c"), "-o", ATOMICS], check=True)
    if "raspi3b" in "".join(c.machine for c in cs) and not os.path.exists(os.path.join(pi.DL, "bcm2710-rpi-3-b.dtb")):
        sys.exit(f"{pi.DL}/bcm2710-rpi-3-b.dtb missing: tools/arm64-pi-fetch.sh")
    for c in cs:
        c, errs, secs, oks, text = run_case(c, a.image)
        print(f"[{'FAIL' if errs else ' ok '}] {c.name:<18} {secs:6.1f} s  {oks} checks", flush=True)
        for e in errs:
            print("         " + e)
        if errs or a.verbose:
            print(open(os.path.join(LOGS, "a53-" + c.name + ".log")).read())
        failed += bool(errs)
    print(f"arm64-a53-test: {len(cs) - failed + (0 if a.no_scan else 1)} passed, {failed} failed (logs in build/arm64/logs/a53-*.log)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
