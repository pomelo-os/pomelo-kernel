#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot the aarch64 phase 1 kernel in QEMU (`virt` machine, TCG) and check its self-test.

usage: arm64-test.py [--image build/arm64/Image] [--only SUBSTRING] [--jobs N] [--list] [-v]

Matrix (each must print the eight `arm64: selftest N/8 ...: ok` lines and `arm64: phase 1 ok`, report the
GIC version / CPU count / RAM size it was given, and end QEMU itself through PSCI SYSTEM_OFF, exit status 0):
    GICv2 and GICv3  x  1 and 4 CPUs  x  128 MiB and 2 GiB        (-cpu cortex-a72 and -cpu max alternate)
Extra cases:
    el2-gic2, el2-gic3   -machine virt,virtualization=on: entered at EL2, dropped to EL1, PSCI over SMC
    bootargs             -append reaches /chosen/bootargs
    net-attached         the self-test with `-netdev user -device virtio-net-device` attached (as arm64-run-mac.sh does)
    reset                arm64.test=reset: the kernel calls PSCI SYSTEM_RESET and boots again (seen twice)
    no-reboot            the same with -no-reboot: QEMU ends at the reset
    bad-dtb              a device tree without console, GIC or timer (-dtb): the kernel says what is missing
                         through the fallback UART instead of hanging silently

At most two QEMU processes run at a time (--jobs).  Logs: build/arm64/logs/<case>.log.
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.path.join(ROOT, "scripts", "qemu-aarch64.sh")
LOGS = os.path.join(ROOT, "build", "arm64", "logs")
TIMEOUT = float(os.environ.get("ARM64_TEST_TIMEOUT", "120"))
ITEMS = ["boot", "uart+fdt", "vectors", "mmu", "frames+heap", "gic+timer", "psci", "summary"]


def minimal_dtb():
    """A valid device tree with only /chosen and /memory (QEMU fills both in): no UART, GIC, timer, CPUs."""
    strings = b""
    offs = {}

    def name(s):
        nonlocal strings
        if s not in offs:
            offs[s] = len(strings)
            strings += s.encode() + b"\0"
        return offs[s]

    def pad(b):
        return b + b"\0" * (-len(b) % 4)

    def prop(k, v):
        return struct.pack(">III", 3, len(v), name(k)) + pad(v)

    def node(n, body):
        return struct.pack(">I", 1) + pad(n.encode() + b"\0") + body + struct.pack(">I", 2)

    root = node("", prop("#address-cells", struct.pack(">I", 2)) + prop("#size-cells", struct.pack(">I", 2))
                + prop("compatible", b"pomelo,test-empty\0")
                + node("chosen", b"")
                + node("memory@40000000", prop("device_type", b"memory\0") + prop("reg", struct.pack(">QQ", 0x40000000, 0x8000000))))
    structs = root + struct.pack(">I", 9)
    rsv = struct.pack(">QQ", 0, 0)
    off_rsv = 40
    off_struct = off_rsv + len(rsv)
    off_strings = off_struct + len(structs)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings, off_rsv, 17, 16, 0, len(strings), len(structs))
    return header + rsv + structs + strings


class Case:
    def __init__(self, name, machine, cpu, smp, mem, append="", expect=None, no_reboot=True, kind="selftest", extra=()):
        self.name, self.machine, self.cpu, self.smp, self.mem = name, machine, cpu, smp, mem
        self.append, self.no_reboot, self.kind, self.extra = append, no_reboot, kind, list(extra)
        self.expect = expect or {}

    def argv(self, image):
        a = [QEMU, "-machine", self.machine, "-cpu", self.cpu, "-smp", str(self.smp), "-m", self.mem,
             "-nodefaults", "-display", "none", "-serial", "stdio", "-kernel", image]
        if self.no_reboot:
            a.append("-no-reboot")
        if self.append:
            a += ["-append", self.append]
        return a + self.extra


def cases():
    out = []
    i = 0
    for gic in (2, 3):
        for smp in (1, 4):
            for mem, mib in (("128M", 128), ("2G", 2048)):
                cpu = ("cortex-a72", "max")[i % 2]
                i += 1
                out.append(Case(f"gic{gic}-smp{smp}-{mem}-{cpu}", f"virt,gic-version={gic}", cpu, smp, mem,
                                expect=dict(gic=gic, smp=smp, mib=mib, el=1, psci="hvc")))
    for gic in (2, 3):
        out.append(Case(f"el2-gic{gic}", f"virt,gic-version={gic},virtualization=on", ("cortex-a72", "max")[gic - 2], 2, "256M",
                        expect=dict(gic=gic, smp=2, mib=256, el=2, psci="smc")))
    out.append(Case("bootargs", "virt,gic-version=3", "cortex-a72", 1, "128M", append="console=ttyAMA0 pomelo.hello=1",
                    expect=dict(gic=3, smp=1, mib=128, el=1, psci="hvc", bootargs="console=ttyAMA0 pomelo.hello=1")))
    # HVF masks ID_AA64PFR0_EL1.GIC: the device tree's GICv3 must still be used (docs/arm64.md, arm64.gic_mask_pfr0).
    out.append(Case("gic3-pfr0-masked", "virt,gic-version=3", "max", 4, "256M", append="arm64.gic_mask_pfr0",
                    expect=dict(gic=3, smp=4, mib=256, el=1, psci="hvc", bootargs="arm64.gic_mask_pfr0")))
    # virtio-net attached (user-mode networking, MMIO transport) like tools/arm64-run-mac.sh does by default: the phase 1
    # kernel must not care; the driver itself is exercised by tools/arm64-user-test.py (group m7)
    out.append(Case("net-attached", "virt,gic-version=3", "max", 2, "256M",
                    expect=dict(gic=3, smp=2, mib=256, el=1, psci="hvc"),
                    extra=["-netdev", "user,id=n0", "-device", "virtio-net-device,netdev=n0"]))
    out.append(Case("reset", "virt,gic-version=3", "cortex-a72", 1, "128M", append="arm64.test=reset", no_reboot=False, kind="reset"))
    out.append(Case("no-reboot", "virt,gic-version=2", "cortex-a72", 1, "128M", append="arm64.test=reset", kind="no-reboot"))
    out.append(Case("bad-dtb", "virt,gic-version=3", "cortex-a72", 1, "128M", kind="bad-dtb"))
    # Kernel image KASLR (src/kaslr.rs, boot.S): two boots land at different bases, arm64.noaslr at the link address; the same on a
    # cortex-a53 with 4 CPUs and GICv2.  Kernel stack guard: the boot CPU's stack overflows on purpose (arm64.test_kstack=boot).
    out.append(Case("kaslr-differs", "virt,gic-version=3", "max", 2, "256M", kind="kaslr-differs"))
    out.append(Case("kaslr-noaslr", "virt,gic-version=2", "cortex-a53", 4, "256M", append="arm64.noaslr", kind="kaslr-noaslr"))
    out.append(Case("kstack-boot-overflow", "virt,gic-version=3", "max", 2, "256M", append="arm64.test_kstack=boot", kind="kstack-boot"))
    return out


def run_qemu(case, image, stop):
    """Run until QEMU exits, `stop(text)` is true, or the time-out.  Returns (text, exit status or None)."""
    os.makedirs(LOGS, exist_ok=True)
    log = os.path.join(LOGS, case.name + ".log")
    argv = case.argv(image)
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []
    done = threading.Event()

    def reader():
        while True:
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                break
            chunks.append(data)
        done.set()

    threading.Thread(target=reader, daemon=True).start()
    deadline = time.monotonic() + TIMEOUT
    status = None
    while time.monotonic() < deadline:
        if done.wait(0.1):
            break
        if stop and stop(b"".join(chunks).decode(errors="replace")):
            break
    if proc.poll() is None and not done.is_set():
        proc.kill()
        proc.wait()
    else:
        try:
            status = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    done.wait(5)
    text = b"".join(chunks).decode(errors="replace").replace("\r", "")
    with open(log, "w") as f:
        f.write("$ " + " ".join(argv) + "\n" + text + f"\n[qemu exit status: {status}]\n")
    return text, status


def check_selftest(case, text, status):
    errs = []
    e = case.expect
    for n, item in enumerate(ITEMS, 1):
        if not re.search(rf"^arm64: selftest {n}/8 {re.escape(item)}: ok", text, re.M):
            errs.append(f"no 'selftest {n}/8 {item}: ok' line")
    if text.count("arm64: phase 1 ok") != 1:
        errs.append("no single 'arm64: phase 1 ok'")
    if re.search(r"FAIL|PANIC", text):
        errs.append("FAIL or PANIC in the output")
    if status != 0:
        errs.append(f"QEMU did not end by itself with status 0 (PSCI power-off): {status}")
    want = [
        (rf"^boot: entered at EL{e['el']},", "entry exception level"),
        (rf"selftest 2/8 .*pl011 at 0x9000000 from /chosen/stdout-path; ram {e['mib']} MiB .*; {e['smp']} cpu\(s\); gic v{e['gic']}; timer irq 27; psci {e['psci']}", "device tree summary"),
        (r"^exception: sync \(EL1h\) on cpu 0: data abort \(EC 0x25\)\n  ESR 0x96000004  FAR 0xfffffe00deadb000  ELR 0xffff[0-9a-f]{12}", "exception dump"),
        (rf"selftest 4/8 .*WXN on, TTBR0 off; .*; {e['mib']} MiB direct map NX .*; 0 W\+X of", "mmu summary"),
        (rf"selftest 6/8 .*GICv{e['gic']}, .*SGI 7 delivered; virtual timer irq 27 at 100 Hz: \d+ ticks in", "interrupt summary"),
        (rf"selftest 7/8 .*over {e['psci']}; .*{e['smp']} of {e['smp']} cpu\(s\) online", "psci / smp summary"),
    ]
    if "bootargs" in e:
        want.append((rf'bootargs "{re.escape(e["bootargs"])}"', "bootargs"))
    for pattern, what in want:
        if not re.search(pattern, text, re.M):
            errs.append(f"{what}: /{pattern}/ not found")
    return errs


def run_case(case, image):
    t0 = time.monotonic()
    if case.kind == "selftest":
        text, status = run_qemu(case, image, None)
        errs = check_selftest(case, text, status)
    elif case.kind == "reset":
        # Without -no-reboot the machine restarts for ever: two complete boots are the proof.
        text, status = run_qemu(case, image, lambda t: t.count("arm64: phase 1 ok") >= 2 and t.count("resetting through PSCI") >= 2)
        errs = []
        if text.count("arm64: phase 1 ok") < 2 or text.count("Pomelo aarch64 kernel") < 2:
            errs.append("the kernel did not boot twice")
        if "SYSTEM_RESET returned" in text or re.search(r"FAIL|PANIC", text):
            errs.append("reset failed")
    elif case.kind == "no-reboot":
        text, status = run_qemu(case, image, None)
        errs = []
        if text.count("arm64: phase 1 ok") != 1 or "arm64: resetting through PSCI" not in text:
            errs.append("no self-test + reset")
        if status != 0 or "SYSTEM_RESET returned" in text:
            errs.append(f"QEMU did not end at the reset (status {status})")
    elif case.kind == "bad-dtb":
        dtb = os.path.join(LOGS, "minimal.dtb")
        os.makedirs(LOGS, exist_ok=True)
        with open(dtb, "wb") as f:
            f.write(minimal_dtb())
        case.extra = ["-dtb", dtb]
        text, status = run_qemu(case, image, lambda t: "phase 1 FAILED" in t)
        errs = []
        if not re.search(r'^arm64: cannot boot: device tree: Missing\("PL011 uart"\)$', text, re.M):
            errs.append("the missing console was not reported")
        if "phase 1 ok" in text:
            errs.append("self-test claims success")
    elif case.kind in ("kaslr-differs", "kaslr-noaslr"):
        rx = r"selftest 4/8 mmu: ok \(.*kernel at (0x[0-9a-f]+) via TTBR1"
        errs, bases = [], []
        for n in range(4 if case.kind == "kaslr-differs" else 1):
            text, status = run_qemu(case, image, None)
            m = re.search(rx, text)
            if not m or "arm64: phase 1 ok" not in text or status != 0:
                errs.append(f"boot {n}: no clean self-test (status {status})")
                continue
            bases.append(int(m.group(1), 16))
        if case.kind == "kaslr-noaslr":
            if bases != [0xffffffff80000000]:
                errs.append(f"arm64.noaslr: kernel at {[hex(b) for b in bases]}, want 0xffffffff80000000")
        else:
            if len(set(bases)) != len(bases) or len(bases) < 4:
                errs.append(f"the kernel base did not differ between boots: {[hex(b) for b in bases]}")
            if any(b == 0xffffffff80000000 or b & 0x1fffff or not 0xffff600000000000 <= b < 0xffffff0000000000 for b in bases):
                errs.append(f"base outside the KASLR window or not 2 MiB aligned: {[hex(b) for b in bases]}")
    elif case.kind == "kstack-boot":
        text, status = run_qemu(case, image, None)
        errs = []
        if not re.search(r'^arm64: PANIC on cpu 0: kernel stack overflow: task "[^"]*" pid \d+ tid \d+ \(sp 0x[0-9a-f]+ left its stack', text, re.M):
            errs.append("no clear 'kernel stack overflow' panic line")
        if "unhandled exception" in text.split("kstack test hook", 1)[-1]:
            errs.append("the overflow ended in a generic unhandled-exception panic")
        if status != 0:
            errs.append(f"the machine did not power off by itself after the overflow (status {status})")
    else:
        raise ValueError(case.kind)
    return case, errs, time.monotonic() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=os.path.join(ROOT, "build", "arm64", "Image"))
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    todo = [c for c in cases() if args.only in c.name]
    if args.list:
        print("\n".join(c.name for c in todo))
        return 0
    if not os.path.exists(args.image):
        sys.exit(f"{args.image}: missing (make arm64-kernel)")
    failed = 0
    with ThreadPoolExecutor(max_workers=max(1, min(args.jobs, 2))) as pool:
        for case, errs, secs in pool.map(lambda c: run_case(c, args.image), todo):
            print(f"[{'FAIL' if errs else ' ok '}] {case.name:<28} {secs:5.1f} s", flush=True)
            for e in errs:
                print(f"         {e}")
            if errs or args.verbose:
                print(open(os.path.join(LOGS, case.name + ".log")).read())
            failed += bool(errs)
    print(f"arm64-test: {len(todo) - failed} passed, {failed} failed (logs in {os.path.relpath(LOGS, ROOT)})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
