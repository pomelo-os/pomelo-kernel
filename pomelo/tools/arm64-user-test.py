#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot the aarch64 kernel (phase 2) with an initramfs holding a user-mode test program and check its output.

usage: arm64-user-test.py [--image build/arm64/Image] [--only SUBSTRING] [--jobs N] [--list] [-v]

Test programs are arm64/utest/*.rs (static aarch64-unknown-linux-musl, built by tools/arm64-build-utest.sh into
build/arm64/user/).  Each case: a root file system directory (init + extras) packed with tools/arm64-initramfs.sh,
QEMU `virt` (TCG) with the given CPU model / GIC / SMP / RAM / extra devices, kernel arguments, and the expected
output: every `ktest: ... ok` line the program prints must be there, no FAIL, the summary line, and the kernel's
`arm64: init (pid 1) exited, wait status 0x0` (init returned 0), after which the kernel powers the machine off
(QEMU exits with status 0 by itself).  Logs: build/arm64/logs/user-<case>.log.
"""
import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.path.join(ROOT, "scripts", "qemu-aarch64.sh")
LOGS = os.path.join(ROOT, "build", "arm64", "logs")
WORK = os.path.join(ROOT, "build", "arm64", "user")
TIMEOUT = float(os.environ.get("ARM64_USER_TEST_TIMEOUT", "400"))


class Case:
    def __init__(self, name, group, cpu="max", smp=1, mem="512M", gic=3, disk=None, append="", min_ok=1, extra=(), init="ktest", net=False, gps=False, bt=None, require=(), forbid=(), pi=None, card=None, kargs="", errs="", netdos=None, panic=False, expect_panic=None):
        self.name, self.group, self.cpu, self.smp, self.mem, self.gic = name, group, cpu, smp, mem, gic
        self.disk, self.append, self.min_ok, self.extra, self.init, self.net, self.gps = disk, append, min_ok, list(extra), init, net, gps
        self.bt = bt  # None, "fw" or "nofw": a mock Bluetooth controller (BtHost) behind a virtconsole; "fw" also ships a .hcd
        self.require, self.forbid = list(require), list(forbid)  # strings that must / must not appear in the console log
        # pi: "sdhci" / "sdhost": boot QEMU raspi3b (real Pi 3 device tree) with an SD card on that controller; card: "ext2" or "<N>g" (sparse raw)
        self.pi, self.card, self.kargs, self.errs = pi, card, kargs, errs
        self.netdos = netdos
        self.panic = panic  # the case expects a kernel panic: no ktest summary, the `require` strings must be in the log, init does not exit
        # expect_panic: the case ends in a kernel panic on purpose; these strings must be on the console and QEMU must have exited by itself
        self.expect_panic = expect_panic


# (name, group of ktest, ...)
def cases():
    return [
        Case("m1-smp1", "m1", cpu="max", smp=1, gic=3),
        Case("m1-smp4-a72-gic2", "m1", cpu="cortex-a72", smp=4, gic=2),
        Case("m2-smp1", "m2", cpu="max", smp=1, gic=3),
        Case("m2-smp4", "m2", cpu="max", smp=4, gic=3),
        Case("m4-smp4", "m4", cpu="max", smp=4, gic=3),
        Case("m4-smp2-gic2", "m4", cpu="cortex-a72", smp=2, gic=2),
        Case("m5-net-smp4", "m5", cpu="max", smp=4, gic=3),
        Case("m5-net-smp2", "m5", cpu="max", smp=2, gic=3),
        Case("m5-net-smp1", "m5", cpu="max", smp=1, gic=3),
        Case("m8-pty-smp2", "m8", cpu="max", smp=2, gic=3),
        Case("m8-pty-smp1", "m8", cpu="cortex-a72", smp=1, gic=2),
        Case("m9-fdpass-events-smp2", "m9", cpu="max", smp=2, gic=3),
        Case("m9-fdpass-events-smp1", "m9", cpu="cortex-a72", smp=1, gic=2),
        Case("m10-login-seqpacket-smp2", "m10", cpu="max", smp=2, gic=3),
        Case("m10-login-seqpacket-smp1", "m10", cpu="cortex-a72", smp=1, gic=2),
        Case("m6-sandbox-smp2", "m6", cpu="max", smp=2, gic=3),
        Case("m6-static-pie-smp1", "m6", cpu="max", smp=1, gic=3, init="ktest-pie"),
        Case("m3-ramfs-smp2", "m3", cpu="cortex-a72", smp=2, gic=2),
        Case("m3-disk-smp4", "m3", cpu="max", smp=4, gic=3, mem="2G", disk="ext2"),
        Case("m12-ntfs-smp2", "m12", cpu="max", smp=2, gic=3, mem="512M", disk="ntfs"),
        # eMMC: the protocol crate against the kernel's RAM-backed mock card (emmc.mock=1, test only); the user area is seeded from an ext2 image
        Case("m24-emmc-mock-smp2", "m24", cpu="max", smp=2, gic=3, disk="emmc-ext2", append="emmc.mock=1 emmc.mock_seed=vda"),
        Case("m24-emmc-mock-hs200-rejected", "m24", cpu="cortex-a72", smp=1, gic=2, disk="emmc-ext2", append="emmc.mock=1 emmc.mock_seed=vda emmc.mock_fault=hs200"),
        Case("m24-emmc-mock-4bit-host", "m24", cpu="max", smp=2, gic=3, disk="emmc-ext2", append="emmc.mock=1 emmc.mock_seed=vda emmc.mock_width=4"),
        Case("m24-emmc-mock-8bit-broken", "m24", cpu="max", smp=1, gic=3, disk="emmc-ext2", append="emmc.mock=1 emmc.mock_seed=vda emmc.mock_fault=8bit"),
        Case("m32-priv-smp2", "m32", cpu="max", smp=2, gic=3, mem="1G", disk="ext2"),
        # m34: permissions of the driver nodes (all the TEST-ONLY mock devices on at once; IR and touch both want the last evdev name, so two boots)
        Case("m34-drvperm-ir-smp2", "m34 ir", cpu="max", smp=2, gic=3, disk="emmc-ext2", bt="perm", append="gps.uart=console ir.gpio=5 wifi.mock=1 emmc.mock=1 emmc.mock_seed=vda"),
        Case("m34-drvperm-touch-smp1-a72-gic2", "m34 touch", cpu="cortex-a72", smp=1, gic=2, disk="emmc-ext2", append="gps.uart=console touch.mock=goodix wifi.mock=1 emmc.mock=1 emmc.mock_seed=vda"),
        # m35: hardening round 2 (remount ro, file W^X, directory budgets, sparse sizes, FUSE reaping, RLIMIT_DATA/STACK, wipe); 128 MiB so that the directory budget is small
        Case("m35-hard2-smp2", "m35 hard", cpu="max", smp=2, gic=3, mem="128M", disk="bigdir", append="emmc.mock=1 emmc.mock_seed=vda"),
        Case("m35-hard2-smp1-a72-gic2", "m35 hard", cpu="cortex-a72", smp=1, gic=2, mem="128M", disk="bigdir", append="emmc.mock=1 emmc.mock_seed=vda"),
        Case("m35-tasks-smp2", "m35 tasks", cpu="max", smp=2, gic=3, mem="1G"),
        Case("m13-fuse-smp2", "m13", cpu="max", smp=2, gic=3),
        Case("m13-fuse-smp1-a72-gic2", "m13", cpu="cortex-a72", smp=1, gic=2),
        # infrared receiver: GPIO pin 5 of QEMU's PL061 is the receiver pin; /proc/ir_inject feeds the ring (and drives the pin)
        Case("m22-ir-smp2", "m22", cpu="max", smp=2, gic=3, append="ir.gpio=5"),
        Case("m22-ir-smp1-a72-gic2", "m22", cpu="cortex-a72", smp=1, gic=2, append="ir.gpio=5"),
        # Bluetooth HCI: mock controller on the host (BtHost) behind a virtio-console port; with and without a patchram file
        Case("m21-bt-fw-smp2", "m21 fw", cpu="max", smp=2, gic=3, bt="fw"),
        Case("m21-bt-nofw-smp1-a72-gic2", "m21", cpu="cortex-a72", smp=1, gic=2, bt="nofw"),
        # m26: touchscreen on I2C with the TEST-ONLY mock controller (kernel argument touch.mock) and /dev/i2c-N
        Case("m26-touch-smp2", "m26", cpu="max", smp=2, gic=3, append="touch.mock=goodix"),
        Case("m26-touch-swap-smp1-a72-gic2", "m26", cpu="cortex-a72", smp=1, gic=2, append="touch.mock=goodix touch.swap=1 touch.invx=1"),
        Case("m26-touch-ft5x06-smp2", "m26", cpu="max", smp=2, gic=3, append="touch.mock=ft5x06 touch.invy=1 touch.size=400x240"),
        # WiFi: the mock chip (a software model, NOT hardware); the passphrases must never reach the console log
        Case("m23-wifi-mock-smp2", "m23", cpu="max", smp=2, gic=3, append="wifi.mock=1", require=["MOCK WiFi backend", "wlan0: command"], forbid=["pomelo-secret", "wrong-passphrase"]),
        Case("m23-wifi-nofw-smp1-a72-gic2", "m23", cpu="cortex-a72", smp=1, gic=2, append="wifi.mock=nofw", require=["wlan0: firmware not found"]),
        # GPS: the console PL011 doubles as the GPS UART (QEMU virt has only one); the host side feeds NMEA through QEMU's stdin
        Case("m20-gps-smp2", "m20", cpu="max", smp=2, gic=3, append="gps.uart=console", gps=True),
        Case("m20-gps-smp1-a72-gic2", "m20", cpu="cortex-a72", smp=1, gic=2, append="gps.uart=console", gps=True),
        # SD card driver on QEMU raspi3b (Pi 3 device tree): SDHCI (Arasan) and SDHOST, an ext2 card and a 64 GiB SDXC card
        Case("m25-sd-sdhci-ext2", "m25", pi="sdhci", card="ext2"),
        Case("m25-sd-sdhost-ext2", "m25", pi="sdhost", card="ext2"),
        Case("m25-sdxc-64g-sdhci", "m25", pi="sdhci", card="64g"),
        Case("m25-sdxc-64g-sdhost", "m25", pi="sdhost", card="64g"),
        Case("m25-sdhc-4g-sdhci", "m25", pi="sdhci", card="4g"),
        # error recovery: 2 injected failures on the first transfer are recovered (CMD12 / reset, single-block retry); 5 are not (the first read gives up after 4 attempts), the card keeps working
        Case("m25-sd-fault2-sdhci", "m25", pi="sdhci", card="4g", kargs="sd.fault=2", errs="timeouts_0_crc/io_2_retries_2_recovered_1_failed_0"),
        Case("m25-sd-fault2-sdhost", "m25", pi="sdhost", card="4g", kargs="sd.fault=2", errs="timeouts_0_crc/io_2_retries_2_recovered_1_failed_0"),
        Case("m25-sd-fault5-sdhci", "m25", pi="sdhci", card="4g", kargs="sd.fault=5", errs="timeouts_0_crc/io_5_retries_4_recovered_1_failed_1"),
        # robustness fuzzing from inside the guest (utest/ktest_fuzz.rs); the long variant: ARM64_USER_TEST_FUZZ_ARGS
        Case("m33-fuzz-smp2" + os.environ.get("ARM64_USER_TEST_FUZZ_TAG", ""), "m33 " + os.environ.get("ARM64_USER_TEST_FUZZ_ARGS", "iters=1500 rounds=1"), cpu="max", smp=2, gic=3),
        # wire networking: QEMU user-mode network + virtio-net-device (MMIO); host-side echo servers and a hostfwd client
        # kernel integrity / memory hardening (utest/ktest_kern.rs): small RAM so the OOM path is reached quickly
        Case("m31-kern-smp2", "m31", cpu="max", smp=2, gic=3, mem="256M"),
        Case("m31-kern-pie-smp1", "m31", cpu="max", smp=1, gic=3, mem="256M", init="ktest-pie"),
        Case("m31-kern-a72-smp1", "m31", cpu="cortex-a72", smp=1, gic=2, mem="256M"),
        Case("m31-kern-noaslr-smp1", "m31", cpu="max", smp=1, gic=3, mem="256M", append="arm64.noaslr"),
        # m36: kernel PAC/BTI (assembly level), Spectre mitigations, MTE evaluation (utest/ktest_spec.rs)
        Case("m36-max-smp2", "m36 max", cpu="max", smp=2, gic=3, append="arm64.hardening_test",
             require=["hardening-test: bti: blr to a landing pad runs, blr to an instruction without one raises a BTI exception", "BTI exception (ESR 0x36000002): PASS",
                      "hardening-test: pac: signature added true, authenticates with the right modifier true, rejected with a wrong modifier true, rejected after a bit flip true", ": PASS"],
             forbid=["was NOT stopped", "hardening-test: bti: blr to a landing pad FAILED", "pac: signature added false", "): FAIL"]),
        Case("m36-a72-smp1", "m36 a72", cpu="cortex-a72", smp=1, gic=2, append="arm64.hardening_test",
             require=["hardening-test: bti: skipped (CPU has no FEAT_BTI)", "hardening-test: pac: skipped (CPU has no pointer authentication)"]),
        Case("m36-a53-smp2", "m36 a53", cpu="cortex-a53", smp=2, gic=2, append="arm64.hardening_test",
             require=["hardening-test: bti: skipped (CPU has no FEAT_BTI)", "hardening-test: pac: skipped (CPU has no pointer authentication)"]),
        # neoverse-v1 (QEMU model): pointer authentication without FEAT_FPAC (a failed autia leaves an error pointer, cpu_switch catches it by comparing),
        # no BTI, a core on the Spectre-BHB loop list (k = 32)
        Case("m36-v1-smp2", "m36 v1", cpu="neoverse-v1", smp=2, gic=3, append="arm64.hardening_test",
             require=["hardening-test: bti: skipped (CPU has no FEAT_BTI)", "failure shows as error bits in the pointer, caught by the compare in cpu_switch): PASS"]),
        Case("m36-force-smp2", "m36 force", cpu="max", smp=2, gic=3, append="arm64.spec_force"),
        Case("m36-force-a72-smp2", "m36 force", cpu="cortex-a72", smp=2, gic=2, append="arm64.spec_force"),
        Case("m36-el2-smp2", "m36 el2", cpu="max", smp=2, gic=3, append="arm64.hardening_test", extra=["-machine", "virt,gic-version=3,virtualization=on"],
             require=["entered at EL2", "hardening-test: pac: signature added true"]),
        Case("m36-mte-smp2", "m36 mte", cpu="max", smp=2, gic=3, extra=["-machine", "virt,gic-version=3,mte=on"]),
        # a signed saved LR of a new task is corrupted: the first switch to it must stop the kernel with the PAC message
        Case("m36-ctxpanic-smp1", "m36 max", cpu="max", smp=1, gic=3, append="arm64.hardening_test_ctxpanic", panic=True,
             require=["hardening-test: ctxpanic: corrupting a signed saved LR", "kprot: kernel pointer authentication failure", "PANIC"]),
        Case("m36-ctxpanic-v1-smp1", "m36 v1", cpu="neoverse-v1", smp=1, gic=3, append="arm64.hardening_test_ctxpanic", panic=True,
             require=["hardening-test: ctxpanic: corrupting a signed saved LR", "kprot: kernel pointer authentication failure: the saved return address of a task context failed PACIA authentication", "kernel PAC: corrupted task context"]),
        # kernel image KASLR and kptr hygiene (ktest_kaslr.rs); the bases of the -1..-4 boots are compared by check_kaslr below
        Case("m37-kaslr-1-smp2", "m37 kaslr", cpu="max", smp=2, gic=3, mem="256M"),
        Case("m37-kaslr-2-smp1-a72-gic2", "m37 kaslr", cpu="cortex-a72", smp=1, gic=2, mem="256M"),
        Case("m37-kaslr-3-smp4-a53-gic3", "m37 kaslr", cpu="cortex-a53", smp=4, gic=3, mem="256M"),
        Case("m37-kaslr-4-smp3-gic2", "m37 kaslr", cpu="max", smp=3, gic=2, mem="512M"),
        Case("m37-kaslr-noaslr-smp2", "m37 kaslr", cpu="max", smp=2, gic=3, mem="256M", append="arm64.noaslr"),
        # kernel stack guard: a task overflows its kernel stack through the test hook; the panic text must be clear and the machine powers off
        Case("m37-kstack-recurse-smp2", "m37 recurse", cpu="max", smp=2, gic=3, mem="256M", append="arm64.test_kstack",
             expect_panic=[r'PANIC on cpu \d: kernel stack overflow: task "init" pid \d+ tid \d+ \(sp 0x', "ktest: m37: overflowing this task's kernel stack now"]),
        Case("m37-kstack-bigframe-smp1-a72-gic2", "m37 array", cpu="cortex-a72", smp=1, gic=2, mem="256M", append="arm64.test_kstack",
             expect_panic=[r'PANIC on cpu \d: kernel stack overflow: task "init" pid \d+ tid \d+ \(sp 0x', "ktest: m37: overflowing this task's kernel stack now"]),
        Case("m37-kstack-guardptr-smp2", "m37 ptr", cpu="max", smp=2, gic=3, mem="256M", append="arm64.test_kstack",
             expect_panic=[r'kernel stack overflow: task "init" pid \d+ tid \d+ accessed its stack guard page at 0x', "ktest: m37: overflowing this task's kernel stack now"]),
        # per-CPU kernel heap cache + path resolution (ktest_heap.rs): random-size buffers from 4 threads, cross-CPU frees, leak accounting, edge cases of path walking
        Case("m39-heap-paths-smp4", "m39", cpu="max", smp=4, gic=3, mem="512M"),
        Case("m39-heap-paths-smp1-a72-gic2", "m39", cpu="cortex-a72", smp=1, gic=2, mem="512M"),
        Case("m39-heap-paths-smp3-gic2", "m39", cpu="max", smp=3, gic=2, mem="512M"),
        Case("m39-heap-paths-nocache-smp4", "m39", cpu="max", smp=4, gic=3, mem="512M", append="heap.pcpu=0"),
        Case("m7-wirenet-smp2", "m7", cpu="max", smp=2, gic=3, net=True),
        Case("m7-wirenet-smp1-a72-gic2", "m7", cpu="cortex-a72", smp=1, gic=2, net=True),
        # network DoS hardening: the NIC is wired to a Python L2 peer (tools/arm64-netdos-host.py) that forges frames; "perf" = numbers over user networking
        Case("m30-netdos-smp2", "m30", cpu="max", smp=2, gic=3, netdos="l2"),
        Case("m30-netdos-smp1-a72-gic2", "m30", cpu="cortex-a72", smp=1, gic=2, netdos="l2"),
        Case("m30b-netperf-smp2", "m30b", cpu="max", smp=2, gic=3, netdos="perf"),
    ]


def nmea(body):
    return "$%s*%02X\r\n" % (body, __import__("functools").reduce(lambda a, c: a ^ ord(c), body, 0))


class GpsHost:
    """Host side of the GPS case: QEMU's stdin is the guest's second-class serial input.  When the guest writes its marker to the
    receiver (it comes out on QEMU's stdout), send noise, a sentence with a corrupted checksum, then the real sentences in a loop,
    in small chunks of varying size so that lines arrive in pieces."""
    MARKER = b"GPSGO-HOST-START"

    def __init__(self, fd):
        self.fd, self.started, self.stop, self.sent = fd, False, False, 0
        self.tail = b""

    def sentences(self):
        pos = "5230.1234,N,01324.5678,E"
        return [
            nmea("GNGGA,093015.00,%s,1,09,1.10,34.5,M,47.0,M,," % pos),
            nmea("GNRMC,093015.00,A,%s,005.40,123.4,071226,,,A" % pos),
            nmea("GNGSA,A,3,03,07,11,19,23,,,,,,,,1.80,1.10,1.40"),
            nmea("GPGSV,2,1,05,03,45,120,40,07,60,200,38,11,15,050,30,19,80,300,45"),
            nmea("GPGSV,2,2,05,23,30,210,35"),
            nmea("GNVTG,123.4,T,,M,005.40,N,010.0,K,A"),
            nmea("GNGLL,%s,093015.00,A,A" % pos),
        ]

    def output(self, data):
        self.tail = (self.tail + data)[-64:]
        if not self.started and self.MARKER in self.tail:
            self.started = True
            threading.Thread(target=self.feed, daemon=True).start()

    def put(self, data):
        data = data.encode() if isinstance(data, str) else data
        i, n = 0, 1
        while i < len(data) and not self.stop:
            chunk = data[i:i + n]
            os.write(self.fd, chunk)
            self.sent += len(chunk)
            i += n
            n = n % 13 + 1
            time.sleep(0.002)

    def feed(self):
        try:
            self.put(b"\xff\x00 line noise $$ ,,** \r\n")
            # position 30N 90W, checksum off by one: must be counted and dropped
            good = nmea("GNGGA,093015.00,3000.0000,N,09000.0000,W,1,07,1.50,10.0,M,0.0,M,,")
            bad = good[:-4] + "%02X\r\n" % ((int(good[-4:-2], 16) + 1) & 255)
            self.put(bad)
            end = time.monotonic() + TIMEOUT
            while not self.stop and time.monotonic() < end:
                for s in self.sentences():
                    self.put(s)
                time.sleep(0.15)
        except OSError:
            pass


class HostSide:
    """Host helpers for the wire network cases: a TCP echo server and a UDP echo server on 127.0.0.1 (the guest reaches
    them as 10.0.2.2), and a client that connects to the hostfwd port until the guest's server answers `pong!`."""

    def __init__(self):
        self.stop = False
        self.tcp = socket.socket()
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(4)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        t = socket.socket()
        t.bind(("127.0.0.1", 0))
        self.fwd_port = t.getsockname()[1]
        t.close()
        self.tcp_port = self.tcp.getsockname()[1]
        self.udp_port = self.udp.getsockname()[1]
        self.fwd_ok = False
        self.echoed = 0
        for fn in (self.tcp_loop, self.udp_loop, self.fwd_loop):
            threading.Thread(target=fn, daemon=True).start()

    def tcp_loop(self):
        self.tcp.settimeout(0.5)
        while not self.stop:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                continue
            threading.Thread(target=self.echo, args=(c,), daemon=True).start()

    def echo(self, c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.echoed += len(d)
                c.sendall(d)
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            c.close()

    def udp_loop(self):
        self.udp.settimeout(0.5)
        while not self.stop:
            try:
                d, a = self.udp.recvfrom(2048)
            except OSError:
                continue
            self.udp.sendto(d, a)

    def fwd_loop(self):
        end = time.monotonic() + TIMEOUT
        while not self.stop and not self.fwd_ok and time.monotonic() < end:
            try:
                c = socket.create_connection(("127.0.0.1", self.fwd_port), timeout=3)
                c.sendall(b"ping!")
                c.settimeout(5)
                if c.recv(16) == b"pong!":
                    self.fwd_ok = True
                c.close()
            except OSError:
                pass
            time.sleep(0.5)


def bt_hcd(n=5):
    """A small Broadcom patchram file: n Write_RAM records and a final Launch_RAM (opcode(2) len(1) data)."""
    import struct
    f = b""
    for i in range(n):
        data = struct.pack("<I", 0x210000 + 8 * i) + bytes([i]) * 8
        f += struct.pack("<HB", 0xFC4C, len(data)) + data
    return f + struct.pack("<HBI", 0xFC4E, 4, 0x210000)


class BtHost:
    """The controller side of the Bluetooth tests: a Python thread that speaks H4 over a TCP connection from QEMU (a
    `-chardev socket` behind a virtconsole), answers HCI commands like a Broadcom controller without firmware, sends
    garbage and an advertising report, and records what it saw (check() compares it with what the kernel must do)."""

    ADDR = bytes([0x01, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA])  # AA:BB:CC:DD:EE:01 in HCI byte order
    GARBAGE_RESET = b"\xff\x00\x13\x77\x00"
    GARBAGE_TEST = b"\xde\xad\x00\x04\x00\x02\xff\xff\xff\xff\x77\xff"  # 12 bytes, no valid packet inside

    def __init__(self, fw):
        self.fw = fw
        self.hcd = bt_hcd()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.stop = False
        self.ops = []  # opcodes of the commands seen, in order
        self.ram = []
        self.launched = None
        self.in_download = False
        self.acl = 0
        self.bad = []
        threading.Thread(target=self.loop, daemon=True).start()

    def send(self, c, data, delay=0.0):
        if delay:
            time.sleep(delay)
        c.sendall(data)

    @staticmethod
    def cc(op, ret=b"", status=0):
        return bytes([4, 0x0E, 4 + len(ret), 1, op & 255, op >> 8, status]) + ret

    def loop(self):
        self.srv.settimeout(0.5)
        c = None
        end = time.monotonic() + TIMEOUT
        while c is None and not self.stop and time.monotonic() < end:
            try:
                c, _ = self.srv.accept()
            except OSError:
                pass
        if c is None:
            return
        c.settimeout(0.5)
        buf = b""
        while not self.stop:
            try:
                d = c.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not d:
                break
            buf += d
            while buf:
                if buf[0] == 1 and len(buf) >= 4 and len(buf) >= 4 + buf[3]:
                    n = 4 + buf[3]
                    self.command(c, buf[1] | buf[2] << 8, buf[4:n])
                    buf = buf[n:]
                elif buf[0] == 2 and len(buf) >= 5 and len(buf) >= 5 + (buf[3] | buf[4] << 8):
                    n = 5 + (buf[3] | buf[4] << 8)
                    self.acl += 1
                    self.send(c, buf[:n])  # echo ACL data back
                    buf = buf[n:]
                elif buf[0] in (1, 2):
                    break  # partial packet
                else:
                    self.bad.append(buf[0])
                    buf = buf[1:]

    def command(self, c, op, params):
        self.ops.append(op)
        cc = self.cc
        if op == 0x0C03:  # Reset (garbage before the first answer)
            self.in_download = False
            self.send(c, (self.GARBAGE_RESET if self.ops.count(0x0C03) == 1 else b"") + cc(op))
        elif op == 0x1001:  # Read_Local_Version: HCI 9, rev 0x1234, LMP 9, Broadcom (15), subversion 0x2201
            self.send(c, cc(op, bytes([9, 0x34, 0x12, 9, 15, 0, 0x01, 0x22])))
        elif op == 0x1009:
            self.send(c, cc(op, self.ADDR))
        elif op == 0x1003:
            self.send(c, cc(op, bytes([0xFF, 0xFE, 0x0F, 0xFE, 0xD8, 0x3F, 0x5B, 0x87])))
        elif op == 0xFC2E:
            self.in_download = True
            self.send(c, cc(op))
        elif op == 0xFC4C:
            if not self.in_download:
                self.send(c, cc(op, status=1))
            else:
                self.ram.append((int.from_bytes(params[:4], "little"), params[4:]))
                self.send(c, cc(op))
        elif op == 0xFC4E:
            self.launched = int.from_bytes(params[:4], "little")
            self.in_download = False
            self.send(c, cc(op))
        elif op == 0x200C:  # LE_Set_Scan_Enable: answer, then an advertising report in two pieces
            self.send(c, cc(op))
            rep = bytes([4, 0x3E, 15, 2, 1, 0, 1, 1, 2, 3, 4, 5, 6, 3, 2, 1, 6, 0xC4])
            self.send(c, rep[:7], 0.05)
            self.send(c, rep[7:], 0.1)
        elif op == 0xFC90:  # test: garbage, then the answer
            self.send(c, self.GARBAGE_TEST + cc(op))
        elif op == 0xFC91:  # test: answer after 300 ms
            self.send(c, cc(op), 0.3)
        else:
            self.send(c, cc(op))

    def check(self):
        errs = []
        v = [o for o in self.ops if o >> 10 == 0x3F and o not in (0xFC90, 0xFC91)]
        if self.fw:
            want = [0xFC2E] + [0xFC4C] * 5 + [0xFC4E]
            if v != want:
                errs.append(f"bt mock: vendor command sequence {[hex(o) for o in v]}")
            if len(self.ram) != 5 or self.ram[2] != (0x210010, bytes([2]) * 8) or self.launched != 0x210000:
                errs.append("bt mock: patchram content or launch address wrong")
            if self.ops.count(0x0C03) != 2:
                errs.append(f"bt mock: {self.ops.count(0x0C03)} resets, want 2 (one after the firmware)")
        else:
            if v:
                errs.append("bt mock: vendor commands without a firmware file")
            if self.ops.count(0x0C03) != 1:
                errs.append("bt mock: want exactly one reset")
        if self.ops[:2] != [0x0C03, 0x1001] and not self.fw:
            errs.append(f"bt mock: init began with {[hex(o) for o in self.ops[:2]]}")
        if 0x0C01 not in self.ops or 0x2001 not in self.ops:
            errs.append("bt mock: event masks were not set")
        if self.acl != 1:
            errs.append(f"bt mock: saw {self.acl} ACL packets, want 1")
        if self.bad:
            errs.append(f"bt mock: the kernel sent {len(self.bad)} bytes that are not H4 packets ({self.bad[:4]})")
        if self.ops.count(0x1009) != 3:
            errs.append(f"bt mock: Read_BD_ADDR seen {self.ops.count(0x1009)} times, want 3 (init + 2 from user space)")
        for o in (0xFC90, 0xFC91, 0x200C):
            if o not in self.ops:
                errs.append(f"bt mock: user command {o:#x} never arrived")
        # refused writes (truncated, doubled, event, garbage) must not reach the controller: Reset only at init
        return errs


def build_rootfs(case):
    d = os.path.join(WORK, "rootfs-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "tmp"))
    os.makedirs(os.path.join(d, "bin"))
    if case.bt == "fw":
        os.makedirs(os.path.join(d, "lib", "firmware", "brcm"))
        with open(os.path.join(d, "lib", "firmware", "brcm", "BCM4345C0.hcd"), "wb") as f:
            f.write(bt_hcd())
    shutil.copy(os.path.join(WORK, case.init), os.path.join(d, "init"))
    os.chmod(os.path.join(d, "init"), 0o755)
    cpio = os.path.join(WORK, case.name + ".cpio")
    subprocess.run([os.path.join(ROOT, "tools", "arm64-initramfs.sh"), d, cpio], check=True, stdout=subprocess.DEVNULL)
    return cpio


def make_ntfs(case):
    """An NTFS volume made without root: mkntfs + ntfscp (small resident file, a multi-cluster file, a sparse-ish pattern file)."""
    import struct
    d = os.path.join(WORK, "disk-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from ntfs\n")
    with open(os.path.join(d, "pattern.bin"), "wb") as f:
        for n in range(256):  # 1 MiB: 4 KiB page n holds the word n
            f.write(struct.pack("<Q", n) * 512)
    with open(os.path.join(d, "Mixed Case \u00e9.txt"), "w") as f:
        f.write("unicode name\n")
    img = os.path.join(WORK, case.name + ".ntfs")
    if os.path.exists(img):
        os.unlink(img)
    subprocess.run(["truncate", "-s", "16M", img], check=True)
    mk = shutil.which("mkntfs") or "/usr/sbin/mkntfs"
    subprocess.run([mk, "-F", "-Q", "-q", "-L", "POMELO", img], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cp = shutil.which("ntfscp") or "/usr/sbin/ntfscp"
    for name in sorted(os.listdir(d)):
        subprocess.run([cp, "-f", "-q", img, os.path.join(d, name), "/" + name], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)
    return img


def make_small_ext2(case):
    """A 6 MiB ext2 image (hello.txt, pattern.bin of 1 MiB) that the kernel copies into its mock eMMC (emmc.mock_seed=vda)."""
    import struct
    d = os.path.join(WORK, "disk-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from ext2 on emmc\n")
    with open(os.path.join(d, "pattern.bin"), "wb") as f:
        for n in range(256):
            f.write(struct.pack("<Q", n) * 512)
    img = os.path.join(WORK, case.name + ".ext2")
    if os.path.exists(img):
        os.unlink(img)
    subprocess.run(["truncate", "-s", "6M", img], check=True)
    mk = shutil.which("mke2fs") or "/sbin/mke2fs"
    subprocess.run([mk, "-q", "-t", "ext2", "-b", "1024", "-d", d, "-F", img], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)
    return img


def make_bigdir(case):
    """An 8 MiB ext2 image (1 KiB blocks) with /small (100 files), /hello.txt and /big: a directory of 200000 entries (16 bytes each, names
    e0000000.., all naming one tiny file), whose blocks are written by hand behind the file system's own data (direct + indirect +
    double indirect pointers patched into the directory inode), the way a hostile image would have them."""
    import struct
    d = os.path.join(WORK, "disk-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "big"))
    os.makedirs(os.path.join(d, "small"))
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from ext2\n")
    with open(os.path.join(d, "big", "seed"), "w") as f:
        f.write("x")
    for i in range(100):
        with open(os.path.join(d, "small", "s%03d" % i), "w") as f:
            f.write("y")
    img = os.path.join(WORK, case.name + ".ext2")
    if os.path.exists(img):
        os.unlink(img)
    subprocess.run(["truncate", "-s", "8M", img], check=True)
    mk = shutil.which("mke2fs") or "/sbin/mke2fs"
    subprocess.run([mk, "-q", "-t", "ext2", "-b", "1024", "-I", "128", "-N", "256", "-d", d, "-F", img], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)
    dbg = shutil.which("debugfs") or "/sbin/debugfs"

    def dfs(cmd):
        return subprocess.run([dbg, "-R", cmd, img], check=True, capture_output=True, text=True).stdout

    def ino(path):
        return int(re.search(r"Inode: (\d+)", dfs("stat " + path)).group(1))

    big, seed = ino("/big"), ino("/big/seed")
    m = re.search(r"located at block (\d+), offset (0x[0-9a-f]+)", dfs("imap <%d>" % big))
    ipos = int(m.group(1)) * 1024 + int(m.group(2), 16)
    n = 200000
    per = (1024 - 12 - 12) // 16  # entries per block: "." and ".." sit in the first block
    entries = [(big, b"."), (2, b"..")] + [(seed, b"e%07d" % i) for i in range(n)]
    out, cur, curlen = [], [], 0

    def finish():
        nonlocal cur, curlen
        cur[-1][2] += 1024 - curlen  # the last entry of a block reaches the block end
        out.append(b"".join(struct.pack("<IHBB", i_, r_, len(n_), 1) + n_ + b"\0" * (r_ - 8 - len(n_)) for i_, n_, r_ in cur))
        cur, curlen = [], 0

    for ino_, name in entries:
        rec = (8 + len(name) + 3) & ~3
        if curlen + rec > 1024:
            finish()
        cur.append([ino_, name, rec])
        curlen += rec
    finish()
    nb = len(out)
    base = 1200  # free blocks behind the file system's own data (it uses well under 1000 of 8192)
    nxt = [base]

    def alloc():
        v = nxt[0]
        nxt[0] += 1
        return v

    ptr = struct.Struct("<I")
    with open(img, "r+b") as f:
        def wblock(no, data):
            f.seek(no * 1024)
            f.write(data)
        data_blocks = []
        for b in out:
            no = alloc()
            wblock(no, b)
            data_blocks.append(no)
        direct = data_blocks[:12]
        rest = data_blocks[12:]
        ind = alloc()
        wblock(ind, b"".join(ptr.pack(x) for x in rest[:256]).ljust(1024, b"\0"))
        rest = rest[256:]
        dind = alloc()
        ind_ptrs = []
        for k in range(0, len(rest), 256):
            ib = alloc()
            wblock(ib, b"".join(ptr.pack(x) for x in rest[k:k + 256]).ljust(1024, b"\0"))
            ind_ptrs.append(ib)
        wblock(dind, b"".join(ptr.pack(x) for x in ind_ptrs).ljust(1024, b"\0"))
        assert nxt[0] < 8000, nxt[0]
        f.seek(ipos + 4)
        f.write(ptr.pack(nb * 1024))
        f.seek(ipos + 28)
        f.write(ptr.pack((nxt[0] - base) * 2))
        f.seek(ipos + 40)
        f.write(b"".join(ptr.pack(x) for x in direct + [0] * (12 - len(direct))) + ptr.pack(ind) + ptr.pack(dind) + ptr.pack(0))
    return img


def make_disk(case):
    """An ext2 data disk made without root: mke2fs -d (a few small files and a pattern file)."""
    d = os.path.join(WORK, "disk-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from ext2\n")
    # model.bin: a sparse file (holes read as zero, which exercises the hole path of the ext2 reader and costs no
    # disk writes): page n holds the word n in all 512 positions if n % 97 == 0, else it is a hole.
    shutil.copy(os.path.join(WORK, "ktest"), os.path.join(d, "suidtest"))  # m32: an executable with the setuid bit on the data disk
    os.chmod(os.path.join(d, "suidtest"), 0o4755)
    mib = int(os.environ.get("ARM64_TEST_MODEL_MIB", "512"))
    import struct
    with open(os.path.join(d, "model.bin"), "wb") as f:
        f.truncate(mib << 20)
        for n in range(0, mib << 8, 97):
            f.seek(n * 4096)
            f.write(struct.pack("<Q", n) * 512)
    img = os.path.join(WORK, case.name + ".ext2")
    if os.path.exists(img):
        os.unlink(img)
    subprocess.run(["truncate", "-s", "%dM" % (mib + 64), img], check=True)
    mk = shutil.which("mke2fs") or "/sbin/mke2fs"
    subprocess.run([mk, "-q", "-t", "ext2", "-b", "4096", "-d", d, "-F", img], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(d, ignore_errors=True)
    return img


def make_sd_card(case):
    """The SD card image of an m25 case: 128 MiB with an MBR + ext2 partition (hello.txt, 8 MiB pattern.bin), or a sparse
    raw card of N GiB (QEMU wants a power of two).  Returns (path, size in bytes, layout)."""
    import struct
    img = os.path.join(WORK, case.name + ".sd")
    if os.path.exists(img):
        os.unlink(img)
    if case.card != "ext2":
        size = int(case.card.rstrip("g")) << 30
        subprocess.run(["truncate", "-s", str(size), img], check=True)
        return img, size, "raw"
    mib = 128
    d = os.path.join(WORK, "sd-root-" + case.name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from the SD card\n")
    with open(os.path.join(d, "pattern.bin"), "wb") as f:
        for n in range(8 << 8):
            f.write(struct.pack("<Q", n * 2654435761 & 0xFFFFFFFFFFFFFFFF) * 512)
    fs = img + ".ext2"
    subprocess.run(["truncate", "-s", f"{mib - 1}M", fs], check=True)
    mk = shutil.which("mke2fs") or "/sbin/mke2fs"
    subprocess.run([mk, "-q", "-t", "ext2", "-b", "4096", "-d", d, "-F", fs], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x00\x00", 0x83, b"\xff\xff\xff", 2048, (mib - 1) * 2048)
    mbr[510:512] = b"\x55\xaa"
    with open(img, "wb") as out:
        out.write(mbr)
        out.write(b"\0" * (2048 * 512 - 512))
        with open(fs, "rb") as f:
            shutil.copyfileobj(f, out)
    os.unlink(fs)
    shutil.rmtree(d, ignore_errors=True)
    return img, mib << 20, "ext2"


def pi_argv(case, cpio, image):
    """QEMU command line of an m25 case: raspi3b with the Pi 3 device tree (patched like tools/arm64-pi-test.py does)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("arm64_pi_test", os.path.join(ROOT, "tools", "arm64-pi-test.py"))
    pt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pt)
    img, size, layout = make_sd_card(case)
    append = f"init=/init arm64.log_unimpl {case.kargs} -- {case.group} {size} {layout} {case.pi} {case.errs}".strip()
    os.makedirs(pt.WORK, exist_ok=True)
    dtb = os.path.join(pt.WORK, case.name + ".dtb")
    pt.patch_dtb("bcm2710-rpi-3-b.dtb", dtb, mem="0:0x40000000", bootargs=append, stdout="serial1:115200n8", sets=[])
    argv = [QEMU, "-machine", "raspi3b", "-display", "none", "-monitor", "none", "-no-reboot", "-kernel", image, "-dtb", dtb,
            "-serial", "stdio", "-serial", "null", "-initrd", cpio]
    if case.pi == "sdhost":
        argv += ["-drive", f"file={img},if=none,id=sdx,format=raw", "-device", "sd-card,drive=sdx,bus=/bcm2835-sdhost/sd-bus"]
    else:
        argv += ["-drive", f"file={img},if=sd,format=raw"]
    return argv


def run_case(case, image):
    t0 = time.monotonic()
    os.makedirs(LOGS, exist_ok=True)
    cpio = build_rootfs(case)
    if case.pi:
        argv = pi_argv(case, cpio, image)
        return finish_case(case, argv, None, None, t0, None)
    argv = [QEMU, "-machine", f"virt,gic-version={case.gic}", "-cpu", case.cpu, "-smp", str(case.smp), "-m", case.mem,
            "-nodefaults", "-display", "none", "-serial", "stdio", "-no-reboot", "-kernel", image, "-initrd", cpio,
            "-append", f"init=/init arm64.log_unimpl {case.append} {os.environ.get('ARM64_USER_TEST_KARGS', '')} -- {case.group}"]
    host = None
    if case.net:
        host = HostSide()
        argv[-1] += f" {host.tcp_port} {host.udp_port}"
        argv += ["-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{host.fwd_port}-:7777", "-device", "virtio-net-device,netdev=n0"]
    bth = None
    if case.bt:
        bth = BtHost(case.bt == "fw")
        argv += ["-chardev", f"socket,id=bt0,host=127.0.0.1,port={bth.port}", "-device", "virtio-serial-device,max_ports=1",
                 "-device", "virtconsole,chardev=bt0"]
    nd = None
    if case.netdos:
        import importlib.util
        spec = importlib.util.spec_from_file_location("netdos_host", os.path.join(ROOT, "tools", "arm64-netdos-host.py"))
        nh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(nh)
        if case.netdos == "l2":
            nd = nh.L2Peer()
            argv += nd.qemu_args()
        else:
            nd = nh.PerfHost()
            argv[-1] += f" {nd.tcp_port} {nd.udp_port} {os.environ.get('NETDOS_PERF_ROUNDS', 3)}"
            argv += ["-netdev", "user,id=n0", "-device", "virtio-net-device,netdev=n0"]
    if case.disk == "ntfs":
        img = make_ntfs(case)
        argv += ["-drive", f"file={img},if=none,id=d0,format=raw,readonly=on", "-device", "virtio-blk-device,drive=d0"]
    elif case.disk == "bigdir":
        img = make_bigdir(case)
        argv += ["-drive", f"file={img},if=none,id=d0,format=raw,readonly=on", "-device", "virtio-blk-device,drive=d0"]
    elif case.disk == "emmc-ext2":
        img = make_small_ext2(case)
        argv += ["-drive", f"file={img},if=none,id=d0,format=raw,readonly=on", "-device", "virtio-blk-device,drive=d0"]
    elif case.disk:
        img = make_disk(case)
        argv += ["-drive", f"file={img},if=none,id=d0,format=raw,readonly=on", "-device", "virtio-blk-device,drive=d0"]
    argv += case.extra
    return finish_case(case, argv, host, bth, t0, nd)


def finish_case(case, argv, host, bth, t0, nd):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if case.gps else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []
    gps = GpsHost(proc.stdin.fileno()) if case.gps else None

    def reader():
        while True:
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                break
            chunks.append(data)
            if gps:
                gps.output(data)

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    try:
        proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    th.join(5)
    if host:
        host.stop = True
    if gps:
        gps.stop = True
    if bth:
        bth.stop = True
    if nd:
        nd.stop = True
    text = b"".join(chunks).decode(errors="replace").replace("\r", "")
    with open(os.path.join(LOGS, "user-" + case.name + ".log"), "w") as f:
        f.write("$ " + " ".join(argv) + "\n" + text + f"\n[qemu exit status: {proc.returncode}]\n")
    errs = []
    oks = len(re.findall(r"^ktest: .*: ok$", text, re.M))
    if case.expect_panic:
        for pat in case.expect_panic:
            if not re.search(pat, text, re.M):
                errs.append(f"console log lacks /{pat}/")
        if "unhandled exception" in text:
            errs.append("the overflow ended in a generic unhandled exception panic")
        for l in re.findall(r"^ktest: .*: FAIL$", text, re.M):
            errs.append(l)
        if "survived the overflow" in text or "no overflow detected" in text:
            errs.append("the overflow was not detected")
        if proc.returncode != 0:
            errs.append(f"QEMU exit status {proc.returncode} (the machine should power off by itself after the panic)")
        return case, errs, time.monotonic() - t0, oks, []
    m = re.search(r"^ktest: SUMMARY (\d+) passed, (\d+) failed$", text, re.M)
    if case.panic:
        for s in case.require:
            if s not in text:
                errs.append(f"console log lacks {s!r}")
        if "ktest: SUMMARY" in text or "arm64: init (pid 1) exited" in text:
            errs.append("the kernel went on running after the corrupted context")
        return case, errs, time.monotonic() - t0, oks, []
    if not m:
        errs.append("no ktest summary line (crash or time-out?)")
    else:
        if int(m.group(2)) != 0 or int(m.group(1)) != oks:
            errs.append(f"summary says {m.group(1)} passed / {m.group(2)} failed, {oks} ok lines")
        if int(m.group(1)) < 3:
            errs.append("suspiciously few tests ran")
    if gps and not gps.started:
        errs.append("host side: the guest never wrote the GPS start marker")
    if bth and case.bt == "perm":
        # m34: the controller is only brought up; nothing a refused user sent may have reached it
        if bth.acl or any(o in bth.ops for o in (0xFC90, 0xFC91)) or bth.bad:
            errs.append(f"bt mock: unexpected traffic from a refused user (acl {bth.acl}, bad {bth.bad[:4]})")
    elif bth:
        errs += bth.check()
    if nd and case.netdos == "l2":
        errs.extend(nd.errors)
    if nd and case.netdos == "perf" and nd.got < 3 * (16 << 20) - 1:
        errs.append(f"host side: the sink saw only {nd.got} bytes")
    if host and not host.fwd_ok:
        errs.append("host side: the guest server never answered pong! through hostfwd")
    if host and host.echoed < 2 << 20:
        errs.append(f"host side: echo server saw only {host.echoed} bytes")
    for l in re.findall(r"^ktest: .*: FAIL$", text, re.M):
        errs.append(l)
    if "arm64: init (pid 1) exited, wait status 0x0" not in text:
        errs.append("init did not exit with status 0")
    if re.search(r"PANIC|exception: sync", text.split("arm64: starting", 1)[-1]):
        errs.append("kernel panic or unexpected exception")
    for s in case.require:
        if s not in text:
            errs.append(f"console log lacks {s!r}")
    for s in case.forbid:
        if s in text:
            errs.append(f"console log contains forbidden text {s!r} (secret leaked?)")
    unimpl = sorted(set(re.findall(r"unimplemented system call (\d+)", text)), key=int)
    if proc.returncode != 0:
        errs.append(f"QEMU exit status {proc.returncode}")
    return case, errs, time.monotonic() - t0, oks, unimpl


def check_kaslr(todo):
    """The m37-kaslr-N cases are separate boots: their `ktest: kaslr-base` lines must all differ, `arm64.noaslr` gives the link address."""
    names = [c.name for c in todo if c.name.startswith("m37-kaslr-")]
    if not names:
        return None
    bases, errs = {}, []
    for n in names:
        try:
            text = open(os.path.join(LOGS, "user-" + n + ".log")).read()
        except OSError:
            continue
        m = re.search(r"^ktest: kaslr-base (0x[0-9a-f]+)$", text, re.M)
        if m:
            bases[n] = int(m.group(1), 16)
    slid = [b for n, b in bases.items() if "noaslr" not in n]
    if len(slid) >= 2 and len(set(slid)) != len(slid):
        errs.append(f"two boots had the same kernel base: {[hex(b) for b in slid]}")
    for n, b in bases.items():
        if ("noaslr" in n) != (b == 0xffffffff80000000):
            errs.append(f"{n}: base {b:#x} does not match the case (noaslr = link address, otherwise slid)")
    if len(bases) != len(names):
        errs.append(f"only {len(bases)} of {len(names)} boots reported a kaslr-base")
    return errs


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
    for need in ("ktest", "ktest-pie"):
        if not os.path.exists(os.path.join(WORK, need)):
            sys.exit(f"build/arm64/user/{need} missing: make arm64-utest")
    failed = 0
    total_ok = 0
    with ThreadPoolExecutor(max_workers=max(1, min(args.jobs, 2))) as pool:
        for case, errs, secs, oks, unimpl in pool.map(lambda c: run_case(c, args.image), todo):
            print(f"[{'FAIL' if errs else ' ok '}] {case.name:<24} {secs:6.1f} s  {oks} checks" + (f"  (unimplemented: {','.join(unimpl)})" if unimpl else ""), flush=True)
            total_ok += oks
            for e in errs:
                print(f"         {e}")
            if errs or args.verbose:
                print(open(os.path.join(LOGS, "user-" + case.name + ".log")).read())
            failed += bool(errs)
    kerr = check_kaslr(todo)
    if kerr is not None:
        print(f"[{'FAIL' if kerr else ' ok '}] m37-kaslr-distinct")
        for e in kerr:
            print(f"         {e}")
        failed += bool(kerr)
        todo = todo + [None]
    print(f"arm64-user-test: {len(todo) - failed} passed, {failed} failed, {total_ok} checks (logs in build/arm64/logs/user-*.log)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
