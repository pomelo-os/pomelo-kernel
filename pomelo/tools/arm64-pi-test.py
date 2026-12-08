#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot the aarch64 kernel on QEMU's Raspberry Pi machines with the real Pi device trees (docs/arm64-pi.md).

usage: arm64-pi-test.py [--image build/arm64/Image] [--only SUBSTRING] [--list] [-v]

The device trees are the ones of the Raspberry Pi firmware repository (tools/arm64-pi-fetch.sh downloads them,
sha256-pinned, to build/arm64-pi-dl/).  The firmware patches a few things in them at boot (memory, bootargs, initramfs);
QEMU does not, so tools/arm64-dtb-patch.py fills memory / bootargs / stdout in, and where a QEMU machine has the
device enabled differently than the stock tree, enables it.

Cases (QEMU 8.2 has raspi3b; `raspi4b` exists from QEMU 9.0 and those cases are skipped when the machine is missing):
    pi3-selftest      BCM2837 tree: mini UART console, spin-table SMP (4 cpus), BCM2836 local interrupt controller
    pi3-pl011         the same with /chosen/stdout-path on the PL011 (UART0)
    pi3-unaligned     the Image loaded at 0x81000 (not on a 2 MiB boundary, as the firmware's 0x80000): 4 KiB boot mapping
    pi3-user          initramfs with the user-mode test program (ktest m1): system calls, processes, 4 CPUs
    pi3-image         the files out of build/arm64-release/pomelo-arm64-pi-data.img (make arm64-pi-boot; skipped when not built):
                      kernel8.img + initramfs.cpio booted with the image itself as the SD card (MBR p1 FAT, p2 ext2 seen by the driver)
    pi3-sd            Arasan SDHCI driver: SD card with an MBR partition table, ext2 root data partition mounted, read, written
    pi3-sdhost        the same card on the Pi 3's SDHOST controller (QEMU bcm2835-sdhost)
    pi4-*             QEMU raspi4b (BCM2711 tree, GIC-400, EMMC2): same checks, skipped if the machine does not exist
Logs: build/arm64/logs/pi-<case>.log.
"""
import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# PI_QEMU: another qemu-system-aarch64 (the host one is 8.2: no raspi4b; that machine appeared in QEMU 9.0)
QEMU = os.environ.get("PI_QEMU") or os.path.join(ROOT, "scripts", "qemu-aarch64.sh")
LOGS = os.path.join(ROOT, "build", "arm64", "logs")
DL = os.path.join(ROOT, "build", "arm64-pi-dl")
WORK = os.path.join(ROOT, "build", "arm64-pi")
UWORK = os.path.join(ROOT, "build", "arm64", "user")
IMAGE = os.path.join(ROOT, "build", "arm64-release", "pomelo-arm64-pi-data.img")
MTOOLS = os.path.join(ROOT, "build", "arm64-dl", "grub", "m", "usr", "bin")
TIMEOUT = float(os.environ.get("ARM64_PI_TEST_TIMEOUT", "240"))


def machines():
    out = subprocess.run([QEMU, "-machine", "help"], capture_output=True, text=True).stdout
    return set(re.findall(r"^(raspi\w+)", out, re.M))


def patch_dtb(src, dst, *, mem, bootargs, stdout=None, sets=(), initrd=None):
    argv = [sys.executable, "-I", os.path.join(ROOT, "tools", "arm64-dtb-patch.py"), os.path.join(DL, src), dst,
            "--memory", mem, "--bootargs", bootargs]
    if stdout:
        argv += ["--stdout", stdout]
    for s in sets:
        argv += ["--set", *s]
    subprocess.run(argv, check=True)


def pattern_md5():
    import hashlib
    h = hashlib.md5()
    for n in range(8 << 8):
        h.update(struct.pack("<Q", n * 2654435761 & 0xFFFFFFFFFFFFFFFF) * 512)
    return h.hexdigest()


PATTERN_MD5 = pattern_md5()


def make_sd_image(path, mib=128):
    """An SD card image: MBR, partition 1 = ext2 (hello.txt, a patterned 8 MiB file), 2^n bytes (QEMU wants that)."""
    d = os.path.join(WORK, "sd-root")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "hello.txt"), "w") as f:
        f.write("hello from the SD card\n")
    with open(os.path.join(d, "pattern.bin"), "wb") as f:
        for n in range(8 << 8):
            f.write(struct.pack("<Q", n * 2654435761 & 0xFFFFFFFFFFFFFFFF) * 512)
    fs = path + ".ext2"
    subprocess.run(["truncate", "-s", f"{mib - 1}M", fs], check=True)
    mk = shutil.which("mke2fs") or "/sbin/mke2fs"
    subprocess.run([mk, "-q", "-t", "ext2", "-b", "4096", "-d", d, "-F", fs], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sectors = (mib - 1) * 2048
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x00\x00", 0x83, b"\xff\xff\xff", 2048, sectors)
    mbr[510:512] = b"\x55\xaa"
    with open(path, "wb") as out:
        out.write(mbr)
        out.write(b"\0" * (2048 * 512 - 512))
        with open(fs, "rb") as f:
            shutil.copyfileobj(f, out)
    os.unlink(fs)
    shutil.rmtree(d, ignore_errors=True)
    return os.path.join(WORK, "sd-pattern")


def busybox_rootfs(name):
    d = os.path.join(WORK, "rootfs-" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "bin"))
    for sub in ("mnt", "proc", "dev", "tmp"):
        os.makedirs(os.path.join(d, sub))
    src = os.path.join(ROOT, "build", "arm64-user", "root", "bin", "busybox")
    shutil.copy(src, os.path.join(d, "bin", "busybox"))
    os.chmod(os.path.join(d, "bin", "busybox"), 0o755)
    cpio = os.path.join(WORK, name + ".cpio")
    subprocess.run([os.path.join(ROOT, "tools", "arm64-initramfs.sh"), d, cpio], check=True, stdout=subprocess.DEVNULL)
    return cpio


def ktest_rootfs(name):
    d = os.path.join(WORK, "rootfs-" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "tmp"))
    os.makedirs(os.path.join(d, "bin"))
    shutil.copy(os.path.join(UWORK, "ktest"), os.path.join(d, "init"))
    os.chmod(os.path.join(d, "init"), 0o755)
    cpio = os.path.join(WORK, name + ".cpio")
    subprocess.run([os.path.join(ROOT, "tools", "arm64-initramfs.sh"), d, cpio], check=True, stdout=subprocess.DEVNULL)
    return cpio


def trampoline_kernel(image, out):
    """A raw "kernel" QEMU loads at 0x80000 (no Image magic): `adr x16, .+0x1000; br x16`, the real Image at +0x1000
    (physical 0x81000: page aligned, not 2 MiB aligned).  x0 (the device tree) is untouched."""
    with open(out, "wb") as f:
        f.write(struct.pack("<II", 0x10008010, 0xD61F0200))
        f.write(b"\0" * (0x1000 - 8))
        f.write(open(image, "rb").read())


class Case:
    def __init__(self, name, machine, run, expect=(), uart="serial1", unaligned=False, user=False, sd=False,
                 soc="bcm2710-rpi-3-b.dtb", mem="0:0x40000000", cmdline="", sdhost=False):
        self.name, self.machine, self.run, self.expect = name, machine, run, list(expect)
        self.uart, self.unaligned, self.user, self.sd, self.soc, self.mem = uart, unaligned, user, sd, soc, mem
        self.cmdline, self.sdhost = cmdline, sdhost


SELFTEST = [r"arm64: selftest 1/8 boot: ok", r"arm64: selftest 2/8 uart\+fdt: ok", r"arm64: selftest 3/8 vectors: ok",
            r"arm64: selftest 4/8 mmu: ok", r"arm64: selftest 5/8 frames\+heap: ok", r"arm64: selftest 6/8 gic\+timer: ok",
            r"arm64: selftest 7/8 psci: ok", r"arm64: selftest 8/8 summary: ok", r"arm64: phase 1 ok"]


def cases(have):
    cs = []
    pi3 = "raspi3b" in have
    p3 = lambda c: cs.append(c)
    p3(Case("pi3-selftest", "raspi3b", "selftest", SELFTEST + [r"mini-uart at 0x3f215040 from /chosen/stdout-path", r"gic v1", r"4 of 4 cpus online"], uart="serial0"))
    p3(Case("pi3-pl011", "raspi3b", "selftest", SELFTEST + [r"pl011 at 0x3f201000 from /chosen/stdout-path", r"4 of 4 cpus online"], uart="serial1"))
    p3(Case("pi3-unaligned", "raspi3b", "selftest", SELFTEST + [r"image at 0x81000", r"4 of 4 cpus online"], uart="serial1", unaligned=True))
    p3(Case("pi3-user", "raspi3b", "user", [r"ktest: SUMMARY \d+ passed, 0 failed", r"arm64: init \(pid 1\) exited, wait status 0x0"], uart="serial1", user=True))
    p3(Case("pi3-sd", "raspi3b", "sd", [r"sdhci: mmcblk0 at 0x3f300000", r"mbr: mmcblk0p1 = ", r"SD-HELLO: hello from the SD card", r"SD-SUM: ok", r"arm64: init \(pid 1\) exited, wait status 0x0"], uart="serial1", sd=True))
    # the card on the SDHOST controller of the Pi 3 (the stock tree's SD slot); the Arasan controller is probed after it
    p3(Case("pi3-sdhost", "raspi3b", "sd", [r"sdhost: mmcblk0 at 0x3f202000", r"mbr: mmcblk0p1 = ", r"SD-HELLO: hello from the SD card", r"SD-SUM: ok", r"arm64: init \(pid 1\) exited, wait status 0x0"], uart="serial1", sd=True, sdhost=True))
    if os.path.exists(IMAGE):
        p3(Case("pi3-image", "raspi3b", "image", [r"sdhci: mmcblk0 at 0x3f300000", r"mbr: mmcblk0p1 = .*type 0x0c", r"mbr: mmcblk0p2 = .*type 0x83",
                                                 r"arm64: starting /bin/busybox as pid 1", r"arm64: init \(pid 1\) exited, wait status 0x0"], uart="serial1"))
    if "raspi4b" in have:
        # NOT RUN in the development environment (its QEMU is 8.2): written against QEMU 9.x's raspi4b model.
        p3(Case("pi4-selftest", "raspi4b", "selftest", SELFTEST + [r"mini-uart at 0xfe215040", r"gic v2", r"4 of 4 cpus online"], uart="serial0", soc="bcm2711-rpi-4-b.dtb", mem="0:0x78000000"))
        p3(Case("pi4-pl011", "raspi4b", "selftest", SELFTEST + [r"pl011 at 0xfe201000", r"gic v2"], uart="serial1", soc="bcm2711-rpi-4-b.dtb", mem="0:0x78000000"))
        p3(Case("pi4-user", "raspi4b", "user", [r"ktest: SUMMARY \d+ passed, 0 failed", r"arm64: init \(pid 1\) exited, wait status 0x0"], uart="serial1", user=True, soc="bcm2711-rpi-4-b.dtb", mem="0:0x78000000"))
    return cs, pi3


def run_case(c, image, verbose):
    os.makedirs(LOGS, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    t0 = time.monotonic()
    dtb = os.path.join(WORK, c.name + ".dtb")
    sets = []
    stdout = "serial0:115200n8" if c.uart == "serial0" else "serial1:115200n8"
    append = "arm64.test=none"
    initrd = None
    drive = []
    if c.run == "user":
        initrd = ktest_rootfs(c.name)
        append = "init=/init arm64.log_unimpl -- m1"
    elif c.run == "sd":
        initrd = busybox_rootfs(c.name)
        img = os.path.join(WORK, c.name + ".img")
        make_sd_image(img)
        d = os.path.join(WORK, "rootfs-" + c.name)
        # the kernel's bootargs parser splits on whitespace only (no quoting): the commands live in a script file
        with open(os.path.join(d, "run.sh"), "w") as f:
            f.write("#!/bin/busybox sh\n"
                    "mount -t ext2 /dev/mmcblk0p1 /mnt && echo SD-HELLO: $(cat /mnt/hello.txt) && "
                    "md5sum /mnt/pattern.bin | sed 's/^/SD-MD5: /' && "
                    # write path: copy the 8 MiB file, unmount (flush), mount again, checksum the copy
                    "cp /mnt/pattern.bin /mnt/copy.bin && umount /mnt && mount -t ext2 /dev/mmcblk0p1 /mnt && "
                    "md5sum /mnt/copy.bin | sed 's/^/SD-MD5W: /' && echo SD-SUM: ok\n")
        os.chmod(os.path.join(d, "run.sh"), 0o755)
        subprocess.run([os.path.join(ROOT, "tools", "arm64-initramfs.sh"), d, initrd], check=True, stdout=subprocess.DEVNULL)
        append = "init=/bin/busybox arm64.log_unimpl " + (c.cmdline + " " if c.cmdline else "") + "-- sh /run.sh"
        drive = ["-drive", f"file={img},if=sd,format=raw"]
        if c.sdhost:
            # the card on the bus of the bcm2835-sdhost device instead of the Arasan one
            drive = ["-drive", f"file={img},if=none,id=sdx,format=raw", "-device", "sd-card,drive=sdx,bus=/bcm2835-sdhost/sd-bus"]
        c.expect.append(r"SD-MD5: " + PATTERN_MD5)
        c.expect.append(r"SD-MD5W: " + PATTERN_MD5)
        # the stock Pi 3 tree enables the Arasan controller ("mmcnr", the SDIO of the WiFi chip) next to SDHOST
    if c.run == "image":
        # what the firmware does: kernel8.img and initramfs.cpio out of the FAT boot partition (MBR p1 starts at sector 2048)
        env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
        initrd = os.path.join(WORK, "image-initramfs.cpio")
        kimg = os.path.join(WORK, "image-kernel8.img")
        for name, out in (("kernel8.img", kimg), ("initramfs.cpio", initrd)):
            subprocess.run([os.path.join(MTOOLS, "mcopy"), "-n", "-i", IMAGE + "@@1048576", "::/" + name, out], check=True, env=env)
        image = kimg
        # QEMU wants an SD card size that is a power of two: a padded copy
        card = os.path.join(WORK, "image-card.img")
        shutil.copyfile(IMAGE, card)
        size = os.path.getsize(card)
        subprocess.run(["truncate", "-s", str(1 << (size - 1).bit_length()), card], check=True)
        drive = ["-drive", f"file={card},if=sd,format=raw"]
        append = "init=/bin/busybox -- true"  # the image's real /init starts services and never exits: just prove that it boots
    patch_dtb(c.soc, dtb, mem=c.mem, bootargs=append, stdout=stdout, sets=sets)
    kernel = image
    if c.unaligned:
        kernel = os.path.join(WORK, "kernel-raw.img")
        trampoline_kernel(image, kernel)
    argv = [QEMU, "-machine", c.machine, "-display", "none", "-monitor", "none", "-no-reboot", "-kernel", kernel, "-dtb", dtb]
    # QEMU's first -serial is the PL011 (UART0), the second the mini UART; the tree's alias serial0 is the mini UART and
    # serial1 the PL011, so c.uart (the tree's console choice) selects which QEMU port carries the output.
    argv += ["-serial", "null", "-serial", "stdio"] if c.uart == "serial0" else ["-serial", "stdio", "-serial", "null"]
    if initrd:
        argv += ["-initrd", initrd]
    argv += drive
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
    th.join(5)
    text = b"".join(chunks).decode(errors="replace").replace("\r", "")
    with open(os.path.join(LOGS, "pi-" + c.name + ".log"), "w") as f:
        f.write("$ " + " ".join(argv) + "\n" + text + f"\n[qemu exit status: {proc.returncode}]\n")
    errs = []
    for pat in c.expect:
        if not re.search(pat, text, re.M):
            errs.append("missing: " + pat)
    if re.search(r"PANIC|FAIL|exception: sync", text.replace("deliberate fault", "").split("arm64: selftest 3/8", 1)[-1]):
        errs.append("PANIC / FAIL / unexpected exception in the output")
    return errs, time.monotonic() - t0, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=os.path.join(ROOT, "build", "arm64", "Image"))
    ap.add_argument("--only", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    have = machines()
    cs, _ = cases(have)
    if "raspi3b" not in have:
        sys.exit("this QEMU has no raspi3b machine")
    cs = [c for c in cs if a.only in c.name]
    if a.list:
        print("\n".join(c.name for c in cs))
        return 0
    for f in ("bcm2710-rpi-3-b.dtb",):
        if not os.path.exists(os.path.join(DL, f)):
            sys.exit(f"{DL}/{f} missing: run tools/arm64-pi-fetch.sh")
    if "raspi4b" not in have:
        print("note: this QEMU has no raspi4b machine (needs QEMU >= 9.0, PI_QEMU=...): the Pi 4 cases do not exist here, and there is no raspi5")
    failed = 0
    for c in cs:
        errs, secs, text = run_case(c, a.image, a.verbose)
        print(f"[{'FAIL' if errs else ' ok '}] {c.name:<16} {secs:6.1f} s", flush=True)
        for e in errs:
            print("         " + e)
        if errs or a.verbose:
            print(open(os.path.join(LOGS, "pi-" + c.name + ".log")).read())
        failed += bool(errs)
    print(f"arm64-pi-test: {len(cs) - failed} passed, {failed} failed (logs in build/arm64/logs/pi-*.log)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
