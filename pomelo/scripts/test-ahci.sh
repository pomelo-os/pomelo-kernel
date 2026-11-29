#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# AHCI driver tests (run from the top of the tree after `make kernel`):
#
#   scripts/test-ahci.sh          everything except the slow time-out test
#   scripts/test-ahci.sh timeout  only the time-out test (about a minute)
#
# Each case boots the kernel in QEMU with some SATA configuration and checks
# the exit status (33 = PID 1 exited 0 and the kernel found no leaks) plus the
# lines the case is about.  Scratch images and logs go to build/ahci.
set -u
KERNEL=target/x86_64-unknown-none/release/pomelo
OUT=build/ahci
VERIFY="python3 tools/ahci-selftest-verify.py"
BASE="-cpu max -m 256M -nodefaults -display none -serial stdio -no-reboot \
 -device isa-debug-exit,iobase=0xf4,iosize=0x04 -kernel $KERNEL"
fails=0
mkdir -p $OUT
[ -f build/disk/t1k.img ] && [ -f build/disk/t4k.img ] || make build/disk/t1k.img build/disk/t4k.img >/dev/null || exit 1

sata() { # sata <id> <image> <bus> [drive options]: one disk on an AHCI port
    echo "-drive file=$2,format=raw,if=none,id=$1${4:+,$4} -device ide-hd,drive=$1,bus=$3"
}

# run <name> <machine> <cmdline> <qemu args...>: boot, log to $OUT/<name>.log
run() {
    name=$1 machine=$2 cmdline=$3
    shift 3
    timeout 300 ./scripts/qemu.sh -machine "$machine" $BASE -append "$cmdline" "$@" > "$OUT/$name.log" 2>&1 < /dev/null
    status=$?
    if [ $status -ne 33 ]; then echo "FAIL $name: qemu exit $status"; fails=$((fails + 1)); return 1; fi
    if ! grep -aq 'no leaks' "$OUT/$name.log"; then echo "FAIL $name: leak check"; fails=$((fails + 1)); return 1; fi
}

# expect <name> <count> <regex>: the log must have exactly <count> matching lines
expect() {
    n=$(grep -aEc "$3" "$OUT/$1.log")
    if [ "$n" -ne "$2" ]; then echo "FAIL $1: $n lines match '$3', expected $2"; fails=$((fails + 1)); return 1; fi
}

ok() { echo "ok   $1"; }

if [ "${1:-}" = timeout ]; then
    # Reads throttled to 50 kB/s: the second 1 MiB read cannot finish within
    # the driver's 10 s.  The port must come back (the flush at shutdown is
    # the proof: it logs nothing) and nothing may leak.
    $VERIFY make $OUT/slow.img 32 >/dev/null
    run timeout q35 "init=/bin/hello_libc ahci.bench" $(sata sd0 $OUT/slow.img ide.0 snapshot=on,throttling.bps-read=50000) &&
        expect timeout 1 'sata0: command 0x25, 2048 sectors at LBA 2048: no answer within 10000 ms' &&
        expect timeout 0 'does not recover|does not stop|command 0xea' && ok timeout
    exit $fails
fi

# No controller at all, and a controller without disks.
run pc pc "init=/bin/hello_libc ahci.selftest ahci.scan ahci.bench" && expect pc 0 'ahci [0-9a-f]|sata' && ok "no AHCI controller (-machine pc)"
run empty q35 "init=/bin/hello_libc" && expect empty 1 'ahci|sata' && expect empty 1 'ahci 00:1f.2: .* 0 disks' && ok "controller without disks: one log line"

# The ext2 test images, as the only disk.
for img in t1k t4k; do
    run fs-$img q35 "init=/bin/t_disk" $(sata sd0 build/disk/$img.img ide.0 snapshot=on) &&
        expect fs-$img 1 'disk: sata0 48 MiB, ext2' && expect fs-$img 1 't_disk: ok' && ok "t_disk on sata0 ($img)"
done

# Write test on a scratch disk, checked from the host.
$VERIFY make $OUT/w0.img 32 >/dev/null
run write q35 "init=/bin/hello_libc ahci.selftest" $(sata sd0 $OUT/w0.img ide.0) &&
    expect write 1 'self-test: IDENTIFY parser PASSED' && expect write 1 'self-test: sata0 PASSED' &&
    $VERIFY verify $OUT/w0.img >/dev/null && ok "write self-test, image verified on the host"

# Six disks on the built-in controller (file system on port 2), a second
# controller (found first in PCI order, so the built-in one's disks are sata1.N)
# with a disk and a CD-ROM, 4 KiB physical sectors, odd sizes.
for i in 0 1 3 4 5; do $VERIFY make $OUT/m$i.img $((32 + i)) >/dev/null; done
$VERIFY make $OUT/m6.img 40 >/dev/null
run many q35 "init=/bin/t_disk ahci.selftest" \
    $(sata sd0 $OUT/m0.img ide.0) $(sata sd1 $OUT/m1.img ide.1) $(sata sd2 build/disk/t4k.img ide.2 snapshot=on) \
    $(sata sd3 $OUT/m3.img ide.3),physical_block_size=4096 $(sata sd4 $OUT/m4.img ide.4) $(sata sd5 $OUT/m5.img ide.5) \
    -device ich9-ahci,id=ahci1,addr=0x1e \
    $(sata sd6 $OUT/m6.img ahci1.3),serial=SECOND,model=Scratch-Six \
    -drive file=build/disk/t1k.img,format=raw,if=none,id=cd0,snapshot=on,media=cdrom -device ide-cd,drive=cd0,bus=ahci1.0 &&
    expect many 6 'self-test: sata[0-9.]+ PASSED' && expect many 1 'self-test: sata1\.2 skipped, carries an ext2' &&
    expect many 1 'port 0: ATAPI device' && expect many 1 'sata[0-9.]+: Scratch-Six \(firmware 2.5\+, serial SECOND\), 81920 sectors' &&
    expect many 1 'disk: sata1\.2 48 MiB, ext2' && expect many 1 't_disk: ok' && {
        bad=0
        for i in 0 1 3 4 5 6; do $VERIFY verify $OUT/m$i.img >/dev/null || bad=1; done
        [ $bad -eq 0 ] && ok "7 disks on 2 controllers + ATAPI skip, 6 images verified" || { echo "FAIL many: image verification"; fails=$((fails + 1)); }
    }

# A disk next to virtio-blk (which stays the boot disk), more RAM, older CPU.
run mixed q35 "init=/bin/t_disk ahci.bench" -cpu qemu64 -m 2G $(sata sd0 $OUT/w0.img ide.0 snapshot=on) \
    -drive file=build/disk/t1k.img,format=raw,if=none,id=d0,readonly=on -device virtio-blk-pci,drive=d0 &&
    expect mixed 1 'disk: virtio-blk0 48 MiB, ext2' && expect mixed 1 't_disk: ok' && expect mixed 2 'ahci: bench' && {
        ok "with virtio-blk, 2 GiB, -cpu qemu64"; grep -a 'ahci: bench' $OUT/mixed.log | sed 's/^/       /'; }

# An unreadable sector (blkdebug): the read fails, the port recovers, the
# rest of the disk stays readable - twice over.
blkdebug() { # blkdebug <image> <sector>
    echo "-blockdev {\"driver\":\"blkdebug\",\"node-name\":\"dbg\",\"image\":{\"driver\":\"file\",\"filename\":\"$1\"},\"inject-error\":[{\"event\":\"read_aio\",\"errno\":5,\"sector\":$2,\"once\":false}]} -blockdev {\"driver\":\"raw\",\"node-name\":\"sd0\",\"file\":\"dbg\"} -device ide-hd,drive=sd0,bus=ide.0"
}
run badsector q35 "init=/bin/hello_libc ahci.scan" $(blkdebug $OUT/w0.img 20000) &&
    expect badsector 2 'sata0: command 0x25, 128 sectors at LBA 19968: device error \(status 0x41, error 0x04\)' &&
    expect badsector 2 'scan sata0 pass [12]: 512 reads, 1 failed \(first at byte 10223616\)' && ok "bad sector: EIO, port recovers"

# The same seen from user space: a shell (fed through the serial console)
# reads a file with a bad block, then others.
block=$(debugfs -R "blocks /disktest/big.bin" build/disk/t1k.img 2>/dev/null | tr ' ' '\n' | grep -v '^$' | sed -n 3000p)
if [ -n "$block" ]; then
    sum=$(debugfs -R "cat /disktest/ind-more" build/disk/t1k.img 2>/dev/null | md5sum | cut -d' ' -f1)
    cp build/disk/t1k.img $OUT/eio.img
    (sleep 4
     printf 'cat /disktest/big.bin >/dev/null; echo "big rc=$?"\n'
     printf 'dd if=/disktest/big.bin of=/dev/null bs=4096 skip=1000 count=10; echo "tail rc=$?"\n'
     printf 'md5sum /disktest/ind-more\nexit 0\n'; sleep 6) |
        timeout 120 ./scripts/qemu.sh -machine q35 $BASE -append "init=/bin/sh" $(blkdebug $OUT/eio.img $((block * 2))) > $OUT/eio.log 2>&1
    status=$?
    if [ $status -ne 33 ]; then echo "FAIL eio: qemu exit $status"; fails=$((fails + 1))
    else
        expect eio 1 'cat: read error: Input/output error' && expect eio 1 '^big rc=1' && expect eio 1 '^tail rc=0' &&
            expect eio 1 "^$sum  /disktest/ind-more" && expect eio 1 'no leaks' && ok "bad block from user space: EIO, other files intact"
    fi
else
    echo "skip eio: debugfs not available"
fi

[ $fails -eq 0 ] && echo "AHCI TESTS PASSED" || echo "AHCI TESTS FAILED ($fails)"
exit $fails
