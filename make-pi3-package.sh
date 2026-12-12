#!/bin/bash
# Pack the arm64 kernel for a Raspberry Pi 3 (B / B+ / Zero 2 W) into one zip that can be written to an SD card from a Mac (or any host).
#   ./make-pi3-package.sh FWDIR INITRAMFS [OUT.zip]
#     FWDIR      directory with bootcode.bin start.elf fixup.dat LICENCE.broadcom (Broadcom firmware, sha256-pinned in pomelo/tools/arm64-pi-firmware.sha256; NOT in the repository)
#     INITRAMFS  the frozen userland initramfs.cpio (not in the repository either: it holds GPL programs)
# Needs out/arm64/kernel8.img (./build-arm64.sh --package) and the Pi DTBs in pomelo/build/arm64-pi-dl (pomelo/tools/arm64-pi-fetch.sh), mtools, sfdisk, python3.
# Refuses to overwrite.  Output default: out/arm64/pomelo-arm64-pi3-sd.zip
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
FW=${1:?usage: make-pi3-package.sh FWDIR INITRAMFS [OUT.zip]}; I=${2:?}; OUT=${3:-$HERE/out/arm64/pomelo-arm64-pi3-sd.zip}
K=$HERE/out/arm64/kernel8.img; D=$HERE/pomelo/build/arm64-pi-dl
[ -f "$K" ] || { echo "make-pi3-package: $K missing: run ./build-arm64.sh --package" >&2; exit 1; }
[ -f "$I" ] || { echo "make-pi3-package: $I missing" >&2; exit 1; }
[ -e "$OUT" ] && { echo "make-pi3-package: $OUT exists, refusing to overwrite" >&2; exit 1; }
for f in bootcode.bin start.elf fixup.dat LICENCE.broadcom; do [ -s "$FW/$f" ] || { echo "make-pi3-package: $FW/$f missing" >&2; exit 1; }; done
(cd "$FW" && grep -E ' (bootcode.bin|start.elf|fixup.dat|LICENCE.broadcom)$' "$HERE/pomelo/tools/arm64-pi-firmware.sha256" | sha256sum -c - >/dev/null) || { echo "make-pi3-package: firmware does not match the pinned sha256" >&2; exit 1; }
DTBS="bcm2710-rpi-3-b.dtb bcm2710-rpi-3-b-plus.dtb bcm2710-rpi-zero-2-w.dtb"
(cd "$D" && grep -E " ($(echo $DTBS | tr ' ' '|'))\$" "$HERE/pomelo/tools/arm64-pi-firmware.sha256" | sha256sum -c - >/dev/null) || { echo "make-pi3-package: DTBs missing or not matching the pinned sha256" >&2; exit 1; }
for t in mformat mcopy mdir sfdisk truncate dd python3; do command -v $t >/dev/null || { echo "make-pi3-package: missing tool $t" >&2; exit 1; }; done
export MTOOLS_SKIP_CHECK=1
W=$(mktemp -d "${TMPDIR:-/tmp}/pi3pkg.XXXXXX"); trap 'rm -rf "$W"' EXIT
P=$W/pomelo-arm64-pi3-sd; mkdir -p $P/sdcard-files
cat > $P/sdcard-files/config.txt <<'CFG'
# Pomelo OS arm64 on a Raspberry Pi 3 (docs/arm64-pi.md).  64-bit kernel.
arm_64bit=1
kernel=kernel8.img
# At a fixed address, not "followkernel": the kernel's .bss follows its file image.
initramfs initramfs.cpio 0x08000000
# The firmware shows its rainbow square first (proof that the card and the firmware work); Pomelo then prints its boot log on HDMI.
# HDMI is switched on even when no monitor is detected; no overscan border, so no text is cut off.
hdmi_force_hotplug=1
disable_overscan=1
# Serial (optional): mini UART on GPIO14/15, 115200 8N1, plus the firmware's own messages.
enable_uart=1
uart_2ndstage=1
CFG
echo "init=/init" > $P/sdcard-files/cmdline.txt
for f in $DTBS; do cp "$D/$f" $P/sdcard-files/; done
cp "$K" $P/sdcard-files/kernel8.img; cp "$I" $P/sdcard-files/initramfs.cpio
for f in bootcode.bin start.elf fixup.dat LICENCE.broadcom; do cp "$FW/$f" $P/sdcard-files/; done
NEED=$(( $(stat -c %s "$K" "$I" | paste -sd+ | bc) + 12*1024*1024 ))
MB=$(( NEED / 1048576 + NEED / 1048576 / 20 + 40 )); [ $MB -ge 128 ] || MB=128
FAT=$W/boot.fat; truncate -s ${MB}M $FAT
mformat -i $FAT -F -v POMELOPI3 ::
for f in $(ls $P/sdcard-files); do mcopy -i $FAT $P/sdcard-files/$f ::/$f; done
mdir -i $FAT :: | tail -16
P1=2048; S1=$(( $(stat -c %s $FAT) / 512 ))
IMG=$P/pomelo-arm64-pi3.img
truncate -s $(( (P1 + S1 + 2048) * 512 )) $IMG
printf 'label: dos\nunit: sectors\n\nstart=%d, size=%d, type=c, bootable\n' $P1 $S1 | sfdisk -q $IMG
dd if=$FAT of=$IMG bs=512 seek=$P1 conv=notrunc status=none
cp "$HERE/docs/ARM64-PI3-SD.md" $P/README.md
(cd $P && find . -type f | sort | sed 's|^\./||' | grep -v '^SHA256SUMS$' | xargs sha256sum > SHA256SUMS)
python3 -I - "$W" pomelo-arm64-pi3-sd "$OUT" <<'PY'
import os, sys, zipfile
w, name, out = sys.argv[1:4]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for root, _, files in sorted(os.walk(os.path.join(w, name))):
        for f in sorted(files):
            p = os.path.join(root, f); z.write(p, os.path.relpath(p, w))
PY
ls -l "$OUT"; sha256sum "$OUT"
