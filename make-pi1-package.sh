#!/bin/bash
# Pack the arm32 phase-0 kernel for a Raspberry Pi 1 class board into one zip that can be written to an SD card from a Mac (or any host).
#   ./make-pi1-package.sh FWDIR [OUT.zip]
#     FWDIR  directory with bootcode.bin start.elf fixup.dat LICENCE.broadcom (Broadcom firmware, sha256-pinned in pomelo/tools/arm64-pi-firmware.sha256;
#            they are NOT in the repository: fetch from raspberrypi/firmware tag 1.20260915, boot/)
# Needs out/arm32/kernel.img (./build-arm32.sh), mtools, sfdisk, python3.  Refuses to overwrite.  Output default: out/arm32/pomelo-arm32-pi1-sd.zip
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
FW=${1:?usage: make-pi1-package.sh FWDIR [OUT.zip]}; OUT=${2:-$HERE/out/arm32/pomelo-arm32-pi1-sd.zip}
K=$HERE/out/arm32/kernel.img
[ -f "$K" ] || { echo "make-pi1-package: $K missing: run ./build-arm32.sh" >&2; exit 1; }
[ -e "$OUT" ] && { echo "make-pi1-package: $OUT exists, refusing to overwrite" >&2; exit 1; }
for f in bootcode.bin start.elf fixup.dat LICENCE.broadcom; do [ -s "$FW/$f" ] || { echo "make-pi1-package: $FW/$f missing" >&2; exit 1; }; done
(cd "$FW" && grep -E ' (bootcode.bin|start.elf|fixup.dat|LICENCE.broadcom)$' "$HERE/pomelo/tools/arm64-pi-firmware.sha256" | sha256sum -c - >/dev/null) || { echo "make-pi1-package: firmware does not match the pinned sha256" >&2; exit 1; }
for t in mformat mcopy mdir sfdisk truncate dd python3; do command -v $t >/dev/null || { echo "make-pi1-package: missing tool $t" >&2; exit 1; }; done
export MTOOLS_SKIP_CHECK=1
W=$(mktemp -d "${TMPDIR:-/tmp}/pi1pkg.XXXXXX"); trap 'rm -rf "$W"' EXIT
P=$W/pomelo-arm32-pi1-sd; mkdir -p $P/sdcard-files
cat > $P/sdcard-files/config.txt <<'CFG'
# Pomelo OS arm32 phase 0 (docs/ARM32.md): a boot test for the Raspberry Pi 1 class.  The firmware loads kernel.img at 0x8000.
kernel=kernel.img
# The firmware shows its rainbow square first (proof that the SD card and the firmware work), then Pomelo prints on HDMI and on the UART.
# HDMI is switched on even when no monitor is detected; no overscan border, so no text is cut off.
hdmi_force_hotplug=1
disable_overscan=1
# Bootloader messages on the UART (GPIO14/15, 115200 8N1): shows whether the firmware found kernel.img
uart_2ndstage=1
CFG
cp "$K" $P/sdcard-files/kernel.img
for f in bootcode.bin start.elf fixup.dat LICENCE.broadcom; do cp "$FW/$f" $P/sdcard-files/; done
# disk image: MBR + one FAT32 partition (type 0x0c, bootable) from sector 2048, 128 MiB
FAT=$W/boot.fat; truncate -s 128M $FAT
mformat -i $FAT -F -v POMELOPI1 ::
for f in bootcode.bin start.elf fixup.dat LICENCE.broadcom kernel.img config.txt; do mcopy -i $FAT $P/sdcard-files/$f ::/$f; done
P1=2048; S1=$(( $(stat -c %s $FAT) / 512 ))
IMG=$P/pomelo-arm32-pi1.img
truncate -s $(( (P1 + S1 + 2048) * 512 )) $IMG
printf 'label: dos\nunit: sectors\n\nstart=%d, size=%d, type=c, bootable\n' $P1 $S1 | sfdisk -q $IMG
dd if=$FAT of=$IMG bs=512 seek=$P1 conv=notrunc status=none
cp "$HERE/docs/ARM32-PI1-SD.md" $P/README.md
(cd $P && find . -type f | sort | sed 's|^\./||' | grep -v '^SHA256SUMS$' | xargs sha256sum > SHA256SUMS)
python3 -I - "$W" pomelo-arm32-pi1-sd "$OUT" <<'PY'
import os, sys, zipfile
w, name, out = sys.argv[1:4]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, _, files in sorted(os.walk(os.path.join(w, name))):
        for f in sorted(files):
            p = os.path.join(root, f); z.write(p, os.path.relpath(p, w))
PY
ls -l "$OUT"; sha256sum "$OUT"
