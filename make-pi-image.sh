#!/bin/bash
# Assemble a Raspberry Pi SD-card image (MBR + FAT32 "POMELOBOOT") from pieces, without root.  Derived from tools/arm64-pi-image.sh (plain), but
# takes the userland initramfs as a FROZEN input instead of staging build/arm64-user/root.
#   ./make-pi-image.sh KERNEL8 INITRAMFS DTBDIR OUT.img [FWDIR]
#     KERNEL8   out/arm64/kernel8.img (from build-arm64.sh --package)      INITRAMFS  e.g. prebuilt/initramfs.cpio (frozen, 2026-12-04)
#     DTBDIR    directory with the bcm27xx *.dtb (tools/arm64-pi-fetch.sh downloads them, sha256-pinned)
#     FWDIR     OPTIONAL directory with start4.elf fixup4.dat start.elf fixup.dat bootcode.bin LICENCE.broadcom (Broadcom, NOT redistributed in
#               this bundle: tools/arm64-pi-fetch.sh fetches them).  Without FWDIR the image is "firmware-less": the Pi will not boot it
#               until those 6 files are copied onto the first partition (mcopy -i OUT.img@@1048576 ... ::/  or on the mounted SD card).
# Needs: mtools (mformat mcopy), sfdisk (util-linux), truncate, dd.   MTOOLS=/dir/with/mformat overrides PATH lookup.
set -e
K=${1:?usage: make-pi-image.sh KERNEL8 INITRAMFS DTBDIR OUT.img [FWDIR]}; I=${2:?}; D=${3:?}; OUT=${4:?}; FW=${5:-}
[ -e "$OUT" ] && { echo "make-pi-image: $OUT exists, refusing to overwrite" >&2; exit 1; }
MT=${MTOOLS:-$(dirname "$(command -v mformat || echo /nonexistent/mformat)")}
[ -x "$MT/mformat" ] || { echo "make-pi-image: mformat not found (apt install mtools, or MTOOLS=dir)" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "make-pi-image: sfdisk not found (util-linux)" >&2; exit 1; }
export MTOOLS_SKIP_CHECK=1
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cat > $W/config.txt <<'CFG'
# Pomelo OS arm64 (docs/arm64-pi.md).  64-bit kernel, serial console on the UART the firmware enables.
arm_64bit=1
kernel=kernel8.img
# At a fixed address, not "followkernel": the kernel's .bss (3 MiB) follows its file image, and the firmware's idea of where the
# image ends is not the Image header's image_size.
initramfs initramfs.cpio 0x08000000
# Pi 3 / Pi 4: the mini UART on GPIO14 (TX) / GPIO15 (RX), 115200 8N1; the firmware pins the core clock the divisor assumes.
# Pi 5: the dedicated 3-pin debug connector (UART10), no setting needed.
enable_uart=1
# Bootloader messages on the same UART (useful to see whether the firmware found kernel8.img)
uart_2ndstage=1
disable_splash=1
CFG
echo "init=/init" > $W/cmdline.txt
DTBS="bcm2710-rpi-3-b.dtb bcm2710-rpi-3-b-plus.dtb bcm2710-rpi-zero-2-w.dtb bcm2711-rpi-4-b.dtb bcm2711-rpi-400.dtb bcm2711-rpi-cm4.dtb bcm2712-rpi-5-b.dtb bcm2712d0-rpi-5-b.dtb"
FWS="start4.elf fixup4.dat start.elf fixup.dat bootcode.bin LICENCE.broadcom"
need=$(( $(stat -c %s "$K" "$I" | paste -sd+ | bc) + 12*1024*1024 ))
BOOT_MB=$(( need / 1048576 + need / 1048576 / 20 + 40 )); [ $BOOT_MB -ge 128 ] || BOOT_MB=128
FAT=$W/boot.fat; truncate -s ${BOOT_MB}M $FAT
$MT/mformat -i $FAT -F -v POMELOBOOT ::
for f in $DTBS; do $MT/mcopy -i $FAT "$D/$f" ::/$f; done
[ -n "$FW" ] && for f in $FWS; do $MT/mcopy -i $FAT "$FW/$f" ::/$f; done
$MT/mcopy -i $FAT "$K" ::/kernel8.img
$MT/mcopy -i $FAT $W/config.txt ::/config.txt
$MT/mcopy -i $FAT $W/cmdline.txt ::/cmdline.txt
$MT/mcopy -i $FAT "$I" ::/initramfs.cpio
$MT/mdir -i $FAT :: | tail -25
P1=2048; S1=$(( $(stat -c %s $FAT) / 512 ))
truncate -s $(( (P1 + S1 + 2048) * 512 )) "$OUT"
printf 'label: dos\nunit: sectors\n\nstart=%d, size=%d, type=c, bootable\n' $P1 $S1 | sfdisk -q "$OUT"
dd if=$FAT of="$OUT" bs=512 seek=$P1 conv=notrunc status=none
sfdisk -l "$OUT" | tail -3; ls -l "$OUT"; sha256sum "$OUT"
[ -z "$FW" ] && echo "make-pi-image: NO firmware in this image (start4.elf fixup4.dat start.elf fixup.dat bootcode.bin LICENCE.broadcom missing): add them before booting a Pi"
exit 0
