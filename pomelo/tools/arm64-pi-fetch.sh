#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Download the Raspberry Pi firmware files the arm64 Pi image needs, from the official raspberrypi/firmware repository at a pinned
# tag, and verify each against tools/arm64-pi-firmware.sha256 (docs/arm64-pi.md).  Output: build/arm64-pi-dl/.
# The firmware blobs (start*.elf, fixup*.dat, bootcode.bin) are Broadcom's, under LICENCE.broadcom (redistributable, not GPL):
# they are fetched at build time and never committed.  To move to another tag: set PI_FW_TAG, delete the sha256 file lines and
# re-record them with `sha256sum` after checking the files.
set -e
R=$(cd "$(dirname "$0")/.." && pwd)
TAG=${PI_FW_TAG:-1.20260915}
D=$R/build/arm64-pi-dl; mkdir -p "$D"
LIST="bcm2710-rpi-3-b.dtb bcm2710-rpi-3-b-plus.dtb bcm2710-rpi-zero-2-w.dtb bcm2711-rpi-4-b.dtb bcm2711-rpi-400.dtb bcm2711-rpi-cm4.dtb \
bcm2712-rpi-5-b.dtb bcm2712d0-rpi-5-b.dtb start4.elf fixup4.dat start.elf fixup.dat bootcode.bin LICENCE.broadcom"
for f in $LIST; do
  [ -s "$D/$f" ] || curl -fsSL --retry 5 -o "$D/$f" "https://raw.githubusercontent.com/raspberrypi/firmware/$TAG/boot/$f"
done
if [ "$TAG" = 1.20260915 ]; then
  (cd "$D" && sha256sum -c "$R/tools/arm64-pi-firmware.sha256" >/dev/null) || { echo "arm64-pi-fetch: sha256 mismatch against tools/arm64-pi-firmware.sha256" >&2; exit 1; }
  echo "arm64-pi-fetch: raspberrypi/firmware $TAG: $(echo $LIST | wc -w) files verified in $D"
else
  echo "arm64-pi-fetch: tag $TAG is not pinned (no sha256 check); files in $D" >&2
fi
