#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the initramfs of the aarch64 kernel: tools/arm64-initramfs.sh DIR [OUT.cpio]
# DIR becomes the root file system (put /init, /bin/busybox, ... in it; no root and no cpio program needed).
# Default output: build/arm64/initramfs.cpio.  Boot it with
#   scripts/qemu-aarch64.sh -machine virt -cpu max -smp 4 -m 2G -kernel build/arm64/Image -initrd OUT.cpio ...
set -e
here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:?usage: arm64-initramfs.sh DIR [OUT.cpio]}
out=${2:-$here/build/arm64/initramfs.cpio}
mkdir -p "$(dirname "$out")"
python3 -I "$here/tools/arm64-cpio.py" "$dir" "$out"
echo "$out: $(wc -c < "$out") bytes"
