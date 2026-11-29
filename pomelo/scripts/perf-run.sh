#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# perf-run.sh PROG [DISK.img] [SMP] [extra qemu args]: boot the kernel with init=/bin/PROG under KVM,
# the disk (if any) read-only on virtio-blk.  Output on stdout; exit 33 = kernel verdict ok.
cd "$(dirname "$0")/.."
P=$1; D=$2; S=${3:-4}; [ $# -ge 3 ] && shift 3 || shift $#
DRV=
[ -n "$D" ] && DRV="-drive file=$D,format=raw,if=none,id=d0,readonly=on -device virtio-blk-pci,drive=d0"
POMELO_ACCEL=kvm exec ./scripts/qemu.sh -machine q35 -cpu max -smp $S -m ${MEM:-1G} -nodefaults -display none -serial stdio \
    -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04 -kernel ${KERNEL:-target/x86_64-unknown-none/release/pomelo} \
    -append "init=/bin/$P ${APPEND}" $DRV "$@"
