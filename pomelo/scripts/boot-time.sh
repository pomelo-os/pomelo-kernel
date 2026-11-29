#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# Boot-time regression/measurement matrix (docs/BOOT.md): boots IMAGE under QEMU+OVMF in several slow-device emulations and prints
# the stage table of each (tools/boottime.py).  Host CPU time of QEMU is reported next to the wall time.
#   scripts/boot-time.sh IMAGE [name-prefix] [configs...]       configs: A B C D E (default A B C D E)
#     A  KVM,  q35, 2 vCPU, unthrottled disk            (fast reference)
#     B  KVM,  q35, 2 vCPU, disk 20 MB/s + 1500 IOPS    (slow virtual disk, like VirtualBox on a busy host)
#     C  TCG,  q35, 1 vCPU, disk 20 MB/s + 1500 IOPS    (slow CPU: no KVM)
#     D  TCG,  pc,  1 vCPU, disk 20 MB/s + 1500 IOPS    (old chipset, IDE-style AHCI)
#     E  KVM,  q35, 1 vCPU, disk 5 MB/s + 400 IOPS      (very slow virtual disk: the VirtualBox complaint)
# Env: OUT (log dir, default logs), MAXS (give up after N s, default 900), UNTIL (regex of the serial line that ends the run)
set -u
TOP=$(cd "$(dirname "$0")/.." && pwd)
IMG=$1; P=${2:-bt}; shift; shift 2>/dev/null; CF=${*:-A B C D E}
OUT=${OUT:-$TOP/logs}; MAXS=${MAXS:-900}
for c in $CF; do
  case $c in
    A) A="--accel kvm --machine q35 --smp 2";;
    B) A="--accel kvm --machine q35 --smp 2 --bps 20000000 --iops 1500";;
    C) A="--accel tcg --machine q35 --smp 1 --bps 20000000 --iops 1500";;
    E) A="--accel kvm --machine q35 --smp 1 --bps 5000000 --iops 400";;
    D) A="--accel tcg --machine pc --smp 1 --bps 20000000 --iops 1500";;
  esac
  python3 "$TOP/tools/boottime.py" "$IMG" --name "$P-$c" --outdir "$OUT" --max "$MAXS" --after 3 --shots "${SHOTS:-}" ${UNTIL:+--until "$UNTIL"} $A
done
