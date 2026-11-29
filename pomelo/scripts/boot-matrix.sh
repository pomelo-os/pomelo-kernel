#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# Boot the Pomelo desktop image under many emulated VirtualBox-like hardware combinations (QEMU + OVMF) and check each run:
# 'session up' on the serial log, no session crash loop, and a screenshot that looks like a desktop (scripts/pixelcheck.py).
#   scripts/boot-matrix.sh <image> <outdir> [variant ...]        (no variant = the default list)
#   POMELO_ACCEL=kvm is used automatically through `sg kvm` when /dev/kvm is usable; WAIT=<s> per-variant boot budget (default 150),
#   JOBS=<n> variants in parallel (default 1), CMDLINE_ADD="pomelo.nogpu=1" appended to the ESP cmdline.txt of a private copy.
# A variant may end in |extra kernel words (e.g. |pomelo.nogpu=1 or |deskfail=die).
# A variant is  name:machine:cpu:smp:mem:disk:gpu[:extra-qemu-args]  (colon separated, no spaces in fields except the last), see $DEFAULT.
#   machine q35|pc|pc-nohpet|q35-nohpet   disk ahci|nvme|ide|virtio   gpu vmware-svga|VGA|bochs-display|virtio-vga|none
# Result lines go to <outdir>/summary.txt:  name PASS|FAIL  sessionup=N restarts=N shot=<pixelcheck>
H=$(cd "$(dirname "$0")" && pwd)
IMG=$1; OUT=$2; shift 2 2>/dev/null || { sed -n 2,12p "$0"; exit 2; }
WAIT=${WAIT:-150}; JOBS=${JOBS:-1}
OC=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}; OV=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
QMON=${QMON:-$H/qmon.py}
DEFAULT="q35-ahci-vmsvga:q35:max:2:2G:ahci:vmware-svga
q35-nvme-vga:q35:max:2:2G:nvme:VGA
pc-ide-vga:pc:max:2:2G:ide:VGA
safe-nogpu-vmsvga:q35:max:2:2G:ahci:vmware-svga|pomelo.nogpu=1 pomelo.noaccel=1
safest-pc-ide-vga:pc:max:1:1G:ide:VGA|pomelo.nogpu=1 pomelo.noaccel=1 xsave=off nosmp
pc-ide-vmsvga-nohpet:pc-nohpet:max:1:1G:ide:vmware-svga
q35-ahci-bochs-smp4:q35:max:4:2G:ahci:bochs-display
q35-virtio-virtiovga:q35:max:2:2G:virtio:virtio-vga
cpu-qemu64:q35:qemu64:2:2G:ahci:vmware-svga
cpu-nehalem:q35:Nehalem:2:2G:ahci:VGA
cpu-haswell:q35:Haswell:2:2G:ahci:vmware-svga
cpu-skylake-client:q35:Skylake-Client:2:2G:ahci:VGA
cpu-skylake-server:q35:Skylake-Server:2:2G:ahci:vmware-svga
cpu-epyc:q35:EPYC:2:2G:ahci:VGA"
[ $# -gt 0 ] && LIST=$(for v in "$@"; do echo "$DEFAULT" | grep "^$v:" || echo "$v"; done) || LIST=$DEFAULT
mkdir -p "$OUT"; : > "$OUT/summary.txt"
run_one() {
  V=${1%%|*}; ADD=""; case $1 in *"|"*) ADD=${1#*|};; esac; ADD="$ADD ${CMDLINE_ADD:-}"
  set -- "$V"
  IFS=: read -r name mach cpu smp mem disk gpu extra <<EOF2
$1
EOF2
  W=$(mktemp -d); cp "$OV" "$W/vars.fd"; MON=$W/mon.sock; LOG=$OUT/$name.log; DISKIMG=$IMG
  if [ -n "$(echo $ADD)" ]; then   # private copy with extra words on the ESP command line
    DISKIMG=$W/disk.img; cp --sparse=always "$IMG" "$DISKIMG"
    python3 "$H/esp-cmdline.py" "$DISKIMG" "$(python3 "$H/esp-cmdline.py" "$IMG") $(echo $ADD)" >/dev/null
  fi
  M=$mach; HP=""; case $mach in *-nohpet) M=${mach%-nohpet}; HP=",hpet=off";; esac
  case $disk in
    ahci) D="-device ich9-ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0,bootindex=0"; [ $M = pc ] && D="-device ich9-ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0,bootindex=0";;
    nvme) D="-device nvme,drive=d0,serial=pomelo,bootindex=0";;
    ide)  D="-device ide-hd,drive=d0,bootindex=0";;           # q35: attaches to the ICH9 AHCI; pc: PIIX3 IDE (legacy ports)
    virtio) D="-device virtio-blk-pci,drive=d0,bootindex=0";;
  esac
  [ $M = q35 ] && [ $disk = ide ] && D="-device ich9-ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0,bootindex=0"
  G="-device $gpu"; [ "$gpu" = none ] && G=""
  ( sleep 4; for i in 1 2 3 4 5 6 7; do sleep 2; python3 "$QMON" "$MON" screenshot "$W/warm.png" >/dev/null 2>&1; done ) &
  WP=$!
  CMD="POMELO_ACCEL=kvm timeout $((WAIT+30)) $H/qemu.sh -machine $M$HP -cpu $cpu -smp $smp -m $mem -nodefaults -display none -serial file:$LOG -no-reboot \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=$OC -drive if=pflash,format=raw,unit=1,file=$W/vars.fd \
    -drive file=$DISKIMG,format=raw,if=none,id=d0,snapshot=on $D $G -netdev user,id=n0 -device e1000,netdev=n0 \
    -audiodev none,id=a0 -device intel-hda -device hda-duplex,audiodev=a0 -monitor unix:$MON,server,nowait $extra"
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then sh -c "$CMD" >"$OUT/$name.qemu.txt" 2>&1 &
  else sg kvm -c "$CMD" >"$OUT/$name.qemu.txt" 2>&1 & fi
  QP=$!
  # wait for "session up" (or the budget), then let it settle and take the screenshot
  t=0; while [ $t -lt $WAIT ]; do sleep 5; t=$((t+5)); grep -aq 'session up' "$LOG" 2>/dev/null && break; kill -0 $QP 2>/dev/null || break; done
  sleep 12
  python3 "$QMON" "$MON" screenshot "$OUT/$name.png" >/dev/null 2>&1
  sleep 20   # a crash loop shows up as further restarts in this window
  python3 "$QMON" "$MON" screenshot "$OUT/$name-late.png" >/dev/null 2>&1
  python3 "$QMON" "$MON" quit >/dev/null 2>&1; sleep 2; kill $WP 2>/dev/null; wait $QP 2>/dev/null
  up=$(grep -ac 'session up' "$LOG"); rs=$(grep -ac 'round [0-9]* FAILED\|GIVING UP' "$LOG")
  px=$(python3 "$H/pixelcheck.py" "$OUT/$name-late.png" 2>&1); prc=$?
  disks=$(grep -a 'ide: \|ahci .*disk\|nvme.*namespace\|virtio-blk' "$LOG" | head -2 | tr '\n' ';')
  drm=$(grep -a 'drm: /dev/dri' "$LOG" | head -1)
  if [ "$up" -ge 1 ] && [ "$rs" -eq 0 ] && [ $prc -eq 0 ]; then r=PASS; else r=FAIL; fi
  echo "$name $r sessionup=$up restarts=$rs shot=[$px] $drm | $disks" >> "$OUT/summary.txt"
  echo "$name $r sessionup=$up restarts=$rs shot=[$px]"
  rm -rf "$W"
}
n=0
echo "$LIST" | while IFS= read -r v; do
  [ -n "$v" ] || continue
  run_one "$v" &
  n=$((n+1)); [ $((n % JOBS)) -eq 0 ] && wait
done
wait
cat "$OUT/summary.txt"
