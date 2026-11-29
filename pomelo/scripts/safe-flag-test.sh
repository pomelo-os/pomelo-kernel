#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# End-to-end check of the self-healing path on a private copy of the image (NOT snapshot mode, the ESP and the data partition are written):
#  boot 1: kernel word deskfail=die -> every compositor start fails -> desk-session gives up, writes \EFI\pomelo\safe.flag on the ESP,
#          saves logs to the data partition (log/) and reboots;
#  boot 2: same command line minus deskfail: the loader must choose "safe graphics" (safe.flag) and the desktop must come up.
#   scripts/safe-flag-test.sh <image> <outdir>
H=$(cd "$(dirname "$0")" && pwd); IMG=$1; OUT=$2; mkdir -p "$OUT"
OC=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}; OV=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
D=$OUT/disk.img; cp --sparse=always "$IMG" "$D"; cp "$OV" "$OUT/vars.fd"
BASE=$(python3 "$H/esp-cmdline.py" "$D")
boot() { # $1 = log, $2 = timeout
  sg kvm -c "POMELO_ACCEL=kvm timeout $2 $H/qemu.sh -machine q35 -cpu max -smp 2 -m 2G -nodefaults -display none -serial file:$1 -no-reboot \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=$OC -drive if=pflash,format=raw,unit=1,file=$OUT/vars.fd \
    -drive file=$D,format=raw,if=none,id=d0 -device ich9-ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0,bootindex=0 -device VGA \
    -netdev user,id=n0 -device e1000,netdev=n0 -device intel-hda -device hda-duplex,audiodev=a0 -audiodev none,id=a0" >/dev/null 2>&1
}
python3 "$H/esp-cmdline.py" "$D" "$BASE deskfail=die" >/dev/null
boot "$OUT/boot1.log" 150
echo "boot1: $(grep -ac 'GIVING UP' "$OUT/boot1.log") give-up, $(grep -ac 'wrote .*safe.flag' "$OUT/boot1.log") safe.flag written"
python3 "$H/esp-cmdline.py" "$D" "$BASE" >/dev/null
boot "$OUT/boot2.log" 150
echo "boot2: $(grep -a 'boot entry' "$OUT/boot2.log" | tail -1), cmdline has nogpu: $(grep -ac 'safe graphics (pomelo.nogpu=1)' "$OUT/boot2.log"), session up: $(grep -ac 'session up' "$OUT/boot2.log")"
# logs on the data partition (partition 3): ext4, read with debugfs
python3 - "$D" "$OUT/data.img" <<'PY'
import struct, sys
f = open(sys.argv[1], "rb"); f.seek(512); h = f.read(92)
lba, n, sz = struct.unpack_from("<QII", h, 72); f.seek(lba * 512); e = f.read(sz * n)
a, b = struct.unpack_from("<QQ", e[sz * 2:], 32)
f.seek(a * 512); open(sys.argv[2], "wb").write(f.read((b - a + 1) * 512))
PY
debugfs -R "ls -l /log" "$OUT/data.img" 2>/dev/null | head -20
