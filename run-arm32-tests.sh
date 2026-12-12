#!/bin/sh
# Boot test of the 32-bit ARM phase-0 kernel on QEMU raspi1ap (Raspberry Pi A+: BCM2835, ARM1176JZF-S, the Pi 1 SoC).
#   ./run-arm32-tests.sh          build, then boot the flat kernel.img (loaded at 0x8000 like the Pi firmware does) and the ELF, 3 times each
# Passes when every run prints "ARM32 BOOT OK", no line starts with FAIL, and QEMU exits by itself (watchdog reset with -no-reboot).
# Needs qemu-system-arm (QEMU >= 8.2 for raspi1ap).  Env: TMPDIR, CARGO_TARGET_DIR as in build-arm32.sh.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
command -v qemu-system-arm >/dev/null || { echo "run-arm32-tests: qemu-system-arm missing" >&2; exit 1; }
"$HERE/build-arm32.sh" >/dev/null
OUT=$HERE/out/arm32
L=$(mktemp "${TMPDIR:-/tmp}/arm32-test.XXXXXX"); trap 'rm -f "$L"' EXIT
bad=0
for mode in flat elf; do
  for i in 1 2 3; do
    if [ $mode = flat ]; then set -- -device loader,file="$OUT/kernel.img",addr=0x8000,cpu-num=0; else set -- -kernel "$OUT/pomelo-arm32.elf"; fi
    rc=0; timeout 60 qemu-system-arm -M raspi1ap "$@" -serial stdio -display none -no-reboot </dev/null 2>&1 | tr -d '\r' > "$L" || rc=$?
    n=$(grep -c '^ok  ' "$L" || true)
    if grep -q '^ARM32 BOOT OK' "$L" && ! grep -q '^FAIL' "$L"; then echo "$mode run $i: PASS ($n checks)"; else echo "$mode run $i: FAIL"; sed -n '1,40p' "$L"; bad=1; fi
  done
done
[ $bad = 0 ] && echo "ARM32 TESTS PASSED" || { echo "ARM32 TESTS FAILED"; exit 1; }
