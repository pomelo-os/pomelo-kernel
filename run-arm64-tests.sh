#!/bin/sh
# QEMU tests of the arm64 kernel from this bundle (never real hardware).  ./run-arm64-tests.sh [virt|a53|pi|all] [-- extra args for the python test]
#   IMAGE=path/to/Image   kernel to test (default out/arm64/Image, from build-arm64.sh)
#   PI_DTB_DIR=dir        directory with the Raspberry Pi *.dtb (e.g. the prebuilt package's dtb/); they are verified against pomelo/tools/arm64-pi-firmware.sha256.
#                         Without it the DTBs (and the Broadcom firmware, not needed for QEMU) are downloaded by tools/arm64-pi-fetch.sh.
# Logs: pomelo/build/arm64/logs/.   On a shared host run it as:  flock your.lock ./run-arm64-tests.sh a53
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); P=$HERE/pomelo
WHAT=${1:-a53}; [ $# -gt 0 ] && shift; [ "${1:-}" = "--" ] && shift
IMAGE=${IMAGE:-$HERE/out/arm64/Image}
fail() { echo "run-arm64-tests: $*" >&2; exit 1; }
[ -f "$IMAGE" ] || fail "no Image at $IMAGE (./build-arm64.sh first)"
command -v qemu-system-aarch64 >/dev/null || [ -x "${QEMU_ROOT:-$HOME/.local/qemu-root}/usr/bin/qemu-system-aarch64" ] || fail "qemu-system-aarch64 not found"
qemu-system-aarch64 --version 2>/dev/null | sed -n 1p || true
mkdir -p "$P/build/arm64" "$P/build/arm64-a53" "$P/build/arm64-pi-dl"
need_dtb() {
  if [ ! -s "$P/build/arm64-pi-dl/bcm2710-rpi-3-b.dtb" ]; then
    if [ -n "${PI_DTB_DIR:-}" ]; then
      cp "$PI_DTB_DIR"/*.dtb "$P/build/arm64-pi-dl/"
      ( cd "$P/build/arm64-pi-dl" && grep '\.dtb$' "$P/tools/arm64-pi-firmware.sha256" | sha256sum -c --quiet - ) || fail "DTB sha256 mismatch"
    else "$P/tools/arm64-pi-fetch.sh"; fi
  fi
}
need_utest() { [ -x "$P/build/arm64/user/ktest" ] || "$P/tools/arm64-build-utest.sh" ktest; }
case $WHAT in
  virt) python3 -I "$P/tools/arm64-test.py" --image "$IMAGE" "$@";;
  a53)  need_dtb; need_utest; [ -f "$HERE/frozen/a53-atomics" ] || fail "frozen/a53-atomics missing: build it, see frozen/README.md"; cp "$HERE/frozen/a53-atomics" "$P/build/arm64-a53/a53-atomics"
        python3 -I "$P/tools/arm64-a53-test.py" --image "$IMAGE" "$@";;
  pi)   need_dtb; need_utest; python3 -I "$P/tools/arm64-pi-test.py" --image "$IMAGE" "$@";;
  all)  "$0" virt; "$0" a53; "$0" pi;;
  *)    fail "usage: run-arm64-tests.sh [virt|a53|pi|all]";;
esac
