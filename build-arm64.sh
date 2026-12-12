#!/bin/sh
# Build the Pomelo aarch64 kernel (arm64/ crate) from this self-contained bundle, offline, and make the flat Linux arm64 "Image".
#   ./build-arm64.sh            build only: out/arm64/Image, prints sha256 + size of the ELF and of the Image
#   ./build-arm64.sh --package  also out/arm64/{Image.sha256,size.txt,kernel8.img (= Image, the Raspberry Pi file name),pomelo-arm64.elf}
# Env: CARGO_TARGET_DIR (default pomelo/arm64/target)  JOBS (cargo -j)
# The kernel has NO crates.io dependencies and embeds no prebuilt blob (the only include_bytes! is the 4 KiB 8x16 console font, src/font8x16.bin): the initramfs, device tree and
# Pi firmware are given at boot time.  pomelo/arm64/build.rs (host program, needs a host `cc`) derives the heap module from pomelo/src/mm/heap.rs.  It does include two x86 kernel files by path: pomelo/src/errno.rs, pomelo/src/mm/heap.rs.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PACKAGE=0; [ "${1:-}" = "--package" ] && PACKAGE=1
fail() { echo "build-arm64: $*" >&2; exit 1; }
T=aarch64-unknown-none-softfloat
for t in rustc cargo sha256sum size python3 cc; do command -v $t >/dev/null || fail "missing tool: $t"; done
rustc -vV | sed -n '1,2p;/^release/p'
rustc --print target-list | grep -qx $T || fail "rustc knows no $T"
SYSROOT=$(rustc --print sysroot)
[ -d "$SYSROOT/lib/rustlib/$T/lib" ] || fail "target not installed: run  rustup target add $T"
for f in pomelo/src/errno.rs pomelo/src/mm/heap.rs pomelo/tools/arm64-mkimage.py pomelo/arm64/linker.ld; do [ -f "$HERE/$f" ] || fail "missing $f"; done

cd "$HERE/pomelo/arm64"
echo "== cargo build --release --offline  ($(date '+%F %T'))"
cargo build --release --offline ${JOBS:+-j $JOBS}
TD=${CARGO_TARGET_DIR:-$HERE/pomelo/arm64/target}
ELF=$TD/$T/release/pomelo-arm64
[ -f "$ELF" ] || fail "no $ELF"
OUT=$HERE/out/arm64; mkdir -p "$OUT"
python3 -I "$HERE/pomelo/tools/arm64-mkimage.py" "$ELF" "$OUT/Image"
echo "== result"
sha256sum "$ELF" "$OUT/Image"
size "$ELF"
ls -l "$OUT/Image"
if [ $PACKAGE = 1 ]; then
  cp "$ELF" "$OUT/pomelo-arm64.elf"; cp "$OUT/Image" "$OUT/kernel8.img"
  ( cd "$OUT" && sha256sum Image kernel8.img pomelo-arm64.elf > Image.sha256 && size pomelo-arm64.elf > size.txt && cat Image.sha256 size.txt )
  echo "Image = Linux arm64 boot image (QEMU -kernel); kernel8.img = same bytes for the Raspberry Pi SD card (see BUILD.md, make-pi-image.sh)."
fi
