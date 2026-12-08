#!/bin/sh
# Build the Pomelo x86_64 kernel from this self-contained bundle, offline.
#   ./build-kernel.sh            build only, print sha256 + size
#   ./build-kernel.sh --package  also write out/ : stripped kernel.elf + sha256 + size.txt (ESP layout of the iso-v3 kernel package)
# Env: CARGO_TARGET_DIR (default pomelo/target; build-all.sh passes a per-target subdirectory)  JOBS (cargo -j)
# The arm64 port is NOT built here (see build-arm64.sh).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PACKAGE=0; [ "${1:-}" = "--package" ] && PACKAGE=1
fail() { echo "build-kernel: $*" >&2; exit 1; }

for t in rustc cargo sha256sum size; do command -v $t >/dev/null || fail "missing tool: $t"; done
[ $PACKAGE = 1 ] && for t in objcopy; do command -v $t >/dev/null || fail "missing tool: $t (binutils)"; done
cat "$HERE/SNAPSHOT" 2>/dev/null | sed -n 1p
rustc -vV | sed -n '1,2p;/^release/p'
rustc --print target-list | grep -qx x86_64-unknown-none || fail "rustc knows no x86_64-unknown-none"
SYSROOT=$(rustc --print sysroot)
[ -d "$SYSROOT/lib/rustlib/x86_64-unknown-none/lib" ] || fail "target not installed: run  rustup target add x86_64-unknown-none"

# initramfs + console font are embedded by include_bytes!(pomelo/build/...)
( cd "$HERE/initramfs" && sha256sum -c SHA256SUMS ) || fail "initramfs/ does not match initramfs/SHA256SUMS"
mkdir -p "$HERE/pomelo/build"
cp "$HERE/initramfs/initramfs.cpio" "$HERE/initramfs/font8x16.bin" "$HERE/pomelo/build/"

cd "$HERE/pomelo"
echo "== cargo build --release --offline  ($(date '+%F %T'))"
cargo build --release --offline ${JOBS:+-j $JOBS}
TD=${CARGO_TARGET_DIR:-$HERE/pomelo/target}
ELF=$TD/x86_64-unknown-none/release/pomelo
[ -f "$ELF" ] || fail "no $ELF"
echo "== result: $ELF"
sha256sum "$ELF"
size "$ELF"

if [ $PACKAGE = 1 ]; then
  OUT=$HERE/out; mkdir -p "$OUT"
  objcopy --strip-debug "$ELF" "$OUT/kernel.elf"
  ( cd "$OUT" && sha256sum kernel.elf > kernel.sha256 && size kernel.elf > size.txt && cat kernel.sha256 size.txt )
  ls -l "$OUT/kernel.elf"
  echo "Copy out/kernel.elf to <ESP>/EFI/pomelo/kernel.elf (see INSTALL.txt of the iso-v3 kernel package; BOOTX64.EFI is NOT built here)."
fi
