#!/bin/sh
# Build the Pomelo 32-bit ARM (ARMv6, Raspberry Pi 1 / Zero class) phase-0 kernel, offline: out/arm32/{kernel.img,pomelo-arm32.elf}.
# core is built from the rust-src component (the toolchain has no prebuilt armv6-none-eabi library): RUSTC_BOOTSTRAP=1 enables that on a stable cargo.
# The repository's .cargo/config replaces crates.io by ./vendor, which has not the crates the standard-library workspace needs, so the crate
# is copied to a temporary directory outside the tree and built there (needs the cargo registry cache of the host: one online `cargo fetch`).
# kernel.img is the flat binary the Pi firmware loads at 0x8000.  Env: CARGO_TARGET_DIR (default pomelo/arm32/target)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
fail() { echo "build-arm32: $*" >&2; exit 1; }
for t in rustc cargo python3; do command -v $t >/dev/null || fail "missing tool: $t"; done
rustc --print target-list | grep -qx armv6-none-eabi || fail "rustc knows no armv6-none-eabi"
[ -d "$(rustc --print sysroot)/lib/rustlib/src/rust/library/core" ] || fail "rust-src component missing: rustup component add rust-src"
W=$(mktemp -d "${TMPDIR:-/tmp}/pomelo-arm32.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/arm32" && cp -r "$HERE/pomelo/arm32/Cargo.toml" "$HERE/pomelo/arm32/linker.ld" "$HERE/pomelo/arm32/src" "$HERE/pomelo/arm32/.cargo" "$W/arm32/"
cd "$W/arm32"
TD=${CARGO_TARGET_DIR:-$HERE/pomelo/arm32/target}
export CARGO_TARGET_DIR=$TD
RUSTC_BOOTSTRAP=1 cargo build --release --offline
ELF=$TD/armv6-none-eabi/release/pomelo-arm32
[ -f "$ELF" ] || fail "no $ELF"
OUT=$HERE/out/arm32; mkdir -p "$OUT"
cp "$ELF" "$OUT/pomelo-arm32.elf"
python3 -I - "$ELF" "$OUT/kernel.img" <<'PY'
import struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'\x7fELF' and d[4] == 1 and d[5] == 1 and struct.unpack('<H', d[18:20])[0] == 40, "not a 32-bit little-endian ARM ELF"
phoff, = struct.unpack('<I', d[28:32]); phentsize, phnum = struct.unpack('<HH', d[42:46])
segs = []
for i in range(phnum):
    t, off, va, pa, fsz, msz, fl, al = struct.unpack('<IIIIIIII', d[phoff + i * phentsize: phoff + (i + 1) * phentsize])
    if t == 1 and fsz:
        segs.append((pa, off, fsz))
base = min(s[0] for s in segs)
assert base == 0x8000, "image must start at 0x8000, starts at %#x" % base
end = max(pa + fsz for pa, off, fsz in segs)
img = bytearray(end - base)
for pa, off, fsz in segs:
    img[pa - base: pa - base + fsz] = d[off: off + fsz]
open(sys.argv[2], 'wb').write(img)
print("kernel.img: %d bytes, load address %#x, entry %#x" % (len(img), base, struct.unpack('<I', d[24:28])[0]))
PY
sha256sum "$OUT/kernel.img" "$OUT/pomelo-arm32.elf"
