#!/bin/bash
# Build the Pomelo rv32 kernel + its U-mode test image.  Usage: build-rv32.sh [--chip qemu-virt] [--target riscv32imc|riscv32imac|riscv32imafc] [--debug]
# --feat smp,psram-sim adds cargo features (extra test variants); --tag NAME appends -NAME to the output file name.
# --chip p4 builds the ESP32-P4 image (compile-only, never run: docs/P4.md).
# Offline, no crates.io: both crates have no external dependencies.  Output: out/rv32/pomelo-rv32-<target>.elf (+ utest.bin)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
chip=qemu-virt; tgt=riscv32imc; prof=release; feat=; tag=
while [ $# -gt 0 ]; do case "$1" in --chip) chip=$2; shift 2;; --target) tgt=$2; shift 2;; --debug) prof=debug; shift;; --feat) feat=$2; shift 2;; --tag) tag=$2; shift 2;; *) echo "unknown $1" >&2; exit 2;; esac; done
triple=$tgt-unknown-none-elf
out="$here/out/rv32"; mkdir -p "$out"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/target-rv32}"
pf=(); [ "$prof" = release ] && pf=(--release)
# 1) the user image is always built for the lowest common denominator (imc): it runs on every chip
( cd "$here/pomelo/rv32/utest" && POMELO_CHIP=$chip CARGO_TARGET_DIR="$CARGO_TARGET_DIR/utest" cargo build "${pf[@]}" --offline --target riscv32imc-unknown-none-elf )
uelf="$CARGO_TARGET_DIR/utest/riscv32imc-unknown-none-elf/$prof/pomelo-rv32-utest"
python3 "$here/pomelo/tools/rv32-mkbin.py" "$uelf" "$out/utest.bin"
# 2) the kernel embeds it (build.rs reads POMELO_UTEST_BIN)
( cd "$here/pomelo/rv32" && POMELO_UTEST_BIN="$out/utest.bin" cargo build "${pf[@]}" --offline --target "$triple" --no-default-features --features "chip-$chip${feat:+,$feat}" )
name="$tgt${tag:+-$tag}"; [ "$chip" = qemu-virt ] || name="${chip}"
cp "$CARGO_TARGET_DIR/$triple/$prof/pomelo-rv32" "$out/pomelo-rv32-$name.elf"
size "$out/pomelo-rv32-$name.elf" 2>/dev/null || true
echo "built $out/pomelo-rv32-$name.elf"
