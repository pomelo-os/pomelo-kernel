#!/bin/sh
# Link the minimal kernel with every chip's linker script, convert with esp-mkimage and verify the result.
set -e
cd "$(dirname "$0")/.."
cargo build --offline -q -p esp-mkimage
MK=target/debug/esp-mkimage
OUT=${TMPDIR:-/tmp}/esp-ldtest.$$
mkdir -p "$OUT"
for spec in c3:riscv32imc c5:riscv32imac c6:riscv32imac p4:riscv32imafc; do
  chip=${spec%%:*}; arch=${spec##*:}
  rustc --edition 2024 --target $arch-unknown-none-elf -C panic=abort -C opt-level=s -C relocation-model=static \
        -C link-arg=-Tld/esp32$chip.ld -C link-arg=--nmagic ldtest/min_kernel.rs -o "$OUT/k-$chip.elf"
  $MK image --chip $chip --elf "$OUT/k-$chip.elf" -o "$OUT/k-$chip.bin" --flash-size 4MB
  $MK verify --chip $chip "$OUT/k-$chip.bin"
done
rm -rf "$OUT"
