#!/usr/bin/env bash
# Flash/RAM footprint of each crate for riscv32imc: `cargo rustc --release --lib -- --emit=obj` with one codegen unit
# gives ONE object per crate, measured with GNU `size` (berkeley: text = code+rodata = flash, data+bss = static RAM).
# This is an upper bound (every non-generic function of the crate, before --gc-sections of a real link).
# Variants: "o2" = crate release profile as in the kernel (opt-level 2, overflow-checks ON); "os" = opt-level=s, checks off.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CR=${*:-bt-hci cred-core emmc-proto fuse-proto h264-dec i2c-core ir-decode jpeg-dec netlimit nmea sd-proto touch-proto wifi-fullmac ntfs-ro squashfs-ro pomelofs tpm2}
printf '%-14s %9s %7s %7s | %9s %7s %7s\n' crate o2:text o2:data o2:bss os:text os:data os:bss
for c in $CR; do
  row=""
  for v in o2 os; do
    d=$ROOT/tgt/fp/$c-$v; rm -rf "$d"; mkdir -p "$d"
    fl="-C codegen-units=1 -C overflow-checks=on -C opt-level=2"; [ $v = os ] && fl="-C codegen-units=1 -C overflow-checks=off -C opt-level=s"
    (cd "$ROOT/$c" && CARGO_TARGET_DIR=$d cargo rustc --offline --release --lib --target riscv32imc-unknown-none-elf -q -- --emit=obj $fl >/dev/null 2>&1) || { row="$row  build-failed"; continue; }
    o=$(ls "$d"/riscv32imc-unknown-none-elf/release/deps/*.o | head -1)
    row="$row$(size "$o" | awk 'NR==2{printf "%9d %7d %7d", $1,$2,$3}') | "
  done
  printf '%-14s %s\n' "$c" "${row% | }"
done
echo
echo "== linked footprint of generic-heavy crates (rv32/footprint bins: opt-level=s, LTO, overflow-checks ON, instantiated with the crates' own mocks) =="
(cd "$ROOT/rv32/footprint" && CARGO_TARGET_DIR=$ROOT/tgt/fpbin cargo build --release --offline -q 2>&1 | grep -E '^error') 
for b in base cred wifi ntfs squash i2c; do
  size -A "$ROOT/tgt/fpbin/riscv32imc-unknown-none-elf/release/$b" | awk -v n=$b '/^\.text|^\.rodata/{t+=$2} /^\.data|^\.sdata/{d+=$2} /^\.bss|^\.sbss/{s+=$2} END{printf "%-8s flash=%6d  data=%5d  bss=%5d\n", n, t, d, s}'
done
