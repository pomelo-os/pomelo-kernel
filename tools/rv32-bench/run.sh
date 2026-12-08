#!/usr/bin/env bash
# Usage: tools/rv32-bench/run.sh <h264|jpeg> <stream-file>   -> instruction counts of decoding the file on a simulated RV32IM core
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd); T=$ROOT/tgt/rv32-bench; mkdir -p "$T"
KIND=$1; FILE=$(realpath "$2")
(cd "$ROOT/tools/rv32-bench/sim" && CARGO_TARGET_DIR=$T/sim cargo build --release -q)
(cd "$ROOT/tools/rv32-bench" && BENCH_FILE=$FILE RUSTFLAGS="-C link-arg=-T$ROOT/tools/rv32-bench/link.ld -C relocation-model=static" \
  CARGO_TARGET_DIR=$T/fw cargo build --release -q --target riscv32imc-unknown-none-elf --features "$KIND")
ELF=$T/fw/riscv32imc-unknown-none-elf/release/rv32-bench
"$T/sim/release/rv32-sim" "$ELF"
