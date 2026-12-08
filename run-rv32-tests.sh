#!/bin/bash
# Build (unless --no-build) and run the Pomelo rv32 test matrix on QEMU virt.  Needs qemu-system-riscv32 (>= 8.2; $QEMU or ~/.local/qemu-riscv/bin),
# rustc with the riscv32imc/imac/imafc-unknown-none-elf targets, python3.  Usage: run-rv32-tests.sh [--no-build] [rv32-test.py args...]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = "--no-build" ]; then shift; else
  for t in riscv32imc riscv32imac riscv32imafc; do "$here/build-rv32.sh" --target $t >/dev/null; done
fi
exec python3 "$here/pomelo/tools/rv32-test.py" --repeat-determinism "$@"
