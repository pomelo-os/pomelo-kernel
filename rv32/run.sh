#!/usr/bin/env bash
# Build the rv32 harness + emulator and run every test on the emulated RV32IMC core. Prints PASS/FAIL per test, worst stack.
set -u
D=$(cd "$(dirname "$0")" && pwd); ROOT=$D/..
EMU=${EMU:-$ROOT/tgt/rv32emu}
mkdir -p "$ROOT/tgt"; [ -x "$EMU" ] && [ "$EMU" -nt "$D/emu/rv32emu.c" ] || gcc -O2 -o "$EMU" "$D/emu/rv32emu.c" || exit 1
cd "$D/harness" && CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/tgt/rv32} cargo build --release --offline -q 2>&1 | grep -E '^(error|warning: unused)' 
ELF=${CARGO_TARGET_DIR:-$ROOT/tgt/rv32}/riscv32imc-unknown-none-elf/release/rv32-harness
base=$("$EMU" "$ELF" 0 2>&1 >/dev/null | awk '/MINSP/{print $2}')
pass=0; fail=0; i=0; filt=${1:-}
while :; do
  out=$("$EMU" "$ELF" $i 2>/tmp/rv32err.$$); rc=$?
  [ $rc -eq 2 ] && break
  sp=$(awk '/MINSP/{print $2}' /tmp/rv32err.$$); name=$(printf '%s' "$out" | head -1 | sed 's/ \.\.\..*//')
  if [ -z "$filt" ] || [[ $name == *$filt* ]]; then
  if [ $rc -eq 0 ]; then pass=$((pass+1)); printf 'PASS %-44s stack=%s\n' "$name" "$(( ${sp:-0} - base ))"
  else fail=$((fail+1)); printf 'FAIL %-44s rc=%s %s\n' "$name" $rc "$(printf '%s %s' "$out" "$(grep -m1 TRAP /tmp/rv32err.$$)" | tr '\n' ' ' | cut -c1-150)"; fi; fi
  i=$((i+1))
done; rm -f /tmp/rv32err.$$
echo "rv32 emulated tests: pass=$pass fail=$fail (stack column = bytes below harness baseline $base)"
[ $fail -eq 0 ]
