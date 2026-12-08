#!/usr/bin/env bash
# Cross-build every standalone crate for the five bare-metal targets and print a crate x target table.
# Usage: tools/cross-check.sh [crate ...]     env: JOBS (default nproc), TGT (target dir root), PROFILE (dev|release; default dev)
# Deterministic: fixed crate/target order, offline, per-crate target dirs (no lock contention), output sorted.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TGT=${TGT:-$ROOT/tgt/cross}
JOBS=${JOBS:-$(nproc)}
PROFILE=${PROFILE:-dev}
TARGETS="riscv32imc-unknown-none-elf riscv32imac-unknown-none-elf riscv32imafc-unknown-none-elf aarch64-unknown-none-softfloat x86_64-unknown-none"
ALL="bt-hci cred-core emmc-proto fuse-proto h264-dec i2c-core ir-decode jpeg-dec netlimit nmea ntfs-ro pomelofs sd-proto squashfs-ro touch-proto tpm2 wifi-fullmac"
CRATES=${*:-$ALL}
OUT=$TGT/results; rm -rf "$OUT"; mkdir -p "$OUT"
PFLAG=; [ "$PROFILE" = release ] && PFLAG=--release
one() { # crate
  c=$1
  for t in $TARGETS; do
    if log=$(cd "$ROOT/$c" && CARGO_TARGET_DIR="$TGT/$c" cargo build --offline --lib $PFLAG --target "$t" --color never 2>&1); then
      echo "$c $t OK"
    else
      r=$(printf '%s\n' "$log" | grep -m1 -E '^error' | tr -s ' ' | cut -c1-70)
      echo "$c $t FAIL($r)"
    fi
  done > "$OUT/$c.txt"
}
export -f one; export ROOT TGT OUT TARGETS PFLAG
printf '%s\n' $CRATES | xargs -P "$JOBS" -I{} bash -c 'one {}'
short() { case $1 in riscv32imc*) echo rv32imc;; riscv32imac*) echo rv32imac;; riscv32imafc*) echo rv32imafc;; aarch64*) echo aarch64;; x86_64*) echo x86_64;; esac; }
printf '%-14s' crate; for t in $TARGETS; do printf '%-10s' "$(short $t)"; done; echo
fails=0
for c in $CRATES; do
  printf '%-14s' "$c"
  for t in $TARGETS; do
    r=$(grep -m1 "^$c $t " "$OUT/$c.txt" | cut -d' ' -f3-)
    case $r in OK) printf '%-10s' OK;; *) printf '%-10s' FAIL; fails=$((fails+1));; esac
  done; echo
done
if [ $fails -gt 0 ]; then echo; echo "failures ($fails):"; cat "$OUT"/*.txt | grep FAIL | sed 's/^/  /'; fi
echo "total cells: $(( $(echo $CRATES | wc -w) * 5 )), failed: $fails"
[ $fails -eq 0 ]
