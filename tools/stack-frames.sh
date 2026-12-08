#!/usr/bin/env bash
# Largest stack frames per crate on riscv32imc (release, opt-level 2): compiles each crate to assembly and reads the
# `addi sp, sp, -N` of every function prologue.  A frame is one function's own locals + saved registers; the worst-case
# stack of a call chain is the sum along the chain (see docs/RV32-PORTABILITY.md).  Usage: tools/stack-frames.sh [crate...] [-n TOP]
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); TOP=5
CR=${*:-bt-hci cred-core emmc-proto fuse-proto h264-dec i2c-core ir-decode jpeg-dec netlimit nmea ntfs-ro pomelofs sd-proto squashfs-ro touch-proto tpm2 wifi-fullmac}
for c in $CR; do
  d=$ROOT/tgt/asm/$c; mkdir -p "$d"; rm -f "$d"/*.s
  (cd "$ROOT/$c" && CARGO_TARGET_DIR=$d cargo rustc --offline --release --lib --target riscv32imc-unknown-none-elf -q -- --emit=asm -C codegen-units=1 -C overflow-checks=on >/dev/null 2>&1) || { echo "$c: build failed"; continue; }
  s=$(ls -S "$d"/riscv32imc-unknown-none-elf/release/deps/*.s | head -1)
  python3 - "$c" "$s" "$TOP" <<'PY'
import re,sys,subprocess
c,s,top=sys.argv[1],sys.argv[2],int(sys.argv[3])
fr={};cnt={};cur=None
for l in open(s):
    m=re.match(r'^([A-Za-z_\.\$][\w\.\$]*):',l)
    if m and not m.group(1).startswith('.L'): cur=m.group(1); continue
    if cur and cur not in fr:
        m=re.search(r'addi\s+sp, sp, -(\d+)',l)
        if m: fr[cur]=int(m.group(1)); cnt[cur]=0
    elif cur and cur in fr and cnt.get(cur,99)<24:
        # frames above 2047 bytes are allocated with several addi (or li+sub): add the consecutive prologue adjustments
        cnt[cur]+=1
        m=re.search(r'addi\s+sp, sp, -(\d+)',l)
        if m: fr[cur]+=int(m.group(1))
        m=re.search(r'sub\s+sp, sp, (\w+)',l)
def dm(n):
    try: return subprocess.run(['rustfilt'],input=n,capture_output=True,text=True).stdout.strip() or n
    except Exception: return n
items=sorted(fr.items(),key=lambda x:-x[1])[:top]
print(f"{c}: " + "; ".join(f"{v}B {re.sub(r'17h[0-9a-f]{16}E$','',k)[-60:]}" for k,v in items) if items else f"{c}: no frames")
PY
done
