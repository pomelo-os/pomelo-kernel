#!/bin/sh
# Decompresses xz/gzip files made by the real xz and gzip tools and compares with the original.
set -e
B=${B:-target/x86_64-unknown-linux-gnu/release/pomelo-flash}
S=${S:-$(mktemp -d)}
[ -f "$S/mix" ] || python3 - "$S" <<'P'
import os,sys,random
random.seed(1)
with open(sys.argv[1]+"/mix","wb") as f:
    for i in range(40):
        f.write(os.urandom(300000)); f.write((b"pomelo os rv64 flash test line %d\n" % i)*20000); f.write(bytes(200000))
P
pass=0; fail=0
t() { # name, compressed file
  if "$B" cat "$2" > "$S/dec.out" 2> "$S/dec.err" && cmp -s "$S/dec.out" "$S/mix"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi
}
for l in 0 1 3 6 9; do xz -T1 -$l -c "$S/mix" > "$S/m.xz"; t "xz -$l (crc64)" "$S/m.xz"; done
xz -6 --check=crc32  -c "$S/mix" > "$S/m.xz"; t "xz crc32" "$S/m.xz"
xz -6 --check=sha256 -c "$S/mix" > "$S/m.xz"; t "xz sha256" "$S/m.xz"
xz -6 --check=none   -c "$S/mix" > "$S/m.xz"; t "xz no check" "$S/m.xz"
xz -6 -T4 --block-size=3000000 -c "$S/mix" > "$S/m.xz"; t "xz multi-block" "$S/m.xz"
xz -6 --lzma2=lc=0,lp=2,pb=0 -c "$S/mix" > "$S/m.xz"; t "xz lc0 lp2 pb0" "$S/m.xz"
xz -6 --lzma2=lc=4,lp=0,pb=4 -c "$S/mix" > "$S/m.xz"; t "xz lc4 pb4" "$S/m.xz"
xz -9e -c "$S/mix" > "$S/m.xz"; t "xz -9e" "$S/m.xz"
cat "$S/m.xz" "$S/m.xz" > "$S/mm.xz"; cat "$S/mix" "$S/mix" > "$S/mix2"
if "$B" cat "$S/mm.xz" > "$S/dec.out" && cmp -s "$S/dec.out" "$S/mix2"; then echo "PASS two concatenated streams"; pass=$((pass+1)); else echo "FAIL concat"; fail=$((fail+1)); fi
: | xz -c > "$S/e.xz"; "$B" cat "$S/e.xz" > "$S/dec.out" && [ "$(wc -c < "$S/dec.out")" = 0 ] && { echo "PASS empty"; pass=$((pass+1)); } || { echo "FAIL empty"; fail=$((fail+1)); }
for l in 1 6 9; do gzip -$l -c "$S/mix" > "$S/m.gz"; t "gzip -$l" "$S/m.gz"; done
# corruption must be reported, never silently accepted
xz -6 -c "$S/mix" > "$S/m.xz"; sz=$(stat -c %s "$S/m.xz")
for off in 100 $((sz/3)) $((sz/2)) $((sz-40)); do
  python3 - "$S/m.xz" "$S/bad.xz" $off <<'P'
import sys
d=bytearray(open(sys.argv[1],'rb').read()); d[int(sys.argv[3])]^=0x10; open(sys.argv[2],'wb').write(d)
P
  if "$B" cat "$S/bad.xz" >/dev/null 2>&1; then echo "FAIL corruption at $off accepted"; fail=$((fail+1)); else echo "PASS corruption at $off rejected"; pass=$((pass+1)); fi
done
head -c $((sz/2)) "$S/m.xz" > "$S/t.xz"
if "$B" cat "$S/t.xz" >/dev/null 2>&1; then echo "FAIL truncated accepted"; fail=$((fail+1)); else echo "PASS truncated rejected"; pass=$((pass+1)); fi
echo "xz/gzip tests: $pass passed, $fail failed"
[ "$fail" = 0 ]
