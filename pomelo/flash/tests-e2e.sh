#!/bin/sh
# End-to-end checks of the built binary: compressed write to a file target, refusal of corrupt input before any write,
# a fake ESP ROM on a pseudo-terminal (written in Python, independent of the Rust simulator), and the browser API.
B=${B:-target/x86_64-unknown-linux-gnu/release/pomelo-flash}
S=${S:-$(mktemp -d)}
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
no() { echo "FAIL $1"; fail=$((fail+1)); }
head -c 6000000 /dev/urandom > "$S/raw.img"; (cat "$S/raw.img"; head -c 2000000 /dev/zero) > "$S/img"
xz -6 -c "$S/img" > "$S/img.xz"; gzip -6 -c "$S/img" > "$S/img.gz"
for z in xz gz; do
  truncate -s 10M "$S/t.dev"; dd if=/dev/zero of="$S/t.dev" bs=1M count=10 conv=notrunc 2>/dev/null
  if "$B" write "$S/img.$z" "$S/t.dev" --allow-file --confirm t.dev >"$S/o.txt" 2>&1 && cmp -n 8000000 "$S/img" "$S/t.dev" && grep -q "read-back sha256" "$S/o.txt" && grep -q "decodes cleanly" "$S/o.txt"; then ok "write .$z to file, prepass + readback"; else no "write .$z"; cat "$S/o.txt"; fi
done
# a corrupt .xz must be refused BEFORE the target is touched
python3 - "$S/img.xz" "$S/bad.xz" <<'P'
import sys
d=bytearray(open(sys.argv[1],'rb').read()); d[len(d)//2]^=0x40; open(sys.argv[2],'wb').write(d)
P
dd if=/dev/zero of="$S/t.dev" bs=1M count=10 2>/dev/null; before=$(sha256sum < "$S/t.dev")
if "$B" write "$S/bad.xz" "$S/t.dev" --allow-file --confirm t.dev >"$S/o.txt" 2>&1; then no "corrupt xz accepted"; else [ "$before" = "$(sha256sum < "$S/t.dev")" ] && ok "corrupt xz refused, target untouched" || no "target modified by corrupt image"; fi
# image bigger than target (compressed): refused after prepass, before writing
truncate -s 3M "$S/small.dev"; before=$(sha256sum < "$S/small.dev")
if "$B" write "$S/img.xz" "$S/small.dev" --allow-file --confirm small.dev >"$S/o.txt" 2>&1; then no "oversize accepted"; else [ "$before" = "$(sha256sum < "$S/small.dev")" ] && ok "oversize compressed image refused, target untouched" || no "oversize modified target"; fi
# verify command with compressed image
"$B" write "$S/img.xz" "$S/t.dev" --allow-file --confirm t.dev >/dev/null 2>&1
if "$B" verify "$S/img.xz" "$S/t.dev" 2>/dev/null | grep -q MATCH; then ok "verify compressed vs device: MATCH"; else no "verify"; fi
printf 'X' | dd of="$S/t.dev" bs=1 seek=3000000 conv=notrunc 2>/dev/null
"$B" verify "$S/img.xz" "$S/t.dev" 2>/dev/null | grep -q MISMATCH && ok "verify detects a flipped byte" || no "verify mismatch"

# ESP over a pty with an independent fake ROM
cat > "$S/fakerom.py" <<'P'
import os, pty, sys, struct, hashlib, tty, termios, select, time
m, s = pty.openpty(); tty.setraw(s)
print(os.ttyname(s), flush=True)
flash = bytearray(b'\xff' * (4 << 20)); begin = None; seq = 0; synced = False; log = []
def slip(p): return b'\xc0' + p.replace(b'\xdb', b'\xdb\xdd').replace(b'\xc0', b'\xdb\xdc') + b'\xc0'
def reply(op, data=b'', err=None):
    body = data + (bytes([1, err]) if err is not None else b'\x00\x00')
    os.write(m, slip(bytes([1, op]) + struct.pack('<HI', len(body), 0) + body))
def unslip(f): return f.replace(b'\xdb\xdc', b'\xc0').replace(b'\xdb\xdd', b'\xdb')
buf = b''; end = time.time() + 60
while time.time() < end:
    r, _, _ = select.select([m], [], [], 0.5)
    if not r: continue
    try: buf += os.read(m, 65536)
    except OSError: break
    while True:
        a = buf.find(b'\xc0')
        if a < 0: break
        b = buf.find(b'\xc0', a + 1)
        if b < 0: break
        raw = buf[a+1:b]; buf = buf[b+1:]
        if not raw: continue
        f = unslip(raw)
        if f[0] != 0: continue
        op = f[1]; size, chk = struct.unpack('<HI', f[2:8]); d = f[8:]
        if op == 8:
            synced = True
            for _ in range(3): reply(8)
        elif not synced: reply(op, err=7)
        elif op in (0x0d, 0x0b, 0x0f, 4): reply(op); (op == 4) and open(sys.argv[1], 'wb').write(flash)
        elif op == 2:
            n, blocks, bs, off, enc = struct.unpack('<IIIII', d); begin = (off, blocks, bs); seq = 0; e_ = min(len(flash), (off + n + 4095) & ~4095); flash[off:e_] = b'\xff' * (e_ - off); reply(op)
        elif op == 3:
            ln, sq, _, _ = struct.unpack('<IIII', d[:16]); pl = d[16:]
            x = 0xef
            for c in pl: x ^= c
            if x != chk or sq != seq: reply(op, err=7); continue
            o = begin[0] + sq * begin[2]; flash[o:o + len(pl)] = pl; seq += 1; reply(op)
        elif op == 0x13:
            o, n, _, _ = struct.unpack('<IIII', d); reply(op, hashlib.md5(flash[o:o + n]).hexdigest().encode())
        else: reply(op, err=5)
        if op == 4: sys.exit(0)
P
head -c 20000 /dev/urandom > "$S/boot.bin"; head -c 3000 /dev/urandom > "$S/pt.bin"; head -c 90000 /dev/urandom > "$S/app.bin"
python3 "$S/fakerom.py" "$S/flash.out" > "$S/pty.name" & rompid=$!
sleep 1; PTY=$(head -1 "$S/pty.name")
if timeout 60 "$B" esp --port "$PTY" --baud 115200 --reset none 0x2000 "$S/boot.bin" 0x8000 "$S/pt.bin" 0x10000 "$S/app.bin" >"$S/esp.txt" 2>&1; then
  wait $rompid
  if cmp -n 20000 "$S/boot.bin" "$S/flash.out" -i 0:0x2000 >/dev/null 2>&1 && cmp -n 3000 "$S/pt.bin" "$S/flash.out" -i 0:0x8000 >/dev/null 2>&1 && cmp -n 90000 "$S/app.bin" "$S/flash.out" -i 0:0x10000 >/dev/null 2>&1; then ok "esp over pty: 3 regions written, MD5 verified, flash image identical"; else no "esp flash content"; fi
else no "esp command"; cat "$S/esp.txt"; kill $rompid 2>/dev/null; fi

# Browser API
"$B" serve --allow-file > "$S/serve.txt" 2>&1 & srv=$!
sleep 1; URL=$(grep -o 'http://127.0.0.1:[0-9]*/?t=[0-9a-f]*' "$S/serve.txt" | head -1); HP=$(echo "$URL" | sed 's|http://||;s|/.*||'); TOK=${URL##*t=}; BASE=${URL%%/?t=*}
c() { curl -s -o "$S/r.txt" -w '%{http_code}' "$@"; }
[ "$(c "$BASE/api/disks")" = 403 ] && ok "api without token refused" || no "no-token"
[ "$(c -H "X-Token: wrong" "$BASE/api/disks")" = 403 ] && ok "api with wrong token refused" || no "wrong token"
[ "$(c -H "X-Token: $TOK" -H "Host: evil.example:80" "$BASE/api/disks")" = 403 ] && ok "foreign Host header refused (DNS rebinding)" || no "host check"
[ "$(c -H "X-Token: $TOK" "$BASE/api/disks")" = 200 ] && ok "disks listed" || no "disks"
[ "$(c -X POST -H "X-Token: $TOK" -H "Content-Type: text/plain" -d '{}' "$BASE/api/write")" = 403 ] && ok "POST without JSON content type refused" || no "ctype"
[ "$(c "$BASE/?t=$TOK")" = 200 ] && grep -q "pomelo-flash" "$S/r.txt" && ok "page served" || no "page"
rm -f "$S/w.dev"; truncate -s 10M "$S/w.dev"
[ "$(c -X POST -H "X-Token: $TOK" -H "Content-Type: application/json" -d "{\"image\":\"$S/img.xz\",\"device\":\"$S/w.dev\",\"confirm\":\"nope\"}" "$BASE/api/write")" = 200 ] && sleep 3
curl -s -H "X-Token: $TOK" "$BASE/api/job" > "$S/j.txt"; grep -q '"state":"error"' "$S/j.txt" && grep -q "confirmation did not match" "$S/j.txt" && ok "wrong confirmation: job fails, nothing written" || { no "wrong confirm"; cat "$S/j.txt"; }
[ "$(c -X POST -H "X-Token: $TOK" -H "Content-Type: application/json" -d "{\"image\":\"$S/img.xz\",\"device\":\"$S/w.dev\",\"confirm\":\"w.dev\"}" "$BASE/api/write")" = 200 ] && ok "write job accepted" || no "write job"
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do sleep 1; curl -s -H "X-Token: $TOK" "$BASE/api/job" > "$S/j.txt"; grep -q '"running":false' "$S/j.txt" && break; done
grep -q '"state":"done"' "$S/j.txt" && cmp -n 8000000 "$S/img" "$S/w.dev" && ok "browser write job finished, device identical" || { no "browser write"; cat "$S/j.txt"; }
kill $srv 2>/dev/null
echo "e2e: $pass passed, $fail failed"; [ "$fail" = 0 ]
