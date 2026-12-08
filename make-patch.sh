#!/bin/sh
# make-patch.sh EDITED_TREE [OUTDIR]
# EDITED_TREE = the edited pomelo-src directory. Compares its source files with the pristine baseline
# (baseline-src.tar.zst, verified against BASELINE.sha256) and writes OUTDIR (default ./pomelo-changes-<date>):
#   changes.patch  unified diff (a/ b/ paths relative to pomelo-src)    files.txt  "M|A|D <baseline-sha256|-> <path>"
#   parts/N.diff   one diff per file (used by apply-patch.sh)
# Covers the 10 crate dirs, which includes pomelo/arm64 (aarch64 kernel + its host tests), pomelo/tools (the arm64 build/test subset) and pomelo/scripts.
# Ignored: target*/ vendor/ build/ out/ initramfs/ frozen/ __pycache__ .git, *.o *.log *.pyc *.key *.pem *.csr and bundle tooling at the top level.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ED=$(cd "${1:?usage: make-patch.sh EDITED_TREE [OUTDIR]}" && pwd)
OUT=${2:-./pomelo-changes-$(date +%F)}
[ -e "$OUT" ] && { echo "make-patch: $OUT exists, refusing to overwrite" >&2; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
zstd -dc "$HERE/baseline-src.tar.zst" | tar -x -C "$TMP"
BASE=$TMP/pomelo-src
( cd "$BASE" && sha256sum -c --quiet "$HERE/BASELINE.sha256" ) || { echo "make-patch: baseline-src.tar.zst does not match BASELINE.sha256" >&2; exit 1; }
CRATES="pomelo jpeg-dec h264-dec pomelofs lvm2 tpm2 partparse ntfs-ro hfsplus-ro btrfs-ro squashfs-ro iso9660-ro nmea ir-decode bt-hci i2c-core touch-proto wifi-fullmac sd-proto emmc-proto cred-core netlimit esp32 nor-flash rv32 tools"
list() { ( cd "$1" && for c in $CRATES; do [ -d $c ] && find $c \( -name 'target*' -o -name build -o -name .git -o -name vendor -o -name __pycache__ \) -prune -o -type f ! -name '*.o' ! -name '*.log' ! -name '*.key' ! -name '*.pem' ! -name '*.csr' ! -name '*.pyc' ! -name '*.orig' ! -name '*.rej' -print; done ) | sort; }
list "$BASE" > "$TMP/b.lst"; list "$ED" > "$TMP/e.lst"
sort -u "$TMP/b.lst" "$TMP/e.lst" > "$TMP/all.lst"
mkdir -p "$OUT/parts"; : > "$OUT/files.txt"; : > "$OUT/changes.patch"; N=0
while IFS= read -r f; do
  if [ -f "$BASE/$f" ] && [ -f "$ED/$f" ]; then cmp -s "$BASE/$f" "$ED/$f" && continue; st=M
  elif [ -f "$BASE/$f" ]; then st=D; else st=A; fi
  if [ $st = M ] && ! grep -Iq . "$ED/$f" && [ -s "$ED/$f" ]; then echo "make-patch: BINARY change not representable: $f (copy by hand)" >&2; continue; fi
  N=$((N+1)); sum=-; [ $st != A ] && sum=$(sha256sum < "$BASE/$f" | cut -d' ' -f1)
  PD=$(printf '%s/parts/%d.diff' "$OUT" $N)
  # diff -N treats a missing side as empty
  A=$BASE/$f; Bf=$ED/$f; [ $st = D ] && Bf=/dev/null; [ $st = A ] && A=/dev/null
  { echo "diff -ruN a/$f b/$f"; diff -u --label "a/$f" --label "b/$f" "$A" "$Bf" || true; } > "$PD"
  cat "$PD" >> "$OUT/changes.patch"
  echo "$st $sum $f $N" >> "$OUT/files.txt"
done < "$TMP/all.lst"
echo "make-patch: $N changed file(s) -> $OUT"; cut -d' ' -f1,3 "$OUT/files.txt"
