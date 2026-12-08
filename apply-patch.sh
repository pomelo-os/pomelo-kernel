#!/bin/sh
# apply-patch.sh [--dry-run] [--partial] CHANGES_DIR LIVE_ROOT
# LIVE_ROOT = the live tree that contains pomelo/ pomelofs/ ... (e.g. /home/pake/kernel/pomelo); pomelo/arm64, pomelo/tools, pomelo/scripts are inside pomelo/.
# For every file in CHANGES_DIR/files.txt the live file must still equal the baseline (M, D) or not exist (A).
# Otherwise it is reported as CONFLICT and nothing is touched (exit 1), unless --partial: then only the
# conflict-free files are applied and the conflicting ones are left for a manual merge (see the .diff in parts/).
set -eu
DRY=0; PARTIAL=0
while :; do case "${1:-}" in --dry-run) DRY=1; shift;; --partial) PARTIAL=1; shift;; *) break;; esac; done
CH=${1:?usage: apply-patch.sh [--dry-run] [--partial] CHANGES_DIR LIVE_ROOT}; LIVE=${2:?live root}
[ -f "$CH/files.txt" ] || { echo "no $CH/files.txt" >&2; exit 2; }
CONF=0; OK=0; : > "${TMPDIR:-/tmp}/apply.$$"; TODO=${TMPDIR:-/tmp}/apply.$$; trap 'rm -f "$TODO"' EXIT
while read -r st sum f n; do
  p=$LIVE/$f
  case $st in
    M|D) if [ ! -f "$p" ]; then echo "CONFLICT  $f  (live file is gone; baseline $sum)"; CONF=$((CONF+1)); continue; fi
         cur=$(sha256sum < "$p" | cut -d' ' -f1)
         if [ "$cur" = "$sum" ]; then echo "ok        $st $f"; echo "$n" >> "$TODO"; OK=$((OK+1))
         else echo "CONFLICT  $f  (live sha256 ${cur%"${cur#????????????}"}.. != baseline ${sum%"${sum#????????????}"}..; changed here since the snapshot)"; CONF=$((CONF+1)); fi;;
    A)   if [ -e "$p" ]; then echo "CONFLICT  $f  (added file already exists live)"; CONF=$((CONF+1)); else echo "ok        A $f"; echo "$n" >> "$TODO"; OK=$((OK+1)); fi;;
  esac
done < "$CH/files.txt"
echo "apply-patch: $OK clean, $CONF conflict(s)"
if [ $CONF -gt 0 ] && [ $PARTIAL = 0 ]; then echo "apply-patch: refusing to apply (use --partial for the clean subset)"; exit 1; fi
[ $DRY = 1 ] && { echo "apply-patch: dry run, nothing changed"; exit 0; }
while read -r n; do patch -E -p1 -d "$LIVE" --no-backup-if-mismatch -s < "$CH/parts/$n.diff" || { echo "patch failed for part $n" >&2; exit 3; }; done < "$TODO"
echo "apply-patch: applied $OK file(s) to $LIVE"
[ $CONF -gt 0 ] && echo "apply-patch: $CONF conflicting file(s) NOT applied; merge by hand from $CH/parts/"
exit 0
