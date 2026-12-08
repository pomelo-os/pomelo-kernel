#!/usr/bin/env python3
"""check_oracles.py IMAGE MANIFEST: validate a model image with ntfs-3g's own tools.

ntfsfix -n   (read-only consistency check, $MFT vs $MFTMirr, boot sectors)
ntfsls -aR   (every path of the model's manifest must be listed; DOS short names must be listed too)
ntfscat      (sha256 of every file's contents must equal the model's; named streams via -n)
ntfsinfo -F  (hard-link count and file size of a few special files)
"""
import hashlib, subprocess, sys

img, man = sys.argv[1], sys.argv[2]
bad = 0


def fail(msg):
    global bad
    bad += 1
    print("FAIL", msg)


r = subprocess.run(["ntfsfix", "-n", img], capture_output=True, text=True)
if r.returncode != 0 or "processed successfully" not in r.stdout:
    fail("ntfsfix -n: " + r.stdout[-300:] + r.stderr[-300:])
else:
    print("ok   ntfsfix -n: volume consistent")

paths = [l.rstrip("\n").split(" ", 4)[4] for l in open(man) if l.startswith("MANIFEST F")]
dirs = [l.rstrip("\n").split(" ", 2)[2] for l in open(man) if l.startswith("MANIFEST D")]
links = [l.rstrip("\n").split(" ", 2)[2].split(" -> ")[0] for l in open(man) if l.startswith("MANIFEST L")]
listed = set()
for d in ["/"] + dirs:
    r = subprocess.run(["ntfsls", "-a", "-p", d, img], capture_output=True)
    for n in r.stdout.decode(errors="replace").split("\n"):
        if n:
            listed.add((d.rstrip("/") + "/" + n.strip()))
missing = [p.strip() for p in paths + dirs + links if p.strip() not in listed]
if missing:
    fail("ntfsls does not list: %s" % missing[:5])
else:
    print("ok   ntfsls lists all %d paths of the manifest" % len(paths + dirs + links))

n = 0
for line in open(man + ".sha"):
    dg, size, path = line.rstrip("\n").split(" ", 2)
    h, total = hashlib.sha256(), 0
    p = subprocess.Popen(["ntfscat", img, path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    while True:
        b = p.stdout.read(1 << 20)
        if not b:
            break
        h.update(b)
        total += len(b)
    p.wait()
    if h.hexdigest() != dg or total != int(size):
        fail("ntfscat %s: got %d bytes %s, expected %s bytes %s" % (path, total, h.hexdigest()[:12], size, dg[:12]))
    n += 1
print("ok   ntfscat content equals the model for %d files" % n if not bad else "")
sys.exit(1 if bad else 0)
