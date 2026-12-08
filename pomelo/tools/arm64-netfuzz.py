#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""Network ingress fuzzer for the arm64 kernel (ARP / IPv4 / ICMP / UDP / DHCP / TCP receive paths).

usage: arm64-netfuzz.py --image Image [--frames N] [--seed S] [--keep DIR]

QEMU runs `ktest m33 only=netin` with a virtio-net device whose backend is a UDP socket (-netdev socket: one frame
per datagram), so this script is the wire.  The guest configures 10.9.0.2 and listens on UDP 9999 / TCP 7777.  The
script sends N frames (deterministic for a seed): well-formed and mutated ARP, ICMP, UDP, DHCP replies, TCP
(stateless flag soup and real connections with in-window / out-of-window segments), fragments, bad lengths and
checksums, IP options.  Every 400 frames it sends a valid echo request: the guest has to answer (it is alive, the
receive thread is not stuck).  FAIL = kernel panic, no answer to the probe, no clean end.
"""
import argparse, importlib.util, os, random, re, socket, struct, subprocess, sys, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ut", os.path.join(ROOT, "tools", "arm64-user-test.py"))
ut = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ut)

HOST_MAC = bytes.fromhex("5254000000aa")
GUEST_MAC = bytes.fromhex("525400123456")
HOST_IP = bytes([10, 9, 0, 1])
GUEST_IP = bytes([10, 9, 0, 2])
BCAST = b"\xff" * 6
V = [0, 1, 2, 3, 7, 8, 14, 15, 16, 20, 28, 40, 60, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000]


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth(dst, src, ty, payload):
    return dst + src + struct.pack("!H", ty) + payload


def ip4(src, dst, proto, payload, ident=1, frag=0, ttl=64, opts=b"", tos=0, good=True):
    ihl = 5 + len(opts) // 4
    h = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, tos, ihl * 4 + len(payload), ident, frag, ttl, proto, 0, src, dst) + opts
    c = csum(h) if good else random.getrandbits(16)
    return h[:10] + struct.pack("!H", c) + h[12:] + payload


def udp(sp, dp, data, src=HOST_IP, dst=GUEST_IP, good=True):
    h = struct.pack("!HHHH", sp, dp, 8 + len(data), 0)
    c = csum(src + dst + struct.pack("!BBH", 0, 17, len(h) + len(data)) + h + data) if good else random.getrandbits(16)
    return h[:6] + struct.pack("!H", c or 0xFFFF) + data


def icmp(ty, code, rest, data, good=True):
    h = struct.pack("!BBH", ty, code, 0) + rest
    c = csum(h + data) if good else random.getrandbits(16)
    return h[:2] + struct.pack("!H", c) + h[4:] + data


def tcp(sp, dp, seq, ack, flags, win, data=b"", opts=b"", urg=0, src=HOST_IP, dst=GUEST_IP, good=True):
    doff = 5 + len(opts) // 4
    h = struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, doff << 4, flags, win, 0, urg) + opts
    c = csum(src + dst + struct.pack("!BBH", 0, 6, len(h) + len(data)) + h + data) if good else random.getrandbits(16)
    return h[:16] + struct.pack("!H", c) + h[18:] + data


def arp(op, sha, spa, tha, tpa):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, sha, spa, tha, tpa)


def dhcp(rng, xid=None):
    opts = b"\x35\x01" + bytes([rng.choice([1, 2, 3, 5, 6, 7, 8, 0, 255])])
    for _ in range(rng.randrange(6)):
        code = rng.choice([1, 3, 6, 15, 28, 51, 54, 58, 59, 255, 0, 53, 12, 43, 61])
        opts += bytes([code, rng.choice([0, 1, 4, 4, 8, 200, 255])]) + bytes(rng.randrange(256) for _ in range(rng.choice([0, 4, 4, 8, 20])))
    bootp = struct.pack("!BBBBIHHIIII", 2, 1, 6, 0, xid if xid is not None else rng.getrandbits(32), 0, 0, 0, 0x0A090002, 0, 0)
    bootp += GUEST_MAC + bytes(10) + bytes(192) + b"\x63\x82\x53\x63" + opts + b"\xff"
    return bootp[:rng.choice([len(bootp), len(bootp), 240, 100, 44, 8])]


def random_tcp_flags(rng):
    return rng.choice([0x02, 0x02, 0x10, 0x18, 0x11, 0x04, 0x14, 0x01, 0x29, 0x3F, 0x00, 0x12, 0x20, rng.getrandbits(8)])


def tcp_opts(rng):
    o = b""
    for _ in range(rng.randrange(5)):
        k = rng.choice([2, 3, 4, 5, 8, 1, 0, 30, 254])
        if k in (0, 1):
            o += bytes([k])
        else:
            n = rng.choice([2, 3, 4, 6, 10, 255, 0, 1])
            o += bytes([k, n]) + bytes(rng.randrange(256) for _ in range(max(0, min(n - 2, 8))))
    return o + b"\x01" * (-len(o) % 4)


def mutate(rng, f):
    f = bytearray(f)
    for _ in range(1 + rng.randrange(3)):
        k = rng.randrange(9)
        if k == 0 and f:
            f[rng.randrange(len(f))] ^= 1 << rng.randrange(8)
        elif k == 1 and f:
            f[rng.randrange(len(f))] = rng.randrange(256)
        elif k == 2 and len(f) > 14:
            o = rng.randrange(14, min(len(f), 14 + 60))
            v = rng.choice(V)
            n = rng.choice([1, 2, 4])
            f[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "big")[:len(f[o:o + n])] if len(f[o:o + n]) == n else f[o:o + n]
        elif k == 3:
            f = f[:rng.randrange(len(f) + 1)]
        elif k == 4:
            f += bytes(rng.randrange(256) for _ in range(rng.choice([1, 4, 100, 1500])))
        elif k == 5 and len(f) > 18:
            f[16:18] = struct.pack("!H", rng.choice(V) & 0xFFFF)  # IP total length
        elif k == 6 and len(f) > 15:
            f[14] = rng.choice([0x40, 0x41, 0x44, 0x4F, 0x45, 0x60, 0x00, 0xFF])  # version / ihl
        elif k == 7 and len(f) > 21:
            f[20:22] = struct.pack("!H", rng.choice([0x2000, 0x0001, 0x1FFF, 0x4000, 0x2001, 0x3FFF, 0x8000]))  # frag
        elif k == 8 and len(f) > 14 + 20 + 12:
            f[14 + 20 + 12] = rng.choice([0x00, 0x10, 0xF0, 0x50, 0xFF])  # tcp data offset
    return bytes(f)


class Wire:
    def __init__(self, hp, gp):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", hp))
        self.s.settimeout(0.05)
        self.peer = ("127.0.0.1", gp)
        self.rx = 0

    def send(self, f):
        if not f:
            return  # QEMU's UDP backend treats an empty datagram as the end of the connection and stops reading
        self.last = (getattr(self, 'last', []) + [f])[-40:]
        try:
            self.s.sendto(f, self.peer)
        except OSError:
            pass

    def recv_all(self, wait=0.0):
        out = []
        t0 = time.time()
        while True:
            try:
                f, _ = self.s.recvfrom(65536)
                out.append(f)
                self.rx += 1
            except socket.timeout:
                if time.time() - t0 >= wait:
                    return out
            except OSError:
                return out

    def probe(self, seq, timeout=4.0):
        """A valid echo request: True when the guest answers."""
        data = b"pomelo-probe-%d" % seq
        req = icmp(8, 0, struct.pack("!HH", 0xBEEF, seq & 0xFFFF), data)
        t0 = time.time()
        while time.time() - t0 < timeout:
            # the flood poisons the guest's ARP entry for us on purpose: restore it first (ARP trusts anybody)
            self.send(eth(GUEST_MAC, HOST_MAC, 0x0806, arp(2, HOST_MAC, HOST_IP, GUEST_MAC, GUEST_IP)))
            self.send(eth(GUEST_MAC, HOST_MAC, 0x0800, ip4(HOST_IP, GUEST_IP, 1, req)))
            for f in self.recv_all(0.25):
                if len(f) > 34 and f[12:14] == b"\x08\x00" and f[23] == 1 and f[34] == 0 and f[38:40] == b"\xbe\xef" and f[40:42] == struct.pack("!H", seq & 0xFFFF):
                    return True
                if len(f) > 14 and f[12:14] == b"\x08\x06":  # the guest asks who-has: answer
                    self.send(eth(GUEST_MAC, HOST_MAC, 0x0806, arp(2, HOST_MAC, HOST_IP, GUEST_MAC, GUEST_IP)))
        return False

    def tcp_session(self, rng):
        """A real connection to 7777, then segments around the window."""
        sp = 30000 + rng.randrange(1000)
        iss = rng.getrandbits(32)
        e = lambda seg: eth(GUEST_MAC, HOST_MAC, 0x0800, ip4(HOST_IP, GUEST_IP, 6, seg, ident=rng.getrandbits(16)))
        self.send(e(tcp(sp, 7777, iss, 0, 0x02, 8192, opts=b"\x02\x04\x05\xb4\x01\x03\x03\x07\x04\x02\x01\x01")))
        rseq = None
        for f in self.recv_all(0.3):
            if len(f) >= 54 and f[12:14] == b"\x08\x00" and f[23] == 6 and struct.unpack("!HH", f[34:38]) == (7777, sp) and f[47] & 0x12 == 0x12:
                rseq = struct.unpack("!I", f[38:42])[0]
        if rseq is None:
            return
        self.send(e(tcp(sp, 7777, iss + 1, rseq + 1, 0x10, 8192)))
        seq = iss + 1
        for _ in range(rng.randrange(1, 10)):
            kind = rng.randrange(8)
            data = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 100, 1400])))
            s = seq + rng.choice([0, 0, 0, -1, 1, 1 << 31, 0xFFFF, -0xFFFF, 0x7FFFFFFF])
            a = rseq + 1 + rng.choice([0, 0, 1, -1, 1 << 31, 100000, 0xFFFFFFFF])
            flags = [0x18, 0x10, 0x11, 0x04, 0x14, 0x01, 0x18, random_tcp_flags(rng)][kind]
            seg = tcp(sp, 7777, s, a, flags, rng.choice([0, 1, 8192, 65535]), data, opts=tcp_opts(rng) if rng.random() < 0.3 else b"", urg=rng.choice([0, 0, 5, 65535]))
            fr = e(seg)
            if rng.random() < 0.4:
                fr = mutate(rng, fr)
            self.send(fr)
            if kind in (0, 6):
                seq += len(data)
            self.recv_all(0.0)


KINDS = None


def one_frame(rng, w):
    k = rng.choice(KINDS) if KINDS else rng.randrange(14)
    e = lambda proto, p, **kw: eth(rng.choice([GUEST_MAC, GUEST_MAC, BCAST]), HOST_MAC, 0x0800, ip4(HOST_IP, rng.choice([GUEST_IP, GUEST_IP, GUEST_IP, bytes([255] * 4), bytes([127, 0, 0, 1]), bytes(4)]), proto, p, ident=rng.getrandbits(16), **kw))
    good = rng.random() < 0.7
    if k == 0:
        f = eth(rng.choice([GUEST_MAC, BCAST]), HOST_MAC, 0x0806, arp(rng.choice([1, 2, 3, 0, 255]), rng.choice([HOST_MAC, BCAST, bytes(6)]), rng.choice([HOST_IP, GUEST_IP, bytes(4)]), rng.choice([bytes(6), GUEST_MAC]), rng.choice([GUEST_IP, HOST_IP, bytes(4)])))
    elif k == 1:
        f = e(1, icmp(rng.choice([8, 8, 0, 3, 5, 11, 13, 17, rng.getrandbits(8)]), rng.choice([0, 1, 3, 255]), struct.pack("!HH", rng.getrandbits(16), rng.getrandbits(16)), bytes(rng.randrange(256) for _ in range(rng.choice([0, 8, 56, 1400, 1472])))), good=good)
    elif k == 2:
        f = e(17, udp(rng.choice([53, 67, 1234, 0]), rng.choice([9999, 9999, 68, 53, 0, 7, 1]), bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 100, 1400]))), good=good))
    elif k == 3:
        f = e(17, udp(67, 68, dhcp(rng), good=good))
    elif k == 4:
        f = e(6, tcp(rng.choice([80, 40000, 0, 7777]), rng.choice([7777, 7777, 7778, 0, 22]), rng.getrandbits(32), rng.getrandbits(32), random_tcp_flags(rng), rng.choice([0, 1, 65535, 8192]), bytes(rng.randrange(256) for _ in range(rng.choice([0, 0, 10, 1400]))), opts=tcp_opts(rng), good=good))
    elif k == 5:
        f = e(rng.choice([1, 6, 17]), bytes(rng.randrange(256) for _ in range(rng.choice([0, 4, 8, 20, 40, 1400]))), frag=rng.choice([0x2000, 0x2001, 0x00B9, 0x1FFF, 0x4000, 0x6000]))
    elif k == 6:
        f = e(rng.choice([1, 6, 17, 2, 47, 50, 89, 132, 255]), bytes(rng.randrange(256) for _ in range(rng.choice([0, 8, 40]))), opts=bytes(rng.randrange(256) for _ in range(rng.choice([4, 8, 40]))), ttl=rng.choice([0, 1, 64, 255]))
    elif k == 7:
        f = eth(rng.choice([GUEST_MAC, BCAST]), HOST_MAC, rng.choice([0x86DD, 0x8100, 0x8847, 0x88CC, 0x0842, rng.getrandbits(16)]), bytes(rng.randrange(256) for _ in range(rng.choice([0, 20, 46, 1500]))))
    elif k == 8:
        w.tcp_session(rng)
        return None
    else:
        f = eth(GUEST_MAC, HOST_MAC, 0x0800, bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 19, 20, 28, 60, 1500]))))
    if rng.random() < 0.6:
        f = mutate(rng, f)
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--frames", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep", default=None)
    ap.add_argument("--kinds", default=None, help="restrict the frame generators to these numbers (0-13), e.g. 0,1")
    ap.add_argument("--probe-every", type=int, default=400)
    a = ap.parse_args()
    global KINDS
    KINDS = [int(x) for x in a.kinds.split(",")] if a.kinds else None
    rng = random.Random(a.seed)
    random.seed(a.seed)
    case = ut.Case("netfuzz", "m33 only=netin iters=900", smp=2)
    cpio = ut.build_rootfs(case)
    hp = 20000 + (os.getpid() % 20000) * 2
    gp = hp + 1
    w = Wire(hp, gp)
    argv = [ut.QEMU, "-machine", "virt,gic-version=3", "-cpu", "max", "-smp", "2", "-m", "512M", "-nodefaults", "-display", "none",
            "-serial", "stdio", "-no-reboot", "-kernel", a.image, "-initrd", cpio, "-append", "init=/init arm64.log_unimpl -- m33 only=netin iters=900",
            "-netdev", f"socket,id=n0,udp=127.0.0.1:{hp},localaddr=127.0.0.1:{gp}", "-device", "virtio-net-device,netdev=n0"]
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = []
    threading.Thread(target=lambda: [out.append(c) for c in iter(lambda: os.read(p.stdout.fileno(), 65536), b"")], daemon=True).start()
    text = lambda: b"".join(out).decode(errors="replace").replace("\r", "")
    fail = None
    t0 = time.time()
    # wait for the guest: it answers an echo request once configured
    up = False
    while time.time() - t0 < 60 and p.poll() is None:
        if "netin: ready" in text() and w.probe(0, 3.0):
            up = True
            break
        time.sleep(0.5)
    if not up:
        fail = "the guest never answered an echo request (no network, or crashed at boot)"
    sent = 0
    seq = 1
    while not fail and sent < a.frames:
        f = one_frame(rng, w)
        if f is not None:
            w.send(f)
        sent += 1
        if sent % 50 == 0:
            w.recv_all(0.0)
        if sent % a.probe_every == 0:
            seq += 1
            if p.poll() is not None or re.search(r"PANIC|panicked", text()):
                fail = f"kernel panic after {sent} frames"
            elif not w.probe(seq):
                fail = f"no answer to the echo probe after {sent} frames (guest stuck or dead)"
    if not fail:
        w.send(eth(GUEST_MAC, HOST_MAC, 0x0800, ip4(HOST_IP, GUEST_IP, 17, udp(1, 9999, b"STOP"))))
        try:
            p.wait(timeout=40)
        except subprocess.TimeoutExpired:
            fail = "the guest did not end after STOP"
    if p.poll() is None:
        p.kill()
        p.wait()
    t = text()
    if re.search(r"PANIC|panicked", t):
        m = re.search(r"panicked at ([^\n]*)\n([^\n]*)", t)
        fail = fail or "kernel panic: " + (m.group(0).replace("\n", " ") if m else "")
    summ = re.search(r"^ktest: SUMMARY (\d+) passed, (\d+) failed$", t, re.M)
    if not fail and (not summ or int(summ.group(2)) != 0):
        fail = "guest summary missing or failed checks"
    done = re.search(r"netin: done[^\n]*", t)
    print(f"netfuzz: seed {a.seed}: {sent} frames sent in {time.time() - t0:.0f} s, {w.rx} frames received from the guest; {done.group(0) if done else 'guest did not report'}")
    if fail:
        print("netfuzz: FAIL: " + fail)
        for fr in w.last[-int(os.environ.get("NETFUZZ_DUMP", "0")):] if os.environ.get("NETFUZZ_DUMP") else []:
            print("  frame", len(fr), fr[:96].hex())
        if a.keep:
            os.makedirs(a.keep, exist_ok=True)
            open(os.path.join(a.keep, f"net-s{a.seed}.log"), "w").write(t)
        return 1
    print("netfuzz: ok (the guest answered every probe, ended cleanly)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
