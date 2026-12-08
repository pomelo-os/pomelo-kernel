# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
"""Host side of the ktest group m30 (network DoS hardening) of tools/arm64-user-test.py.

Two modes:

* "l2": the guest's virtio-net is connected to a UDP socket pair of QEMU (`-netdev dgram`), and this file is the other end
  of the "wire": a tiny Ethernet/IP/TCP/UDP/ICMP/ARP speaker that can forge frames from any source address.  It plays
  the gateway 10.0.2.2, answers ARP, and runs the load generators on request from the guest (UDP datagram "phase NAME"
  to 10.0.2.2:9000; the answer "done NAME k=v ..." goes to 10.0.2.15:9001).  This is a test load generator for the
  guest's own stack on a private loopback socket, nothing else.
* "perf": QEMU user networking; TCP sink/source and UDP echo servers on 127.0.0.1 (the guest sees them as 10.0.2.2) for the
  before/after throughput and latency numbers.
"""
import collections
import os
import queue
import random
import socket
import struct
import threading
import time

GUEST_IP = 0x0A00020F
GW_IP = 0x0A000202
GUEST_MAC = bytes.fromhex("525400123456")
PEER_MAC = bytes.fromhex("52550a000202")


def ip4(s):
    return struct.unpack("!I", socket.inet_aton(s))[0]


def csum(b):
    if len(b) & 1:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def eth(dst, src, ty, payload):
    return dst + src + struct.pack("!H", ty) + payload


def ip_pkt(src, dst, proto, payload, ttl=64, frag=0, ident=1):
    h = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(payload), ident, frag, ttl, proto, 0, src, dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def tcp_seg(src, dst, sport, dport, seq, ack, flags, data=b"", window=65535, mss=None):
    opt = struct.pack("!BBH", 2, 4, mss) if mss else b""
    off = (20 + len(opt)) // 4
    h = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off << 4, flags, window, 0, 0) + opt
    pseudo = struct.pack("!IIBBH", src, dst, 0, 6, len(h) + len(data))
    c = csum(pseudo + h + data)
    return h[:16] + struct.pack("!H", c) + h[18:] + data


def udp_dgram(src, dst, sport, dport, data):
    h = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    pseudo = struct.pack("!IIBBH", src, dst, 0, 17, 8 + len(data))
    c = csum(pseudo + h + data) or 0xFFFF
    return h[:6] + struct.pack("!H", c) + data


def icmp_echo(ident, seq, payload=b"x" * 32, ty=8):
    h = struct.pack("!BBHHH", ty, 0, 0, ident, seq) + payload
    return h[:2] + struct.pack("!H", csum(h)) + h[4:]


def arp_pkt(op, sha, spa, tha, tpa):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + struct.pack("!I", spa) + tha + struct.pack("!I", tpa)


FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


class Flow:
    """A TCP connection the peer holds with the guest's server, from a forged source address."""

    def __init__(self, peer, srcip, sport, dport=7777):
        self.p, self.srcip, self.sport, self.dport = peer, srcip, sport, dport
        self.q = queue.Queue()
        self.isn = random.getrandbits(32)
        self.snd = (self.isn + 1) & 0xFFFFFFFF
        self.rcv = 0
        peer.flows[(srcip, sport)] = self

    def tx(self, flags, data=b"", seq=None, ack=None):
        s = self.snd if seq is None else seq
        a = self.rcv if ack is None else ack
        self.p.send_ip(self.srcip, GUEST_IP, 6, tcp_seg(self.srcip, GUEST_IP, self.sport, self.dport, s, a, flags, data))

    def connect(self, tries=6, timeout=1.0):
        for _ in range(tries):
            self.p.send_ip(self.srcip, GUEST_IP, 6, tcp_seg(self.srcip, GUEST_IP, self.sport, self.dport, self.isn, 0, SYN, mss=1460))
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                try:
                    f = self.q.get(timeout=max(0.01, end - time.monotonic()))
                except queue.Empty:
                    break
                if f["flags"] & (SYN | ACK) == (SYN | ACK) and f["ack"] == (self.isn + 1) & 0xFFFFFFFF:
                    self.rcv = (f["seq"] + 1) & 0xFFFFFFFF
                    self.tx(ACK)
                    return True
                if f["flags"] & RST:
                    return False
        return False

    def send(self, data):
        self.tx(PSH | ACK, data)
        self.snd = (self.snd + len(data)) & 0xFFFFFFFF

    def recv(self, timeout=3.0):
        """Next data from the guest ('' on a pure ACK is skipped); returns bytes, b'RST', or None on timeout."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                f = self.q.get(timeout=max(0.01, end - time.monotonic()))
            except queue.Empty:
                return None
            if f["flags"] & RST:
                return b"RST"
            if f["data"]:
                if f["seq"] == self.rcv:
                    self.rcv = (self.rcv + len(f["data"])) & 0xFFFFFFFF
                self.tx(ACK)
                return f["data"]
        return None

    def close(self):
        self.tx(FIN | ACK)
        self.snd = (self.snd + 1) & 0xFFFFFFFF
        time.sleep(0.2)
        self.p.flows.pop((self.srcip, self.sport), None)


class L2Peer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.peer_port = self.sock.getsockname()[1]
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t.bind(("127.0.0.1", 0))
        self.qemu_port = t.getsockname()[1]
        t.close()
        self.sock.settimeout(0.2)
        self.stop = False
        self.flows = {}
        self.cnt = collections.Counter()
        self.arp_seen = []
        self.ctl = queue.Queue()
        self.errors = []
        self.log = []
        self.guest_mac_seen = False
        self.probes = collections.defaultdict(int)
        self.probe_answer = set()
        self.lock = threading.Lock()
        threading.Thread(target=self.rx_loop, daemon=True).start()
        threading.Thread(target=self.ctl_loop, daemon=True).start()

    # ---- QEMU command line
    def qemu_args(self):
        return ["-netdev", f"dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port={self.qemu_port},remote.type=inet,remote.host=127.0.0.1,remote.port={self.peer_port}",
                "-device", "virtio-net-device,netdev=n0,mac=" + ":".join("%02x" % b for b in GUEST_MAC)]

    # ---- wire
    def send_frame(self, f):
        try:
            self.sock.sendto(f, ("127.0.0.1", self.qemu_port))
        except OSError:
            pass

    def send_ip(self, src, dst, proto, payload, ttl=64, frag=0, dmac=GUEST_MAC, ident=1):
        self.send_frame(eth(dmac, PEER_MAC, 0x0800, ip_pkt(src, dst, proto, payload, ttl, frag, ident)))

    def say(self, text):
        self.send_ip(GW_IP, GUEST_IP, 17, udp_dgram(GW_IP, GUEST_IP, 9000, 9001, text.encode()))

    def rx_loop(self):
        while not self.stop:
            try:
                f = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(f) < 14:
                continue
            ty = struct.unpack("!H", f[12:14])[0]
            if ty == 0x0806 and len(f) >= 42:
                op, = struct.unpack("!H", f[20:22])
                spa = struct.unpack("!I", f[28:32])[0]
                tpa = struct.unpack("!I", f[38:42])[0]
                if op == 1 and (tpa >> 8) == (GW_IP >> 8) and tpa != GUEST_IP and spa == GUEST_IP:
                    self.guest_mac_seen = True
                    # the peer owns every address of 10.0.2.0/24 (gateway and the forged "legitimate" clients)
                    self.send_frame(eth(f[6:12], PEER_MAC, 0x0806, arp_pkt(2, PEER_MAC, tpa, f[6:12], spa)))
                    self.cnt["arp_req_for_gw"] += 1
                elif op == 2:
                    self.cnt["arp_reply"] += 1
                elif op == 1:
                    self.cnt["arp_req_other"] += 1
            elif ty == 0x0800 and len(f) >= 34:
                self.rx_ip(f[14:])

    def rx_ip(self, p):
        p = p[:struct.unpack("!H", p[2:4])[0]]  # drop the Ethernet padding
        ihl = (p[0] & 15) * 4
        proto = p[9]
        src, dst = struct.unpack("!II", p[12:20])
        b = p[ihl:]
        if proto == 17 and len(b) >= 8:
            dport = struct.unpack("!H", b[2:4])[0]
            if dport == 9000:
                self.ctl.put(b[8:].decode(errors="replace"))
            elif dport == 9002:  # UDP echo for the sanity test
                self.send_ip(GW_IP, src, 17, udp_dgram(GW_IP, src, 9002, struct.unpack("!H", b[0:2])[0], b[8:]))
        elif proto == 1 and len(b) >= 8:
            if b[0] == 0:
                self.cnt["echo_reply"] += 1
                self.cnt["echo_reply_to_%08x" % dst] += 1
        elif proto == 6 and len(b) >= 20:
            sport, dport, seq, ack, off, flags, win = struct.unpack("!HHIIBBH", b[:16])
            off = (off >> 4) * 4
            seg = {"flags": flags, "seq": seq, "ack": ack, "data": b[off:], "sport": sport, "dport": dport, "dst": dst, "src": src}
            fl = self.flows.get((dst, dport))
            if flags & RST:
                self.cnt["rst"] += 1
            elif flags & (SYN | ACK) == (SYN | ACK):
                self.cnt["synack"] += 1
            elif flags & ACK and not seg["data"]:
                self.cnt["pure_ack"] += 1
            if fl is not None:
                fl.q.put(seg)
                self.probes[(dst, dport)] += 1 if (flags & ACK and not seg["data"] and not flags & (SYN | FIN | RST)) else 0
                if (dst, dport) in self.probe_answer and flags & ACK and not seg["data"]:
                    # answer a keepalive probe (seq = snd_nxt - 1): ACK with the next expected sequence number
                    fl.tx(ACK)

    # ---- control from the guest
    def ctl_loop(self):
        while not self.stop:
            try:
                m = self.ctl.get(timeout=0.3)
            except queue.Empty:
                continue
            w = m.split()
            if not w:
                continue
            if w[0] == "hello":
                self.say("hi")
            elif w[0] == "phase" and len(w) >= 2:
                fn = getattr(self, "phase_" + w[1], None)
                try:
                    res = fn(*w[2:]) if fn else {"error": "nophase"}
                except Exception as e:  # report instead of hanging the guest
                    res = {"error": "exception_%s" % type(e).__name__}
                    self.errors.append(f"phase {w[1]}: {e!r}")
                self.log.append((w[1], res))
                self.say("done %s %s" % (w[1], " ".join(f"{k}={v}" for k, v in res.items())))

    def settle(self, quiet=1.0, limit=60.0):
        """Wait until the guest has stopped answering (no response counter moved for `quiet` s); returns the time of the last
        response.  The guest may still be digesting the flood after the last frame was sent, so rate budgets are computed
        from the first frame to the last response, not to the end of sending."""
        keys = ("rst", "pure_ack", "echo_reply", "arp_reply", "synack")
        snap = tuple(self.cnt[k] for k in keys)
        last = time.monotonic()
        end = last + limit
        while time.monotonic() < end:
            time.sleep(0.1)
            now = tuple(self.cnt[k] for k in keys)
            if now != snap:
                snap, last = now, time.monotonic()
            elif time.monotonic() - last >= quiet:
                break
        return last

    def blast(self, frames, pace=200):
        """Send frames in bursts with a short pause so the host socket buffers are not the bottleneck."""
        for i, f in enumerate(frames):
            self.send_frame(f)
            if i % pace == pace - 1:
                time.sleep(0.01)

    def legit_conn(self, i, srcip=ip4("10.0.2.50")):
        fl = Flow(self, srcip, 20000 + i)
        t0 = time.monotonic()
        ok = fl.connect(tries=8, timeout=1.0)
        if ok:
            fl.send(b"hello")
            r = fl.recv(5.0)
            ok = r == b"olleh"
            fl.close()
        else:
            self.flows.pop((srcip, 20000 + i), None)
        return ok, time.monotonic() - t0

    # ---- phases
    def phase_synflood(self, nflood="4000", nlegit="20"):
        nflood, nlegit = int(nflood), int(nlegit)
        c0 = self.cnt["synack"]
        frames = []
        for i in range(nflood):
            src = ip4("10.9.0.1") + (i % 4000)  # up to 4000 distinct forged source addresses
            frames.append(eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(src, GUEST_IP, 6, tcp_seg(src, GUEST_IP, 1024 + i % 60000, 7777, random.getrandbits(32), 0, SYN, mss=1460))))
        t0 = time.monotonic()
        th = threading.Thread(target=self.blast, args=(frames, 100))
        th.start()
        time.sleep(1.0)  # let the SYN queue fill before the legitimate clients come
        ok, lat = 0, []
        for i in range(nlegit):
            r, dt = self.legit_conn(i)
            ok += r
            lat.append(dt)
            time.sleep(0.05)
        th.join()
        el = time.monotonic() - t0
        lat.sort()
        return {"flood_sent": nflood, "sources": min(nflood, 4000), "legit_ok": ok, "legit_total": nlegit, "synacks": self.cnt["synack"] - c0,
                "lat_med_ms": int(lat[len(lat) // 2] * 1000), "lat_max_ms": int(lat[-1] * 1000), "secs": "%.1f" % el}

    def phase_closedport(self, n="2000"):
        n = int(n)
        r0 = self.cnt["rst"]
        frames = []
        for i in range(n):
            src = ip4("10.8.0.1") + (i % 60)
            if i % 4:
                seg = tcp_seg(src, GUEST_IP, 3000 + i % 1000, 9999, random.getrandbits(32), 0, SYN)
            else:
                seg = tcp_seg(src, GUEST_IP, 3000 + i % 1000, 9999, random.getrandbits(32), random.getrandbits(32), ACK, b"junk")
            frames.append(eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(src, GUEST_IP, 6, seg)))
        t0 = time.monotonic()
        self.blast(frames, 100)
        el = self.settle() - t0
        got = self.cnt["rst"] - r0
        # one polite client after the bucket refilled still gets its RST
        time.sleep(2.0)
        r1 = self.cnt["rst"]
        src = ip4("10.8.1.1")
        self.send_ip(src, GUEST_IP, 6, tcp_seg(src, GUEST_IP, 4000, 9999, 1, 0, SYN))
        time.sleep(0.5)
        return {"sent": n, "rst_seen": got, "secs": "%.2f" % el, "budget": 100 + int(1.5 * 200 * (el + 0.3)) + 5, "late_rst": self.cnt["rst"] - r1}

    def phase_rfc5961(self):
        res = {}
        fl = Flow(self, ip4("10.0.2.60"), 21000)
        if not fl.connect():
            return {"error": "connect"}
        fl.send(b"hello")
        res["first"] = int(fl.recv(5.0) == b"olleh")
        # in-window but not exact RST: must not reset (challenge ACK); out-of-window RST: ignored
        a0 = self.cnt["pure_ack"]
        fl.tx(RST, seq=(fl.snd + 1000) & 0xFFFFFFFF, ack=0)
        fl.tx(RST, seq=(fl.snd + 0x40000000) & 0xFFFFFFFF, ack=0)
        fl.tx(SYN, seq=(fl.snd + 5) & 0xFFFFFFFF)  # SYN in a synchronized state
        time.sleep(0.5)
        res["challenge_acks"] = self.cnt["pure_ack"] - a0
        fl.send(b"hello")
        res["alive_after_bad_rst_syn"] = int(fl.recv(5.0) == b"olleh")
        # ACK flood with acknowledgements for data never sent
        a0 = self.cnt["pure_ack"]
        frames = [eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(fl.srcip, GUEST_IP, 6, tcp_seg(fl.srcip, GUEST_IP, fl.sport, fl.dport, fl.snd, (random.getrandbits(32)), ACK))) for _ in range(3000)]
        t0 = time.monotonic()
        self.blast(frames, 100)
        el = self.settle() - t0
        res["ackflood_sent"] = 3000
        res["ackflood_replies"] = self.cnt["pure_ack"] - a0
        res["ackflood_budget"] = 100 + int(1.5 * 100 * (el + 0.3)) + 5
        time.sleep(1.0)
        fl.send(b"hello")
        res["alive_after_ackflood"] = int(fl.recv(5.0) == b"olleh")
        # the exact RST kills it
        fl.tx(RST, seq=fl.snd)
        time.sleep(0.5)
        self.flows.pop((fl.srcip, fl.sport), None)
        return res

    def phase_icmp(self):
        res = {}
        # 1. one source floods echo requests
        src = ip4("10.0.2.70")
        e0 = self.cnt["echo_reply"]
        frames = [eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(src, GUEST_IP, 1, icmp_echo(7, i))) for i in range(1500)]
        t0 = time.monotonic()
        self.blast(frames, 100)
        el = self.settle() - t0
        res["one_src_sent"] = 1500
        res["one_src_replies"] = self.cnt["echo_reply"] - e0
        res["one_src_budget"] = 10 + int(1.5 * 10 * (el + 0.3)) + 3
        # 2. many sources
        time.sleep(6.0)  # let the global bucket refill
        e0 = self.cnt["echo_reply"]
        frames = [eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(ip4("10.7.0.1") + i % 500, GUEST_IP, 1, icmp_echo(8, i))) for i in range(3000)]
        t0 = time.monotonic()
        self.blast(frames, 100)
        el = self.settle() - t0
        res["many_src_sent"] = 3000
        res["many_src_replies"] = self.cnt["echo_reply"] - e0
        res["many_src_budget"] = 50 + int(1.5 * 100 * (el + 0.3)) + 5
        # 3. broadcast / multicast destinations: never answered (smurf)
        e0 = self.cnt["echo_reply"]
        src = ip4("10.0.2.71")
        for dst, dmac in ((ip4("10.0.2.255"), b"\xff" * 6), (0xFFFFFFFF, b"\xff" * 6), (ip4("224.0.0.1"), bytes.fromhex("01005e000001"))):
            for i in range(5):
                self.send_ip(src, dst, 1, icmp_echo(9, i), dmac=dmac)
        time.sleep(0.5)
        res["bcast_replies"] = self.cnt["echo_reply"] - e0
        # 4. martian sources and TTL 0
        e0 = self.cnt["echo_reply"]
        for s in (ip4("127.0.0.1"), 0, ip4("224.0.0.5"), GUEST_IP, ip4("10.0.2.255"), 0xFFFFFFFF, ip4("240.0.0.1")):
            self.send_ip(s, GUEST_IP, 1, icmp_echo(10, 1))
        self.send_ip(ip4("10.0.2.72"), GUEST_IP, 1, icmp_echo(10, 2), ttl=0)
        time.sleep(0.5)
        res["martian_replies"] = self.cnt["echo_reply"] - e0
        # 5. ICMP redirects are ignored
        for i in range(10):
            red = struct.pack("!BBHI", 5, 1, 0, ip4("10.0.2.99")) + ip_pkt(GUEST_IP, ip4("8.8.8.8"), 1, icmp_echo(1, 1))[:28]
            red = red[:2] + struct.pack("!H", csum(red)) + red[4:]
            self.send_ip(GW_IP, GUEST_IP, 1, red)
        time.sleep(3.0)
        # 6. a polite ping afterwards is answered
        e0 = self.cnt["echo_reply"]
        self.send_ip(ip4("10.0.2.73"), GUEST_IP, 1, icmp_echo(11, 1))
        time.sleep(0.5)
        res["polite_reply"] = self.cnt["echo_reply"] - e0
        return res

    def phase_frag(self):
        n = 6000
        frames = []
        for i in range(n):
            src = ip4("10.6.0.1") + i % 300
            off = (i * 7) % 8000  # offsets in 8-byte units; some overlap, some tiny
            mf = 0x2000 if i % 5 else 0
            frames.append(eth(GUEST_MAC, PEER_MAC, 0x0800, ip_pkt(src, GUEST_IP, 17, os.urandom(8 + (i % 3) * 8), frag=mf | off, ident=i & 0xFFFF)))
        self.blast(frames, 100)
        time.sleep(1.0)
        e0 = self.cnt["echo_reply"]
        self.send_ip(ip4("10.0.2.74"), GUEST_IP, 1, icmp_echo(12, 1))
        time.sleep(0.5)
        return {"sent": n, "polite_reply": self.cnt["echo_reply"] - e0}

    def phase_arp(self):
        res = {}
        ar0 = self.cnt["arp_reply"]
        frames = []
        for i in range(1, 255):
            if i in (2, 15, 200):
                continue
            mac = bytes([0x02, 0, 0, 0, 1, i])
            ip = ip4("10.0.2.0") + i
            frames.append(eth(GUEST_MAC, mac, 0x0806, arp_pkt(1, mac, ip, b"\0" * 6, GUEST_IP)))  # a request for the guest: creates an entry
            frames.append(eth(b"\xff" * 6, mac, 0x0806, arp_pkt(2, mac, ip, mac, ip)))  # gratuitous reply
        t0 = time.monotonic()
        for rep in range(3):
            self.blast(frames, 50)
        el = self.settle() - t0
        res["req_sent"] = 3 * len(frames) // 2
        res["arp_replies"] = self.cnt["arp_reply"] - ar0
        # replies sent to us are bounded by the ARP reply bucket (100/s, burst 50) over the run time
        res["secs"] = "%.1f" % el
        res["budget"] = 50 + int(1.5 * 100 * (el + 0.3)) + 5
        # poisoning attempts against the gateway entry: unsolicited reply, gratuitous request, request for the guest
        evil = bytes.fromhex("5255deadbeef")
        for kind in range(3):
            if kind == 0:
                f = eth(GUEST_MAC, evil, 0x0806, arp_pkt(2, evil, GW_IP, GUEST_MAC, GUEST_IP))
            elif kind == 1:
                f = eth(b"\xff" * 6, evil, 0x0806, arp_pkt(1, evil, GW_IP, b"\0" * 6, GW_IP))
            else:
                f = eth(GUEST_MAC, evil, 0x0806, arp_pkt(1, evil, GW_IP, b"\0" * 6, GUEST_IP))
            for _ in range(5):
                self.send_frame(f)
        # an ARP frame whose sender MAC differs from the Ethernet source is dropped
        m1 = bytes([0x02, 0, 0, 0, 9, 9])
        self.send_frame(eth(GUEST_MAC, m1, 0x0806, arp_pkt(1, bytes([0x02, 0, 0, 0, 9, 8]), ip4("10.0.2.200"), b"\0" * 6, GUEST_IP)))
        # off-link / martian sender protocol addresses
        for spa in (ip4("127.0.0.1"), ip4("224.0.0.9"), ip4("192.168.77.7"), GUEST_IP):
            self.send_frame(eth(GUEST_MAC, m1, 0x0806, arp_pkt(1, m1, spa, b"\0" * 6, GUEST_IP)))
        time.sleep(1.0)
        return res

    def phase_keepalive(self):
        res = {}
        # A: the peer goes silent: the guest must probe and then drop the connection
        a = Flow(self, ip4("10.0.2.61"), 22000)
        if not a.connect():
            return {"error": "connect"}
        a.send(b"hello")
        res["a_first"] = int(a.recv(5.0) == b"olleh")
        k = (a.srcip, a.sport)
        self.probes[k] = 0
        time.sleep(7.0)
        res["a_probes"] = self.probes[k]
        # B: the peer answers probes: the connection must survive the same time
        b = Flow(self, ip4("10.0.2.62"), 22001)
        if not b.connect():
            return {"error": "connect_b"}
        b.send(b"hello")
        res["b_first"] = int(b.recv(5.0) == b"olleh")
        kb = (b.srcip, b.sport)
        self.probe_answer.add(kb)
        self.probes[kb] = 0
        time.sleep(7.0)
        res["b_probes"] = self.probes[kb]
        b.send(b"hello")
        res["b_alive"] = int(b.recv(5.0) == b"olleh")
        self.probe_answer.discard(kb)
        b.close()
        self.flows.pop(k, None)
        return res

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class PerfHost:
    """TCP sink / source and UDP echo on 127.0.0.1 for the throughput and latency measurement (QEMU user networking)."""

    def __init__(self):
        self.stop = False
        self.tcp = socket.socket()
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(8)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.tcp_port = self.tcp.getsockname()[1]
        self.udp_port = self.udp.getsockname()[1]
        self.got = 0
        self.sent = 0
        threading.Thread(target=self.tcp_loop, daemon=True).start()
        threading.Thread(target=self.udp_loop, daemon=True).start()

    def tcp_loop(self):
        self.tcp.settimeout(0.5)
        while not self.stop:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                continue
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            h = c.recv(5, socket.MSG_WAITALL)
            if h[:1] == b"U":  # upload: read until EOF, answer with the byte count
                n = 0
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    n += len(d)
                self.got += n
                c.sendall(struct.pack("!Q", n))
            elif h[:1] == b"D":  # download: send N bytes
                n = struct.unpack("!I", h[1:5])[0]
                blk = b"\xa5" * 65536
                while n > 0:
                    k = min(n, len(blk))
                    c.sendall(blk[:k])
                    n -= k
                    self.sent += k
        except OSError:
            pass
        finally:
            c.close()

    def udp_loop(self):
        self.udp.settimeout(0.5)
        while not self.stop:
            try:
                d, a = self.udp.recvfrom(2048)
            except OSError:
                continue
            self.udp.sendto(d, a)
