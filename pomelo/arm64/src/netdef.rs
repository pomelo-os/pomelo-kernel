// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Network DoS / DDoS defences: the kernel glue around the pure algorithms of the `netlimit` crate (token buckets, SYN
//! cookies, bounded tables, ARP policy).  This file holds the limits (all constants below), the global limiter state, the
//! cookie secret and the counters behind `/proc/net/netstat` (root only).
//!
//! Policy summary (what happens when a limit is hit):
//! * half-open TCP connections: per listener `SYN_Q_MAX` (scaled by backlog) and global `MAX_HALF_OPEN`; beyond that the
//!   SYN is answered with a SYN cookie and no state is kept; the accept queue (backlog, clamped to `BACKLOG_MAX`) full: the
//!   SYN / the cookie ACK is dropped; `MAX_CONNS` connections in the table: new ones are refused (SYN dropped / ENOBUFS)
//! * RST for closed ports, challenge ACKs, ICMP echo replies, ARP replies, ARP requests: token buckets, excess dropped
//! * ARP cache: `ARP_MAX` entries, oldest evicted (the gateway never), unsolicited ARP never creates an entry
//! * IP fragments are not reassembled (dropped, counted): there is no reassembly memory to exhaust
//! * inet sockets: `MAX_INET_SOCKS` system-wide (ENOBUFS), raw sockets only with CAP_NET_RAW (EPERM)
//!
//! Everything on the per-packet path is O(1) and allocation free (token bucket / hash table slots in static memory); the
//! cookie secret is generated on first use, not at boot.

use crate::sync::Spinlock;
use core::sync::atomic::{AtomicU64, Ordering};
use netlimit::bucket::{SrcLimiter, TokenBucket};
use netlimit::cookie::{Cookies, Tuple, SLOT_MS};

pub const BACKLOG_MAX: usize = 1024;
/// Half-open connections per listener: `backlog` clamped to this range.
pub const SYN_Q_MIN: usize = 8;
pub const SYN_Q_MAX: usize = 256;
pub const MAX_HALF_OPEN: usize = 512;
/// Connections in the TCP table (all states).
pub const MAX_CONNS: usize = 2048;
pub const ARP_MAX: usize = 128;
pub const ARP_REQ_MAX: usize = 64;
/// A confirmed ARP entry cannot be changed by unsolicited ARP for this long.
pub const ARP_LOCK_MS: u64 = 30_000;
/// An ARP reply counts as solicited for this long after our request.
pub const ARP_SOLICIT_MS: u64 = 3_000;
pub const MAX_INET_SOCKS: usize = 4096;
/// Bytes queued on one wire datagram socket (UDP / raw ICMP).
pub const WIRE_DGRAM_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum C {
    SynRx,
    SynQueueOverflow,
    CookiesSent,
    CookiesValidated,
    CookiesFailed,
    ListenOverflow,
    AcceptOverflow,
    ConnLimit,
    RstSent,
    RstRateLimited,
    ChallengeAckSent,
    ChallengeAckLimited,
    RstInvalidSeq,
    KeepaliveProbes,
    KeepaliveTimeouts,
    FragDropped,
    IpBadSrc,
    IpTtl0,
    IpUnconfigured,
    IcmpEchoReplied,
    IcmpRateLimited,
    IcmpBcastIgnored,
    IcmpRedirectIgnored,
    ArpEvicted,
    ArpRejected,
    ArpCreated,
    ArpReplyRateLimited,
    ArpReqRateLimited,
    UdpRcvbufDrop,
    SockLimit,
    RawDenied,
    N,
}

const NAMES: [&str; C::N as usize] = [
    "syn_rx",
    "syn_queue_overflow",
    "cookies_sent",
    "cookies_validated",
    "cookies_failed",
    "listen_overflow",
    "accept_overflow",
    "conn_limit",
    "rst_sent",
    "rst_ratelimited",
    "challenge_ack_sent",
    "challenge_ack_ratelimited",
    "rst_invalid_seq",
    "keepalive_probes",
    "keepalive_timeouts",
    "frag_dropped",
    "ip_bad_src",
    "ip_ttl0",
    "ip_unconfigured",
    "icmp_echo_replied",
    "icmp_ratelimited",
    "icmp_bcast_ignored",
    "icmp_redirect_ignored",
    "arp_evicted",
    "arp_rejected",
    "arp_created",
    "arp_reply_ratelimited",
    "arp_req_ratelimited",
    "udp_rcvbuf_drop",
    "sock_limit",
    "raw_denied",
];

static COUNTERS: [AtomicU64; C::N as usize] = [const { AtomicU64::new(0) }; C::N as usize];

#[inline]
pub fn inc(c: C) {
    COUNTERS[c as usize].fetch_add(1, Ordering::Relaxed);
}

/// `/proc/net/netstat`: one `name value` line per counter, then the limits.
pub fn render() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::new();
    for (i, n) in NAMES.iter().enumerate() {
        let _ = writeln!(s, "{} {}", n, COUNTERS[i].load(Ordering::Relaxed));
    }
    let _ = writeln!(s, "tcp_conns {}", crate::tcp::conn_count());
    let _ = writeln!(s, "tcp_half_open {}", crate::tcp::half_open());
    let _ = writeln!(s, "limit_half_open {MAX_HALF_OPEN}");
    let _ = writeln!(s, "limit_conns {MAX_CONNS}");
    let _ = writeln!(s, "limit_arp {ARP_MAX}");
    let _ = writeln!(s, "limit_inet_sockets {MAX_INET_SOCKS}");
    s
}

fn rnd64() -> u64 {
    let mut b = [0u8; 8];
    crate::rng::fill(&mut b);
    u64::from_le_bytes(b)
}

// ---- limiters -----------------------------------------------------------------------------------------------------

struct Lim {
    rst: TokenBucket,
    rst_src: SrcLimiter<64>,
    chal: TokenBucket,
    icmp: TokenBucket,
    icmp_src: SrcLimiter<64>,
    arp_rep: TokenBucket,
    arp_req: TokenBucket,
    salted: bool,
}

static LIM: Spinlock<Lim> = Spinlock::new(Lim {
    rst: TokenBucket::new(200, 100),
    rst_src: SrcLimiter::new(2, 5, 0),
    chal: TokenBucket::new(1000, 100),
    icmp: TokenBucket::new(100, 50),
    icmp_src: SrcLimiter::new(10, 10, 0),
    arp_rep: TokenBucket::new(100, 50),
    arp_req: TokenBucket::new(100, 32),
    salted: false,
});

fn seed(l: &mut Lim) {
    if !l.salted {
        l.salted = true;
        let s = rnd64() as u32;
        l.rst_src.set_salt(s);
        l.icmp_src.set_salt(s.rotate_left(13) ^ 0x5bd1_e995);
    }
}

/// May we send an RST (closed port / stray segment) to `src`?
pub fn rst_allow(src: u32, now: u64) -> bool {
    let mut l = LIM.lock();
    seed(&mut l);
    let ok = l.rst.allow(now) && l.rst_src.allow(src, now);
    drop(l);
    if ok {
        inc(C::RstSent);
    } else {
        inc(C::RstRateLimited);
    }
    ok
}

pub fn challenge_allow(now: u64) -> bool {
    let ok = LIM.lock().chal.allow(now);
    inc(if ok { C::ChallengeAckSent } else { C::ChallengeAckLimited });
    ok
}

pub fn icmp_echo_allow(src: u32, now: u64) -> bool {
    let mut l = LIM.lock();
    seed(&mut l);
    let ok = l.icmp.allow(now) && l.icmp_src.allow(src, now);
    drop(l);
    inc(if ok { C::IcmpEchoReplied } else { C::IcmpRateLimited });
    ok
}

pub fn arp_reply_allow(now: u64) -> bool {
    let ok = LIM.lock().arp_rep.allow(now);
    if !ok {
        inc(C::ArpReplyRateLimited);
    }
    ok
}

pub fn arp_request_allow(now: u64) -> bool {
    let ok = LIM.lock().arp_req.allow(now);
    if !ok {
        inc(C::ArpReqRateLimited);
    }
    ok
}

// ---- SYN cookies --------------------------------------------------------------------------------------------------

static KEY: Spinlock<Option<Cookies>> = Spinlock::new(None);
/// Cookies are only looked for on bare ACKs while this time has not passed (set when one was sent).
static COOKIES_UNTIL: AtomicU64 = AtomicU64::new(0);

fn cookies() -> Cookies {
    let mut k = KEY.lock();
    *k.get_or_insert_with(|| Cookies::new(rnd64(), rnd64()))
}

pub fn cookie_make(now: u64, t: &Tuple, isn: u32, mss: u16) -> u32 {
    COOKIES_UNTIL.store(now + 3 * SLOT_MS, Ordering::Relaxed);
    inc(C::CookiesSent);
    cookies().encode(now, t, isn, mss)
}

/// Cheap gate for the bare-ACK path: has a cookie been issued recently enough that one could come back?
pub fn cookies_active(now: u64) -> bool {
    now < COOKIES_UNTIL.load(Ordering::Relaxed)
}

pub fn cookie_check(now: u64, t: &Tuple, isn: u32, cookie: u32) -> Option<u16> {
    let r = cookies().validate(now, t, isn, cookie);
    inc(if r.is_some() { C::CookiesValidated } else { C::CookiesFailed });
    r
}

// ---- keepalive (tunable by root through /proc/net/netctl "keepalive IDLE_MS INTERVAL_MS PROBES") --------------------

pub static KA_IDLE_MS: AtomicU64 = AtomicU64::new(7_200_000);
pub static KA_INTERVAL_MS: AtomicU64 = AtomicU64::new(75_000);
pub static KA_PROBES: AtomicU64 = AtomicU64::new(9);

// ---- address sanity -----------------------------------------------------------------------------------------------

/// Source address of a packet that arrived on the wire: reject what cannot be a unicast host (0/8, loopback, multicast,
/// class E / limited broadcast), the directed broadcast of our subnet and our own address.
pub fn src_ok(src: u32, my_ip: u32, mask: u32, configured: bool) -> bool {
    let top = src >> 24;
    if top == 0 || top == 127 || top >= 224 {
        return false;
    }
    if configured && (src == my_ip || (mask != 0 && src == (my_ip | !mask))) {
        return false;
    }
    true
}
