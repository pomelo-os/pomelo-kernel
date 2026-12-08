// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The wire side of the network stack: Ethernet, ARP, IPv4, ICMP echo, UDP, a DHCP client and the interface
//! configuration ioctls busybox `ifconfig` / `route` use.  TCP is in `tcp.rs`; the sockets are in `netstack.rs`.
//!
//! One interface, `eth0` (virtio-net, `drivers/virtio_net.rs`), next to the in-kernel loopback.  The kernel thread
//! `net_thread` polls the device every millisecond while there was traffic in the last second (every 10 ms after that),
//! processes received frames on the spot and runs the TCP / ARP / DHCP timers.  Everything the stack sends goes
//! straight from the caller's context into the device queue.
//!
//! The interface starts DOWN.  `ifconfig eth0 up` (SIOCSIFFLAGS) starts the in-kernel DHCP client, `ifconfig eth0 <ip>`
//! and `route add default gw <ip>` configure it statically.  A lease writes /etc/resolv.conf.
//!
//! Not implemented: IP fragmentation and reassembly (both directions; datagrams that do not fit the 1500 byte MTU fail
//! with EMSGSIZE, fragments that arrive are dropped), IP options, IPv6, multicast, ICMP errors (received or sent, except
//! echo), DHCP rebinding (T2) and the renewal of a lease by anything but its own server (renewal at T1 = half the lease is done), more than one interface.

use crate::drivers::nic::{self as virtio_net, Nic as NetDev}; // the NIC is virtio-net or wlan0 (see drivers/nic.rs)
use crate::errno::*;
use crate::sync::Spinlock;
use crate::uaccess::{copy_from_user, copy_to_user, get_u32, put_u32};
use crate::netdef::{self, C};
use netlimit::arp as arp_policy;
use netlimit::bounded::Bounded;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

pub const MTU: usize = 1500;
const ETH_ARP: u16 = 0x0806;
const ETH_IP: u16 = 0x0800;
const BCAST_MAC: [u8; 6] = [0xff; 6];

/// Test aid (`arm64.net_loss=N` on the kernel command line): drop one TCP packet in N, in both directions.
pub static LOSS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LOSS_CTR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn lose() -> bool {
    let n = LOSS.load(Ordering::Relaxed);
    n != 0 && LOSS_CTR.fetch_add(1, Ordering::Relaxed).wrapping_mul(2654435761) % n == 0
}

pub fn now_ms() -> u64 {
    crate::sched::now_ns() / 1_000_000
}

// ---- interface configuration ------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Cfg {
    pub up: bool,
    pub configured: bool,
    /// Host order.
    pub ip: u32,
    pub mask: u32,
    pub gw: u32,
    pub dns: u32,
    /// Run the DHCP client while not configured.
    pub dhcp: bool,
}

static CFG: Spinlock<Cfg> = Spinlock::new(Cfg { up: false, configured: false, ip: 0, mask: 0, gw: 0, dns: 0, dhcp: false });
static LAST_ACT: AtomicU64 = AtomicU64::new(0);

pub fn cfg() -> Cfg {
    *CFG.lock()
}

pub fn available() -> bool {
    virtio_net::get().is_some()
}

/// The interface is up and has an address: packets may leave.
pub fn usable() -> bool {
    let c = CFG.lock();
    c.up && c.configured
}

pub fn local_ip() -> u32 {
    CFG.lock().ip
}

fn activity() {
    LAST_ACT.store(now_ms(), Ordering::Relaxed);
}

// ---- checksums and packet building ------------------------------------------------------------------------------

pub fn csum_add(mut acc: u32, data: &[u8]) -> u32 {
    let mut it = data.chunks_exact(2);
    for w in &mut it {
        acc += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    if let [b] = it.remainder() {
        acc += (*b as u32) << 8;
    }
    acc
}

pub fn csum_fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Pseudo-header sum for TCP / UDP.
pub fn pseudo(src: u32, dst: u32, proto: u8, len: usize) -> u32 {
    (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto as u32 + len as u32
}

static IP_ID: AtomicU16 = AtomicU16::new(1);

/// An IPv4 packet (20 byte header, no options) carrying `payload`.
pub fn ip_packet(proto: u8, src: u32, dst: u32, payload: &[u8], df: bool) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.push(0x45);
    p.push(0);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&IP_ID.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    p.extend_from_slice(&(if df { 0x4000u16 } else { 0 }).to_be_bytes());
    p.push(64);
    p.push(proto);
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&src.to_be_bytes());
    p.extend_from_slice(&dst.to_be_bytes());
    let c = csum_fold(csum_add(0, &p[..20]));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

// ---- ARP and frame output ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct ArpEnt {
    mac: [u8; 6],
    /// Last solicited confirmation (0 = never), see `netlimit::arp`.
    confirmed: u64,
    /// Expiry.
    exp: u64,
}

/// Neighbour cache: at most `netdef::ARP_MAX` entries (the stamp is the time of the last update; the oldest goes first and
/// the gateway never), requests we sent at most `ARP_REQ_MAX` (they decide what counts as a solicited reply).
struct Arp {
    table: Bounded<u32, ArpEnt>,
    pending: Vec<(u32, Vec<u8>)>,
    last_req: Bounded<u32, ()>,
}

static ARP: Spinlock<Arp> = Spinlock::new(Arp { table: Bounded::new(netdef::ARP_MAX), pending: Vec::new(), last_req: Bounded::new(netdef::ARP_REQ_MAX) });
const ARP_TTL_MS: u64 = 300_000;

fn eth_send(dev: &NetDev, dst: [u8; 6], ty: u16, payload: &[u8]) {
    let mut f = Vec::with_capacity(14 + payload.len().max(46));
    f.extend_from_slice(&dst);
    f.extend_from_slice(&dev.mac);
    f.extend_from_slice(&ty.to_be_bytes());
    f.extend_from_slice(payload);
    if f.len() < 60 {
        f.resize(60, 0);
    }
    let _ = dev.send(&f);
    activity();
}

fn arp_request(dev: &NetDev, target: u32) {
    let c = cfg();
    let mut p = [0u8; 28];
    p[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    p[8..14].copy_from_slice(&dev.mac);
    p[14..18].copy_from_slice(&c.ip.to_be_bytes());
    p[24..28].copy_from_slice(&target.to_be_bytes());
    eth_send(dev, BCAST_MAC, ETH_ARP, &p);
}

/// Send an IPv4 packet: pick the next hop, resolve it (queueing the packet while ARP is outstanding) and transmit.
pub fn ip_output(pkt: Vec<u8>) {
    if pkt[9] == 6 && lose() {
        return;
    }
    if !crate::pfilter::check(crate::pfilter::Dir::Out, &pkt) {
        return;
    }
    let Some(dev) = virtio_net::get() else { return };
    let c = cfg();
    let dst = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let bcast = dst == 0xffff_ffff || (c.mask != 0 && dst == (c.ip | !c.mask) && (dst & c.mask) == (c.ip & c.mask));
    if bcast {
        eth_send(&dev, BCAST_MAC, ETH_IP, &pkt);
        return;
    }
    let hop = if c.mask != 0 && (dst & c.mask) == (c.ip & c.mask) || c.gw == 0 { dst } else { c.gw };
    let now = now_ms();
    let mac = {
        let mut a = ARP.lock();
        match a.table.get(&hop) {
            Some(e) if e.exp > now => Some(e.mac),
            _ => {
                if a.pending.len() >= 32 {
                    a.pending.remove(0);
                }
                a.pending.push((hop, pkt.clone()));
                None
            }
        }
    };
    match mac {
        Some(m) => eth_send(&dev, m, ETH_IP, &pkt),
        None => {
            let send = {
                let mut a = ARP.lock();
                let due = a.last_req.stamp(&hop).is_none_or(|t| now >= t + 200) && netdef::arp_request_allow(now);
                if due {
                    let _ = a.last_req.insert(hop, (), now, None);
                }
                due
            };
            if send {
                arp_request(&dev, hop);
            }
        }
    }
}

/// Apply the ARP update policy (`netlimit::arp`) for `ip` -> `mac` and flush packets waiting for it.
fn arp_learn(dev: &NetDev, ip: u32, mac: [u8; 6], ev: arp_policy::Event, gw: u32) {
    let now = now_ms();
    let flush: Vec<Vec<u8>> = {
        let mut a = ARP.lock();
        let cur = a.table.get(&ip).filter(|e| e.exp > now).map(|e| arp_policy::Entry { mac: e.mac, confirmed: e.confirmed });
        let d = arp_policy::decide(cur.as_ref(), &mac, ev, now, gw != 0 && ip == gw, netdef::ARP_LOCK_MS);
        match d {
            arp_policy::Decision::Reject => {
                netdef::inc(C::ArpRejected);
                return;
            }
            arp_policy::Decision::Refresh => {
                if let Some(e) = a.table.get_mut(&ip) {
                    e.exp = now + ARP_TTL_MS;
                }
            }
            arp_policy::Decision::Store { confirmed } => {
                let fresh = cur.is_none();
                match a.table.insert(ip, ArpEnt { mac, confirmed, exp: now + ARP_TTL_MS }, now, if gw != 0 { Some(gw) } else { None }) {
                    Ok(Some(_)) => netdef::inc(C::ArpEvicted),
                    Ok(None) => {}
                    Err(()) => return,
                }
                if fresh {
                    netdef::inc(C::ArpCreated);
                }
            }
        }
        if a.pending.is_empty() {
            return;
        }
        let mut out = Vec::new();
        let mut keep = Vec::new();
        for (h, p) in a.pending.drain(..) {
            if h == ip { out.push(p) } else { keep.push((h, p)) }
        }
        a.pending = keep;
        out
    };
    for p in flush {
        eth_send(dev, mac, ETH_IP, &p);
    }
}

fn arp_rx(dev: &NetDev, src_mac: &[u8], p: &[u8]) {
    if p.len() < 28 || p[..6] != [0, 1, 8, 0, 6, 4] {
        return;
    }
    let op = u16::from_be_bytes([p[6], p[7]]);
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&p[8..14]);
    let spa = u32::from_be_bytes([p[14], p[15], p[16], p[17]]);
    let tpa = u32::from_be_bytes([p[24], p[25], p[26], p[27]]);
    if (op != 1 && op != 2) || src_mac != sha {
        netdef::inc(C::ArpRejected);
        return; // unknown opcode, or the ARP sender hardware address is not the frame's source
    }
    let c = cfg();
    let now = now_ms();
    // a sender address that cannot be a neighbour (zero, loopback, multicast, broadcast, class E, our own, off-link) is not learned
    if spa != 0 && netdef::src_ok(spa, c.ip, c.mask, c.configured) && (c.mask == 0 || (spa & c.mask) == (c.ip & c.mask)) {
        let solicited = op == 2 && ARP.lock().last_req.stamp(&spa).is_some_and(|t| now.saturating_sub(t) < netdef::ARP_SOLICIT_MS);
        let ev = if solicited {
            arp_policy::Event::SolicitedReply
        } else if op == 1 && c.configured && tpa == c.ip {
            arp_policy::Event::RequestToUs
        } else {
            arp_policy::Event::Unsolicited
        };
        arp_learn(dev, spa, sha, ev, c.gw);
    } else if spa != 0 {
        netdef::inc(C::ArpRejected);
    }
    if op == 1 && c.configured && tpa == c.ip && spa != c.ip && netdef::arp_reply_allow(now) {
        let mut r = [0u8; 28];
        r[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        r[8..14].copy_from_slice(&dev.mac);
        r[14..18].copy_from_slice(&c.ip.to_be_bytes());
        r[18..24].copy_from_slice(&sha);
        r[24..28].copy_from_slice(&spa.to_be_bytes());
        eth_send(dev, sha, ETH_ARP, &r);
    }
}

// ---- IPv4 receive -----------------------------------------------------------------------------------------------

fn ip_rx(dev: &NetDev, p: &[u8]) {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return;
    }
    let ihl = (p[0] & 15) as usize * 4;
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    if ihl < 20 || total < ihl || total > p.len() {
        return;
    }
    if csum_fold(csum_add(0, &p[..ihl])) != 0 {
        return;
    }
    if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        // fragment: never reassembled, so there is no reassembly state for a fragment flood to exhaust
        netdef::inc(C::FragDropped);
        return;
    }
    let src = u32::from_be_bytes([p[12], p[13], p[14], p[15]]);
    let dst = u32::from_be_bytes([p[16], p[17], p[18], p[19]]);
    let c = cfg();
    if p[8] == 0 {
        netdef::inc(C::IpTtl0);
        return;
    }
    if !netdef::src_ok(src, c.ip, c.mask, c.configured) {
        netdef::inc(C::IpBadSrc); // martian source: 0/8, loopback, multicast, class E / limited broadcast, our own or the subnet broadcast
        return;
    }
    if !c.configured && p[9] != 17 {
        netdef::inc(C::IpUnconfigured); // before the interface has an address only UDP (the DHCP reply) is of interest
        return;
    }
    let mine = dst == c.ip || dst == 0xffff_ffff || (c.mask != 0 && dst == (c.ip | !c.mask));
    if !mine && c.configured {
        return;
    }
    let body = &p[ihl..total];
    activity();
    if p[9] == 6 && lose() {
        return;
    }
    if !crate::pfilter::check(crate::pfilter::Dir::In, &p[..total]) {
        return;
    }
    match p[9] {
        1 => icmp_rx(dev, src, dst, body, &p[..total]),
        6 => {
            if dst == c.ip && c.configured {
                crate::tcp::rx(src, dst, body)
            }
        }
        17 => udp_rx(src, dst, body),
        _ => {}
    }
}

fn icmp_rx(_dev: &NetDev, src: u32, dst: u32, b: &[u8], ip_pkt: &[u8]) {
    if b.len() < 8 || csum_fold(csum_add(0, b)) != 0 {
        return;
    }
    match b[0] {
        8 => {
            // echo request: never answered when it was sent to a broadcast / multicast address (smurf), rate limited
            // globally and per source otherwise
            if dst != cfg().ip {
                netdef::inc(C::IcmpBcastIgnored);
                return;
            }
            if !netdef::icmp_echo_allow(src, now_ms()) {
                return;
            }
            let mut r = b.to_vec();
            r[0] = 0;
            r[2] = 0;
            r[3] = 0;
            let c = csum_fold(csum_add(0, &r));
            r[2..4].copy_from_slice(&c.to_be_bytes());
            ip_output(ip_packet(1, dst, src, &r, false));
        }
        0 => {
            let id = u16::from_be_bytes([b[4], b[5]]);
            crate::netstack::deliver_icmp(id, src, b, ip_pkt);
        }
        5 => netdef::inc(C::IcmpRedirectIgnored), // redirects are never acted on (no route table to poison)
        _ => {}
    }
}

fn udp_rx(src: u32, dst: u32, b: &[u8]) {
    if b.len() < 8 {
        return;
    }
    let len = u16::from_be_bytes([b[4], b[5]]) as usize;
    if len < 8 || len > b.len() {
        return;
    }
    let b = &b[..len];
    if b[6] != 0 || b[7] != 0 {
        let acc = csum_add(pseudo(src, dst, 17, len), b);
        if csum_fold(acc) != 0 {
            return;
        }
    }
    let (sport, dport) = (u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]]));
    if dport == 68 && sport == 67 && dhcp_rx(&b[8..]) {
        return;
    }
    crate::netstack::deliver_udp(dport, src, sport, &b[8..]);
}

/// Send a UDP datagram from our address.
pub fn udp_send(sport: u16, dst: u32, dport: u16, data: &[u8]) -> Result<(), Errno> {
    if !usable() {
        return Err(ENETUNREACH);
    }
    if data.len() > MTU - 28 {
        return Err(EMSGSIZE);
    }
    let src = local_ip();
    Ok(ip_output(udp_packet(src, sport, dst, dport, data)))
}

fn udp_packet(src: u32, sport: u16, dst: u32, dport: u16, data: &[u8]) -> Vec<u8> {
    let len = 8 + data.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let mut c = csum_fold(csum_add(pseudo(src, dst, 17, len), &u));
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    ip_packet(17, src, dst, &u, false)
}

/// Send an ICMP message (an echo request from a ping socket): the identifier is replaced by `ident` (like Linux does).
pub fn icmp_send(ident: u16, dst: u32, msg: &[u8]) -> Result<(), Errno> {
    if !usable() {
        return Err(ENETUNREACH);
    }
    if msg.len() < 8 || msg.len() > MTU - 20 {
        return Err(EINVAL);
    }
    let mut m = msg.to_vec();
    if m[0] != 8 {
        return Err(EINVAL);
    }
    m[4..6].copy_from_slice(&ident.to_be_bytes());
    m[2] = 0;
    m[3] = 0;
    let c = csum_fold(csum_add(0, &m));
    m[2..4].copy_from_slice(&c.to_be_bytes());
    ip_output(ip_packet(1, local_ip(), dst, &m, false));
    Ok(())
}

/// Send an ICMP message exactly as built by a raw socket user.
pub fn icmp_raw_send(dst: u32, msg: &[u8]) -> Result<(), Errno> {
    if !usable() {
        return Err(ENETUNREACH);
    }
    if msg.len() < 8 || msg.len() > MTU - 20 {
        return Err(EMSGSIZE);
    }
    ip_output(ip_packet(1, local_ip(), dst, msg, false));
    Ok(())
}

// ---- DHCP client ------------------------------------------------------------------------------------------------

struct Dhcp {
    state: u8, // 0 idle, 1 discover sent, 2 request sent, 3 renewing (T1 reached: REQUEST with ciaddr until ACK / NAK / expiry)
    xid: u32,
    server: u32,
    offered: u32,
    next_tx: u64,
    interval: u64,
}

/// `netctl dhcp_renew`: start a renewal now, whatever T1 says (the test hook; QEMU's lease is a day).
static RENEW_FORCE: AtomicBool = AtomicBool::new(false);
/// Completed renewals since boot (/proc/net/netctl lease_renewals).
static RENEWALS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

static DHCP: Spinlock<Dhcp> = Spinlock::new(Dhcp { state: 0, xid: 0, server: 0, offered: 0, next_tx: 0, interval: 1000 });

fn dhcp_msg(dev: &NetDev, kind: u8, xid: u32, req_ip: u32, server: u32, ciaddr: u32) {
    let mut b = alloc::vec![0u8; 240];
    b[0] = 1; // BOOTREQUEST
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[12..16].copy_from_slice(&ciaddr.to_be_bytes()); // set while renewing (RFC 2131 4.3.2: no requested-IP / server-id options then)
    b[10] = 0x80; // broadcast flag: the server answers to 255.255.255.255
    b[28..34].copy_from_slice(&dev.mac);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, kind]);
    b.extend_from_slice(&[61, 7, 1]);
    b.extend_from_slice(&dev.mac);
    if req_ip != 0 {
        b.extend_from_slice(&[50, 4]);
        b.extend_from_slice(&req_ip.to_be_bytes());
    }
    if server != 0 {
        b.extend_from_slice(&[54, 4]);
        b.extend_from_slice(&server.to_be_bytes());
    }
    b.extend_from_slice(&[12, 6]);
    b.extend_from_slice(b"pomelo");
    b.extend_from_slice(&[55, 4, 1, 3, 6, 15]);
    b.push(255);
    let pkt = udp_packet(0, 68, 0xffff_ffff, 67, &b);
    eth_send(dev, BCAST_MAC, ETH_IP, &pkt);
}

/// A BOOTP/DHCP reply on port 68.  True when it was consumed.
fn dhcp_rx(b: &[u8]) -> bool {
    let Some(dev) = virtio_net::get() else { return false };
    if b.len() < 244 || b[0] != 2 || b[236..240] != [99, 130, 83, 99] || b[28..34] != dev.mac {
        return false;
    }
    let xid = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let yi = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
    let (mut kind, mut mask, mut gw, mut dns, mut server, mut lease) = (0u8, 0u32, 0u32, 0u32, 0u32, 0u32);
    let mut i = 240;
    while i < b.len() {
        let o = b[i];
        if o == 255 {
            break;
        }
        if o == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= b.len() {
            break;
        }
        let l = b[i + 1] as usize;
        if i + 2 + l > b.len() {
            break;
        }
        let v = &b[i + 2..i + 2 + l];
        let ip = |v: &[u8]| if v.len() >= 4 { u32::from_be_bytes([v[0], v[1], v[2], v[3]]) } else { 0 };
        match o {
            53 if l >= 1 => kind = v[0],
            1 => mask = ip(v),
            3 => gw = ip(v),
            6 => dns = ip(v),
            54 => server = ip(v),
            51 => lease = ip(v),
            _ => {}
        }
        i += 2 + l;
    }
    let mut d = DHCP.lock();
    if xid != d.xid || d.state == 0 {
        return true;
    }
    match (kind, d.state) {
        (2, 1) => {
            d.state = 2;
            d.server = server;
            d.offered = yi;
            d.next_tx = 0;
            d.interval = 1000;
            let (x, s, o) = (d.xid, d.server, d.offered);
            drop(d);
            dhcp_msg(&dev, 3, x, o, s, 0);
        }
        (5, 2) | (5, 3) => {
            let renewed = d.state == 3;
            d.state = 0;
            drop(d);
            if renewed {
                RENEWALS.fetch_add(1, Ordering::Relaxed);
            }
            if mask == 0 {
                mask = 0xffff_ff00;
            }
            {
                let mut c = CFG.lock();
                c.ip = yi;
                c.mask = mask;
                c.gw = gw;
                c.dns = dns;
                c.configured = true;
            }
            {
                let mut k = CTL.lock();
                k.lease_server = server;
                k.lease_secs = lease;
                k.lease_ms = now_ms();
            }
            let m = dev.mac;
            crate::println!(
                "net: eth0 {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} dhcp lease {}.{}.{}.{} mask {} gw {} dns {}",
                m[0], m[1], m[2], m[3], m[4], m[5], yi >> 24, (yi >> 16) & 255, (yi >> 8) & 255, yi & 255, fmt_ip(mask), fmt_ip(gw), fmt_ip(dns)
            );
            if dns != 0 {
                write_resolv(dns);
            }
            if gw != 0 {
                // learn the gateway's MAC before the first connection needs it
                arp_request(&dev, gw);
            }
        }
        (6, st) => {
            d.state = 0;
            d.next_tx = 0;
            if st == 3 {
                // the server refuses the renewal: the address is gone, discover again
                drop(d);
                let mut c = CFG.lock();
                c.configured = false;
                c.ip = 0;
                crate::println!("net: eth0: DHCP renewal refused (NAK), discovering again");
            }
        }
        _ => {}
    }
    true
}

pub fn fmt_ip(ip: u32) -> alloc::string::String {
    alloc::format!("{}.{}.{}.{}", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255)
}

/// What /proc/net/netctl reports and changes at run time (the desktop's network settings, libpomelo netctl.c).
struct Ctl {
    dns_override: Vec<u32>,
    search: Vec<alloc::string::String>,
    v6_off: bool,
    lease_server: u32,
    lease_secs: u32,
    lease_ms: u64,
}

static CTL: Spinlock<Ctl> = Spinlock::new(Ctl { dns_override: Vec::new(), search: Vec::new(), v6_off: false, lease_server: 0, lease_secs: 0, lease_ms: 0 });

/// The text of /etc/resolv.conf: the user's DNS servers (netctl `dns A B`) or the one DHCP handed out, and the search domains.
fn resolv_text() -> alloc::string::String {
    let c = cfg();
    let k = CTL.lock();
    let mut t = alloc::string::String::new();
    if !k.dns_override.is_empty() {
        for d in &k.dns_override {
            t.push_str(&alloc::format!("nameserver {}\n", fmt_ip(*d)));
        }
    } else if c.dns != 0 && c.configured && c.dhcp {
        t.push_str(&alloc::format!("nameserver {}\n", fmt_ip(c.dns)));
    }
    if !k.search.is_empty() {
        t.push_str(&alloc::format!("search {}\n", k.search.join(" ")));
    }
    t
}

fn write_resolv(_dns: u32) {
    use crate::fs;
    let text = resolv_text();
    let mut r = fs::open_at("/", "/etc/resolv.conf", fs::O_WRONLY | fs::O_CREAT | fs::O_TRUNC, 0o644, 0);
    if r.as_ref().err() == Some(&ENOENT) {
        // a minimal root without /etc (the test programs)
        let _ = fs::root().add_child("etc", fs::Inode::new_dir(0o755));
        r = fs::open_at("/", "/etc/resolv.conf", fs::O_WRONLY | fs::O_CREAT | fs::O_TRUNC, 0o644, 0);
    }
    match r {
        Ok(f) => {
            if f.write(text.as_bytes()).is_err() {
                crate::println!("net: cannot write /etc/resolv.conf");
            }
        }
        Err(e) => crate::println!("net: cannot open /etc/resolv.conf: errno {}", e.0),
    }
}

fn dhcp_step(dev: &NetDev) {
    let c = cfg();
    let (lease_secs, lease_ms, lease_server) = {
        let k = CTL.lock();
        (k.lease_secs, k.lease_ms, k.lease_server)
    };
    let mut d = DHCP.lock();
    if !c.up || !c.dhcp {
        d.state = 0;
        return;
    }
    if c.configured {
        // renewal (RFC 2131 4.4.5): at T1 = half the lease ask the server that gave it, keep retrying until an ACK; when the lease runs out give the address up
        let now = now_ms();
        let forced = RENEW_FORCE.load(Ordering::Relaxed);
        let finite = lease_secs != 0 && lease_secs != u32::MAX && lease_server != 0;
        let age = now.saturating_sub(lease_ms);
        if d.state != 3 {
            d.state = if finite && age >= lease_secs as u64 * 500 || forced && lease_server != 0 { 3 } else { 0 };
            if d.state == 3 {
                RENEW_FORCE.store(false, Ordering::Relaxed);
                let mut x = [0u8; 4];
                crate::rng::fill(&mut x);
                d.xid = u32::from_le_bytes(x);
                d.next_tx = 0;
                d.interval = 1000;
                crate::println!("net: eth0: DHCP renewing {}", fmt_ip(c.ip));
            }
        }
        if d.state != 3 {
            return;
        }
        if finite && age >= lease_secs as u64 * 1000 && !forced {
            drop(d);
            let mut cc = CFG.lock();
            cc.configured = false;
            cc.ip = 0;
            crate::println!("net: eth0: DHCP lease expired, discovering again");
            return;
        }
        if now >= d.next_tx {
            d.next_tx = now + d.interval;
            d.interval = (d.interval * 2).min(8000);
            let x = d.xid;
            drop(d);
            dhcp_msg(dev, 3, x, 0, 0, c.ip);
        }
        return;
    }
    let now = now_ms();
    if d.state == 0 {
        let mut x = [0u8; 4];
        crate::rng::fill(&mut x);
        d.xid = u32::from_le_bytes(x);
        d.state = 1;
        d.next_tx = 0;
        d.interval = 1000;
    }
    if now >= d.next_tx {
        d.next_tx = now + d.interval;
        d.interval = (d.interval * 2).min(8000);
        let (st, x, s, o) = (d.state, d.xid, d.server, d.offered);
        drop(d);
        if st == 1 {
            dhcp_msg(dev, 1, x, 0, 0, 0);
        } else {
            dhcp_msg(dev, 3, x, o, s, 0);
        }
    }
}

// ---- the thread -------------------------------------------------------------------------------------------------

fn rx_frame(dev: &NetDev, f: &[u8]) {
    if f.len() < 14 {
        return;
    }
    let ty = u16::from_be_bytes([f[12], f[13]]);
    match ty {
        ETH_ARP => arp_rx(dev, &f[6..12], &f[14..]),
        ETH_IP => ip_rx(dev, &f[14..]),
        _ => {}
    }
}

static STARTED: AtomicBool = AtomicBool::new(false);

/// Start the network thread (once; only when there is a device).
pub fn start() {
    if available() && !STARTED.swap(true, Ordering::SeqCst) {
        if crate::task::spawn_kthread(net_thread).is_err() {
            crate::println!("net: cannot start the network thread");
        }
    }
}

extern "C" fn net_thread() -> ! {
    let dev = virtio_net::get().expect("net device");
    let mut scratch = alloc::vec![0u8; virtio_net::BUF];
    crate::println!("net: network thread running");
    loop {
        let n = dev.poll(&mut scratch, |f| rx_frame(&dev, f));
        let c = cfg();
        if c.up {
            dhcp_step(&dev);
            crate::tcp::timers();
        }
        let fast = n > 0 || now_ms().saturating_sub(LAST_ACT.load(Ordering::Relaxed)) < 1000;
        let ms = if fast { 1 } else if c.up { 10 } else { 50 };
        let _ = crate::sched::sleep_until(crate::timer::now() + crate::sched::ns_to_cnt(ms * 1_000_000));
    }
}

// ---- /proc/net --------------------------------------------------------------------------------------------------

pub fn proc_dev() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::from(
        "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    let (lb, lp) = (0u64, 0u64);
    let _ = writeln!(s, "{:>6}: {:>8} {:>7} 0 0 0 0 0 0 {:>8} {:>7} 0 0 0 0 0 0", "lo", lb, lp, lb, lp);
    if let Some(d) = virtio_net::get() {
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let _ = writeln!(
            s,
            "{:>6}: {:>8} {:>7} 0 {} 0 0 0 0 {:>8} {:>7} 0 {} 0 0 0 0",
            "eth0", r(&d.rx_bytes), r(&d.rx_pkts), r(&d.rx_drops), r(&d.tx_bytes), r(&d.tx_pkts), r(&d.tx_drops)
        );
    }
    s
}

pub fn proc_route() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::from("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
    let c = cfg();
    if c.configured {
        let le = |v: u32| v.swap_bytes();
        if c.gw != 0 {
            let _ = writeln!(s, "eth0\t00000000\t{:08X}\t0003\t0\t0\t0\t00000000\t0\t0\t0", le(c.gw));
        }
        let _ = writeln!(s, "eth0\t{:08X}\t00000000\t0001\t0\t0\t0\t{:08X}\t0\t0\t0", le(c.ip & c.mask), le(c.mask));
    }
    s
}

pub fn proc_arp() -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
    for (ip, e, _) in ARP.lock().table.iter() {
        let m = &e.mac;
        let _ = writeln!(s, "{:<16} 0x1         0x2         {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}     *        eth0", fmt_ip(*ip), m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    s
}

// ---- interface ioctls (ifconfig, route) -------------------------------------------------------------------------

const IFF_UP: u16 = 1;
const IFF_BROADCAST: u16 = 2;
const IFF_LOOPBACK: u16 = 8;
const IFF_RUNNING: u16 = 0x40;
const IFF_MULTICAST: u16 = 0x1000;

fn sockaddr_in(ip: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&2u16.to_le_bytes());
    b[4..8].copy_from_slice(&ip.to_be_bytes());
    b
}

fn sockaddr_ip(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[4], b[5], b[6], b[7]])
}

fn class_mask(ip: u32) -> u32 {
    if ip >> 24 < 128 {
        0xff00_0000
    } else if ip >> 24 < 192 {
        0xffff_0000
    } else {
        0xffff_ff00
    }
}

/// Handle the SIOC* requests of the interface family on a socket.  `None`: not one of ours.
pub fn ifioctl(req: u64, arg: u64) -> Option<Result<u64, Errno>> {
    if !(0x8910..=0x8990).contains(&req) && req != 0x890b && req != 0x890c {
        return None;
    }
    Some(ifioctl_inner(req, arg))
}

fn ifioctl_inner(req: u64, arg: u64) -> Result<u64, Errno> {
    if req == 0x8912 {
        // SIOCGIFCONF: struct ifconf { int len; void *buf }
        let len = get_u32(arg)? as usize;
        let buf = crate::uaccess::get_u64(arg.wrapping_add(8))?;
        let c = cfg();
        let mut ents: Vec<(&str, u32)> = alloc::vec![("lo", 0x7f00_0001)];
        if c.configured {
            ents.push(("eth0", c.ip));
        }
        let mut w = 0;
        if buf != 0 {
            for (n, ip) in ents {
                if w + 40 > len {
                    break;
                }
                let mut e = [0u8; 40];
                e[..n.len()].copy_from_slice(n.as_bytes());
                e[16..32].copy_from_slice(&sockaddr_in(ip));
                copy_to_user(buf.wrapping_add(w as u64), &e)?;
                w += 40;
            }
        } else {
            w = 40 * (1 + c.configured as usize);
        }
        put_u32(arg, w as u32)?;
        return Ok(0);
    }
    if req == 0x890b || req == 0x890c {
        // SIOCADDRT / SIOCDELRT: struct rtentry: pad 8, dst @8, gateway @24, genmask @40, flags @56
        let mut r = [0u8; 64];
        copy_from_user(arg, &mut r)?;
        let (dst, gw, mask) = (sockaddr_ip(&r[8..24]), sockaddr_ip(&r[24..40]), sockaddr_ip(&r[40..56]));
        let mut c = CFG.lock();
        if dst == 0 && mask == 0 {
            if req == 0x890b {
                if gw == 0 {
                    return Err(EINVAL);
                }
                c.gw = gw;
            } else {
                c.gw = 0;
            }
            return Ok(0);
        }
        // connected network routes are implied by the address and mask
        return Ok(0);
    }
    let mut ifr = [0u8; 40];
    if req == 0x8910 {
        // SIOCGIFNAME: index in, name out
        copy_from_user(arg, &mut ifr)?;
        let idx = u32::from_le_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
        let n: &[u8] = match idx {
            1 => b"lo",
            2 if available() => b"eth0",
            _ => return Err(ENODEV),
        };
        ifr[..16].fill(0);
        ifr[..n.len()].copy_from_slice(n);
        copy_to_user(arg, &ifr[..16])?;
        return Ok(0);
    }
    copy_from_user(arg, &mut ifr)?;
    let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
    let name = &ifr[..end];
    let lo = name == b"lo";
    if !lo && !(name == b"eth0" && available()) {
        return Err(ENODEV);
    }
    let c = cfg();
    let mut set_cfg: Option<alloc::boxed::Box<dyn FnOnce(&mut Cfg)>> = None;
    let mut out = [0u8; 24];
    let ip_out = |ip: u32, out: &mut [u8; 24]| out[..16].copy_from_slice(&sockaddr_in(ip));
    match req {
        0x8913 => {
            let f = if lo {
                IFF_UP | IFF_LOOPBACK | IFF_RUNNING
            } else {
                IFF_BROADCAST | IFF_MULTICAST | if c.up { IFF_UP | IFF_RUNNING } else { 0 }
            };
            out[..2].copy_from_slice(&f.to_le_bytes());
        }
        0x8914 => {
            if !lo {
                let up = u16::from_le_bytes([ifr[16], ifr[17]]) & IFF_UP != 0;
                set_cfg = Some(alloc::boxed::Box::new(move |c: &mut Cfg| {
                    if up && !c.up && !c.configured {
                        c.dhcp = true;
                    }
                    if !up {
                        c.configured = false;
                        c.ip = 0;
                        c.gw = 0;
                        c.mask = 0;
                    }
                    c.up = up;
                }));
            }
        }
        0x8915 => {
            if lo {
                ip_out(0x7f00_0001, &mut out)
            } else if c.configured {
                ip_out(c.ip, &mut out)
            } else {
                return Err(EADDRNOTAVAIL);
            }
        }
        0x8916 => {
            if !lo {
                let ip = sockaddr_ip(&ifr[16..32]);
                set_cfg = Some(alloc::boxed::Box::new(move |c: &mut Cfg| {
                    c.ip = ip;
                    c.configured = ip != 0;
                    c.dhcp = false;
                    if c.mask == 0 {
                        c.mask = class_mask(ip);
                    }
                    if ip != 0 {
                        c.up = true;
                    }
                }));
            }
        }
        0x8919 => {
            let m = if lo { 0xff00_0000 } else { c.mask };
            let ip = if lo { 0x7f00_0001 } else { c.ip };
            ip_out(ip | !m, &mut out)
        }
        0x891b => ip_out(if lo { 0xff00_0000 } else { c.mask }, &mut out),
        0x891c => {
            if !lo {
                let m = sockaddr_ip(&ifr[16..32]);
                set_cfg = Some(alloc::boxed::Box::new(move |c: &mut Cfg| c.mask = m));
            }
        }
        0x8921 => out[..4].copy_from_slice(&(if lo { 65536u32 } else { MTU as u32 }).to_le_bytes()),
        0x8922 => {}
        0x8927 => {
            out[..2].copy_from_slice(&(if lo { 772u16 } else { 1 }).to_le_bytes()); // ARPHRD_LOOPBACK / ARPHRD_ETHER
            if !lo {
                if let Some(d) = virtio_net::get() {
                    out[2..8].copy_from_slice(&d.mac);
                }
            }
        }
        0x8933 => out[..4].copy_from_slice(&(if lo { 1u32 } else { 2 }).to_le_bytes()),
        0x891d => out[..4].copy_from_slice(&0u32.to_le_bytes()),
        0x8942 => out[..4].copy_from_slice(&(if lo { 0u32 } else { 1000 }).to_le_bytes()),
        0x8917 | 0x8918 | 0x8920 | 0x8924 | 0x8925 | 0x8926 | 0x8970 => return Err(EOPNOTSUPP),
        _ => return Err(EOPNOTSUPP),
    }
    if let Some(f) = set_cfg {
        f(&mut CFG.lock());
        activity();
        return Ok(0);
    }
    let mut full = [0u8; 40];
    full[..16].copy_from_slice(&ifr[..16]);
    full[16..].copy_from_slice(&out);
    copy_to_user(arg.wrapping_add(16), &full[16..])?;
    Ok(0)
}

// ---- /proc/net/netctl, nic_info, resolv.conf (the Pomelo desktop's network settings) ------------------------------

/// `/proc/net/netctl`, read side: run-time settings and the DHCP lease as `key=value` lines (same format as the x86 kernel).
pub fn netctl_status() -> alloc::string::String {
    use core::fmt::Write;
    let c = cfg();
    let k = CTL.lock();
    let mut t = alloc::string::String::new();
    let mode = if !available() { "none" } else if c.configured && !c.dhcp { "static" } else { "dhcp" };
    let _ = writeln!(t, "ipv4={mode}");
    let _ = writeln!(t, "ipv6=off"); // the stack has no IPv6
    let _ = writeln!(t, "dns={}", if k.dns_override.is_empty() { "auto" } else { "static" });
    let _ = writeln!(t, "search={}", k.search.join(" "));
    if k.lease_server != 0 && c.dhcp {
        let _ = writeln!(t, "dhcp_server={}", fmt_ip(k.lease_server));
        let _ = writeln!(t, "lease_secs={}", k.lease_secs);
        let _ = writeln!(t, "lease_age={}", now_ms().saturating_sub(k.lease_ms) / 1000);
        let _ = writeln!(t, "lease_renewals={}", RENEWALS.load(Ordering::Relaxed));
    }
    let _ = writeln!(t, "dhcp_dns={}", if c.dhcp && c.dns != 0 { fmt_ip(c.dns) } else { alloc::string::String::new() });
    let _ = writeln!(t, "wifi=");
    t
}

/// `/proc/net/netctl`, write side: `dhcp` (forget the address, ask again), `dns A B C | auto`, `search A B | none`, `ipv6 on|off`.
pub fn netctl_command(line: &str) -> Result<(), Errno> {
    crate::cred::require_for(crate::cred::Cap::NetAdmin, "netctl")?;
    let mut w = line.split_ascii_whitespace();
    let cmd = w.next().ok_or(EINVAL)?;
    let args: Vec<&str> = w.collect();
    match (cmd, args.as_slice()) {
        ("dhcp", []) => {
            if !available() {
                return Err(ENODEV);
            }
            {
                let mut c = CFG.lock();
                c.configured = false;
                c.ip = 0;
                c.mask = 0;
                c.gw = 0;
                c.dns = 0;
                c.dhcp = true;
                c.up = true;
            }
            CTL.lock().lease_server = 0;
            DHCP.lock().state = 0;
            activity();
            crate::println!("net: eth0: DHCP restarted by user request");
            write_resolv(0);
            Ok(())
        }
        ("keepalive", [idle, interval, probes]) => {
            // test / tuning hook: TCP keepalive idle time and probe interval in ms, number of probes
            let (a, b, c) = (idle.parse::<u64>().map_err(|_| EINVAL)?, interval.parse::<u64>().map_err(|_| EINVAL)?, probes.parse::<u64>().map_err(|_| EINVAL)?);
            if a == 0 || b == 0 || c == 0 || c > 100 {
                return Err(EINVAL);
            }
            netdef::KA_IDLE_MS.store(a, Ordering::Relaxed);
            netdef::KA_INTERVAL_MS.store(b, Ordering::Relaxed);
            netdef::KA_PROBES.store(c, Ordering::Relaxed);
            Ok(())
        }
        ("dhcp_renew", []) => {
            if !available() || !cfg().configured {
                return Err(ENODEV);
            }
            RENEW_FORCE.store(true, Ordering::Relaxed);
            activity();
            Ok(())
        }
        ("dns", ["auto"]) => {
            CTL.lock().dns_override.clear();
            write_resolv(0);
            Ok(())
        }
        ("dns", list) if !list.is_empty() && list.len() <= 3 => {
            let mut v = Vec::new();
            for a in list {
                let ip: core::net::Ipv4Addr = a.parse().map_err(|_| EINVAL)?;
                if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
                    return Err(EINVAL);
                }
                v.push(u32::from(ip));
            }
            CTL.lock().dns_override = v;
            write_resolv(0);
            Ok(())
        }
        ("search", ["none"]) => {
            CTL.lock().search.clear();
            write_resolv(0);
            Ok(())
        }
        ("search", list) if !list.is_empty() && list.len() <= 3 => {
            let mut v = Vec::new();
            for d in list {
                let ok = !d.is_empty() && d.len() <= 63 && !d.starts_with(['-', '.']) && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
                if !ok {
                    return Err(EINVAL);
                }
                v.push(alloc::string::String::from(*d));
            }
            CTL.lock().search = v;
            write_resolv(0);
            Ok(())
        }
        ("ipv6", ["on"]) | ("ipv6", ["off"]) => Ok(()), // accepted: there is no IPv6 to switch
        _ => Err(EINVAL),
    }
}

/// `/proc/net/resolv.conf`: the servers in effect.
pub fn proc_resolv() -> alloc::string::String {
    resolv_text()
}

/// `/proc/net/nic_info`: one `[name]` block per interface (driver / model for the settings app).
pub fn nic_info() -> alloc::string::String {
    let mut t = alloc::string::String::new();
    if let Some(d) = virtio_net::get() {
        let m = d.mac;
        t.push_str(&alloc::format!(
            "[eth0]\nmodel: Virtio network device (virtio-mmio)\ndriver: virtio-net\nmac: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\nspeed: 1000\n\n",
            m[0], m[1], m[2], m[3], m[4], m[5]
        ));
    }
    t
}

/// Link flags of an interface as `struct ifinfomsg.ifi_flags` (IFF_LOWER_UP = 0x10000).
pub fn eth0_flags() -> u32 {
    let c = cfg();
    0x2 | 0x1000 | if c.up { 0x1 | 0x40 | 0x10000 } else { 0 }
}

pub fn eth0_mac() -> Option<[u8; 6]> {
    virtio_net::get().map(|d| d.mac)
}
