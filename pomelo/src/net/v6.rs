// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! IPv6 pieces smoltcp 0.11 does not have: link-local addresses from the MAC (EUI-64), router
//! solicitation / router advertisement handling (stateless address autoconfiguration, default
//! router, RDNSS) and the ICMPv6 checksum for the one packet the kernel builds itself.
//!
//! Not done (see DELIVERY.md): duplicate address detection, privacy (RFC 4941) addresses, router
//! preference, route information options, DHCPv6.

use alloc::vec::Vec;

pub const SCOPE_GLOBAL: u8 = 0;
pub const SCOPE_HOST: u8 = 0x10;
pub const SCOPE_LINK: u8 = 0x20;
/// IFA_F_PERMANENT
pub const FLAG_PERMANENT: u8 = 0x80;

/// An IPv6 address of the interface as /proc/net/if_inet6 and netlink show it.
#[derive(Clone, Debug)]
pub struct Addr6 {
    pub addr: [u8; 16],
    pub prefix: u8,
    pub scope: u8,
    pub flags: u8,
    /// Timer tick at which the address expires (autoconfigured addresses); `None` = never.
    pub expires: Option<u64>,
}

pub const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// smoltcp's source address selection excludes ::1 and *unwraps* when no other IPv6 address exists, which panics on the first UDP/ICMPv6 packet
/// to ::1 of a machine without a NIC.  Such a machine gets this link-local address on the smoltcp interface only (never listed, never local).
pub const PLACEHOLDER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe];

pub fn is_link_local(a: &[u8; 16]) -> bool {
    a[0] == 0xfe && a[1] & 0xc0 == 0x80
}

pub fn scope_of(a: &[u8; 16]) -> u8 {
    if *a == LOOPBACK {
        SCOPE_HOST
    } else if is_link_local(a) {
        SCOPE_LINK
    } else {
        SCOPE_GLOBAL
    }
}

/// Modified EUI-64 interface identifier of a MAC address.
pub fn eui64(mac: [u8; 6]) -> [u8; 8] {
    [mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]]
}

pub fn link_local(mac: [u8; 6]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[8..].copy_from_slice(&eui64(mac));
    a
}

/// SLAAC address for a /64 `prefix`.
pub fn slaac(prefix: &[u8; 16], mac: [u8; 6]) -> [u8; 16] {
    let mut a = *prefix;
    a[8..].copy_from_slice(&eui64(mac));
    a
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// ICMPv6 checksum of `msg` (checksum field zero) between `src` and `dst`.
pub fn icmp6_checksum(src: &[u8; 16], dst: &[u8; 16], msg: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut add = |b: &[u8]| {
        for c in b.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
    };
    add(src);
    add(dst);
    add(&(msg.len() as u32).to_be_bytes());
    add(&[0, 0, 0, 58]);
    add(msg);
    fold(sum)
}

/// A router solicitation frame (ff02::2) from `mac` / its link-local address.
pub fn build_rs(mac: [u8; 6]) -> Vec<u8> {
    let src = link_local(mac);
    let dst = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut icmp = alloc::vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    icmp.extend_from_slice(&mac); // source link-layer address option
    let ck = icmp6_checksum(&src, &dst, &icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 40 + icmp.len());
    f.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
    f.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    f.extend_from_slice(&[58, 255]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&icmp);
    f
}

pub struct RaPrefix {
    pub prefix: [u8; 16],
    pub len: u8,
    pub auto: bool,
    pub valid: u32,
}

pub struct Ra {
    pub src: [u8; 16],
    pub router_lifetime: u16,
    pub prefixes: Vec<RaPrefix>,
    /// (server, lifetime seconds)
    pub rdnss: Vec<([u8; 16], u32)>,
}

/// Parse a router advertisement (ICMPv6 message `msg`, from `src`).
pub fn parse_ra(src: [u8; 16], msg: &[u8]) -> Option<Ra> {
    if msg.len() < 16 || msg[0] != 134 || !is_link_local(&src) {
        return None;
    }
    let mut ra = Ra { src, router_lifetime: u16::from_be_bytes([msg[6], msg[7]]), prefixes: Vec::new(), rdnss: Vec::new() };
    let mut o = &msg[16..];
    while o.len() >= 8 {
        let len = o[1] as usize * 8;
        if len == 0 || len > o.len() {
            return None;
        }
        match o[0] {
            3 if len == 32 => {
                let mut prefix = [0u8; 16];
                prefix.copy_from_slice(&o[16..32]);
                ra.prefixes.push(RaPrefix { prefix, len: o[2], auto: o[3] & 0x40 != 0, valid: u32::from_be_bytes([o[4], o[5], o[6], o[7]]) });
            }
            25 if len >= 24 => {
                let life = u32::from_be_bytes([o[4], o[5], o[6], o[7]]);
                for s in o[8..len].chunks_exact(16) {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(s);
                    ra.rdnss.push((a, life));
                }
            }
            _ => {}
        }
        o = &o[len..];
    }
    Some(ra)
}

/// "2001:db8::1" style text (RFC 5952: longest run of zero groups compressed).
pub fn format(a: &[u8; 16]) -> alloc::string::String {
    use core::fmt::Write;
    let g: [u16; 8] = core::array::from_fn(|i| u16::from_be_bytes([a[2 * i], a[2 * i + 1]]));
    // longest zero run of length >= 2
    let (mut best, mut best_len, mut i) = (0usize, 0usize, 0usize);
    while i < 8 {
        if g[i] == 0 {
            let s = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            if i - s > best_len {
                best = s;
                best_len = i - s;
            }
        } else {
            i += 1;
        }
    }
    let mut out = alloc::string::String::new();
    let mut i = 0;
    while i < 8 {
        if best_len >= 2 && i == best {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        let _ = write!(out, "{:x}", g[i]);
        i += 1;
    }
    out
}
