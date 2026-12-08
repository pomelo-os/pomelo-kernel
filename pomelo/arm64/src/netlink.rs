// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! NETLINK_ROUTE (AF_NETLINK) dumps: RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE for the two interfaces of the stack (`lo` and `eth0`),
//! enough for getifaddrs(3), busybox `ip` and the desktop's network settings (libpomelo netctl.c).  A request is answered on the
//! spot: the reply is queued on the socket as one datagram (messages + NLMSG_DONE) and read with recv/recvmsg.  Changes
//! (RTM_NEW*, RTM_DEL*) are refused with NLMSG_ERROR/EOPNOTSUPP (the ioctls of inet.rs configure the interface); there are no
//! multicast groups (no link-change notifications) and no other netlink protocol (uevent, generic).

use crate::inet;
use alloc::vec::Vec;

pub const AF_NETLINK: u32 = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

struct Msg {
    b: Vec<u8>,
    start: usize,
}

impl Msg {
    fn begin(b: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, pid: u32) -> Msg {
        let start = b.len();
        b.extend_from_slice(&[0u8; 4]);
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&pid.to_le_bytes());
        Msg { b: core::mem::take(b), start }
    }
    fn attr(&mut self, ty: u16, data: &[u8]) {
        let len = 4 + data.len();
        self.b.extend_from_slice(&(len as u16).to_le_bytes());
        self.b.extend_from_slice(&ty.to_le_bytes());
        self.b.extend_from_slice(data);
        while self.b.len() % 4 != 0 {
            self.b.push(0);
        }
    }
    fn end(mut self) -> Vec<u8> {
        let len = (self.b.len() - self.start) as u32;
        self.b[self.start..self.start + 4].copy_from_slice(&len.to_le_bytes());
        self.b
    }
}

struct Link {
    idx: u32,
    name: &'static str,
    flags: u32,
    mac: [u8; 6],
    mtu: u32,
    ty: u16,
}

fn links() -> Vec<Link> {
    let mut v = alloc::vec![Link { idx: 1, name: "lo", flags: 0x1 | 0x8 | 0x40 | 0x10000, mac: [0; 6], mtu: 65536, ty: 772 }];
    if let Some(mac) = inet::eth0_mac() {
        v.push(Link { idx: 2, name: "eth0", flags: inet::eth0_flags(), mac, mtu: inet::MTU as u32, ty: 1 });
    }
    v
}

fn prefix_len(mask: u32) -> u8 {
    mask.leading_ones() as u8
}

/// Answer the request(s) in `data` (one or more nlmsghdr).  Returns the datagram to queue, or `None` for nothing to say.
pub fn handle(data: &[u8], portid: u32) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut off = 0;
    while off + 16 <= data.len() {
        let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        if len < 16 || off + len > data.len() {
            break;
        }
        let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
        let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
        if ty < 16 {
            off += align4(len);
            continue; // control messages (NOOP ...)
        }
        let dump = flags & NLM_F_DUMP != 0; // Linux tests any of ROOT|MATCH (busybox sends ROOT only)
        match (ty, dump) {
            (RTM_GETLINK, true) => {
                for l in links() {
                    let mut m = Msg::begin(&mut out, RTM_NEWLINK, NLM_F_MULTI, seq, portid);
                    // struct ifinfomsg: family, pad, type u16, index i32, flags u32, change u32
                    m.b.extend_from_slice(&[0, 0]);
                    m.b.extend_from_slice(&l.ty.to_le_bytes());
                    m.b.extend_from_slice(&(l.idx as i32).to_le_bytes());
                    m.b.extend_from_slice(&l.flags.to_le_bytes());
                    m.b.extend_from_slice(&0u32.to_le_bytes());
                    let mut name = l.name.as_bytes().to_vec();
                    name.push(0);
                    m.attr(3, &name); // IFLA_IFNAME
                    m.attr(4, &l.mtu.to_le_bytes()); // IFLA_MTU
                    m.attr(16, &[if l.flags & 1 != 0 { 6 } else { 2 }]); // IFLA_OPERSTATE: UP / DOWN
                    m.attr(1, &l.mac); // IFLA_ADDRESS
                    if l.idx != 1 {
                        m.attr(2, &[0xff; 6]); // IFLA_BROADCAST
                    }
                    out = m.end();
                }
            }
            (RTM_GETADDR, true) => {
                let c = inet::cfg();
                let mut put = |out: &mut Vec<u8>, idx: u32, label: &str, ip: u32, plen: u8, bcast: Option<u32>, scope: u8| {
                    let mut m = Msg::begin(out, RTM_NEWADDR, NLM_F_MULTI, seq, portid);
                    // struct ifaddrmsg: family, prefixlen, flags, scope, index u32
                    m.b.extend_from_slice(&[2, plen, 0x80, scope]); // IFA_F_PERMANENT
                    m.b.extend_from_slice(&idx.to_le_bytes());
                    m.attr(1, &ip.to_be_bytes()); // IFA_ADDRESS
                    m.attr(2, &ip.to_be_bytes()); // IFA_LOCAL
                    let mut n = label.as_bytes().to_vec();
                    n.push(0);
                    m.attr(3, &n); // IFA_LABEL
                    if let Some(b) = bcast {
                        m.attr(4, &b.to_be_bytes()); // IFA_BROADCAST
                    }
                    *out = m.end();
                };
                put(&mut out, 1, "lo", 0x7f00_0001, 8, None, 254);
                if c.configured && inet::eth0_mac().is_some() {
                    put(&mut out, 2, "eth0", c.ip, prefix_len(c.mask), Some(c.ip | !c.mask), 0);
                }
            }
            (RTM_GETROUTE, true) => {
                let c = inet::cfg();
                let mut put = |out: &mut Vec<u8>, dst: u32, dlen: u8, gw: u32, scope: u8, src: u32| {
                    let mut m = Msg::begin(out, RTM_NEWROUTE, NLM_F_MULTI, seq, portid);
                    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags u32
                    m.b.extend_from_slice(&[2, dlen, 0, 0, 254, if gw != 0 { 16 } else { 2 }, scope, 1]);
                    m.b.extend_from_slice(&0u32.to_le_bytes());
                    m.attr(15, &254u32.to_le_bytes()); // RTA_TABLE
                    if dlen != 0 {
                        m.attr(1, &dst.to_be_bytes()); // RTA_DST
                    }
                    m.attr(4, &2u32.to_le_bytes()); // RTA_OIF
                    if gw != 0 {
                        m.attr(5, &gw.to_be_bytes()); // RTA_GATEWAY
                    } else {
                        m.attr(7, &src.to_be_bytes()); // RTA_PREFSRC
                    }
                    *out = m.end();
                };
                if c.configured && inet::eth0_mac().is_some() {
                    if c.gw != 0 {
                        put(&mut out, 0, 0, c.gw, 0, 0);
                    }
                    put(&mut out, c.ip & c.mask, prefix_len(c.mask), 0, 253, c.ip);
                }
            }
            _ => {
                // not supported: NLMSG_ERROR with -EOPNOTSUPP and the request header
                let mut m = Msg::begin(&mut out, NLMSG_ERROR, 0, seq, portid);
                m.b.extend_from_slice(&(-95i32).to_le_bytes());
                m.b.extend_from_slice(&data[off..off + 16]);
                out = m.end();
                off += align4(len);
                continue;
            }
        }
        if dump {
            let mut m = Msg::begin(&mut out, NLMSG_DONE, NLM_F_MULTI, seq, portid);
            m.b.extend_from_slice(&0i32.to_le_bytes());
            out = m.end();
        }
        off += align4(len);
    }
    let _ = (RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE);
    if out.is_empty() { None } else { Some(out) }
}
