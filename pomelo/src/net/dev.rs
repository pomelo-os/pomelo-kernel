// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The smoltcp `Device` the stack runs on: a real NIC plus software loopback.
//!
//! Frames the stack sends to one of the machine's own addresses (127.0.0.0/8
//! or an address configured on the interface) never leave the machine: they
//! are queued and handed back as received frames.  ARP requests for those
//! addresses are answered here, so the stack learns that they live on its own
//! MAC address and needs no special case for loopback.

use crate::drivers::net::Nic;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

const ETH_ARP: [u8; 2] = [0x08, 0x06];
const ETH_IPV4: [u8; 2] = [0x08, 0x00];
const ETH_IPV6: [u8; 2] = [0x86, 0xdd];
/// Frames waiting in the loopback queue before further ones are dropped.
const LOOP_LIMIT: usize = 512;

pub struct NetDev {
    pub nic: Option<Arc<dyn Nic>>,
    pub mac: [u8; 6],
    /// Addresses of this machine besides 127.0.0.0/8.
    pub local: Vec<[u8; 4]>,
    /// IPv6 addresses of this machine besides ::1.
    pub local6: Vec<[u8; 16]>,
    /// Router advertisements seen on the wire: (source address, ICMPv6 message), for the stack to process.
    pub ra: Vec<([u8; 16], Vec<u8>)>,
    loopq: VecDeque<Vec<u8>>,
    /// The user switched the interface down (`ip link set eth0 down`, the network settings): a wired NIC cannot be powered off,
    /// so the stack drops what it receives and sends nothing on the wire.
    pub wired_down: bool,
}

impl NetDev {
    pub fn new(nic: Option<Arc<dyn Nic>>, mac: [u8; 6]) -> NetDev {
        NetDev { nic, mac, local: Vec::new(), local6: Vec::new(), ra: Vec::new(), loopq: VecDeque::new(), wired_down: false }
    }

    pub fn is_local(&self, ip: &[u8]) -> bool {
        ip.first() == Some(&127) || self.local.iter().any(|a| a == ip)
    }

    pub fn is_local6(&self, ip: &[u8]) -> bool {
        ip == super::v6::LOOPBACK || self.local6.iter().any(|a| a == ip)
    }

    /// Put a frame the kernel built itself on the wire.
    pub fn send_raw(&mut self, frame: &[u8]) {
        if self.wired_down {
            return;
        }
        if let Some(nic) = &self.nic {
            nic.transmit(frame);
        }
    }

    /// Send a frame the stack produced: to ourselves or onto the wire.
    fn route(&mut self, frame: Vec<u8>) {
        if frame.len() < 14 {
            return;
        }
        let ethertype = [frame[12], frame[13]];
        if ethertype == ETH_IPV6 {
            if frame.len() >= 78 && frame[20] == 58 && frame[54] == 135 && self.is_local6(&frame[62..78]) {
                // Neighbour solicitation for one of our own addresses: answer it right here (smoltcp does not answer for ::1).
                if frame[22..38] != [0u8; 16] {
                    let mut target = [0u8; 16];
                    target.copy_from_slice(&frame[62..78]);
                    let mut peer = [0u8; 16];
                    peer.copy_from_slice(&frame[22..38]);
                    let mut icmp = alloc::vec![136u8, 0, 0, 0, 0x60, 0, 0, 0];
                    icmp.extend_from_slice(&target);
                    icmp.extend_from_slice(&[2, 1]);
                    icmp.extend_from_slice(&self.mac);
                    let ck = super::v6::icmp6_checksum(&target, &peer, &icmp);
                    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
                    let mut reply = Vec::with_capacity(14 + 40 + icmp.len());
                    reply.extend_from_slice(&frame[6..12]);
                    reply.extend_from_slice(&self.mac);
                    reply.extend_from_slice(&ETH_IPV6);
                    reply.extend_from_slice(&[0x60, 0, 0, 0]);
                    reply.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
                    reply.extend_from_slice(&[58, 255]);
                    reply.extend_from_slice(&target);
                    reply.extend_from_slice(&peer);
                    reply.extend_from_slice(&icmp);
                    self.push_loop(reply);
                }
                return;
            }
            // To one of our own addresses.
            if frame.len() >= 54 && self.is_local6(&frame[38..54]) {
                let mut frame = frame;
                if frame[38..54] == super::v6::LOOPBACK && frame[22..38] != super::v6::LOOPBACK {
                    force_loopback_source(&mut frame);
                }
                self.push_loop(frame);
                return;
            }
        } else if ethertype == ETH_ARP && frame.len() >= 42 && frame[20..22] == [0, 1] {
            // ARP request for one of our own addresses: answer it right here.
            if self.is_local(&frame[38..42]) {
                let mut reply = Vec::with_capacity(42);
                reply.extend_from_slice(&frame[22..28]); // to the asker
                reply.extend_from_slice(&self.mac);
                reply.extend_from_slice(&ETH_ARP);
                reply.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]); // ethernet/IPv4 reply
                reply.extend_from_slice(&self.mac); // sender: us ...
                reply.extend_from_slice(&frame[38..42]); // ... at the address asked for
                reply.extend_from_slice(&frame[22..28]);
                reply.extend_from_slice(&frame[28..32]);
                self.push_loop(reply);
                return;
            }
        } else if ethertype == ETH_IPV4 && frame.len() >= 34 && self.is_local(&frame[30..34]) {
            self.push_loop(frame);
            return;
        }
        if self.wired_down {
            return;
        }
        if let Some(nic) = &self.nic {
            nic.transmit(&frame);
        }
    }

    fn push_loop(&mut self, frame: Vec<u8>) {
        if self.loopq.len() < LOOP_LIMIT {
            self.loopq.push_back(frame);
        }
    }
}

/// smoltcp never picks ::1 as the source of a packet (RFC 6724 candidate rules exclude it), so an unbound UDP socket talking to ::1
/// would show up as the interface's global address.  Linux uses ::1: rewrite the source of packets to ::1 and fix the checksum.
fn force_loopback_source(frame: &mut [u8]) {
    let off = match frame[20] {
        6 => 14 + 40 + 16,
        17 => 14 + 40 + 6,
        58 => 14 + 40 + 2,
        _ => return,
    };
    if frame.len() < off + 2 {
        return;
    }
    let mut sum = (!u16::from_be_bytes([frame[off], frame[off + 1]])) as u32;
    for i in 0..8 {
        let o = 22 + 2 * i;
        sum += (!u16::from_be_bytes([frame[o], frame[o + 1]])) as u32;
        sum += u16::from_be_bytes([super::v6::LOOPBACK[2 * i], super::v6::LOOPBACK[2 * i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ck = !(sum as u16);
    let is_udp = frame[20] == 17;
    frame[off..off + 2].copy_from_slice(&(if ck == 0 && is_udp { 0xffff } else { ck }).to_be_bytes());
    frame[22..38].copy_from_slice(&super::v6::LOOPBACK);
}

pub struct RxToken(Vec<u8>);

pub struct TxToken<'a>(&'a mut NetDev);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = alloc::vec![0u8; len];
        let r = f(&mut frame);
        self.0.route(frame);
        r
    }
}

impl Device for NetDev {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if let Some(frame) = self.loopq.pop_front() {
            return Some((RxToken(frame), TxToken(self)));
        }
        let mut frame = Vec::new();
        if self.wired_down {
            // Switched down: empty the NIC's receive queue so it does not fill up, show the stack nothing.
            let nic = self.nic.as_ref()?;
            for _ in 0..64 {
                if !nic.receive(&mut frame) {
                    break;
                }
            }
            return None;
        }
        if self.nic.as_ref()?.receive(&mut frame) {
            if frame.len() >= 62 && frame[12..14] == ETH_IPV6 && frame[20] == 58 && frame[54] == 134 && self.ra.len() < 4 {
                let plen = u16::from_be_bytes([frame[18], frame[19]]) as usize;
                if plen >= 16 && 54 + plen <= frame.len() {
                    let mut src = [0u8; 16];
                    src.copy_from_slice(&frame[22..38]);
                    self.ra.push((src, frame[54..54 + plen].to_vec()));
                }
            }
            if let Some(n) = &self.nic {
                super::packet::deliver(super::ifaces::index_of(n.name()), self.mac, &frame);
            }
            return Some((RxToken(frame), TxToken(self)));
        }
        None
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<TxToken<'_>> {
        Some(TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = crate::drivers::net::MAX_FRAME;
        caps.max_burst_size = Some(8);
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}
