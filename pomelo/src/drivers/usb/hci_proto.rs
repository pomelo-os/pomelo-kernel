// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bluetooth HCI wire formats as pure functions: packet framing and reassembly over USB
//! transfers, event parsing, the controller bring-up sequence, `struct hci_dev_info` and socket
//! filter handling.  Written from the Bluetooth Core specification (HCI chapter) and the
//! BlueZ userspace ABI (`<bluetooth/hci.h>`, `<bluetooth/hci_lib.h>`).
//!
//! No kernel types: `tools/usbproto` compiles this very file for host-side tests.  Everything a
//! controller sends is untrusted: lengths are checked against fixed limits, a corrupt stream is
//! dropped and resynchronised, never trusted for allocation sizes.
//!
//! NOT TESTED WITH ANY REAL CONTROLLER (QEMU has no usb-bt-dongle in this build; the tests use a
//! scripted controller on usb-redir and host-side unit tests).

use alloc::vec::Vec;

pub const PKT_COMMAND: u8 = 1;
pub const PKT_ACL: u8 = 2;
pub const PKT_SCO: u8 = 3;
pub const PKT_EVENT: u8 = 4;

pub const EVT_COMMAND_COMPLETE: u8 = 0x0e;
pub const EVT_COMMAND_STATUS: u8 = 0x0f;

pub const fn opcode(ogf: u16, ocf: u16) -> u16 {
    ogf << 10 | ocf
}
pub const OP_RESET: u16 = opcode(3, 3);
pub const OP_SET_EVENT_MASK: u16 = opcode(3, 1);
pub const OP_READ_LOCAL_VERSION: u16 = opcode(4, 1);
pub const OP_READ_LOCAL_FEATURES: u16 = opcode(4, 3);
pub const OP_READ_BUFFER_SIZE: u16 = opcode(4, 5);
pub const OP_READ_BD_ADDR: u16 = opcode(4, 9);
pub const OP_READ_LOCAL_NAME: u16 = opcode(3, 0x14);

pub const EVT_DISCONNECT_COMPLETE: u8 = 0x05;
pub const EVT_VENDOR: u8 = 0xff;

/// Largest HCI event / ACL packet accepted from the controller (spec: 255 / 65535; real ACL
/// buffers are ~1 KiB, so anything beyond this is a corrupt stream).
pub const MAX_EVENT: usize = 2 + 255;
pub const MAX_ACL: usize = 4 + 2048;
/// SCO: handle(2) + length(1) + at most 255 bytes of voice data.
pub const MAX_SCO: usize = 3 + 255;

pub fn command_packet(op: u16, params: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(3 + params.len());
    v.extend_from_slice(&op.to_le_bytes());
    v.push(params.len().min(255) as u8);
    v.extend_from_slice(&params[..params.len().min(255)]);
    v
}

// ---------------------------------------------------------------------------
// Reassembly of packets split across USB transfers (interrupt: events; bulk: ACL).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
pub enum Stream {
    Event,
    Acl,
    Sco,
}

pub struct Reassembler {
    kind: Stream,
    buf: Vec<u8>,
    pub dropped: u32,
}

impl Reassembler {
    pub fn new(kind: Stream) -> Reassembler {
        Reassembler { kind, buf: Vec::new(), dropped: 0 }
    }

    /// Total length of the packet at the start of `buf`, once the header is known.
    fn want(&self) -> Option<usize> {
        match self.kind {
            Stream::Event => (self.buf.len() >= 2).then(|| 2 + self.buf[1] as usize),
            Stream::Acl => (self.buf.len() >= 4).then(|| 4 + u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize),
            Stream::Sco => (self.buf.len() >= 3).then(|| 3 + self.buf[2] as usize),
        }
    }

    fn header_len(&self) -> usize {
        match self.kind {
            Stream::Event => 2,
            Stream::Acl => 4,
            Stream::Sco => 3,
        }
    }

    /// Feed one USB transfer; returns the packets it completed.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let need = match self.want() {
                Some(n) => n - self.buf.len(),
                // header incomplete: take what is needed for it
                None => self.header_len() - self.buf.len(),
            };
            let take = need.min(rest.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if let Some(total) = self.want() {
                let max = match self.kind {
                    Stream::Event => MAX_EVENT,
                    Stream::Acl => MAX_ACL,
                    Stream::Sco => MAX_SCO,
                };
                if total > max {
                    // nothing sane has this length: drop the stream state and what is left of this transfer
                    self.buf.clear();
                    self.dropped += 1;
                    return out;
                }
                if self.buf.len() == total {
                    out.push(core::mem::take(&mut self.buf));
                }
            }
        }
        out
    }

    pub fn reset(&mut self) {
        self.buf.clear();
    }
}

// ---------------------------------------------------------------------------
// Events and bring-up.
// ---------------------------------------------------------------------------

/// A Command Complete or Command Status event: (opcode, status, return parameters after the status byte).
pub fn parse_command_event(ev: &[u8]) -> Option<(u16, u8, &[u8])> {
    if ev.len() < 2 || ev[1] as usize + 2 != ev.len() {
        return None;
    }
    let p = &ev[2..];
    match ev[0] {
        EVT_COMMAND_COMPLETE if p.len() >= 4 => Some((u16::from_le_bytes([p[1], p[2]]), p[3], &p[4..])),
        EVT_COMMAND_STATUS if p.len() >= 4 => Some((u16::from_le_bytes([p[2], p[3]]), p[0], &[])),
        _ => None,
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Info {
    pub hci_ver: u8,
    pub hci_rev: u16,
    pub manufacturer: u16,
    pub lmp_ver: u8,
    pub lmp_subver: u16,
    pub bdaddr: [u8; 6],
    pub features: [u8; 8],
    pub acl_mtu: u16,
    pub acl_pkts: u16,
    pub sco_mtu: u8,
    pub sco_pkts: u16,
}

/// The commands that bring a controller up, in order, and what each answer teaches us.
pub const INIT_SEQUENCE: [u16; 5] = [OP_RESET, OP_READ_LOCAL_VERSION, OP_READ_BD_ADDR, OP_READ_BUFFER_SIZE, OP_READ_LOCAL_FEATURES];

/// Fold the return parameters of `op` into `info`.  False if they are malformed.
pub fn apply_reply(info: &mut Info, op: u16, ret: &[u8]) -> bool {
    match op {
        OP_RESET => true,
        OP_READ_LOCAL_VERSION if ret.len() >= 8 => {
            info.hci_ver = ret[0];
            info.hci_rev = u16::from_le_bytes([ret[1], ret[2]]);
            info.lmp_ver = ret[3];
            info.manufacturer = u16::from_le_bytes([ret[4], ret[5]]);
            info.lmp_subver = u16::from_le_bytes([ret[6], ret[7]]);
            true
        }
        OP_READ_BD_ADDR if ret.len() >= 6 => {
            info.bdaddr.copy_from_slice(&ret[..6]);
            true
        }
        OP_READ_BUFFER_SIZE if ret.len() >= 7 => {
            info.acl_mtu = u16::from_le_bytes([ret[0], ret[1]]);
            info.sco_mtu = ret[2];
            info.acl_pkts = u16::from_le_bytes([ret[3], ret[4]]);
            info.sco_pkts = u16::from_le_bytes([ret[5], ret[6]]);
            // A controller reporting an unusable ACL buffer cannot carry data.
            info.acl_mtu >= 27 && info.acl_pkts >= 1
        }
        OP_READ_LOCAL_FEATURES if ret.len() >= 8 => {
            info.features.copy_from_slice(&ret[..8]);
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Userspace ABI (BlueZ): hci_dev_info, hci_filter, sockaddr_hci.
// ---------------------------------------------------------------------------

pub const HCI_UP: u32 = 1 << 0;
pub const HCI_INIT: u32 = 1 << 1;
pub const HCI_RUNNING: u32 = 1 << 2;

pub const HCI_DEV_INFO_SIZE: usize = 92;

pub fn dev_info_bytes(id: u16, name: &str, flags: u32, info: &Info, stat: &[u32; 10]) -> [u8; HCI_DEV_INFO_SIZE] {
    let mut b = [0u8; HCI_DEV_INFO_SIZE];
    b[0..2].copy_from_slice(&id.to_le_bytes());
    let n = name.len().min(7);
    b[2..2 + n].copy_from_slice(&name.as_bytes()[..n]);
    b[10..16].copy_from_slice(&info.bdaddr);
    b[16..20].copy_from_slice(&flags.to_le_bytes());
    b[20] = 1; // HCI_USB bus type
    b[21..29].copy_from_slice(&info.features);
    b[32..36].copy_from_slice(&0xcc18u32.to_le_bytes()); // pkt_type: DM1 DH1 HV1... as BlueZ shows a basic controller
    b[44..46].copy_from_slice(&info.acl_mtu.to_le_bytes());
    b[46..48].copy_from_slice(&info.acl_pkts.to_le_bytes());
    b[48..50].copy_from_slice(&(info.sco_mtu as u16).to_le_bytes());
    b[50..52].copy_from_slice(&info.sco_pkts.to_le_bytes());
    for (i, s) in stat.iter().enumerate() {
        b[52 + 4 * i..56 + 4 * i].copy_from_slice(&s.to_le_bytes());
    }
    b
}

/// `struct hci_filter`: type mask, event mask (64 bits), opcode.  A raw HCI socket sees
/// nothing until it sets one.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Filter {
    pub type_mask: u32,
    pub event_mask: [u32; 2],
    pub opcode: u16,
}

impl Filter {
    pub fn parse(b: &[u8]) -> Option<Filter> {
        if b.len() < 14 {
            return None;
        }
        let l = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        Some(Filter { type_mask: l(0), event_mask: [l(4), l(8)], opcode: u16::from_le_bytes([b[12], b[13]]) })
    }

    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&self.type_mask.to_le_bytes());
        b[4..8].copy_from_slice(&self.event_mask[0].to_le_bytes());
        b[8..12].copy_from_slice(&self.event_mask[1].to_le_bytes());
        b[12..14].copy_from_slice(&self.opcode.to_le_bytes());
        b
    }

    /// Does this socket want `packet` (without the type indicator) of type `pkt_type`?
    pub fn accepts(&self, pkt_type: u8, packet: &[u8]) -> bool {
        if pkt_type >= 32 || self.type_mask & (1 << pkt_type) == 0 {
            return false;
        }
        if pkt_type != PKT_EVENT {
            return true;
        }
        let Some(&evt) = packet.first() else { return false };
        if evt >= 64 || self.event_mask[(evt / 32) as usize] & (1 << (evt % 32)) == 0 {
            return false;
        }
        // A non-zero opcode narrows Command Complete / Status to that command.
        if self.opcode != 0 && matches!(evt, EVT_COMMAND_COMPLETE | EVT_COMMAND_STATUS) {
            return parse_command_event(packet).is_some_and(|(op, _, _)| op == self.opcode);
        }
        true
    }
}

/// Check a packet written to a raw HCI socket: [type][packet].  Returns (type, packet).
pub fn parse_socket_write(buf: &[u8]) -> Option<(u8, &[u8])> {
    let (&ty, rest) = buf.split_first()?;
    match ty {
        PKT_COMMAND if rest.len() >= 3 && rest[2] as usize + 3 == rest.len() => Some((ty, rest)),
        PKT_ACL if rest.len() >= 4 && u16::from_le_bytes([rest[2], rest[3]]) as usize + 4 == rest.len() && rest.len() <= MAX_ACL => Some((ty, rest)),
        PKT_SCO if rest.len() >= 3 && rest[2] as usize + 3 == rest.len() => Some((ty, rest)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Connection events.
// ---------------------------------------------------------------------------

pub const EVT_CONN_COMPLETE: u8 = 0x03;
pub const EVT_CONN_REQUEST: u8 = 0x04;
pub const EVT_NUM_COMPLETED: u8 = 0x13;
pub const EVT_LE_META: u8 = 0x3e;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnComplete {
    pub status: u8,
    pub handle: u16,
    pub bdaddr: [u8; 6],
    /// 0 = SCO, 1 = ACL, 2 = eSCO
    pub link_type: u8,
}

/// HCI event packet `ev` = [code][len][params].
fn params(ev: &[u8], code: u8) -> Option<&[u8]> {
    (ev.len() >= 2 && ev[0] == code && ev[1] as usize + 2 == ev.len()).then(|| &ev[2..])
}

pub fn parse_conn_complete(ev: &[u8]) -> Option<ConnComplete> {
    let p = params(ev, EVT_CONN_COMPLETE).filter(|p| p.len() >= 11)?;
    let mut bdaddr = [0u8; 6];
    bdaddr.copy_from_slice(&p[3..9]);
    Some(ConnComplete { status: p[0], handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff, bdaddr, link_type: p[9] })
}

/// (status, handle, reason)
pub fn parse_disconn_complete(ev: &[u8]) -> Option<(u8, u16, u8)> {
    let p = params(ev, EVT_DISCONNECT_COMPLETE).filter(|p| p.len() >= 4)?;
    Some((p[0], u16::from_le_bytes([p[1], p[2]]) & 0x0fff, p[3]))
}

/// Number of Completed Packets: (handle, count) pairs; a count that lies about the length is cut off.
pub fn parse_num_completed(ev: &[u8]) -> Vec<(u16, u16)> {
    let Some(p) = params(ev, EVT_NUM_COMPLETED).filter(|p| !p.is_empty()) else { return Vec::new() };
    let n = (p[0] as usize).min((p.len() - 1) / 4);
    (0..n).map(|i| (u16::from_le_bytes([p[1 + 2 * i], p[2 + 2 * i]]) & 0x0fff, u16::from_le_bytes([p[1 + 2 * n + 2 * i], p[2 + 2 * n + 2 * i]]))).collect()
}

/// Connection Request: (bdaddr, class of device, link type)
pub fn parse_conn_request(ev: &[u8]) -> Option<([u8; 6], u32, u8)> {
    let p = params(ev, EVT_CONN_REQUEST).filter(|p| p.len() >= 10)?;
    let mut a = [0u8; 6];
    a.copy_from_slice(&p[..6]);
    Some((a, u32::from_le_bytes([p[6], p[7], p[8], 0]), p[9]))
}

/// LE Connection Complete (sub-event 1) and LE Enhanced Connection Complete (0x0a):
/// (status, handle, role, address type, address)
pub fn parse_le_conn_complete(ev: &[u8]) -> Option<(u8, u16, u8, u8, [u8; 6])> {
    let p = params(ev, EVT_LE_META).filter(|p| p.len() >= 12)?;
    if p[0] != 0x01 && p[0] != 0x0a {
        return None;
    }
    let mut a = [0u8; 6];
    a.copy_from_slice(&p[6..12]);
    Some((p[1], u16::from_le_bytes([p[2], p[3]]) & 0x0fff, p[4], p[5], a))
}
