// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! H4 (UART transport) framing: one indicator byte, then the packet.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Command = 1,
    Acl = 2,
    Sco = 3,
    Event = 4,
    Iso = 5,
}

impl PacketType {
    pub fn from_u8(b: u8) -> Option<PacketType> {
        Some(match b {
            1 => PacketType::Command,
            2 => PacketType::Acl,
            3 => PacketType::Sco,
            4 => PacketType::Event,
            5 => PacketType::Iso,
            _ => return None,
        })
    }

    /// Bytes of the packet header (after the indicator).
    pub fn header_len(self) -> usize {
        match self {
            PacketType::Command | PacketType::Sco => 3,
            PacketType::Acl | PacketType::Iso => 4,
            PacketType::Event => 2,
        }
    }
}

/// Which way the stream goes: it decides which indicator bytes are legal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Controller to host: ACL, SCO, event, ISO.
    FromController,
    /// Host to controller: command, ACL, SCO, ISO.
    FromHost,
}

/// A complete packet: `bytes` is header + payload, without the H4 indicator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: PacketType,
    pub bytes: Vec<u8>,
}

impl Packet {
    pub fn payload(&self) -> &[u8] {
        &self.bytes[self.kind.header_len().min(self.bytes.len())..]
    }

    /// The packet as it goes on the wire.
    pub fn to_h4(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.bytes.len() + 1);
        v.push(self.kind as u8);
        v.extend_from_slice(&self.bytes);
        v
    }
}

/// Largest ACL / ISO payload accepted by default (a bigger length is taken as garbage).
pub const DEFAULT_MAX_DATA: usize = 4096;

/// Cuts a byte stream into packets.  Bytes may arrive in chunks of any size.  A byte that cannot start a packet, or a
/// header that cannot be real (unknown indicator for the direction, event code 0, an impossible length of a well known
/// event, an oversized ACL), is dropped and the scan restarts at the next byte, so garbage does not wedge the stream.
pub struct Reassembler {
    dir: Direction,
    buf: Vec<u8>,
    max_data: usize,
    /// Bytes thrown away while looking for a packet start.
    pub dropped: u64,
    /// Complete packets delivered.
    pub packets: u64,
}

impl Reassembler {
    pub fn new(dir: Direction) -> Reassembler {
        Reassembler { dir, buf: Vec::new(), max_data: DEFAULT_MAX_DATA, dropped: 0, packets: 0 }
    }

    pub fn with_max_data(dir: Direction, max_data: usize) -> Reassembler {
        Reassembler { max_data, ..Reassembler::new(dir) }
    }

    /// Bytes of a partial packet waiting for the rest.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// Forget a partial packet (after a timeout, a baud change, a controller reset).
    pub fn clear(&mut self) {
        self.dropped += self.buf.len() as u64;
        self.buf.clear();
    }

    /// Feed bytes; complete packets are appended to `out`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<Packet>) {
        self.buf.extend_from_slice(data);
        let mut pos = 0usize;
        loop {
            let rest = &self.buf[pos..];
            let Some(&ind) = rest.first() else { break };
            let kind = match PacketType::from_u8(ind) {
                Some(k) if self.legal(k) => k,
                _ => {
                    pos += 1;
                    self.dropped += 1;
                    continue;
                }
            };
            let hl = kind.header_len();
            if rest.len() < 1 + hl {
                break;
            }
            let h = &rest[1..1 + hl];
            let body = match kind {
                PacketType::Command | PacketType::Sco => h[2] as usize,
                PacketType::Event => h[1] as usize,
                PacketType::Acl => u16::from_le_bytes([h[2], h[3]]) as usize,
                PacketType::Iso => (u16::from_le_bytes([h[2], h[3]]) & 0x3fff) as usize,
            };
            if !self.plausible(kind, h, body) {
                pos += 1;
                self.dropped += 1;
                continue;
            }
            let total = 1 + hl + body;
            if rest.len() < total {
                break;
            }
            out.push(Packet { kind, bytes: rest[1..total].to_vec() });
            self.packets += 1;
            pos += total;
        }
        self.buf.drain(..pos);
    }

    fn legal(&self, k: PacketType) -> bool {
        match self.dir {
            Direction::FromController => k != PacketType::Command,
            Direction::FromHost => k != PacketType::Event,
        }
    }

    fn plausible(&self, kind: PacketType, h: &[u8], body: usize) -> bool {
        match kind {
            PacketType::Acl | PacketType::Iso => body <= self.max_data,
            PacketType::Event => {
                let min = match h[0] {
                    0 => return false,
                    0x05 => 4, // Disconnection Complete
                    0x0e => 3, // Command Complete
                    0x0f => 4, // Command Status
                    0x13 => 1, // Number of Completed Packets
                    0x3e => 1, // LE Meta
                    _ => 0,
                };
                body >= min && (h[0] != 0x0f && h[0] != 0x05 || body == 4)
            }
            _ => true,
        }
    }
}

/// Encode an ACL data packet (handle 12 bits, packet boundary flag 2 bits, broadcast flag 2 bits).
pub fn encode_acl(handle: u16, pb: u8, bc: u8, data: &[u8]) -> Result<Vec<u8>, crate::Error> {
    if handle > 0x0fff || pb > 3 || bc > 3 {
        return Err(crate::Error::Invalid("acl handle/flags"));
    }
    let len = u16::try_from(data.len()).map_err(|_| crate::Error::TooLong)?;
    let mut v = Vec::with_capacity(5 + data.len());
    v.push(PacketType::Acl as u8);
    v.extend_from_slice(&(handle | (pb as u16) << 12 | (bc as u16) << 14).to_le_bytes());
    v.extend_from_slice(&len.to_le_bytes());
    v.extend_from_slice(data);
    Ok(v)
}

/// Split an ACL packet (without the indicator) into (handle, pb, bc, data).
pub fn parse_acl(bytes: &[u8]) -> Result<(u16, u8, u8, &[u8]), crate::Error> {
    if bytes.len() < 4 {
        return Err(crate::Error::Truncated);
    }
    let hf = u16::from_le_bytes([bytes[0], bytes[1]]);
    let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let data = bytes.get(4..4 + len).ok_or(crate::Error::Truncated)?;
    Ok((hf & 0x0fff, (hf >> 12) as u8 & 3, (hf >> 14) as u8 & 3, data))
}
