// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Event parsers.  Input is an event packet without the H4 indicator: code, parameter length, parameters.

use crate::{BdAddr, Error};
use alloc::vec::Vec;

pub const DISCONNECTION_COMPLETE: u8 = 0x05;
pub const COMMAND_COMPLETE: u8 = 0x0e;
pub const COMMAND_STATUS: u8 = 0x0f;
pub const NUM_COMPLETED_PACKETS: u8 = 0x13;
pub const LE_META: u8 = 0x3e;

pub const LE_CONNECTION_COMPLETE: u8 = 0x01;
pub const LE_ADVERTISING_REPORT: u8 = 0x02;

/// Most reports one LE Advertising Report event may carry (the specification allows 25).
pub const MAX_REPORTS: usize = 25;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvReport {
    /// 0 ADV_IND, 1 ADV_DIRECT_IND, 2 ADV_SCAN_IND, 3 ADV_NONCONN_IND, 4 SCAN_RSP
    pub event_type: u8,
    pub addr_type: u8,
    pub addr: BdAddr,
    pub data: Vec<u8>,
    /// dBm; 127 = not available.
    pub rssi: i8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionComplete {
    pub status: u8,
    pub handle: u16,
    pub role: u8,
    pub peer_type: u8,
    pub peer: BdAddr,
    pub interval: u16,
    pub latency: u16,
    pub supervision_timeout: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeEvent {
    ConnectionComplete(ConnectionComplete),
    AdvertisingReports(Vec<AdvReport>),
    Other { subevent: u8, params: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    CommandComplete { num_cmds: u8, opcode: u16, ret: Vec<u8> },
    CommandStatus { status: u8, num_cmds: u8, opcode: u16 },
    DisconnectionComplete { status: u8, handle: u16, reason: u8 },
    /// (connection handle, completed packets)
    NumCompletedPackets(Vec<(u16, u16)>),
    Le(LeEvent),
    Other { code: u8, params: Vec<u8> },
}

/// Reads little-endian fields with bounds checks.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn addr(&mut self) -> Result<BdAddr, Error> {
        let b = self.take(6)?;
        let mut a = [0u8; 6];
        a.copy_from_slice(b);
        Ok(BdAddr(a))
    }
}

impl Event {
    pub fn parse(pkt: &[u8]) -> Result<Event, Error> {
        if pkt.len() < 2 {
            return Err(Error::Truncated);
        }
        let (code, len) = (pkt[0], pkt[1] as usize);
        let params = pkt.get(2..2 + len).ok_or(Error::Truncated)?;
        let mut r = Rd(params);
        Ok(match code {
            COMMAND_COMPLETE => {
                let num_cmds = r.u8()?;
                let opcode = r.u16()?;
                Event::CommandComplete { num_cmds, opcode, ret: r.0.to_vec() }
            }
            COMMAND_STATUS => {
                let status = r.u8()?;
                let num_cmds = r.u8()?;
                Event::CommandStatus { status, num_cmds, opcode: r.u16()? }
            }
            DISCONNECTION_COMPLETE => {
                let status = r.u8()?;
                let handle = r.u16()? & 0x0fff;
                Event::DisconnectionComplete { status, handle, reason: r.u8()? }
            }
            NUM_COMPLETED_PACKETS => {
                let n = r.u8()? as usize;
                let hs = r.take(n.checked_mul(2).ok_or(Error::Truncated)?)?;
                let cs = r.take(n * 2)?;
                let mut v = Vec::with_capacity(n);
                for i in 0..n {
                    v.push((u16::from_le_bytes([hs[2 * i], hs[2 * i + 1]]) & 0x0fff, u16::from_le_bytes([cs[2 * i], cs[2 * i + 1]])));
                }
                Event::NumCompletedPackets(v)
            }
            LE_META => Event::Le(parse_le(&mut r)?),
            _ => Event::Other { code, params: params.to_vec() },
        })
    }

    /// The (status, return parameters after the status) of a Command Complete for `opcode`.
    pub fn complete_for(&self, opcode: u16) -> Option<(u8, &[u8])> {
        match self {
            Event::CommandComplete { opcode: o, ret, .. } if *o == opcode => Some((ret.first().copied().unwrap_or(0xff), ret.get(1..).unwrap_or(&[]))),
            _ => None,
        }
    }
}

fn parse_le(r: &mut Rd) -> Result<LeEvent, Error> {
    let sub = r.u8()?;
    Ok(match sub {
        LE_CONNECTION_COMPLETE => {
            let status = r.u8()?;
            let handle = r.u16()? & 0x0fff;
            let role = r.u8()?;
            let peer_type = r.u8()?;
            let peer = r.addr()?;
            let interval = r.u16()?;
            let latency = r.u16()?;
            let supervision_timeout = r.u16()?;
            let _clock_accuracy = r.u8()?;
            LeEvent::ConnectionComplete(ConnectionComplete { status, handle, role, peer_type, peer, interval, latency, supervision_timeout })
        }
        LE_ADVERTISING_REPORT => {
            // Reports are read one after the other (event type, address type, address, length, data, RSSI), the way
            // controllers send them in practice (one report per event).
            let n = r.u8()? as usize;
            if n == 0 || n > MAX_REPORTS {
                return Err(Error::Invalid("report count"));
            }
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let event_type = r.u8()?;
                let addr_type = r.u8()?;
                let addr = r.addr()?;
                let dl = r.u8()? as usize;
                if dl > 31 {
                    return Err(Error::Invalid("adv data length"));
                }
                let data = r.take(dl)?.to_vec();
                let rssi = r.u8()? as i8;
                v.push(AdvReport { event_type, addr_type, addr, data, rssi });
            }
            LeEvent::AdvertisingReports(v)
        }
        _ => LeEvent::Other { subevent: sub, params: r.0.to_vec() },
    })
}

/// Return parameters of Read_Local_Version_Information (after the status byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LocalVersion {
    pub hci_version: u8,
    pub hci_revision: u16,
    pub lmp_version: u8,
    pub manufacturer: u16,
    pub lmp_subversion: u16,
}

impl LocalVersion {
    pub fn parse(ret: &[u8]) -> Result<LocalVersion, Error> {
        let mut r = Rd(ret);
        Ok(LocalVersion { hci_version: r.u8()?, hci_revision: r.u16()?, lmp_version: r.u8()?, manufacturer: r.u16()?, lmp_subversion: r.u16()? })
    }

    /// Broadcom (15) or Cypress (305): the controllers that take the vendor commands of `cmd::bcm_*`.
    pub fn is_broadcom(&self) -> bool {
        self.manufacturer == 15 || self.manufacturer == 305
    }
}

/// Return parameters of Read_BD_ADDR (after the status byte).
pub fn parse_bd_addr(ret: &[u8]) -> Result<BdAddr, Error> {
    Rd(ret).addr()
}
