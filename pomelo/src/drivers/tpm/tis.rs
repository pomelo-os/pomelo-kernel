// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TPM 2.0 through the TIS (FIFO) interface: the register block at its fixed MMIO address.
//!
//! This is the original driver, moved here unchanged apart from the per-command time-out.

use super::{Interface, MAX_RESPONSE};
use crate::drivers::Deadline;
use crate::mm::paging;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use tpm2::Error;

/// The address every TIS TPM uses on PC platforms (also QEMU's `tpm-tis`).
pub const TIS_BASE: u64 = 0xfed4_0000;

const ACCESS: usize = 0x00;
const STS: usize = 0x18;
const DATA_FIFO: usize = 0x24;
/// TPM_INTERFACE_ID: bits 3:0 give the interface type (0xf = FIFO of TIS 1.3 / PTP, 1 = CRB).
pub const INTF_ID: usize = 0x30;
const DID_VID: usize = 0xf00;

const ACCESS_VALID: u8 = 0x80;
const ACCESS_ACTIVE: u8 = 0x20;
const ACCESS_REQUEST: u8 = 0x02;
const STS_VALID: u32 = 0x80;
const STS_READY: u32 = 0x40;
const STS_GO: u32 = 0x20;
const STS_DATA: u32 = 0x10;
const STS_EXPECT: u32 = 0x08;

pub struct Tis {
    regs: u64,
    pub did_vid: u32,
}

impl Tis {
    /// Map the register page and check that a TIS TPM answers.  `None` when the window is empty.
    pub fn probe(base: u64) -> Option<Tis> {
        // Safety: the TIS window is device memory on every platform that has one; reading an absent
        // device returns all ones, which is checked below.
        let regs = unsafe { paging::ioremap(base, 0x1000) }?;
        let mut tis = Tis { regs, did_vid: 0 };
        let access = tis.r8(ACCESS);
        tis.did_vid = tis.r32(DID_VID);
        if access == 0xff || access & ACCESS_VALID == 0 || tis.did_vid == 0xffff_ffff || tis.did_vid == 0 {
            return None;
        }
        Some(tis)
    }

    fn r8(&self, off: usize) -> u8 {
        // Safety: `regs` is the ioremap'ed TIS register page, `off` < 0x1000.
        unsafe { read_volatile((self.regs + off as u64) as *const u8) }
    }
    fn w8(&self, off: usize, v: u8) {
        // Safety: as in `r8`.
        unsafe { write_volatile((self.regs + off as u64) as *mut u8, v) }
    }
    fn r32(&self, off: usize) -> u32 {
        // Safety: as in `r8`.
        unsafe { read_volatile((self.regs + off as u64) as *const u32) }
    }

    fn wait(&self, ms: u64, mut done: impl FnMut(&Tis) -> bool) -> bool {
        let mut d = Deadline::after_ms(ms);
        loop {
            if done(self) {
                return true;
            }
            if d.expired() {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn sts(&self) -> u32 {
        self.r32(STS)
    }

    fn burst(&self) -> usize {
        ((self.sts() >> 8) & 0xffff) as usize
    }

    fn locality(&self) -> Result<(), Error> {
        if self.r8(ACCESS) & ACCESS_ACTIVE == 0 {
            self.w8(ACCESS, ACCESS_REQUEST);
            if !self.wait(750, |t| t.r8(ACCESS) & ACCESS_ACTIVE != 0) {
                return Err(Error::Transport);
            }
        }
        Ok(())
    }
}

impl Interface for Tis {
    fn name(&self) -> &'static str {
        "TIS"
    }

    fn ids(&self) -> (u16, u16) {
        ((self.did_vid & 0xffff) as u16, (self.did_vid >> 16) as u16)
    }

    fn max_command(&self) -> usize {
        4096
    }

    fn cancel(&mut self) {
        self.w8(STS, STS_READY as u8);
    }

    fn transmit(&mut self, command: &[u8], timeout_ms: u64) -> Result<Vec<u8>, Error> {
        self.locality()?;
        // Idle -> ready.
        if self.sts() & STS_READY == 0 {
            self.w8(STS, STS_READY as u8);
            if !self.wait(750, |t| t.sts() & STS_READY != 0) {
                return Err(Error::Transport);
            }
        }
        // Command bytes, as many as the burst count allows each time.
        let mut sent = 0;
        while sent < command.len() {
            if !self.wait(750, |t| t.burst() > 0) {
                return Err(Error::Transport);
            }
            let n = self.burst().min(command.len() - sent);
            for &b in &command[sent..sent + n] {
                self.w8(DATA_FIFO, b);
            }
            sent += n;
            let sts = self.sts();
            if sts & STS_VALID != 0 && (sts & STS_EXPECT != 0) != (sent < command.len()) {
                return Err(Error::Transport);
            }
        }
        if !self.wait(750, |t| t.sts() & (STS_VALID | STS_EXPECT) == STS_VALID) {
            return Err(Error::Transport);
        }
        self.w8(STS, STS_GO as u8);
        if !self.wait(timeout_ms, |t| t.sts() & (STS_VALID | STS_DATA) == (STS_VALID | STS_DATA)) {
            self.w8(STS, STS_READY as u8);
            return Err(Error::Transport);
        }
        let mut resp: Vec<u8> = Vec::new();
        let mut total = 10usize;
        while resp.len() < total {
            if !self.wait(750, |t| t.sts() & STS_DATA != 0) {
                return Err(Error::Transport);
            }
            let n = self.burst().max(1).min(total - resp.len());
            for _ in 0..n {
                resp.push(self.r8(DATA_FIFO));
            }
            if resp.len() >= 10 && total == 10 {
                total = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
                if !(10..=MAX_RESPONSE).contains(&total) {
                    self.w8(STS, STS_READY as u8);
                    return Err(Error::Protocol);
                }
            }
        }
        self.w8(STS, STS_READY as u8); // back to idle
        Ok(resp)
    }
}

/// Read TPM_INTERFACE_ID at `base` (0 when the window is empty or reads as all ones).
pub fn interface_id(base: u64) -> Option<u64> {
    // Safety: see `Tis::probe`; only a read of the identification register.
    let regs = unsafe { paging::ioremap(base, 0x1000) }?;
    // Safety: `regs` maps the page just created.
    let v = unsafe { read_volatile((regs + INTF_ID as u64) as *const u32) };
    (v != 0xffff_ffff).then_some(v as u64)
}
