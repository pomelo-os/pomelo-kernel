// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! virtio-scsi: a SCSI host adapter (virtio 1.x section 5.6), the default SCSI controller of Proxmox and libvirt.
//!
//! One request queue (queue 2) is used synchronously; the control and event queues are left alone (no task management,
//! no hot-plug events).  A request is `[virtio_scsi_req_cmd header + CDB][data out] [virtio_scsi_resp + sense][data in]`;
//! the data goes through the adapter's bounce buffer (one descriptor).  Disks are registered by `scsi.rs`.

use super::scsi::{self, Dir, Host, Reply, MAX_BYTES};
use super::virtio::{self, Buf, Dma, VirtioDevice};
use crate::errno::*;
use alloc::boxed::Box;

const TYPE_SCSI: u16 = 8;
const REQUEST_QUEUE: u16 = 2;
const TIMEOUT_MS: u64 = 10_000;

/// Configuration space.
const CFG_SENSE_SIZE: u64 = 20;
const CFG_CDB_SIZE: u64 = 24;
const CFG_MAX_TARGET: u64 = 30;

/// Request header: lun[8] id[8] task_attr prio crn, then the CDB (cdb_size bytes).
const REQ_FIXED: usize = 19;
/// Response header: sense_len u32, resid u32, status_qualifier u16, status u8, response u8, then the sense (sense_size).
const RESP_FIXED: usize = 12;
const MAX_SENSE: usize = 96;
const MAX_CDB: usize = 32;

/// One page: the request at 0, the response at 256.
const RESP_OFFSET: usize = 256;
const MAX_TARGETS: u32 = 64;

struct VirtioScsi {
    dev: VirtioDevice,
    data: Dma,
    ctl: Dma,
    cdb_size: usize,
    sense_size: usize,
    max_target: u32,
    dead: bool,
}

impl Host for VirtioScsi {
    fn max_targets(&self) -> u32 {
        self.max_target
    }

    fn data(&self) -> &Dma {
        &self.data
    }

    fn exec(&mut self, target: u32, lun: u32, cdb: &[u8], dir: Dir, len: usize) -> Result<Reply, Errno> {
        if self.dead {
            return Err(EIO);
        }
        if cdb.len() > self.cdb_size || len > MAX_BYTES {
            return Err(EINVAL);
        }
        let c = &self.ctl;
        for i in (0..RESP_OFFSET).step_by(8) {
            c.write64(i, 0);
        }
        // LUN: single-level addressing (virtio-scsi spec 5.6.6.1.1).
        c.write8(0, 1);
        c.write8(1, target as u8);
        c.write8(2, 0x40 | ((lun >> 8) & 0x3f) as u8);
        c.write8(3, lun as u8);
        c.write8(16, 0); // task attribute: simple
        c.write(REQ_FIXED, cdb);
        let resp_len = RESP_FIXED + self.sense_size;
        for i in (RESP_OFFSET..RESP_OFFSET + 8 * resp_len.div_ceil(8)).step_by(8) {
            c.write64(i, 0);
        }
        c.write8(RESP_OFFSET + 11, 0xff); // response code: must be overwritten
        let req = Buf::readable(c.phys(), (REQ_FIXED + self.cdb_size) as u32);
        let resp = Buf::writable(c.phys() + RESP_OFFSET as u64, resp_len as u32);
        let data = self.data.phys();
        let mut bufs: [Buf; 3] = [req, req, req];
        let n = match (dir, len) {
            (Dir::Out, l) if l > 0 => {
                bufs = [req, Buf::readable(data, l as u32), resp];
                3
            }
            (Dir::In, l) if l > 0 => {
                bufs = [req, resp, Buf::writable(data, l as u32)];
                3
            }
            _ => {
                bufs[1] = resp;
                2
            }
        };
        let Some(q) = self.dev.queue(REQUEST_QUEUE) else { return Err(EIO) };
        match q.submit_sync(&bufs[..n], TIMEOUT_MS) {
            Ok(_) => {}
            Err(e) => {
                println!("virtio-scsi: {}, disabling the adapter", if e == ETIMEDOUT { "time-out" } else { "protocol error" });
                self.dead = true;
                if !self.dev.reset() {
                    // The device may still use the buffers.
                    core::mem::replace(&mut self.data, Dma::empty()).leak();
                    core::mem::replace(&mut self.ctl, Dma::empty()).leak();
                }
                return Err(EIO);
            }
        }
        let sense_len = (self.ctl.read32(RESP_OFFSET) as usize).min(self.sense_size).min(32);
        let resid = self.ctl.read32(RESP_OFFSET + 4) as usize;
        let response = self.ctl.read8(RESP_OFFSET + 11);
        let status = self.ctl.read8(RESP_OFFSET + 10);
        let mut r = Reply::good(len.saturating_sub(resid));
        if response != 0 {
            // 3 = bad target (nobody there); anything else is a transport-level failure of this command.
            r.status = 0xff;
            r.moved = 0;
            return Ok(r);
        }
        r.status = status;
        r.sense_len = sense_len;
        if sense_len > 0 {
            let mut s = [0u8; 32];
            self.ctl.read(RESP_OFFSET + RESP_FIXED, &mut s[..sense_len]);
            r.sense = s;
        }
        Ok(r)
    }
}

impl Drop for VirtioScsi {
    fn drop(&mut self) {
        if !self.dead && !self.dev.reset() {
            core::mem::replace(&mut self.data, Dma::empty()).leak();
            core::mem::replace(&mut self.ctl, Dma::empty()).leak();
        }
    }
}

fn start(pci: super::pci::Device) -> Result<VirtioScsi, Errno> {
    let mut dev = VirtioDevice::probe(pci)?;
    dev.negotiate(0, 0)?;
    dev.setup_queue(REQUEST_QUEUE, 16)?;
    let sense_size = (dev.config_read32(CFG_SENSE_SIZE)? as usize).clamp(0, MAX_SENSE);
    let cdb_size = (dev.config_read32(CFG_CDB_SIZE)? as usize).clamp(16, MAX_CDB);
    let max_target = (dev.config_read16(CFG_MAX_TARGET)? as u32 + 1).min(MAX_TARGETS);
    let data = Dma::alloc(MAX_BYTES / 4096)?;
    let ctl = Dma::alloc(1)?;
    dev.driver_ok();
    Ok(VirtioScsi { dev, data, ctl, cdb_size, sense_size, max_target, dead: false })
}

/// Start every virtio-scsi adapter and register its disks.
pub fn init() {
    let all = super::pci::devices();
    for pci in all.iter().filter(|d| virtio::device_type(d) == Some(TYPE_SCSI)) {
        match start(*pci) {
            Ok(host) => {
                let n = scsi::attach(Box::new(host), "virtio-scsi");
                if n == 0 {
                    println!("virtio-scsi {:02x}:{:02x}.{}: no disks", pci.bus, pci.dev, pci.func);
                }
            }
            Err(e) => println!("virtio-scsi {:02x}:{:02x}.{}: cannot start the device (errno {})", pci.bus, pci.dev, pci.func, e.0),
        }
    }
}
