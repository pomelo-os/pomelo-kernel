// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Synopsys DesignWare I2C master (Intel LPSS / Sunrise Point and later PCI functions, AMD and
//! many ARM SoCs).  Polled, 7-bit addressing, standard (100 kHz) and fast (400 kHz) mode.
//!
//! UNTESTED ON REAL HARDWARE.  There is no QEMU model; the transfer engine is written against an
//! abstract register file, so `selftest.rs` can run it on a software model of the controller and
//! its FIFOs together with a software HID device.  What the model cannot show: the real clock
//! counts (taken from the BIOS-programmed registers), the FIFO depths of a given SoC (read from
//! COMP_PARAM_1), and the pin muxing (LPSS devices may need their private registers and the
//! GPIO/ACPI description to be set up by the firmware, which it normally does).
//!
//! Register layout and abort handling follow drivers/i2c/busses/i2c-designware-{core,master}.c.

use super::*;
use crate::drivers::{pci, Deadline};

pub const IC_CON: u32 = 0x00;
pub const IC_TAR: u32 = 0x04;
pub const IC_DATA_CMD: u32 = 0x10;
pub const IC_SS_SCL_HCNT: u32 = 0x14;
pub const IC_SS_SCL_LCNT: u32 = 0x18;
pub const IC_FS_SCL_HCNT: u32 = 0x1c;
pub const IC_FS_SCL_LCNT: u32 = 0x20;
pub const IC_INTR_MASK: u32 = 0x30;
pub const IC_RAW_INTR_STAT: u32 = 0x34;
pub const IC_CLR_INTR: u32 = 0x40;
pub const IC_CLR_TX_ABRT: u32 = 0x54;
pub const IC_ENABLE: u32 = 0x6c;
pub const IC_STATUS: u32 = 0x70;
pub const IC_TXFLR: u32 = 0x74;
pub const IC_RXFLR: u32 = 0x78;
pub const IC_TX_ABRT_SOURCE: u32 = 0x80;
pub const IC_ENABLE_STATUS: u32 = 0x9c;
pub const IC_COMP_PARAM_1: u32 = 0xf4;
pub const IC_COMP_TYPE: u32 = 0xfc;

pub const COMP_TYPE_DW: u32 = 0x4457_0140;

pub const CON_MASTER: u32 = 1 << 0;
pub const CON_SPEED_STD: u32 = 1 << 1;
pub const CON_SPEED_FAST: u32 = 2 << 1;
pub const CON_RESTART_EN: u32 = 1 << 5;
pub const CON_SLAVE_DISABLE: u32 = 1 << 6;

pub const DATA_CMD_READ: u32 = 1 << 8;
pub const DATA_CMD_STOP: u32 = 1 << 9;
pub const DATA_CMD_RESTART: u32 = 1 << 10;

pub const STATUS_ACTIVITY: u32 = 1 << 0;
pub const STATUS_TFE: u32 = 1 << 2;
pub const STATUS_RFNE: u32 = 1 << 3;
pub const INTR_TX_ABRT: u32 = 1 << 6;

pub const ABRT_7B_ADDR_NOACK: u32 = 1 << 0;
pub const ABRT_TXDATA_NOACK: u32 = 1 << 3;
pub const ABRT_ARB_LOST: u32 = 1 << 12;

/// The registers of the controller: real MMIO, or the software model.
pub trait Regs: Send + Sync {
    fn read(&self, off: u32) -> u32;
    fn write(&self, off: u32, v: u32);
}

pub struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    /// `base` must be an `ioremap`ed mapping of at least `len` bytes.
    pub fn new(base: u64, len: u64) -> Mmio {
        Mmio { base, len }
    }
}

impl Regs for Mmio {
    fn read(&self, off: u32) -> u32 {
        assert!((off as u64 + 4) <= self.len && off % 4 == 0, "dw-i2c: register access out of range");
        // Safety: inside the BAR mapping made at probe (checked by the assert), aligned, volatile.
        unsafe { ((self.base + off as u64) as *const u32).read_volatile() }
    }
    fn write(&self, off: u32, v: u32) {
        assert!((off as u64 + 4) <= self.len && off % 4 == 0, "dw-i2c: register access out of range");
        // Safety: as for `read`.
        unsafe { ((self.base + off as u64) as *mut u32).write_volatile(v) }
    }
}

pub struct DesignWare {
    regs: Arc<dyn Regs>,
    name: String,
    parent: String,
    tx_depth: u32,
    rx_depth: u32,
    fast: bool,
}

impl DesignWare {
    /// Check the identification registers and read the FIFO depths.
    pub fn new(regs: Arc<dyn Regs>, name: &str, parent: &str) -> Result<DesignWare, Errno> {
        if regs.read(IC_COMP_TYPE) != COMP_TYPE_DW {
            return Err(ENODEV);
        }
        let p = regs.read(IC_COMP_PARAM_1);
        let (rx, tx) = ((((p >> 8) & 0xff) + 1).min(256), (((p >> 16) & 0xff) + 1).min(256));
        // Fast mode if the firmware programmed its counts, else standard mode.
        let fast = regs.read(IC_FS_SCL_HCNT) != 0 && regs.read(IC_FS_SCL_LCNT) != 0;
        Ok(DesignWare { regs, name: name.into(), parent: parent.into(), tx_depth: tx, rx_depth: rx, fast })
    }

    fn disable(&self) -> Result<(), Errno> {
        let r = &self.regs;
        r.write(IC_ENABLE, 0);
        let mut d = Deadline::after_ms(100);
        while r.read(IC_ENABLE_STATUS) & 1 != 0 {
            if d.expired() {
                return Err(ETIMEDOUT);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn init_master(&self, addr: u16) -> Result<(), Errno> {
        self.disable()?;
        let r = &self.regs;
        r.write(IC_CON, CON_MASTER | CON_SLAVE_DISABLE | CON_RESTART_EN | if self.fast { CON_SPEED_FAST } else { CON_SPEED_STD });
        r.write(IC_TAR, addr as u32 & 0x7f);
        r.write(IC_INTR_MASK, 0); // polled
        let _ = r.read(IC_CLR_INTR);
        r.write(IC_ENABLE, 1);
        Ok(())
    }

    /// After an abort: translate the source bits.
    fn abort_error(&self) -> Errno {
        let src = self.regs.read(IC_TX_ABRT_SOURCE);
        let _ = self.regs.read(IC_CLR_TX_ABRT);
        if src & (ABRT_7B_ADDR_NOACK | ABRT_TXDATA_NOACK) != 0 {
            ENXIO
        } else if src & ABRT_ARB_LOST != 0 {
            EAGAIN
        } else {
            EIO
        }
    }

    fn wait_for(&self, ms: u64, mut cond: impl FnMut(&Self) -> bool) -> Result<(), Errno> {
        let mut d = Deadline::after_ms(ms);
        loop {
            if self.regs.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
                return Err(self.abort_error());
            }
            if cond(self) {
                return Ok(());
            }
            if d.expired() {
                return Err(ETIMEDOUT);
            }
            core::hint::spin_loop();
        }
    }

    fn xfer_inner(&self, msgs: &mut [Msg]) -> Result<usize, Errno> {
        let addr = msgs[0].addr;
        // One target address per transaction: messages for another address start a new one.
        if msgs.iter().any(|m| m.addr != addr) {
            return Err(EOPNOTSUPP);
        }
        self.init_master(addr)?;
        let r = &self.regs;
        let n = msgs.len();
        for (mi, m) in msgs.iter_mut().enumerate() {
            let last_msg = mi + 1 == n;
            let len = m.buf.len();
            if len == 0 {
                // The controller cannot send an address without data (Linux: I2C_AQ_NO_ZERO_LEN).
                return Err(EOPNOTSUPP);
            }
            let mut sent = 0usize;
            let mut got = 0usize;
            let mut outstanding = 0usize; // read commands issued but not yet drained
            let mut dl = Deadline::after_ms(1000 + len as u64);
            while sent < len || got < len {
                if dl.expired() {
                    return Err(ETIMEDOUT);
                }
                // Fill the TX FIFO.
                if sent < len {
                    let room = self.tx_depth.saturating_sub(r.read(IC_TXFLR)) as usize;
                    // Reads: do not request more than the RX FIFO can take.
                    let mut budget = room;
                    if m.is_read() {
                        budget = budget.min((self.rx_depth as usize).saturating_sub(outstanding));
                    }
                    for _ in 0..budget.min(len - sent) {
                        let mut cmd = if m.is_read() { DATA_CMD_READ } else { m.buf[sent] as u32 };
                        if sent == 0 && mi > 0 {
                            cmd |= DATA_CMD_RESTART;
                        }
                        if sent + 1 == len && last_msg {
                            cmd |= DATA_CMD_STOP;
                        }
                        r.write(IC_DATA_CMD, cmd);
                        sent += 1;
                        if m.is_read() {
                            outstanding += 1;
                        }
                    }
                }
                if m.is_read() {
                    // Drain whatever arrived.
                    while r.read(IC_RXFLR) > 0 && got < len {
                        m.buf[got] = r.read(IC_DATA_CMD) as u8;
                        got += 1;
                        outstanding = outstanding.saturating_sub(1);
                    }
                    if got < len && outstanding > 0 {
                        self.wait_for(50, |_| r.read(IC_RXFLR) > 0)?;
                    }
                } else {
                    got = sent;
                    if sent < len {
                        self.wait_for(50, |s| r.read(IC_TXFLR) < s.tx_depth)?;
                    }
                }
            }
        }
        // The STOP went out with the last byte: wait for the bus to go idle.
        self.wait_for(100, |_| r.read(IC_STATUS) & STATUS_TFE != 0 && r.read(IC_STATUS) & STATUS_ACTIVITY == 0)?;
        if r.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
            return Err(self.abort_error());
        }
        Ok(n)
    }
}

impl Adapter for DesignWare {
    fn name(&self) -> String {
        self.name.clone()
    }
    fn funcs(&self) -> u32 {
        // Plain I2C plus the SMBus protocols that need no length byte from the device.
        FUNC_I2C | FUNC_SMBUS_QUICK | FUNC_SMBUS_BYTE | FUNC_SMBUS_BYTE_DATA | FUNC_SMBUS_WORD_DATA | FUNC_SMBUS_PROC_CALL | FUNC_SMBUS_WRITE_BLOCK_DATA | FUNC_SMBUS_I2C_BLOCK
    }
    fn parent_path(&self) -> String {
        self.parent.clone()
    }
    fn master_xfer(&self, msgs: &mut [Msg]) -> Result<usize, Errno> {
        let r = self.xfer_inner(msgs);
        if r.is_err() {
            // Leave the controller disabled and clean after an error.
            let _ = self.regs.read(IC_CLR_INTR);
            let _ = self.disable();
        }
        r
    }
}

/// PCI ids of Intel LPSS I2C functions (a subset of Linux's i2c-designware-pcidrv table: Sunrise
/// Point / Kaby Lake, Cannon Lake, Ice Lake, Tiger Lake, Alder Lake, Meteor Lake PCH-LP/H).
const INTEL_IDS: &[u16] = &[
    0x9d60, 0x9d61, 0x9d62, 0x9d63, 0x9d64, 0x9d65, 0x9d66, 0xa160, 0xa161, 0xa162, 0xa163, 0xa164, 0xa165, 0x9da8, 0x9da9, 0x9daa, 0x9dab, 0x9dc5, 0x9dc6, 0xa368, 0xa369, 0xa36a, 0xa36b,
    0x34e8, 0x34e9, 0x34ea, 0x34eb, 0x34c5, 0x34c6, 0x43e8, 0x43e9, 0x43ea, 0x43eb, 0x43ad, 0x43ae, 0xa0e8, 0xa0e9, 0xa0ea, 0xa0eb, 0xa0c5, 0xa0c6, 0x51e8, 0x51e9, 0x51ea, 0x51eb, 0x51c5, 0x51c6,
    0x54e8, 0x54e9, 0x54ea, 0x54eb, 0x54c5, 0x54c6, 0x7a4c, 0x7a4d, 0x7a78, 0x7a79, 0x7a7c, 0x7a7d, 0x7e78, 0x7e79, 0x7e7a, 0x7e7b, 0x7e7c, 0x7e7d, 0xae78, 0xae79, 0xae7a, 0xae7b,
];

pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != 0x8086 || !INTEL_IDS.contains(&dev.device) {
            continue;
        }
        let Some(pci::Bar::Memory { addr, size, .. }) = dev.bar(0) else { continue };
        if size < 0x100 {
            continue;
        }
        dev.enable(true, false, false);
        let len = size.min(0x1000);
        // Safety: the range lies inside memory BAR 0 of this PCI function.
        let Some(base) = (unsafe { crate::mm::paging::ioremap(addr, len) }) else { continue };
        let regs: Arc<dyn Regs> = Arc::new(Mmio { base, len });
        let parent = alloc::format!("/devices/pci0000:{:02x}/0000:{:02x}:{:02x}.{}", dev.bus, dev.bus, dev.dev, dev.func);
        match DesignWare::new(regs, &alloc::format!("Synopsys DesignWare I2C adapter at {:02x}:{:02x}.{}", dev.bus, dev.dev, dev.func), &parent) {
            Ok(dw) => {
                println!("i2c: DesignWare I2C {:02x}:{:02x}.{} [{:04x}:{:04x}] fifo tx {} rx {} {} mode (untested hardware)", dev.bus, dev.dev, dev.func, dev.vendor, dev.device, dw.tx_depth, dw.rx_depth, if dw.fast { "fast" } else { "standard" });
                let bus = add_adapter(Arc::new(dw));
                acpi::note_pci(bus.nr, (dev.bus, dev.dev, dev.func));
            }
            Err(_) => println!("i2c: {:02x}:{:02x}.{} [{:04x}:{:04x}] is not a DesignWare I2C block (type register {:#x})", dev.bus, dev.dev, dev.func, dev.vendor, dev.device, Mmio { base, len }.read(IC_COMP_TYPE)),
        }
    }
}
