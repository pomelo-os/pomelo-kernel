// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Intel ICH/PCH SMBus controller ("i801": PCI class 0c05, vendor 8086).
//!
//! The controller runs SMBus transactions itself: quick, byte, byte data, word data, process call,
//! block data (through its 32-byte buffer) and I2C block data.  Plain I2C messages are mapped onto
//! those where they fit (the controller cannot do arbitrary sequences), which is enough for
//! `i2cdetect`, `i2cget`, `i2cdump` and reading SPD EEPROMs.  Everything is polled.
//!
//! Register layout and protocol numbers follow drivers/i2c/busses/i2c-i801.c.

use super::*;
use crate::arch::cpu::{inb, outb};
use crate::drivers::{pci, Deadline};

const SMBHSTSTS: u16 = 0;
const SMBHSTCNT: u16 = 2;
const SMBHSTCMD: u16 = 3;
const SMBHSTADD: u16 = 4;
const SMBHSTDAT0: u16 = 5;
const SMBHSTDAT1: u16 = 6;
const SMBBLKDAT: u16 = 7;
const SMBPEC: u16 = 8;
const SMBAUXSTS: u16 = 12;
const SMBAUXCTL: u16 = 13;

const STS_BYTE_DONE: u8 = 0x80;
const STS_INUSE: u8 = 0x40;
const STS_FAILED: u8 = 0x10;
const STS_BUS_ERR: u8 = 0x08;
const STS_DEV_ERR: u8 = 0x04;
const STS_INTR: u8 = 0x02;
const STS_HOST_BUSY: u8 = 0x01;
const STS_ERROR: u8 = STS_FAILED | STS_BUS_ERR | STS_DEV_ERR;
const STS_FLAGS: u8 = STS_BYTE_DONE | STS_INTR | STS_ERROR;

const CNT_START: u8 = 0x40;
const CNT_KILL: u8 = 0x02;
const CNT_PEC_EN: u8 = 0x80;
const PROT_QUICK: u8 = 0x00;
const PROT_BYTE: u8 = 0x04;
const PROT_BYTE_DATA: u8 = 0x08;
const PROT_WORD_DATA: u8 = 0x0c;
const PROT_PROC_CALL: u8 = 0x10;
const PROT_BLOCK_DATA: u8 = 0x14;
const PROT_I2C_BLOCK: u8 = 0x18;

const AUXCTL_CRC: u8 = 0x01;
const AUXCTL_E32B: u8 = 0x02;
const AUXSTS_CRCE: u8 = 0x01;

const PCI_HOSTC: u8 = 0x40;
const HOSTC_HST_EN: u32 = 0x01;
const HOSTC_I2C_EN: u32 = 0x04;

pub struct I801 {
    base: u16,
    pci: pci::Device,
    name: String,
    /// Config-space HOSTC as found, restored at shutdown.
    hostc: u32,
}

impl I801 {
    fn r(&self, reg: u16) -> u8 {
        // Safety: `base` is the I/O range of this controller's SMBus BAR (checked at probe).
        unsafe { inb(self.base + reg) }
    }
    fn w(&self, reg: u16, v: u8) {
        // Safety: as for `r`.
        unsafe { outb(self.base + reg, v) }
    }

    /// Wait for the host to go idle; returns the final status.
    fn wait_idle(&self, ms: u64) -> Result<u8, Errno> {
        let mut d = Deadline::after_ms(ms);
        loop {
            let st = self.r(SMBHSTSTS);
            if st & STS_HOST_BUSY == 0 {
                return Ok(st);
            }
            if d.expired() {
                return Err(ETIMEDOUT);
            }
            core::hint::spin_loop();
        }
    }

    /// Make sure the host is idle and its flags are clear before a transaction.
    fn pre(&self) -> Result<(), Errno> {
        let st = self.r(SMBHSTSTS);
        if st & STS_HOST_BUSY != 0 {
            // Someone else (the BIOS, an ACPI method) owns it, or a transfer got stuck: kill it.
            self.w(SMBHSTCNT, CNT_KILL);
            let _ = self.wait_idle(20);
            self.w(SMBHSTCNT, 0);
            if self.r(SMBHSTSTS) & STS_HOST_BUSY != 0 {
                return Err(EBUSY);
            }
        }
        self.w(SMBHSTSTS, STS_FLAGS);
        Ok(())
    }

    /// Start with `cnt` (protocol and PEC bits) and wait for the transaction to end.
    fn run(&self, cnt: u8) -> Result<(), Errno> {
        self.w(SMBHSTCNT, cnt | CNT_START);
        let mut d = Deadline::after_ms(200);
        let st = loop {
            let st = self.r(SMBHSTSTS);
            if st & (STS_INTR | STS_ERROR) != 0 && st & STS_HOST_BUSY == 0 {
                break st;
            }
            if st & STS_ERROR != 0 {
                break st;
            }
            if d.expired() {
                self.w(SMBHSTCNT, CNT_KILL);
                let _ = self.wait_idle(20);
                self.w(SMBHSTCNT, 0);
                self.w(SMBHSTSTS, STS_FLAGS);
                return Err(ETIMEDOUT);
            }
            core::hint::spin_loop();
        };
        self.w(SMBHSTSTS, st & STS_FLAGS);
        if st & STS_FAILED != 0 {
            self.w(SMBHSTCNT, CNT_KILL);
            let _ = self.wait_idle(20);
            self.w(SMBHSTCNT, 0);
            return Err(EIO);
        }
        if st & STS_BUS_ERR != 0 {
            return Err(EAGAIN);
        }
        if st & STS_DEV_ERR != 0 {
            return Err(ENXIO); // the device did not acknowledge
        }
        Ok(())
    }

    fn xfer(&self, addr: u16, flags: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        self.pre()?;
        let pec = flags & I2C_CLIENT_PEC != 0 && size != SMBUS_QUICK && size != SMBUS_I2C_BLOCK_DATA;
        let hostc = self.pci.read32(PCI_HOSTC);
        if size == SMBUS_I2C_BLOCK_DATA {
            self.pci.write32(PCI_HOSTC, hostc | HOSTC_I2C_EN);
        } else if hostc & HOSTC_I2C_EN != 0 {
            self.pci.write32(PCI_HOSTC, hostc & !HOSTC_I2C_EN);
        }
        let r = self.xfer_inner(addr, write, cmd, size, data, pec);
        if size == SMBUS_I2C_BLOCK_DATA {
            self.pci.write32(PCI_HOSTC, hostc);
        }
        // Leave the host in a state where the next user finds it clean.
        self.w(SMBHSTSTS, STS_FLAGS);
        r
    }

    fn xfer_inner(&self, addr: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData, pec: bool) -> Result<(), Errno> {
        let rw = if write { 0 } else { 1 };
        self.w(SMBHSTADD, ((addr as u8) << 1) | rw);
        let pec_bit = if pec { CNT_PEC_EN } else { 0 };
        if pec {
            self.w(SMBAUXCTL, self.r(SMBAUXCTL) | AUXCTL_CRC);
        } else {
            self.w(SMBAUXCTL, self.r(SMBAUXCTL) & !AUXCTL_CRC);
        }
        let prot = match size {
            SMBUS_QUICK => {
                // The R/W bit of the address is the payload.
                self.run(PROT_QUICK)?;
                return Ok(());
            }
            SMBUS_BYTE => {
                if write {
                    self.w(SMBHSTCMD, cmd);
                }
                PROT_BYTE
            }
            SMBUS_BYTE_DATA => {
                self.w(SMBHSTCMD, cmd);
                if write {
                    self.w(SMBHSTDAT0, data.byte());
                }
                PROT_BYTE_DATA
            }
            SMBUS_WORD_DATA | SMBUS_PROC_CALL => {
                self.w(SMBHSTCMD, cmd);
                if write || size == SMBUS_PROC_CALL {
                    self.w(SMBHSTDAT0, data.block[0]);
                    self.w(SMBHSTDAT1, data.block[1]);
                }
                if size == SMBUS_PROC_CALL {
                    // A process call is a write followed by a read.
                    self.w(SMBHSTADD, ((addr as u8) << 1) | 1);
                    PROT_PROC_CALL
                } else {
                    PROT_WORD_DATA
                }
            }
            SMBUS_BLOCK_DATA | SMBUS_I2C_BLOCK_DATA => return self.block(addr, write, cmd, size, data, pec),
            _ => return Err(EOPNOTSUPP),
        };
        self.run(prot | pec_bit)?;
        self.check_pec(pec)?;
        if write && size != SMBUS_PROC_CALL {
            return Ok(());
        }
        match size {
            SMBUS_BYTE | SMBUS_BYTE_DATA => data.block[0] = self.r(SMBHSTDAT0),
            _ => {
                data.block[0] = self.r(SMBHSTDAT0);
                data.block[1] = self.r(SMBHSTDAT1);
            }
        }
        Ok(())
    }

    fn check_pec(&self, pec: bool) -> Result<(), Errno> {
        if pec && self.r(SMBAUXSTS) & AUXSTS_CRCE != 0 {
            self.w(SMBAUXSTS, AUXSTS_CRCE);
            return Err(EBADMSG);
        }
        Ok(())
    }

    /// Block transfers through the 32-byte buffer (E32B): the buffer index is reset by reading
    /// HOSTCNT, bytes go in and out through BLKDAT, the length is in HSTDAT0.
    fn block(&self, addr: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData, pec: bool) -> Result<(), Errno> {
        let i2c = size == SMBUS_I2C_BLOCK_DATA;
        let n = data.block[0] as usize;
        if write && (n == 0 || n > SMBUS_BLOCK_MAX) || (!write && i2c && (n == 0 || n > SMBUS_BLOCK_MAX)) {
            return Err(EINVAL);
        }
        let _ = addr;
        self.w(SMBAUXCTL, self.r(SMBAUXCTL) | AUXCTL_E32B);
        let _ = self.r(SMBHSTCNT); // reset the buffer index
        self.w(SMBHSTCMD, cmd);
        if write {
            self.w(SMBHSTDAT0, n as u8);
            for i in 0..n {
                self.w(SMBBLKDAT, data.block[1 + i]);
            }
        } else if i2c {
            self.w(SMBHSTDAT0, n as u8); // the number of bytes wanted
        }
        let prot = if i2c { PROT_I2C_BLOCK } else { PROT_BLOCK_DATA };
        let r = self.run(prot | if pec { CNT_PEC_EN } else { 0 });
        let r = r.and_then(|_| self.check_pec(pec));
        if r.is_ok() && !write {
            let len = self.r(SMBHSTDAT0) as usize;
            // The length comes from the device: bounded before it indexes anything.
            if len == 0 || len > SMBUS_BLOCK_MAX {
                self.w(SMBAUXCTL, self.r(SMBAUXCTL) & !AUXCTL_E32B);
                return Err(EPROTO);
            }
            let _ = self.r(SMBHSTCNT);
            if i2c {
                for i in 0..len.min(n) {
                    data.block[1 + i] = self.r(SMBBLKDAT);
                }
            } else {
                data.block[0] = len as u8;
                for i in 0..len {
                    data.block[1 + i] = self.r(SMBBLKDAT);
                }
            }
        }
        self.w(SMBAUXCTL, self.r(SMBAUXCTL) & !AUXCTL_E32B);
        r
    }
}

pub const EPROTO: Errno = Errno(71);

impl Adapter for I801 {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn funcs(&self) -> u32 {
        FUNC_I2C | FUNC_SMBUS_QUICK | FUNC_SMBUS_BYTE | FUNC_SMBUS_BYTE_DATA | FUNC_SMBUS_WORD_DATA | FUNC_SMBUS_PROC_CALL | FUNC_SMBUS_BLOCK_DATA | FUNC_SMBUS_I2C_BLOCK | FUNC_SMBUS_PEC
    }

    fn parent_path(&self) -> String {
        alloc::format!("/devices/pci0000:{:02x}/0000:{:02x}:{:02x}.{}", self.pci.bus, self.pci.bus, self.pci.dev, self.pci.func)
    }

    fn protect_spd(&self) -> bool {
        true
    }
    fn has_smbus(&self) -> bool {
        true
    }

    fn smbus_xfer(&self, addr: u16, flags: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        self.xfer(addr, flags, write, cmd, size, data)
    }

    /// Map plain messages onto SMBus transactions the controller can do: a lone zero-length
    /// write (the `i2cdetect` probe), a lone one-byte read or write, a write of a command byte
    /// followed by a read of 1, 2 bytes, or a command byte plus 1-2 data bytes written.  Anything
    /// else is beyond this hardware.
    fn master_xfer(&self, msgs: &mut [Msg]) -> Result<usize, Errno> {
        let mut d = SmbusData::new();
        match msgs {
            [m] if m.buf.is_empty() => {
                self.xfer(m.addr, 0, !m.is_read(), 0, SMBUS_QUICK, &mut d)?;
            }
            [m] if m.buf.len() == 1 && m.is_read() => {
                self.xfer(m.addr, 0, false, 0, SMBUS_BYTE, &mut d)?;
                m.buf[0] = d.byte();
            }
            [m] if m.buf.len() == 1 => {
                self.xfer(m.addr, 0, true, m.buf[0], SMBUS_BYTE, &mut d)?;
            }
            [w, r] if !w.is_read() && w.buf.len() == 1 && r.is_read() && r.addr == w.addr && matches!(r.buf.len(), 1 | 2) => {
                if r.buf.len() == 1 {
                    self.xfer(w.addr, 0, false, w.buf[0], SMBUS_BYTE_DATA, &mut d)?;
                    r.buf[0] = d.byte();
                } else {
                    self.xfer(w.addr, 0, false, w.buf[0], SMBUS_WORD_DATA, &mut d)?;
                    r.buf.copy_from_slice(&d.block[..2]);
                }
            }
            [w] if !w.is_read() && matches!(w.buf.len(), 2 | 3) => {
                if w.buf.len() == 2 {
                    d.block[0] = w.buf[1];
                    self.xfer(w.addr, 0, true, w.buf[0], SMBUS_BYTE_DATA, &mut d)?;
                } else {
                    d.block[0] = w.buf[1];
                    d.block[1] = w.buf[2];
                    self.xfer(w.addr, 0, true, w.buf[0], SMBUS_WORD_DATA, &mut d)?;
                }
            }
            [w, r] if !w.is_read() && w.buf.len() == 1 && r.is_read() && r.addr == w.addr && r.buf.len() <= SMBUS_BLOCK_MAX => {
                d.block[0] = r.buf.len() as u8;
                self.xfer(w.addr, 0, false, w.buf[0], SMBUS_I2C_BLOCK_DATA, &mut d)?;
                let n = r.buf.len();
                r.buf.copy_from_slice(&d.block[1..1 + n]);
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(msgs.len())
    }
}

/// Find the SMBus controller(s) and register them.
pub fn init() {
    for dev in pci::devices() {
        if dev.vendor != 0x8086 || dev.class != 0x0c || dev.subclass != 0x05 {
            continue;
        }
        let Some(pci::Bar::Io { port, size }) = dev.bar(4) else {
            println!("i2c: SMBus controller {:02x}:{:02x}.{} [{:04x}:{:04x}] has no I/O window (BAR 4); not started", dev.bus, dev.dev, dev.func, dev.vendor, dev.device);
            continue;
        };
        if size < 16 || port > 0xffff - 16 {
            continue;
        }
        // The BIOS may leave the host disabled or locked; enable it and say what we found.
        let hostc = dev.read32(PCI_HOSTC);
        dev.enable(false, true, false);
        if hostc & HOSTC_HST_EN == 0 {
            dev.write32(PCI_HOSTC, hostc | HOSTC_HST_EN);
            println!("i2c: SMBus host controller was disabled by the firmware, enabled");
        }
        let a = I801 { base: port as u16, pci: dev, name: alloc::format!("SMBus I801 adapter at {:04x}", port), hostc };
        // Anything that looks like a floating bus is not a controller.
        if a.r(SMBHSTSTS) == 0xff && a.r(SMBHSTCNT) == 0xff {
            println!("i2c: SMBus I/O window {:#x} reads all ones; skipped", port);
            continue;
        }
        let _ = a.hostc;
        println!("i2c: Intel SMBus {:02x}:{:02x}.{} [{:04x}:{:04x}] at port {:#x}, status {:#04x}", dev.bus, dev.dev, dev.func, dev.vendor, dev.device, port, a.r(SMBHSTSTS));
        let bus = add_adapter(Arc::new(a));
        acpi::note_pci(bus.nr, (dev.bus, dev.dev, dev.func));
    }
}
