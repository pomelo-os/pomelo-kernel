// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AMD/ATI SB800 .. FCH SMBus host ("piix4" in Linux): PCI 1022:780b, 1022:790b (this is the 790B
//! of Ryzen laptops/desktops), 1d94:790b and 1002:4385.
//!
//! UNTESTED ON REAL HARDWARE, and QEMU has no model: verified only against the register-level
//! software model in this file (`piix4::selftest`, run by `i2c.selftest=1`).
//!
//! The base I/O address comes from the FCH power-management block (PM index/data ports
//! 0xCD6/0xCD7, or MMIO 0xFED80300 on newer revisions), the four SMBus ports are selected through a
//! PM register, and the Integrated Micro Controller shares the bus: it is arbitrated with the
//! SMBSLVCNT semaphore.  Not done: IMC mailbox notification (so block transfers, which are long,
//! are NOT offered), the aux controllers of SB700, the PIIX4/ServerWorks variants.
//!
//! Safety: DIMM SPD (0x50-0x57) writes are refused by the I2C core for this adapter
//! (`i2c.allow_spd_writes=1` overrides); firmware-owned I/O ranges are not touched.
//!
//! References: drivers/i2c/busses/i2c-piix4.c, include/linux/platform_data/x86/amd-fch.h.

use super::*;
use crate::drivers::{pci, Deadline};

const SMBHSTSTS: u16 = 0;
const SMBHSTCNT: u16 = 2;
const SMBHSTCMD: u16 = 3;
const SMBHSTADD: u16 = 4;
const SMBHSTDAT0: u16 = 5;
const SMBHSTDAT1: u16 = 6;
const SMBSLVCNT: u16 = 8;
const SMBIOSIZE: u16 = 9;

const SB800_SMB_IDX: u16 = 0xcd6;
const FCH_PM_BASE: u64 = 0xfed8_0300;
const MAX_TIMEOUT_MS: u64 = 100;

/// The hardware the driver touches: SMBus registers (I/O ports) and the FCH PM registers.
pub trait Hw: Send + Sync {
    fn inb(&self, port: u16) -> u8;
    fn outb(&self, port: u16, v: u8);
    fn pm_read(&self, idx: u8) -> u8;
    fn pm_write(&self, idx: u8, v: u8);
}

struct RealHw {
    /// FCH PM block mapped (revisions where port 0xCD6 may be disabled), else index/data ports.
    mmio: Option<u64>,
}

impl Hw for RealHw {
    fn inb(&self, port: u16) -> u8 {
        // Safety: the port is inside the SMBus window decoded from the chipset (validated at probe).
        unsafe { crate::arch::cpu::inb(port) }
    }
    fn outb(&self, port: u16, v: u8) {
        // Safety: as for inb.
        unsafe { crate::arch::cpu::outb(port, v) }
    }
    fn pm_read(&self, idx: u8) -> u8 {
        match self.mmio {
            // Safety: the mapping covers 8 bytes and idx is checked by callers to be < 8.
            Some(b) if idx < 8 => unsafe { ((b + idx as u64) as *const u8).read_volatile() },
            Some(_) => 0xff,
            None => {
                // Safety: the FCH PM index/data pair (Linux: SB800_PIIX4_SMB_IDX).
                unsafe {
                    crate::arch::cpu::outb(SB800_SMB_IDX, idx);
                    crate::arch::cpu::inb(SB800_SMB_IDX + 1)
                }
            }
        }
    }
    fn pm_write(&self, idx: u8, v: u8) {
        match self.mmio {
            // Safety: as for pm_read.
            Some(b) if idx < 8 => unsafe { ((b + idx as u64) as *mut u8).write_volatile(v) },
            Some(_) => {}
            None => {
                // Safety: as in pm_read.
                unsafe {
                    crate::arch::cpu::outb(SB800_SMB_IDX, idx);
                    crate::arch::cpu::outb(SB800_SMB_IDX + 1, v);
                }
            }
        }
    }
}

/// One host controller shared by up to four ports.
pub struct Controller {
    hw: Arc<dyn Hw>,
    smba: u16,
    sel_reg: u8,
    sel_mask: u8,
    sel_shift: u8,
    lock: Spinlock<()>,
}

impl Controller {
    fn r(&self, off: u16) -> u8 {
        self.hw.inb(self.smba + off)
    }
    fn w(&self, off: u16, v: u8) {
        self.hw.outb(self.smba + off, v)
    }

    fn select(&self, port: u8) -> u8 {
        let v = self.hw.pm_read(self.sel_reg);
        let n = (v & !self.sel_mask) | (port << self.sel_shift) & self.sel_mask;
        if n != v {
            self.hw.pm_write(self.sel_reg, n);
        }
        (v & self.sel_mask) >> self.sel_shift
    }

    /// `piix4_transaction`: start, wait for not-busy, translate the error bits, clear status.
    fn transaction(&self) -> Result<(), Errno> {
        let st = self.r(SMBHSTSTS);
        if st != 0 {
            self.w(SMBHSTSTS, st);
            if self.r(SMBHSTSTS) != 0 {
                return Err(EBUSY);
            }
        }
        self.w(SMBHSTCNT, self.r(SMBHSTCNT) | 0x40);
        let mut d = Deadline::after_ms(MAX_TIMEOUT_MS);
        super::super::spi::spin_us(250);
        let mut st;
        let mut res = Ok(());
        loop {
            st = self.r(SMBHSTSTS);
            if st & 1 == 0 {
                break;
            }
            if d.expired() {
                res = Err(ETIMEDOUT);
                break;
            }
            core::hint::spin_loop();
        }
        if st & 0x10 != 0 || st & 0x08 != 0 {
            res = Err(EIO);
        }
        if st & 0x04 != 0 {
            res = Err(ENXIO);
        }
        if self.r(SMBHSTSTS) != 0 {
            self.w(SMBHSTSTS, self.r(SMBHSTSTS));
        }
        res
    }

    fn access(&self, addr: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        let rw = !write as u8;
        let proto = match size {
            SMBUS_QUICK => {
                self.w(SMBHSTADD, (addr as u8) << 1 | rw);
                0x00
            }
            SMBUS_BYTE => {
                self.w(SMBHSTADD, (addr as u8) << 1 | rw);
                if write {
                    self.w(SMBHSTCMD, cmd);
                }
                0x04
            }
            SMBUS_BYTE_DATA => {
                self.w(SMBHSTADD, (addr as u8) << 1 | rw);
                self.w(SMBHSTCMD, cmd);
                if write {
                    self.w(SMBHSTDAT0, data.byte());
                }
                0x08
            }
            SMBUS_WORD_DATA => {
                self.w(SMBHSTADD, (addr as u8) << 1 | rw);
                self.w(SMBHSTCMD, cmd);
                if write {
                    self.w(SMBHSTDAT0, data.block[0]);
                    self.w(SMBHSTDAT1, data.block[1]);
                }
                0x0c
            }
            _ => return Err(EOPNOTSUPP),
        };
        self.w(SMBHSTCNT, proto & 0x1c);
        self.transaction()?;
        if write || size == SMBUS_QUICK {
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

    /// With the IMC semaphore and the port selected: one SMBus transaction.
    fn xfer(&self, port: u8, addr: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        let _g = self.lock.lock();
        // Ask for the bus: bit 4 sticks only if the IMC does not own it.
        let mut sl = self.r(SMBSLVCNT);
        let mut tries = 500;
        loop {
            self.w(SMBSLVCNT, sl | 0x10);
            sl = self.r(SMBSLVCNT);
            if sl & 0x10 != 0 {
                break;
            }
            tries -= 1;
            if tries == 0 {
                return Err(EBUSY); // still owned by the IMC
            }
            super::super::spi::spin_us(1000);
        }
        let prev = self.select(port);
        let r = self.access(addr, write, cmd, size, data);
        self.select(prev);
        self.w(SMBSLVCNT, sl | 0x20); // release the semaphore
        r
    }
}

pub struct Port {
    ctl: Arc<Controller>,
    port: u8,
    name: String,
    parent: String,
}

impl Adapter for Port {
    fn name(&self) -> String {
        self.name.clone()
    }
    fn funcs(&self) -> u32 {
        FUNC_SMBUS_QUICK | FUNC_SMBUS_BYTE | FUNC_SMBUS_BYTE_DATA | FUNC_SMBUS_WORD_DATA
    }
    fn parent_path(&self) -> String {
        self.parent.clone()
    }
    fn has_smbus(&self) -> bool {
        true
    }
    fn protect_spd(&self) -> bool {
        true
    }
    fn smbus_xfer(&self, addr: u16, flags: u16, write: bool, cmd: u8, size: u32, data: &mut SmbusData) -> Result<(), Errno> {
        if flags & I2C_CLIENT_PEC != 0 {
            return Err(EOPNOTSUPP);
        }
        self.ctl.xfer(self.port, addr, write, cmd, size, data)
    }
}

/// Which PM register selects the port, per Linux (piix4_setup_sb800).
fn port_select(vendor: u16, device: u16, rev: u8) -> (u8, u8, u8) {
    let kerncz = device == 0x790b;
    if (vendor == 0x1022 || vendor == 0x1d94) && (kerncz || (device == 0x780b && rev >= 0x1f)) {
        (0x02, 0x18, 3)
    } else {
        (0x2e, 0x06, 1)
    }
}

/// Where the SMBus base address lives (`smb_en` in Linux): PM reg 0 on newer parts, else 0x2c.
fn smb_en_reg(vendor: u16, device: u16, rev: u8) -> u8 {
    if (vendor == 0x1022 && device == 0x780b && rev >= 0x41) || (vendor == 0x1022 && device == 0x790b && rev >= 0x49) || (vendor == 0x1d94 && device == 0x790b) {
        0x00
    } else {
        0x2c
    }
}

/// Decode the enable/base registers (`piix4_setup_sb800_smba`).
pub fn decode_base(hw: &dyn Hw, smb_en: u8) -> Option<u16> {
    let lo = hw.pm_read(smb_en);
    let hi = hw.pm_read(smb_en.wrapping_add(1));
    if smb_en == 0 {
        if lo & 0x10 == 0 {
            return None;
        }
        Some((hi as u16) << 8)
    } else {
        if lo & 1 == 0 {
            return None;
        }
        Some((((hi as u16) << 8) | lo as u16) & 0xffe0)
    }
}

/// True when an ACPI device claims I/O ports in `[base, base+len)`: not ours to touch.
fn acpi_claims(base: u16, len: u16) -> Option<String> {
    for d in crate::acpi::devices().iter() {
        for r in &d.resources {
            if let crate::acpi::aml::resource::Resource::Io { min, max, len: l } = r {
                let (lo, hi) = (*min as u32, *max as u32 + *l as u32);
                if (base as u32) < hi.max(lo + *l as u32) && base as u32 + len as u32 > lo {
                    return Some(d.path.clone());
                }
            }
        }
    }
    None
}

/// Build the port adapters of one controller; `hw` is real or a model.
pub fn probe_with(hw: Arc<dyn Hw>, vendor: u16, device: u16, rev: u8, parent: &str, label: &str, check_acpi: bool) -> Result<Vec<Arc<Bus>>, Errno> {
    let smb_en = smb_en_reg(vendor, device, rev);
    let Some(smba) = decode_base(&*hw, smb_en) else {
        println!("i2c-piix4: {label}: SMBus host controller not enabled (PM regs {smb_en:#04x}/{:#04x})", smb_en + 1);
        return Err(ENODEV);
    };
    if smba == 0 || smba > 0xffff - SMBIOSIZE {
        println!("i2c-piix4: {label}: implausible SMBus base {smba:#x}");
        return Err(ENODEV);
    }
    if check_acpi {
        if let Some(who) = acpi_claims(smba, SMBIOSIZE) {
            println!("i2c-piix4: {label}: SMBus ports {smba:#x}+{SMBIOSIZE} are claimed by ACPI device {who}; not used");
            return Err(EBUSY);
        }
    }
    let (sel_reg, sel_mask, sel_shift) = port_select(vendor, device, rev);
    println!("i2c-piix4: {label} [{vendor:04x}:{device:04x} rev {rev:02x}] SMBus host at {smba:#x}, port select PM {sel_reg:#04x} mask {sel_mask:#04x} (UNTESTED ON REAL HARDWARE)");
    let ctl = Arc::new(Controller { hw, smba, sel_reg, sel_mask, sel_shift, lock: Spinlock::new(()) });
    let mut out = Vec::new();
    for port in 0..4u8 {
        let name = alloc::format!("SMBus PIIX4 adapter port {port} at {smba:04x}");
        out.push(add_adapter(Arc::new(Port { ctl: ctl.clone(), port, name, parent: parent.into() })));
    }
    Ok(out)
}

pub fn init() {
    for dev in pci::devices() {
        let ok = matches!((dev.vendor, dev.device), (0x1022, 0x780b) | (0x1022, 0x790b) | (0x1d94, 0x790b) | (0x1002, 0x4385));
        if !ok {
            continue;
        }
        // Revisions 0x51+ of the 790B may have the 0xCD6/0xCD7 ports disabled: use the MMIO window.
        let use_mmio = dev.vendor == 0x1022 && dev.device == 0x790b && dev.revision >= 0x51;
        let mmio = if use_mmio {
            // Safety: FCH PM registers 0..8, fixed by the chipset documentation (amd-fch.h).
            match unsafe { crate::mm::paging::ioremap(FCH_PM_BASE, 8) } {
                Some(b) => Some(b),
                None => continue,
            }
        } else {
            None
        };
        let parent = alloc::format!("/devices/pci0000:{:02x}/0000:{:02x}:{:02x}.{}", dev.bus, dev.bus, dev.dev, dev.func);
        let label = alloc::format!("{:02x}:{:02x}.{}", dev.bus, dev.dev, dev.func);
        let hw: Arc<dyn Hw> = Arc::new(RealHw { mmio });
        match probe_with(hw, dev.vendor, dev.device, dev.revision, &parent, &label, false) {
            Ok(buses) => {
                for b in buses {
                    acpi::note_pci(b.nr, (dev.bus, dev.dev, dev.func));
                }
            }
            Err(e) => println!("i2c-piix4: {label}: not started (errno {})", e.0),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Register-level software model
// ---------------------------------------------------------------------------------------------

pub mod model {
    use super::*;

    pub struct St {
        pub pm: [u8; 256],
        pub regs: [u8; 16],
        pub port: u8,
        pub sem: bool,
        /// Refuse the semaphore this many times (the IMC owns the bus).
        pub imc_busy: u32,
        /// Rules the driver broke.
        pub violations: u32,
        pub xfers: Vec<(u8, u8, bool)>,
        /// Per port device list: (address, memory).
        pub dev: [Vec<(u8, [u8; 256])>; 4],
        pub ptr: u8,
        pub stuck: bool,
    }

    pub struct Model {
        pub st: Spinlock<St>,
        base: u16,
    }

    impl Model {
        pub fn new(smba: u16) -> Model {
            let mut pm = [0u8; 256];
            // Newer layout: PM reg 0 bit 4 = SMBus enabled, reg 1 = base high byte.
            pm[0] = 0x10;
            pm[1] = (smba >> 8) as u8;
            let mut mem = [0u8; 256];
            for (i, m) in mem.iter_mut().enumerate() {
                *m = (i as u8).wrapping_mul(5).wrapping_add(7);
            }
            Model {
                st: Spinlock::new(St { pm, regs: [0; 16], port: 0, sem: false, imc_busy: 0, violations: 0, xfers: Vec::new(), dev: [alloc::vec![(0x50, mem)], alloc::vec![], alloc::vec![(0x18, mem)], alloc::vec![]], ptr: 0, stuck: false }),
                base: smba,
            }
        }

        fn run(&self, s: &mut St) {
            let (add, cnt) = (s.regs[SMBHSTADD as usize], s.regs[SMBHSTCNT as usize]);
            let (addr, rd) = (add >> 1, add & 1 != 0);
            let port = (s.pm[2] & 0x18) >> 3;
            if !s.sem {
                s.violations += 1; // the driver must own the semaphore
            }
            s.xfers.push((port, addr, !rd));
            if s.stuck {
                s.regs[SMBHSTSTS as usize] = 1; // busy forever
                return;
            }
            let proto = cnt & 0x1c;
            let cmd = s.regs[SMBHSTCMD as usize];
            let (d0, d1) = (s.regs[SMBHSTDAT0 as usize], s.regs[SMBHSTDAT1 as usize]);
            let Some(i) = s.dev[port as usize].iter().position(|(a, _)| *a == addr) else {
                s.regs[SMBHSTSTS as usize] = 0x04; // device error: no acknowledge
                return;
            };
            let mem = &mut s.dev[port as usize][i].1;
            match proto {
                0x00 => {}
                0x04 => {
                    if rd {
                        s.regs[SMBHSTDAT0 as usize] = mem[s.ptr as usize];
                    } else {
                        s.ptr = cmd;
                    }
                }
                0x08 => {
                    if rd {
                        s.regs[SMBHSTDAT0 as usize] = mem[cmd as usize];
                    } else {
                        mem[cmd as usize] = d0;
                    }
                }
                0x0c => {
                    if rd {
                        s.regs[SMBHSTDAT0 as usize] = mem[cmd as usize];
                        s.regs[SMBHSTDAT1 as usize] = mem[cmd.wrapping_add(1) as usize];
                    } else {
                        mem[cmd as usize] = d0;
                        mem[cmd.wrapping_add(1) as usize] = d1;
                    }
                }
                _ => {
                    s.violations += 1;
                    s.regs[SMBHSTSTS as usize] = 0x10;
                    return;
                }
            }
            s.regs[SMBHSTSTS as usize] = 0x02;
        }
    }

    impl Hw for Model {
        fn inb(&self, port: u16) -> u8 {
            let s = self.st.lock();
            if port < self.base || port >= self.base + SMBIOSIZE {
                return 0xff;
            }
            let o = (port - self.base) as usize;
            if o == SMBSLVCNT as usize {
                return if s.sem { 0x10 } else { 0 };
            }
            s.regs[o]
        }
        fn outb(&self, port: u16, v: u8) {
            let mut s = self.st.lock();
            if port < self.base || port >= self.base + SMBIOSIZE {
                s.violations += 1;
                return;
            }
            let o = (port - self.base) as usize;
            match o {
                x if x == SMBHSTSTS as usize => s.regs[o] &= !v, // write one to clear
                x if x == SMBSLVCNT as usize => {
                    if v & 0x10 != 0 && !s.sem {
                        if s.imc_busy > 0 {
                            s.imc_busy -= 1;
                        } else {
                            s.sem = true;
                        }
                    }
                    if v & 0x20 != 0 {
                        s.sem = false;
                    }
                }
                x if x == SMBHSTCNT as usize => {
                    s.regs[o] = v & 0x3f;
                    if v & 0x40 != 0 {
                        self.run(&mut s);
                    }
                }
                _ => s.regs[o] = v,
            }
        }
        fn pm_read(&self, idx: u8) -> u8 {
            self.st.lock().pm[idx as usize]
        }
        fn pm_write(&self, idx: u8, v: u8) {
            self.st.lock().pm[idx as usize] = v;
        }
    }
}

/// Run the checks against the register model; returns the number of failures.
pub fn selftest(ck: &mut dyn FnMut(bool, &str)) {
    use model::Model;
    // 790B rev 0x61 (what a Ryzen has): base from PM 0/1, port select in PM 2.
    let m = Arc::new(Model::new(0xb00));
    let before = buses().len();
    let ports = match probe_with(m.clone(), 0x1022, 0x790b, 0x61, "/devices/platform/piix4-model", "model", false) {
        Ok(p) => p,
        Err(_) => {
            ck(false, "piix4: model controller probes");
            return;
        }
    };
    ck(ports.len() == 4 && buses().len() == before + 4, "piix4: four port adapters registered");
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0).is_ok() && d.byte() == 0x10u8.wrapping_mul(5).wrapping_add(7), "piix4: byte data read from the SPD EEPROM on port 0");
    ck(m.st.lock().xfers.last() == Some(&(0, 0x50, false)), "piix4: transaction used port 0");
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0x20, SMBUS_WORD_DATA, &mut d, 0).is_ok() && d.word() == (0x20u8.wrapping_mul(5).wrapping_add(7) as u16 | (0x21u8.wrapping_mul(5).wrapping_add(7) as u16) << 8), "piix4: word data read (little endian)");
    let mut d = SmbusData::new();
    ck(ports[2].smbus(0x18, 0, false, 0x01, SMBUS_BYTE_DATA, &mut d, 0).is_ok(), "piix4: a device on port 2 answers through port selection");
    ck(m.st.lock().xfers.last() == Some(&(2, 0x18, false)) && (m.st.lock().pm[2] & 0x18) == 0, "piix4: previous port restored after the transaction");
    let mut d = SmbusData::new();
    ck(ports[1].smbus(0x50, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0) == Err(ENXIO), "piix4: no device on port 1: ENXIO");
    ck(ports[3].smbus(0x00, 0, true, 0, SMBUS_QUICK, &mut d, 0) == Err(ENXIO), "piix4: quick write to an absent device: ENXIO");
    ck(ports[2].smbus(0x18, 0, true, 0x10, SMBUS_BYTE_DATA, &mut { let mut x = SmbusData::new(); x.block[0] = 0x66; x }, 0).is_ok(), "piix4: byte data write to a non-SPD address");
    let mut d = SmbusData::new();
    ck(ports[2].smbus(0x18, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0).is_ok() && d.byte() == 0x66, "piix4: written byte reads back");
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0, SMBUS_BLOCK_DATA, &mut d, 0) == Err(EOPNOTSUPP), "piix4: block transfers are not offered");
    // SPD write protection (core, enforced for this adapter)
    let mut d = SmbusData::new();
    d.block[0] = 0xaa;
    ck(ports[0].smbus(0x50, 0, true, 0x30, SMBUS_BYTE_DATA, &mut d, 0) == Err(EPERM), "spd: byte write to 0x50 refused");
    ck(ports[0].smbus(0x57, 0, true, 0x30, SMBUS_WORD_DATA, &mut d, 0) == Err(EPERM), "spd: word write to 0x57 refused");
    ck(m.st.lock().dev[0][0].1[0x30] == 0x30u8.wrapping_mul(5).wrapping_add(7), "spd: the EEPROM was not modified");
    // IMC owning the bus: bounded wait, then EBUSY / success after a few refusals
    m.st.lock().imc_busy = 3;
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0).is_ok(), "piix4: waits for the IMC semaphore (3 refusals)");
    m.st.lock().imc_busy = 100_000;
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0) == Err(EBUSY), "piix4: IMC never releases the bus: EBUSY, no hang");
    m.st.lock().imc_busy = 0;
    // A transaction that never completes times out.
    m.st.lock().stuck = true;
    let mut d = SmbusData::new();
    ck(ports[0].smbus(0x50, 0, false, 0x10, SMBUS_BYTE_DATA, &mut d, 0) == Err(ETIMEDOUT), "piix4: stuck host: ETIMEDOUT");
    ck(!m.st.lock().sem, "piix4: semaphore released after the error");
    m.st.lock().stuck = false;
    m.st.lock().regs[0] = 0;
    ck(m.st.lock().violations == 0, "piix4: no model rule broken (semaphore, protocols, I/O range)");
    // Probing rules
    let off = Arc::new(Model::new(0xb00));
    off.st.lock().pm[0] = 0;
    ck(probe_with(off, 0x1022, 0x790b, 0x61, "/", "off", false).is_err(), "piix4: controller disabled in the FCH is not started");
    let old = Arc::new(Model::new(0xb20));
    {
        let mut s = old.st.lock();
        s.pm[0] = 0;
        s.pm[0x2c] = 0x21;
        s.pm[0x2d] = 0x0b; // old layout: base 0x0b20, enable bit 0
    }
    ck(decode_base(&*old, 0x2c) == Some(0x0b20) && decode_base(&*old, 0) .is_none(), "piix4: old-layout base decoding (0x2c/0x2d) and enable bits");
    ck(port_select(0x1022, 0x790b, 0x61) == (0x02, 0x18, 3) && port_select(0x1022, 0x780b, 0x10) == (0x2e, 0x06, 1) && smb_en_reg(0x1022, 0x780b, 0x41) == 0 && smb_en_reg(0x1022, 0x780b, 0x40) == 0x2c, "piix4: per-revision register selection as in Linux");
}
