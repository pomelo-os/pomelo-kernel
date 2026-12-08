// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! AMD FCH GPIO controller (ACPI `AMDI0030`, `AMD0030`, `AMDIF030`): one memory block of
//! 32-bit per-pin registers.  UNTESTED ON REAL HARDWARE: verified only against the software
//! register model in selftest.rs.
//!
//! Layout from drivers/pinctrl/pinctrl-amd.{c,h}: pin N is at offset 4*N; the register at
//! 0xfc (pin 63's slot) is the wake/interrupt master and 0x2f8..0x300 are the interrupt status
//! words, none of which is a GPIO.  The pin count comes from the length of the memory resource.
//! The interrupt status bit is write-1-to-clear, so every read-modify-write masks it out and
//! only `irq_ack` writes it.

use super::*;

pub const HIDS: &[&str] = &["AMDI0030", "AMD0030", "AMDIF030"];

const LEVEL_TRIG: u32 = 1 << 8;
const ACTIVE_SHIFT: u32 = 9;
const ACTIVE_MASK: u32 = 3 << ACTIVE_SHIFT;
const INT_ENABLE: u32 = 1 << 11;
const INT_MASK: u32 = 1 << 12;
const PIN_STS: u32 = 1 << 16;
const PULL_UP: u32 = 1 << 20;
const PULL_DOWN: u32 = 1 << 21;
const OUT_VALUE: u32 = 1 << 22;
const OUT_ENABLE: u32 = 1 << 23;
const INT_STS: u32 = 1 << 28;
const WAKE_STS: u32 = 1 << 29;
const ACTIVE_HIGH: u32 = 0;
const ACTIVE_LOW: u32 = 1;
const BOTH_EDGES: u32 = 2;
/// First offset that is not a pin register (WAKE_INT_STATUS_REG0).
const PIN_LIMIT: u32 = 0x2f8 / 4;
const MASTER_PIN: u32 = 63;

pub struct AmdGpio {
    regs: Arc<dyn Regs>,
    ngpio: u32,
    label: String,
    parent: String,
    lock: Spinlock<()>,
}

impl AmdGpio {
    /// `len`: size of the memory resource in bytes.
    pub fn new(regs: Arc<dyn Regs>, len: u64, label: &str, parent: &str) -> AmdGpio {
        let ngpio = ((len / 4) as u32).min(PIN_LIMIT);
        AmdGpio { regs, ngpio, label: label.into(), parent: parent.into(), lock: Spinlock::new(()) }
    }

    fn rmw(&self, off: u32, clear: u32, set: u32) -> Result<(), Errno> {
        if !self.usable(off) {
            return Err(EINVAL);
        }
        let _g = self.lock.lock();
        // Never write the write-1-to-clear status bits back.
        let v = self.regs.read(off * 4) & !(INT_STS | WAKE_STS);
        self.regs.write(off * 4, (v & !clear) | set);
        Ok(())
    }

    fn rd(&self, off: u32) -> Result<u32, Errno> {
        if !self.usable(off) {
            return Err(EINVAL);
        }
        Ok(self.regs.read(off * 4))
    }
}

impl Chip for AmdGpio {
    fn label(&self) -> String {
        self.label.clone()
    }
    fn ngpio(&self) -> u32 {
        self.ngpio
    }
    fn parent_path(&self) -> String {
        self.parent.clone()
    }
    fn usable(&self, off: u32) -> bool {
        off < self.ngpio && off != MASTER_PIN
    }
    fn is_out(&self, off: u32) -> Result<bool, Errno> {
        Ok(self.rd(off)? & OUT_ENABLE != 0)
    }
    fn dir_in(&self, off: u32) -> Result<(), Errno> {
        self.rmw(off, OUT_ENABLE, 0)
    }
    fn dir_out(&self, off: u32, v: bool) -> Result<(), Errno> {
        // Value first, then enable, so the pad never drives a stale level.
        self.rmw(off, OUT_VALUE, if v { OUT_VALUE } else { 0 })?;
        self.rmw(off, 0, OUT_ENABLE)
    }
    fn get(&self, off: u32) -> Result<bool, Errno> {
        Ok(self.rd(off)? & PIN_STS != 0)
    }
    fn set(&self, off: u32, v: bool) -> Result<(), Errno> {
        self.rmw(off, OUT_VALUE, if v { OUT_VALUE } else { 0 })
    }
    fn set_bias(&self, off: u32, b: Bias) -> Result<(), Errno> {
        match b {
            Bias::AsIs => Ok(()),
            Bias::Disabled => self.rmw(off, PULL_UP | PULL_DOWN, 0),
            Bias::PullUp => self.rmw(off, PULL_DOWN, PULL_UP),
            Bias::PullDown => self.rmw(off, PULL_UP, PULL_DOWN),
        }
    }
    fn irq_set(&self, off: u32, t: Trig) -> Result<(), Errno> {
        let (clear, set) = match t {
            Trig::None => return self.rmw(off, INT_ENABLE | INT_MASK, 0),
            Trig::Rising => (LEVEL_TRIG | ACTIVE_MASK, ACTIVE_HIGH << ACTIVE_SHIFT),
            Trig::Falling => (LEVEL_TRIG | ACTIVE_MASK, ACTIVE_LOW << ACTIVE_SHIFT),
            Trig::Both => (LEVEL_TRIG | ACTIVE_MASK, BOTH_EDGES << ACTIVE_SHIFT),
            Trig::High => (ACTIVE_MASK, LEVEL_TRIG | ACTIVE_HIGH << ACTIVE_SHIFT),
            Trig::Low => (ACTIVE_MASK, LEVEL_TRIG | ACTIVE_LOW << ACTIVE_SHIFT),
        };
        // Program the type with the interrupt off, clear what that may have latched, then enable.
        self.rmw(off, INT_ENABLE | INT_MASK | clear, set)?;
        self.irq_ack(off);
        self.rmw(off, 0, INT_ENABLE | INT_MASK)
    }
    fn irq_status(&self, off: u32) -> bool {
        self.rd(off).map(|v| v & INT_STS != 0).unwrap_or(false)
    }
    fn irq_ack(&self, off: u32) {
        if self.usable(off) {
            let _g = self.lock.lock();
            let v = self.regs.read(off * 4) & !WAKE_STS;
            self.regs.write(off * 4, v | INT_STS);
        }
    }
}

/// Probe one ACPI device (called from `acpi::enumerate`).
pub fn probe(d: &crate::acpi::AcpiDevice) {
    let Some((addr, len)) = d.resources.iter().find_map(|r| match r {
        crate::acpi::aml::resource::Resource::Mem { min, len, .. } if *len >= 0x100 => Some((*min, *len)),
        _ => None,
    }) else {
        println!("gpio-amd: {} ({}) has no memory resource", d.path, d.hid);
        return;
    };
    let map = len.min(0x1000);
    // Safety: a range the firmware assigned to this device, the same trust as a PCI BAR.
    let Some(base) = (unsafe { crate::mm::paging::ioremap(addr, map) }) else {
        println!("gpio-amd: {}: cannot map {addr:#x}+{map:#x}", d.path);
        return;
    };
    let regs: Arc<dyn Regs> = Arc::new(Mmio::new(base, map));
    let label = alloc::format!("{}:{:02}", d.hid, d.uid.as_deref().and_then(|u| u.parse::<u32>().ok()).unwrap_or(0));
    let c = AmdGpio::new(regs, map, &label, &d.devpath);
    println!("gpio-amd: {} ({}) mem {addr:#x}+{len:#x}: {} pins (UNTESTED ON REAL HARDWARE)", d.path, d.hid, c.ngpio);
    add_chip(Arc::new(c), Some((d.path.clone(), d.node)));
}
