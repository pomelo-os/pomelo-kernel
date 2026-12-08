// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The GPIO side of the infrared receiver (the Raspberry Pi `gpio-ir` overlay: an IR demodulator, e.g. a TSOP, on one GPIO
//! input with an interrupt on both edges).  A tiny trait with two variants, chosen by the device tree's `compatible`:
//! the PL061 of QEMU `virt` (and many SoCs), and the BCM2835/BCM2711 GPIO block of the Raspberry Pi.
//!
//! The interrupt handler timestamps each edge with the generic counter and hands (time, new level) to `ir::gpio_edge`.
//! Only QEMU's PL061 has been run (see group m22 of arm64/utest/ktest.rs); the BCM2835 code follows the BCM2835 ARM
//! Peripherals manual and has NOT been run on a Raspberry Pi.

use super::ir;
use crate::mm::paging;
use crate::platform::Region;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use core::ptr::{read_volatile, write_volatile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpioKind {
    Pl061,
    Bcm2835,
}

/// A GPIO controller of the device tree.  `irqs`: GIC interrupt IDs (SPI number + 32) of its `interrupts`, 0 = unused entry.
#[derive(Clone, Copy, Debug)]
pub struct GpioDesc {
    pub region: Region,
    pub kind: GpioKind,
    pub irqs: [u32; 4],
}

pub fn kind_of(compatible: &[u8]) -> Option<GpioKind> {
    use crate::fdt::has_string;
    if has_string(compatible, b"arm,pl061") {
        Some(GpioKind::Pl061)
    } else if has_string(compatible, b"brcm,bcm2835-gpio") || has_string(compatible, b"brcm,bcm2711-gpio") {
        Some(GpioKind::Bcm2835)
    } else {
        None
    }
}

/// `interrupts` of a node with the three-cell GIC form (type, number, flags): the SPIs as GIC interrupt IDs; other forms give 0.
pub fn parse_irqs(interrupts: &[u8]) -> [u32; 4] {
    let mut out = [0u32; 4];
    if interrupts.len() % 12 == 0 {
        for (i, o) in out.iter_mut().enumerate() {
            let (Some(ty), Some(n)) = (crate::fdt::be32(interrupts, i * 12), crate::fdt::be32(interrupts, i * 12 + 4)) else { break };
            if ty == 0 && n < 988 {
                *o = n + 32;
            }
        }
    }
    out
}

/// What the receiver needs of a GPIO controller.
pub trait EdgeGpio: Send {
    fn name(&self) -> &'static str;
    /// The GIC interrupt ID to use for `pin` (0 = none known).
    fn irq_for(&self, pin: u32) -> u32;
    /// `pin` as an input, interrupt on both edges, unmasked.  False when the pin does not exist.
    fn enable(&mut self, pin: u32) -> bool;
    /// Was there an edge on `pin` since the last call?  Clears the event.
    fn take_edge(&mut self, pin: u32) -> bool;
    /// The pin's level.
    fn level(&self, pin: u32) -> bool;
    /// Make the pin change to `level` and raise its edge event from the kernel (test only, see the PL061 implementation).  False when unsupported.
    fn drive(&mut self, _pin: u32, _level: bool) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// PL061
// ---------------------------------------------------------------------------------------------------------------------

struct Pl061 {
    base: u64,
    irq: u32,
}

const PL_DIR: u64 = 0x400;
const PL_IS: u64 = 0x404;
const PL_IBE: u64 = 0x408;
const PL_IE: u64 = 0x410;
const PL_RIS: u64 = 0x414;
const PL_IC: u64 = 0x41c;

impl Pl061 {
    fn rd(&self, off: u64) -> u32 {
        // SAFETY: `base` is an ioremapped window of the controller (0x1000 bytes), `off` one of its registers.
        unsafe { read_volatile((self.base + off) as *const u32) }
    }
    fn wr(&self, off: u64, v: u32) {
        // SAFETY: as in `rd`.
        unsafe { write_volatile((self.base + off) as *mut u32, v) }
    }
    /// DATA is masked by address bits 9:2: reading/writing at `bit << 2` touches only that pin.
    fn data_rd(&self, pin: u32) -> bool {
        self.rd((1u64 << pin) << 2) != 0
    }
    fn data_wr(&self, pin: u32, v: bool) {
        self.wr((1u64 << pin) << 2, if v { 1 << pin } else { 0 });
    }
}

impl EdgeGpio for Pl061 {
    fn name(&self) -> &'static str {
        "PL061"
    }
    fn irq_for(&self, _pin: u32) -> u32 {
        self.irq
    }
    fn enable(&mut self, pin: u32) -> bool {
        if pin >= 8 {
            return false;
        }
        let m = 1u32 << pin;
        self.wr(PL_IE, self.rd(PL_IE) & !m);
        self.wr(PL_DIR, self.rd(PL_DIR) & !m);
        self.wr(PL_IS, self.rd(PL_IS) & !m); // edge sensitive
        self.wr(PL_IBE, self.rd(PL_IBE) | m); // both edges
        self.wr(PL_IC, m);
        self.wr(PL_IE, self.rd(PL_IE) | m);
        true
    }
    fn take_edge(&mut self, pin: u32) -> bool {
        let m = 1u32 << pin;
        if self.rd(PL_RIS) & m == 0 {
            return false;
        }
        self.wr(PL_IC, m);
        true
    }
    fn level(&self, pin: u32) -> bool {
        self.data_rd(pin)
    }
    fn drive(&mut self, pin: u32, level: bool) -> bool {
        let m = 1u32 << pin;
        // Test only, and it depends on how QEMU models the PL061: the DATA bit of an OUTPUT pin is stored, an INPUT pin takes its
        // "input" value from that stored bit when it is switched to input, and a change of the input value raises the edge
        // interrupt.  So: output + write the bit, then back to input = one edge.  A real PL061 would just float the pin.
        self.wr(PL_DIR, self.rd(PL_DIR) | m);
        self.data_wr(pin, level);
        self.wr(PL_DIR, self.rd(PL_DIR) & !m);
        true
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// BCM2835 / BCM2711
// ---------------------------------------------------------------------------------------------------------------------

struct Bcm {
    base: u64,
    irqs: [u32; 4],
}

impl Bcm {
    fn rd(&self, off: u64) -> u32 {
        // SAFETY: `base` is an ioremapped window of the GPIO block (0xf0 bytes at least), `off` one of its registers.
        unsafe { read_volatile((self.base + off) as *const u32) }
    }
    fn wr(&self, off: u64, v: u32) {
        // SAFETY: as in `rd`.
        unsafe { write_volatile((self.base + off) as *mut u32, v) }
    }
}

impl EdgeGpio for Bcm {
    fn name(&self) -> &'static str {
        "BCM2835 GPIO"
    }
    fn irq_for(&self, pin: u32) -> u32 {
        // gpio_int[0] = pins 0..27, [1] = 28..45, [2] = 46..53
        let i = if pin < 28 { 0 } else if pin < 46 { 1 } else { 2 };
        if self.irqs[i] != 0 { self.irqs[i] } else { self.irqs[0] }
    }
    fn enable(&mut self, pin: u32) -> bool {
        if pin >= 54 {
            return false;
        }
        let (bank, bit) = ((pin / 32) as u64, 1u32 << (pin % 32));
        let (sel, sh) = ((pin / 10) as u64 * 4, (pin % 10) * 3);
        self.wr(sel, self.rd(sel) & !(7 << sh)); // GPFSEL: input
        self.wr(0x4c + bank * 4, self.rd(0x4c + bank * 4) | bit); // GPRENn
        self.wr(0x58 + bank * 4, self.rd(0x58 + bank * 4) | bit); // GPFENn
        self.wr(0x40 + bank * 4, bit); // GPEDSn: clear (write 1)
        true
    }
    fn take_edge(&mut self, pin: u32) -> bool {
        let (bank, bit) = ((pin / 32) as u64, 1u32 << (pin % 32));
        if self.rd(0x40 + bank * 4) & bit == 0 {
            return false;
        }
        self.wr(0x40 + bank * 4, bit);
        true
    }
    fn level(&self, pin: u32) -> bool {
        self.rd(0x34 + (pin / 32) as u64 * 4) >> (pin % 32) & 1 != 0 // GPLEVn
    }
}

// ---------------------------------------------------------------------------------------------------------------------

struct Active {
    dev: Box<dyn EdgeGpio>,
    pin: u32,
    irq: u32,
    /// The pin is low while the carrier is present (a TSOP-style demodulator): the default.
    active_low: bool,
}

static ACTIVE: Spinlock<Option<Active>> = Spinlock::new(None);

/// Map the controller, set `pin` up and enable its interrupt.  Returns a description for the boot log.
pub fn setup(desc: &GpioDesc, pin: u32, active_low: bool) -> Result<alloc::string::String, &'static str> {
    let base = paging::ioremap(desc.region.start, desc.region.len.max(0x1000)).map_err(|_| "cannot map the GPIO registers")?;
    let mut dev: Box<dyn EdgeGpio> = match desc.kind {
        GpioKind::Pl061 => Box::new(Pl061 { base, irq: desc.irqs[0] }),
        GpioKind::Bcm2835 => Box::new(Bcm { base, irqs: desc.irqs }),
    };
    if !dev.enable(pin) {
        return Err("no such GPIO pin");
    }
    let irq = dev.irq_for(pin);
    let name = dev.name();
    let level = dev.level(pin);
    let mut a = ACTIVE.lock();
    *a = Some(Active { dev, pin, irq, active_low });
    drop(a);
    let hooked = irq != 0 && crate::gic::enable_spi(irq);
    Ok(alloc::format!(
        "{} at {:#x}, pin {} ({}), {}",
        name,
        desc.region.start,
        pin,
        if active_low { "active low" } else { "active high" },
        if hooked { alloc::format!("interrupt {irq} (both edges), level now {}", level as u8) } else { alloc::string::String::from("NO usable interrupt: edges are not captured") }
    ))
}

/// The GIC interrupt ID of the receiver (0 = none), for the dispatcher in gic.rs.
pub fn irq_id() -> u32 {
    ACTIVE.lock().as_ref().map_or(0, |a| a.irq)
}

/// The interrupt: timestamp, then read out every edge event and report the pin's level.
/// Interrupts taken / events read out (diagnostics, shown in /proc/ir_inject).
pub static IRQS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub static IRQ_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static IRQ_MAX: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn irq() {
    use core::sync::atomic::Ordering::Relaxed;
    IRQS.fetch_add(1, Relaxed);
    let now = crate::timer::now();
    irq_body(now);
    let d = crate::timer::now() - now;
    IRQ_TICKS.fetch_add(d, Relaxed);
    IRQ_MAX.fetch_max(d, Relaxed);
}

fn irq_body(now: u64) {
    let mut g = ACTIVE.lock();
    let Some(a) = g.as_mut() else { return };
    // An edge that comes in while we read is a new event and loops again; two edges before one read look like one
    // event, and `gpio_edge` ignores a "change" to the level it already has.
    for _ in 0..4 {
        if !a.dev.take_edge(a.pin) {
            break;
        }
        let pulse = a.dev.level(a.pin) == !a.active_low;
        ir::gpio_edge(now, pulse);
    }
}

/// Test: drive the receiver pin from the kernel (PL061 only).  `pulse`: carrier present.  Returns false when unsupported.
pub fn drive(pulse: bool) -> bool {
    let mut g = ACTIVE.lock();
    let Some(a) = g.as_mut() else { return false };
    let level = pulse == !a.active_low;
    a.dev.drive(a.pin, level)
}

pub fn active() -> bool {
    ACTIVE.lock().is_some()
}
