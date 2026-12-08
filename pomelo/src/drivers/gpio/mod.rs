// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! GPIO core: a registry of controllers ("gpiochips"), exclusive line ownership with consumer
//! names, direction/value access, and interrupts emulated by polling from the timer tick.
//!
//! The character device ABI is in `cdev.rs`, ACPI glue (GpioIo/GpioInt, `_AEI`, the
//! GeneralPurposeIO operation region) in `acpi.rs`.  Controllers: `soft.rs` (software test chip),
//! `amd.rs` (AMD FCH), `intel.rs` (Intel pinctrl communities).
//!
//! UNTESTED ON REAL HARDWARE: every hardware controller is verified against a software register
//! model only (`gpio.selftest=1`); the ABI is verified with libgpiod's tools on the software chip.
//!
//! Interrupts are polled: there is no IRQ routing here (apic.rs/trap.rs are owned elsewhere), so
//! each tick the lines configured as interrupts are sampled together with the controller's
//! latched status bits, which catches pulses shorter than a tick.
//!
//! References: include/uapi/linux/gpio.h, drivers/gpio/gpiolib*.c.

pub mod acpi;
pub mod amd;
pub mod cdev;
pub mod intel;
pub mod selftest;
pub mod soft;

use crate::drivers::devreg::{self, DeviceInfo};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub static VERBOSE: AtomicBool = AtomicBool::new(false);
pub const CDEV_MAJOR: u32 = 254;

/// What a line's interrupt reacts to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trig {
    None,
    Rising,
    Falling,
    Both,
    High,
    Low,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bias {
    AsIs,
    Disabled,
    PullUp,
    PullDown,
}

/// A GPIO controller.  Offsets are always `< ngpio()`; a chip must still tolerate hostile
/// register contents (the values come from hardware or a model, never trusted).
pub trait Chip: Send + Sync {
    fn label(&self) -> String;
    fn ngpio(&self) -> u32;
    fn parent_path(&self) -> String {
        String::from("/devices/platform")
    }
    fn line_name(&self, _off: u32) -> Option<String> {
        None
    }
    /// May this pin be used as a GPIO (owned by the host, not reserved or locked)?
    fn usable(&self, _off: u32) -> bool {
        true
    }
    /// The pin is being claimed as a GPIO (Intel: switch the pad to GPIO mode).
    fn claim(&self, _off: u32) -> Result<(), Errno> {
        Ok(())
    }
    fn is_out(&self, off: u32) -> Result<bool, Errno>;
    fn dir_in(&self, off: u32) -> Result<(), Errno>;
    fn dir_out(&self, off: u32, v: bool) -> Result<(), Errno>;
    fn get(&self, off: u32) -> Result<bool, Errno>;
    fn set(&self, off: u32, v: bool) -> Result<(), Errno>;
    fn set_bias(&self, _off: u32, _b: Bias) -> Result<(), Errno> {
        Err(EOPNOTSUPP)
    }
    /// Program the interrupt type (`Trig::None` disables it).
    fn irq_set(&self, _off: u32, _t: Trig) -> Result<(), Errno> {
        Ok(())
    }
    /// Latched interrupt status (an edge happened since the last ack), if the hardware has any.
    fn irq_status(&self, _off: u32) -> bool {
        false
    }
    fn irq_ack(&self, _off: u32) {}
}

/// Receiver of polled interrupts.  Called from the timer tick without any GPIO lock held.
pub trait IrqSink: Send + Sync {
    /// `rising`: the line went (or is) high.  `ts`: monotonic nanoseconds.
    fn fire(&self, off: u32, rising: bool, ts: u64);
}

#[derive(Clone, Default)]
struct Line {
    consumer: String,
    used: bool,
    /// `GPIO_V2_LINE_FLAG_*` as reported by line info.
    flags: u64,
    irq: Option<(Trig, Arc<dyn IrqSink>)>,
    last: bool,
    armed: bool,
}

/// What `LINEINFO` shows.
pub struct LineInfo {
    pub name: String,
    pub consumer: String,
    pub used: bool,
    pub out: bool,
    pub flags: u64,
}

pub struct Entry {
    pub nr: u32,
    pub chip: Arc<dyn Chip>,
    pub ngpio: u32,
    /// ACPI namespace path of the controller device, if it came from ACPI.
    pub acpi_path: Option<String>,
    pub acpi_node: Option<crate::acpi::aml::NodeId>,
    lines: Spinlock<Vec<Line>>,
    nirq: AtomicU32,
}

static CHIPS: Spinlock<Vec<Arc<Entry>>> = Spinlock::new(Vec::new());
static NEXT_NR: AtomicU32 = AtomicU32::new(0);

pub fn chips() -> Vec<Arc<Entry>> {
    CHIPS.lock().clone()
}

pub fn chip(nr: u32) -> Option<Arc<Entry>> {
    CHIPS.lock().iter().find(|c| c.nr == nr).cloned()
}

pub fn chip_by_label(label: &str) -> Option<Arc<Entry>> {
    chips().into_iter().find(|c| c.chip.label() == label)
}

/// Register a controller: numbers it, publishes `/dev/gpiochipN` and sysfs, then lets ACPI
/// consumers that were waiting for it (event pins, touchpad attention lines) attach.
pub fn add_chip(chip: Arc<dyn Chip>, acpi: Option<(String, crate::acpi::aml::NodeId)>) -> Arc<Entry> {
    // A line number beyond 512 cannot be requested through the character device anyway.
    let ngpio = chip.ngpio().min(512);
    let nr = NEXT_NR.fetch_add(1, Ordering::Relaxed);
    let (acpi_path, acpi_node) = match acpi {
        Some((p, n)) => (Some(p), Some(n)),
        None => (None, None),
    };
    let e = Arc::new(Entry { nr, chip, ngpio, acpi_path, acpi_node, lines: Spinlock::new(alloc::vec![Line::default(); ngpio as usize]), nirq: AtomicU32::new(0) });
    CHIPS.lock().push(e.clone());
    println!("gpio: gpiochip{}: {} ({} lines){}", nr, e.chip.label(), ngpio, e.acpi_path.as_ref().map(|p| alloc::format!(" at {p}")).unwrap_or_default());
    let (label, e2) = (e.chip.label(), e.clone());
    let path = alloc::format!("{}/gpiochip{}", e.chip.parent_path(), nr);
    devreg::register(
        DeviceInfo::new(&path, "gpio")
            .attr("label", label)
            .attr("ngpio", alloc::format!("{ngpio}"))
            .dynattr("base", move || alloc::format!("{}", 512 - e2.ngpio.min(512)))
            .node(&alloc::format!("gpiochip{nr}"), CDEV_MAJOR, nr, false, 0o600, 0),
    );
    if let Err(er) = crate::fs::ramfs::add_gpio_node(nr) {
        println!("gpio: cannot create /dev/gpiochip{} (errno {})", nr, er.0);
    }
    acpi::chip_added(&e);
    e
}

impl Entry {
    fn line_ok(&self, off: u32) -> Result<(), Errno> {
        if off < self.ngpio { Ok(()) } else { Err(EINVAL) }
    }

    /// Take exclusive ownership of a line for `consumer` (at most 31 bytes are kept).
    pub fn request(&self, off: u32, consumer: &str) -> Result<(), Errno> {
        self.line_ok(off)?;
        if !self.chip.usable(off) {
            return Err(EBUSY);
        }
        let mut l = self.lines.lock();
        let line = &mut l[off as usize];
        if line.used {
            return Err(EBUSY);
        }
        *line = Line { used: true, consumer: consumer.chars().take(31).collect(), ..Line::default() };
        drop(l);
        if let Err(e) = self.chip.claim(off) {
            self.lines.lock()[off as usize] = Line::default();
            return Err(e);
        }
        Ok(())
    }

    pub fn free(&self, off: u32) {
        if off >= self.ngpio {
            return;
        }
        let had_irq = {
            let mut l = self.lines.lock();
            let had = l[off as usize].irq.is_some();
            l[off as usize] = Line::default();
            had
        };
        if had_irq {
            self.nirq.fetch_sub(1, Ordering::Relaxed);
            let _ = self.chip.irq_set(off, Trig::None);
        }
    }

    pub fn is_used(&self, off: u32) -> bool {
        self.lines.lock().get(off as usize).map(|l| l.used).unwrap_or(false)
    }

    pub fn set_flags(&self, off: u32, flags: u64) {
        if let Some(l) = self.lines.lock().get_mut(off as usize) {
            l.flags = flags;
        }
    }

    pub fn info(&self, off: u32) -> Result<LineInfo, Errno> {
        self.line_ok(off)?;
        let l = self.lines.lock()[off as usize].clone();
        Ok(LineInfo { name: self.chip.line_name(off).unwrap_or_default(), consumer: l.consumer, used: l.used, out: self.chip.is_out(off).unwrap_or(false), flags: l.flags })
    }

    /// Route polled interrupts of a requested line to `sink`.
    pub fn set_irq(&self, off: u32, trig: Trig, sink: Arc<dyn IrqSink>) -> Result<(), Errno> {
        self.line_ok(off)?;
        if trig == Trig::None {
            self.clear_irq(off);
            return Ok(());
        }
        self.chip.irq_set(off, trig)?;
        let last = self.chip.get(off).unwrap_or(false);
        if self.chip.irq_status(off) {
            self.chip.irq_ack(off); // an old latch is not an event of this consumer
        }
        let mut l = self.lines.lock();
        let line = &mut l[off as usize];
        if !line.used {
            drop(l);
            let _ = self.chip.irq_set(off, Trig::None);
            return Err(EINVAL);
        }
        if line.irq.is_none() {
            self.nirq.fetch_add(1, Ordering::Relaxed);
        }
        line.irq = Some((trig, sink));
        line.last = last;
        line.armed = false;
        Ok(())
    }

    pub fn clear_irq(&self, off: u32) {
        if off >= self.ngpio {
            return;
        }
        let had = self.lines.lock()[off as usize].irq.take().is_some();
        if had {
            self.nirq.fetch_sub(1, Ordering::Relaxed);
            let _ = self.chip.irq_set(off, Trig::None);
        }
    }

    /// Drop every claim (shutdown): breaks the Entry <-> sink reference cycles.
    fn release_all(&self) {
        let n = self.ngpio as usize;
        let old = core::mem::replace(&mut *self.lines.lock(), alloc::vec![Line::default(); n]);
        drop(old); // sinks go away outside the lock
        self.nirq.store(0, Ordering::Relaxed);
    }

    /// A level interrupt was handled: if the line is still active it fires again.
    pub fn rearm(&self, off: u32) {
        if let Some(l) = self.lines.lock().get_mut(off as usize) {
            l.armed = false;
        }
    }

    /// Sample the interrupt lines (timer tick).
    fn poll(&self) {
        if self.nirq.load(Ordering::Relaxed) == 0 {
            return;
        }
        let todo: Vec<(u32, Trig, Arc<dyn IrqSink>, bool, bool)> = {
            let l = self.lines.lock();
            l.iter().enumerate().filter_map(|(i, x)| x.irq.as_ref().map(|(t, s)| (i as u32, *t, s.clone(), x.last, x.armed))).collect()
        };
        let ts = crate::arch::pic::now_ns();
        for (off, trig, sink, last, armed) in todo {
            let Ok(v) = self.chip.get(off) else { continue };
            let st = self.chip.irq_status(off);
            if st {
                self.chip.irq_ack(off);
            }
            let mut fire: Vec<bool> = Vec::new();
            let mut new_armed = armed;
            match trig {
                Trig::Rising | Trig::Falling | Trig::Both => {
                    // A latched status without a level change is a pulse shorter than a tick.
                    if v != last {
                        fire.push(v);
                    } else if st {
                        fire.push(if trig == Trig::Both { v } else { trig == Trig::Rising });
                    }
                    fire.retain(|&r| trig == Trig::Both || (r && trig == Trig::Rising) || (!r && trig == Trig::Falling));
                }
                Trig::High | Trig::Low => {
                    let active = v == (trig == Trig::High);
                    if active && !armed {
                        fire.push(v);
                        new_armed = true;
                    } else if !active {
                        new_armed = false;
                    }
                }
                Trig::None => {}
            }
            {
                let mut l = self.lines.lock();
                let line = &mut l[off as usize];
                // Skip the update if the consumer went away or changed while we sampled.
                if !matches!(&line.irq, Some((_, s)) if Arc::ptr_eq(s, &sink)) {
                    continue;
                }
                line.last = v;
                line.armed = new_armed;
            }
            for r in fire {
                sink.fire(off, r, ts);
            }
        }
    }
}

/// Timer tick.
pub fn on_tick() {
    soft::tick();
    for e in chips() {
        e.poll();
    }
    acpi::on_tick();
}

pub fn shutdown() {
    if let Some(c) = soft::global() {
        let m = c.m.lock();
        println!("gpio-soft: shutdown model dir_out={:#010x} out={:#010x} ext={:#010x}", m.dir_out, m.out, m.ext);
    }
    acpi::shutdown();
    cdev::shutdown();
    for e in chips() {
        e.release_all();
    }
    *CHIPS.lock() = Vec::new();
}

/// Boot arguments: `gpio.verbose=1`.
pub fn boot_args(cmdline: &str) {
    for w in cmdline.split_ascii_whitespace() {
        if w == "gpio.verbose=1" || w == "gpio.verbose" {
            VERBOSE.store(true, Ordering::Relaxed);
        }
        if let Some(v) = w.strip_prefix("gpio.selftest=") {
            selftest::request(v);
        }
    }
}

/// `gpio.selftest=1`: after the drivers have started.
pub fn selftest_args() {
    selftest::run_requested();
}

pub fn init() {}

/// A controller's register file: real MMIO or a software model.  Out-of-range accesses never
/// fault: reads give all ones, writes are dropped (a hostile length or table cannot panic us).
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
        if off as u64 + 4 > self.len || off % 4 != 0 {
            return !0;
        }
        // Safety: inside the mapping made at probe (checked above), aligned, volatile.
        unsafe { ((self.base + off as u64) as *const u32).read_volatile() }
    }
    fn write(&self, off: u32, v: u32) {
        if off as u64 + 4 > self.len || off % 4 != 0 {
            return;
        }
        // Safety: as for `read`.
        unsafe { ((self.base + off as u64) as *mut u32).write_volatile(v) }
    }
}
