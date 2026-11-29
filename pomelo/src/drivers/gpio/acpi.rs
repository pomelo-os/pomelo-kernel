// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ACPI side of GPIO (drivers/gpio/gpiolib-acpi*.c): controllers found by id, `_AEI` event pins
//! (`_Exx`/`_Lxx`/`_EVT`), the GeneralPurposeIO operation region, and attention lines that
//! drivers take from a device's `GpioInt` (the I2C touchpad).
//!
//! UNTESTED ON REAL HARDWARE.  Verified with a synthetic SSDT on QEMU and the software chip
//! (tools/i2cgpio-test.py).  Firmware AML runs from the timer tick, never inside an interrupt
//! handler or the operation region handler: events are queued and executed when the interpreter
//! is free.

use super::*;
use crate::acpi::{self, aml};
use alloc::string::ToString;
use core::sync::atomic::AtomicU64;

/// Test id of the ACPI device the software chip attaches to.
pub const SOFT_HID: &str = "PMLO0012";

/// Consumer name for lines the operation region keeps.
const REARM_TICKS: u64 = 10;

const REGION_CONSUMER: &str = "ACPI:OpRegion";

struct Event {
    chip: Arc<Entry>,
    pin: u16,
    level: bool,
    /// The `_Exx`/`_Lxx` method, or `None` for `_EVT(pin)` on `dev`.
    method: Option<aml::NodeId>,
    dev: aml::NodeId,
    name: String,
    fired: AtomicU64,
    /// Tick at which a level event may fire again (0: armed).
    rearm_at: AtomicU64,
}

static EVENTS: Spinlock<Vec<Arc<Event>>> = Spinlock::new(Vec::new());
static PENDING: Spinlock<Vec<Arc<Event>>> = Spinlock::new(Vec::new());
static REGION_PINS: Spinlock<Vec<(u32, u16)>> = Spinlock::new(Vec::new());
static CONNECTED: AtomicBool = AtomicBool::new(false);

struct EventSink(Arc<Event>);

impl IrqSink for EventSink {
    fn fire(&self, _off: u32, _rising: bool, _ts: u64) {
        let mut p = PENDING.lock();
        // One queued run per event is enough: the method reads the level itself.
        if p.len() < 64 && !p.iter().any(|e| Arc::ptr_eq(e, &self.0)) {
            p.push(self.0.clone());
        }
    }
}

/// An attention line a driver took from `_CRS`.
pub struct Attn {
    chip: Arc<Entry>,
    pin: u16,
    active_low: bool,
    flag: AtomicBool,
}

impl Attn {
    /// An edge was seen since the last call.
    pub fn take_event(&self) -> bool {
        self.flag.swap(false, Ordering::AcqRel)
    }
    /// Is the line at its active level right now?  An unreadable pin counts as active so the
    /// caller falls back to polling.
    pub fn active(&self) -> bool {
        self.chip.chip.get(self.pin as u32).map(|v| v != self.active_low).unwrap_or(true)
    }
}

impl Drop for Attn {
    fn drop(&mut self) {
        self.chip.free(self.pin as u32);
    }
}

struct AttnSink(alloc::sync::Weak<Attn>);

impl IrqSink for AttnSink {
    fn fire(&self, _off: u32, _rising: bool, _ts: u64) {
        if let Some(a) = self.0.upgrade() {
            a.flag.store(true, Ordering::Release);
        }
    }
}

/// The chip a `ResourceSource` path names.
pub fn chip_for_path(path: &str) -> Option<Arc<Entry>> {
    let all = chips();
    if let Some(c) = all.iter().find(|c| c.acpi_path.as_deref() == Some(path)) {
        return Some(c.clone());
    }
    let node = acpi::with(|i| i.find(aml::ROOT, path)).flatten()?;
    all.into_iter().find(|c| c.acpi_node == Some(node))
}

/// Claim `pin` of the controller at `source` as an input whose edges are noted (consumer name
/// `consumer`).  `None` if there is no such chip or line (the caller keeps polling).
pub fn attn_request(source: &str, pin: u16, active_low: bool, consumer: &str) -> Option<Arc<Attn>> {
    let chip = chip_for_path(source)?;
    if pin as u32 >= chip.ngpio {
        println!("gpio: {consumer}: pin {pin} is beyond the {} lines of {source}", chip.ngpio);
        return None;
    }
    if let Err(e) = chip.request(pin as u32, consumer) {
        println!("gpio: {consumer}: cannot claim pin {pin} of {source} (errno {})", e.0);
        return None;
    }
    if let Err(e) = chip.chip.dir_in(pin as u32) {
        chip.free(pin as u32);
        println!("gpio: {consumer}: pin {pin} of {source}: cannot set input (errno {})", e.0);
        return None;
    }
    let a = Arc::new(Attn { chip: chip.clone(), pin, active_low, flag: AtomicBool::new(false) });
    let sink: Arc<dyn IrqSink> = Arc::new(AttnSink(Arc::downgrade(&a)));
    // Edges latch the "something is pending" flag; a chip that cannot do interrupts still
    // gives level reads, which is all the caller needs.
    if chip.set_irq(pin as u32, Trig::Both, sink).is_err() && VERBOSE.load(Ordering::Relaxed) {
        println!("gpio: {consumer}: pin {pin} of {source}: no interrupt, level reads only");
    }
    chip.set_flags(pin as u32, cdev::F_INPUT | cdev::F_USED | if active_low { cdev::F_ACTIVE_LOW } else { 0 });
    Some(a)
}

/// `Host::gpio_access`: AML reads or writes pins of the controller at `source`.  Pins are
/// claimed on first use and stay with the firmware (as in Linux); a pin someone else owns, or
/// beyond the controller, refuses the whole access.
pub fn region_access(source: &str, pins: &[u16], interrupt: bool, write: Option<u64>) -> Option<u64> {
    let chip = chip_for_path(source)?;
    if pins.is_empty() || pins.len() > 64 || pins.iter().any(|&p| p as u32 >= chip.ngpio) {
        return None;
    }
    if write.is_some() && interrupt {
        return None; // an interrupt connection is read-only
    }
    for &p in pins {
        let owned = REGION_PINS.lock().iter().any(|&(n, q)| n == chip.nr && q == p);
        if !owned {
            if chip.request(p as u32, REGION_CONSUMER).is_err() {
                return None;
            }
            REGION_PINS.lock().push((chip.nr, p));
            chip.set_flags(p as u32, cdev::F_USED | cdev::F_INPUT);
            if write.is_none() && chip.chip.dir_in(p as u32).is_err() {
                return None;
            }
        }
    }
    let mut out = 0u64;
    for (i, &p) in pins.iter().enumerate() {
        match write {
            Some(v) => {
                chip.chip.dir_out(p as u32, v >> i & 1 != 0).ok()?;
                chip.set_flags(p as u32, cdev::F_USED | cdev::F_OUTPUT);
                out |= (v >> i & 1) << i;
            }
            None => out |= (chip.chip.get(p as u32).ok()? as u64) << i,
        }
    }
    Some(out)
}

fn describe(d: &acpi::AcpiDevice) {
    for r in &d.resources {
        if let aml::resource::Resource::Gpio { interrupt, pins, source, edge, polarity, shared, wake, pull, io_restrict, debounce, drive, .. } = r {
            let pol = ["high", "low", "both"].get(*polarity as usize).copied().unwrap_or("?");
            let pull = ["default", "up", "down", "none"].get(*pull as usize).copied().unwrap_or("vendor");
            if *interrupt {
                println!("gpio-acpi: {} {}: GpioInt pins {:?} on {source}: {} {pol}, pull {pull}, debounce {} us{}{}", d.path, d.hid, pins, if *edge { "edge" } else { "level" }, *debounce as u32 * 10, if *shared { ", shared" } else { "" }, if *wake { ", wake" } else { "" });
            } else {
                let rs = ["none", "input only", "output only", "preserved"][(*io_restrict & 3) as usize];
                println!("gpio-acpi: {} {}: GpioIo pins {:?} on {source}: {rs}, pull {pull}, debounce {} us, drive {} uA", d.path, d.hid, pins, *debounce as u32 * 10, *drive as u32 * 10);
            }
        }
    }
}

/// `_AEI` of the controller device: one event per GpioInt pin.
fn setup_events(chip: &Arc<Entry>) {
    let Some(dev) = chip.acpi_node else { return };
    let res: Vec<aml::resource::Resource> = acpi::with(|i| match i.eval_child(dev, "_AEI", &[]) {
        Some(Ok(aml::Val::Buf(b))) => aml::resource::parse(&b.borrow()),
        _ => Vec::new(),
    })
    .unwrap_or_default();
    let mut n = 0;
    for r in res {
        let aml::resource::Resource::Gpio { interrupt: true, pins, edge, polarity, .. } = r else { continue };
        let Some(&pin) = pins.first() else { continue };
        if n >= 64 {
            break;
        }
        // _Exx/_Lxx for pins up to 255 when the method exists, else _EVT (gpiolib-acpi-core.c).
        let (method, name) = acpi::with(|i| {
            if pin <= 255 {
                let nm = alloc::format!("_{}{:02X}", if edge { 'E' } else { 'L' }, pin);
                if let Some(m) = i.child(dev, &nm) {
                    return (Some(m), nm);
                }
            }
            if i.child(dev, "_EVT").is_some() { (None, "_EVT".to_string()) } else { (None, String::new()) }
        })
        .unwrap_or((None, String::new()));
        if method.is_none() && name.is_empty() {
            println!("gpio-acpi: {}: event pin {pin} has no _{}{:02X} and no _EVT, ignored", chip.acpi_path.clone().unwrap_or_default(), if edge { 'E' } else { 'L' }, pin & 0xff);
            continue;
        }
        let trig = match (edge, polarity) {
            (true, 0) => Trig::Rising,
            (true, 1) => Trig::Falling,
            (true, _) => Trig::Both,
            (false, 1) => Trig::Low,
            (false, _) => Trig::High,
        };
        if chip.request(pin as u32, "ACPI:Event").is_err() {
            println!("gpio-acpi: event pin {pin} of {} is not available", chip.acpi_path.clone().unwrap_or_default());
            continue;
        }
        let ev = Arc::new(Event { chip: chip.clone(), pin, level: !edge, method, dev, name: name.clone(), fired: AtomicU64::new(0), rearm_at: AtomicU64::new(0) });
        let _ = chip.chip.dir_in(pin as u32);
        if let Err(e) = chip.set_irq(pin as u32, trig, Arc::new(EventSink(ev.clone()))) {
            println!("gpio-acpi: event pin {pin}: cannot enable the interrupt (errno {})", e.0);
            chip.free(pin as u32);
            continue;
        }
        chip.set_flags(pin as u32, cdev::F_USED | cdev::F_INPUT);
        EVENTS.lock().push(ev);
        n += 1;
        println!("gpio-acpi: gpiochip{} event pin {pin}: {name} ({})", chip.nr, if edge { "edge" } else { "level" });
    }
}

/// A chip was added: its `_AEI` events start working.
pub fn chip_added(e: &Arc<Entry>) {
    setup_events(e);
    if CONNECTED.load(Ordering::Relaxed) {
        acpi::with(|i| i.connect_space(aml::space::GPIO, e.acpi_node));
    }
}

/// Probe the ACPI-described controllers; `gpio.selftest` also creates the software chip
/// (attached to the test device `PMLO0012` if the SSDT has one).
pub fn enumerate(cmdline: &str) {
    let cmdline_selftest = selftest::requested();
    let devs = acpi::devices();
    for d in devs.iter() {
        if VERBOSE.load(Ordering::Relaxed) {
            describe(d);
        }
        let is_hid = |h: &str| d.hid == h || d.cids.iter().any(|c| c == h);
        if amd::HIDS.iter().any(|h| is_hid(h)) {
            amd::probe(d);
        } else if intel::is_intel_hid(&d.hid) {
            intel::probe(d);
        }
    }
    if cmdline_selftest {
        let soft = soft::create(cmdline);
        let acpi_dev = devs.iter().find(|d| d.hid == SOFT_HID).map(|d| (d.path.clone(), d.node));
        soft::set_global(soft.clone());
        add_chip(soft, acpi_dev);
    }
    CONNECTED.store(true, Ordering::Relaxed);
    acpi::with(|i| i.connect_space(aml::space::GPIO, None));
}

/// Timer tick: run the AML of fired events.
pub fn on_tick() {
    // A level event whose source stays asserted would run its method every tick: at most every
    // REARM_TICKS (Linux would storm until the interrupt gets disabled).
    let now = crate::arch::pic::ticks();
    for ev in EVENTS.lock().iter() {
        let at = ev.rearm_at.load(Ordering::Relaxed);
        if at != 0 && now >= at {
            ev.rearm_at.store(0, Ordering::Relaxed);
            ev.chip.rearm(ev.pin as u32);
        }
    }
    for _ in 0..8 {
        let Some(ev) = PENDING.lock().first().cloned() else { return };
        let ran = acpi::with(|i| match ev.method {
            Some(m) => i.eval(m, &[]).map(|_| ()),
            None => i.eval_child(ev.dev, "_EVT", &[aml::Val::Int(ev.pin as u64)]).unwrap_or(Ok(aml::Val::Int(0))).map(|_| ()),
        });
        match ran {
            None => return, // the interpreter is busy: try again next tick
            Some(r) => {
                PENDING.lock().retain(|e| !Arc::ptr_eq(e, &ev));
                ev.fired.fetch_add(1, Ordering::Relaxed);
                let n = ev.fired.load(Ordering::Relaxed);
                if n <= 3 || VERBOSE.load(Ordering::Relaxed) || r.is_err() && n <= 10 {
                    println!("gpio-acpi: event {} (pin {}) {}{}", ev.name, ev.pin, match r {
                        Ok(()) => "handled".to_string(),
                        Err(e) => alloc::format!("failed: {e}"),
                    }, if n == 3 { " (further runs are not logged without gpio.verbose=1)" } else { "" });
                }
                if ev.level {
                    ev.rearm_at.store(now + REARM_TICKS, Ordering::Relaxed);
                }
            }
        }
    }
}

pub fn shutdown() {
    *PENDING.lock() = Vec::new();
    *EVENTS.lock() = Vec::new();
    *REGION_PINS.lock() = Vec::new();
    CONNECTED.store(false, Ordering::Relaxed);
    soft::clear_global();
}
