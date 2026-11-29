// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Software GPIO controller for tests (`gpio.selftest=1`): 32 pins backed by a register model,
//! with scripted external edges.  Not hardware: it exists so the core, the character device and
//! the ACPI paths can be exercised without any.
//!
//! Wiring of the model: pin 8 reads pin 9 when pin 9 is an output (a jumper wire), pins 0-3 are
//! plain, and the script (`gpio.soft_script=<pin>:<level>@<ms>[,...]`, or `gpio.soft_toggle=
//! <pin>@<period ms>`) drives external levels onto input pins from the timer tick.

use super::*;
use crate::sync::Spinlock;

pub const NPINS: u32 = 32;
pub const LABEL: &str = "pomelo-soft";

/// The register model: one bit per pin in each word.
#[derive(Default)]
pub struct Model {
    pub dir_out: u32,
    pub out: u32,
    /// Level driven from outside the chip onto input pins.
    pub ext: u32,
    pub pull_up: u32,
    pub pull_down: u32,
    pub irq_rise: u32,
    pub irq_fall: u32,
    pub irq_level_hi: u32,
    pub irq_level_lo: u32,
    /// Latched edges.
    pub status: u32,
}

impl Model {
    fn pin_level(&self, p: u32) -> bool {
        let bit = 1u32 << p;
        if self.dir_out & bit != 0 {
            return self.out & bit != 0;
        }
        if p == 8 && self.dir_out & (1 << 9) != 0 {
            return self.out & (1 << 9) != 0;
        }
        // Undriven inputs follow their bias; `ext` wins when a script drives the pin.
        self.ext & bit != 0
    }
    fn levels(&self) -> u32 {
        (0..NPINS).fold(0, |a, p| a | (self.pin_level(p) as u32) << p)
    }
    /// Run `f` (which changes the model) and latch every edge it caused on the pins that listen.
    fn edges(&mut self, f: impl FnOnce(&mut Model)) {
        let before = self.levels();
        f(self);
        let after = self.levels();
        let (r, fl) = (after & !before, before & !after);
        self.status |= (r & self.irq_rise) | (fl & self.irq_fall);
    }
}

pub struct SoftChip {
    pub m: Spinlock<Model>,
    script: Spinlock<Vec<(u32, bool, u64)>>,
    toggle: Spinlock<Option<(u32, u64, u64)>>,
    start: u64,
}

impl SoftChip {
    pub fn new() -> Arc<SoftChip> {
        let mut m = Model::default();
        m.pull_up = 1 << 6; // pin 6 idles high through its pull-up
        m.ext = (1 << 6) | (1 << 7); // pin 7 is the touchpad's interrupt, idle high
        Arc::new(SoftChip { m: Spinlock::new(m), script: Spinlock::new(Vec::new()), toggle: Spinlock::new(None), start: crate::arch::pic::now_ns() / 1_000_000 })
    }

    /// Drive `pin` from outside (a test, the script).
    pub fn drive(&self, pin: u32, level: bool) {
        if pin >= NPINS {
            return;
        }
        self.m.lock().edges(|m| if level { m.ext |= 1 << pin } else { m.ext &= !(1 << pin) });
    }

    pub fn add_script(&self, pin: u32, level: bool, at_ms: u64) {
        let mut s = self.script.lock();
        if s.len() < 256 {
            s.push((pin, level, at_ms));
        }
    }

    pub fn set_toggle(&self, pin: u32, period_ms: u64) {
        *self.toggle.lock() = Some((pin, period_ms.max(10), 0));
    }

    /// Scripted external activity (timer tick).
    pub fn tick(&self) {
        let now = crate::arch::pic::now_ns() / 1_000_000 - self.start;
        let due: Vec<(u32, bool)> = {
            let mut s = self.script.lock();
            let mut out = Vec::new();
            s.retain(|&(p, l, at)| if at <= now { out.push((p, l)); false } else { true });
            out
        };
        for (p, l) in due {
            self.drive(p, l);
        }
        let t = *self.toggle.lock();
        if let Some((pin, period, next)) = t {
            if now >= next {
                let cur = self.m.lock().ext >> pin & 1 != 0;
                self.drive(pin, !cur);
                *self.toggle.lock() = Some((pin, period, now + period));
            }
        }
    }
}

impl Chip for SoftChip {
    fn label(&self) -> String {
        LABEL.into()
    }
    fn ngpio(&self) -> u32 {
        NPINS
    }
    fn line_name(&self, off: u32) -> Option<String> {
        Some(alloc::format!("soft{off}"))
    }
    fn is_out(&self, off: u32) -> Result<bool, Errno> {
        Ok(self.m.lock().dir_out >> off & 1 != 0)
    }
    fn dir_in(&self, off: u32) -> Result<(), Errno> {
        self.m.lock().edges(|m| m.dir_out &= !(1 << off));
        Ok(())
    }
    fn dir_out(&self, off: u32, v: bool) -> Result<(), Errno> {
        self.m.lock().edges(|m| {
            if v { m.out |= 1 << off } else { m.out &= !(1 << off) }
            m.dir_out |= 1 << off;
        });
        Ok(())
    }
    fn get(&self, off: u32) -> Result<bool, Errno> {
        Ok(self.m.lock().levels() >> off & 1 != 0)
    }
    fn set(&self, off: u32, v: bool) -> Result<(), Errno> {
        self.m.lock().edges(|m| if v { m.out |= 1 << off } else { m.out &= !(1 << off) });
        Ok(())
    }
    fn set_bias(&self, off: u32, b: Bias) -> Result<(), Errno> {
        let mut m = self.m.lock();
        m.pull_up &= !(1 << off);
        m.pull_down &= !(1 << off);
        match b {
            Bias::PullUp => m.pull_up |= 1 << off,
            Bias::PullDown => m.pull_down |= 1 << off,
            _ => {}
        }
        Ok(())
    }
    fn irq_set(&self, off: u32, t: Trig) -> Result<(), Errno> {
        let mut m = self.m.lock();
        let bit = 1u32 << off;
        m.irq_rise &= !bit;
        m.irq_fall &= !bit;
        m.irq_level_hi &= !bit;
        m.irq_level_lo &= !bit;
        match t {
            Trig::Rising => m.irq_rise |= bit,
            Trig::Falling => m.irq_fall |= bit,
            Trig::Both => {
                m.irq_rise |= bit;
                m.irq_fall |= bit;
            }
            Trig::High => m.irq_level_hi |= bit,
            Trig::Low => m.irq_level_lo |= bit,
            Trig::None => {}
        }
        Ok(())
    }
    fn irq_status(&self, off: u32) -> bool {
        self.m.lock().status >> off & 1 != 0
    }
    fn irq_ack(&self, off: u32) {
        self.m.lock().status &= !(1 << off);
    }
}

/// Create the chip and apply the boot-argument script.
pub fn create(cmdline: &str) -> Arc<SoftChip> {
    let c = SoftChip::new();
    for w in cmdline.split_ascii_whitespace() {
        if let Some(v) = w.strip_prefix("gpio.soft_toggle=") {
            if let Some((p, ms)) = v.split_once('@') {
                if let (Ok(p), Ok(ms)) = (p.parse::<u32>(), ms.parse::<u64>()) {
                    c.set_toggle(p.min(NPINS - 1), ms);
                }
            }
        }
        if let Some(v) = w.strip_prefix("gpio.soft_script=") {
            for it in v.split(',') {
                let parsed = it.split_once('@').and_then(|(pl, ms)| {
                    let (p, l) = pl.split_once(':')?;
                    Some((p.parse::<u32>().ok()?, l == "1", ms.parse::<u64>().ok()?))
                });
                match parsed {
                    Some((p, l, ms)) if p < NPINS => c.add_script(p, l, ms),
                    _ => println!("gpio: bad gpio.soft_script item '{it}' (want <pin>:<0|1>@<ms>)"),
                }
            }
        }
    }
    c
}

static GLOBAL: Spinlock<Option<Arc<SoftChip>>> = Spinlock::new(None);

pub fn set_global(c: Arc<SoftChip>) {
    *GLOBAL.lock() = Some(c);
}

pub fn global() -> Option<Arc<SoftChip>> {
    GLOBAL.lock().clone()
}

pub fn clear_global() {
    *GLOBAL.lock() = None;
}

/// Scripted activity of the software chip, if there is one.
pub fn tick() {
    if let Some(c) = global() {
        c.tick();
    }
}
