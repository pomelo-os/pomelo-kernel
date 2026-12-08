// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `gpio.selftest=1`: the core, the software chip and the AMD / Intel controller drivers against
//! software register models.  The models stand in for hardware nobody here has: they encode
//! what the drivers' reference (drivers/pinctrl/*) says the registers do, so they prove the
//! drivers follow that description, not that the description matches a given chip.

use super::*;
use core::sync::atomic::AtomicUsize;

static REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn request(v: &str) {
    if v != "0" {
        REQUESTED.store(true, Ordering::Relaxed);
    }
}

pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed)
}

struct Check {
    ok: u32,
    bad: u32,
}

impl Check {
    fn ck(&mut self, name: &str, cond: bool) {
        if cond {
            self.ok += 1;
        } else {
            self.bad += 1;
            println!("gpio-selftest: FAIL {name}");
        }
    }
}

/// Counts events per direction.
#[derive(Default)]
struct Count {
    rise: AtomicUsize,
    fall: AtomicUsize,
}

impl IrqSink for Count {
    fn fire(&self, _off: u32, rising: bool, _ts: u64) {
        if rising { self.rise.fetch_add(1, Ordering::Relaxed) } else { self.fall.fetch_add(1, Ordering::Relaxed) };
    }
}

fn counts(c: &Count) -> (usize, usize) {
    (c.rise.load(Ordering::Relaxed), c.fall.load(Ordering::Relaxed))
}

/// A bare entry for a chip that is not in the registry (the models).
fn entry(chip: Arc<dyn Chip>) -> Arc<Entry> {
    let ngpio = chip.ngpio();
    Arc::new(Entry { nr: 999, chip, ngpio, acpi_path: None, acpi_node: None, lines: Spinlock::new(alloc::vec![Line::default(); ngpio as usize]), nirq: AtomicU32::new(0) })
}

// ---------------------------------------------------------------------------------------------
// AMD register model
// ---------------------------------------------------------------------------------------------

struct AmdModel {
    r: Spinlock<Vec<u32>>,
    /// External level per pin (bit), what an input reads.
    ext: Spinlock<u64>,
    forbidden_writes: AtomicUsize,
}

impl AmdModel {
    fn new(len: u32) -> Arc<AmdModel> {
        Arc::new(AmdModel { r: Spinlock::new(alloc::vec![0; (len / 4) as usize]), ext: Spinlock::new(0), forbidden_writes: AtomicUsize::new(0) })
    }
    fn level(&self, r: &[u32], pin: usize) -> bool {
        if r[pin] & (1 << 23) != 0 { r[pin] & (1 << 22) != 0 } else { *self.ext.lock() >> pin & 1 != 0 }
    }
    fn refresh(&self, r: &mut [u32], pin: usize) {
        let l = self.level(r, pin);
        r[pin] = (r[pin] & !(1 << 16)) | (l as u32) << 16;
    }
    fn drive(&self, pin: usize, lvl: bool) {
        let mut r = self.r.lock();
        let old = self.level(&r, pin);
        if lvl { *self.ext.lock() |= 1 << pin } else { *self.ext.lock() &= !(1 << pin) }
        self.refresh(&mut r, pin);
        let new = self.level(&r, pin);
        let v = r[pin];
        let enabled = v & (1 << 11) != 0 && v & (1 << 12) != 0;
        let active = v >> 9 & 3;
        if enabled && v & (1 << 8) == 0 && old != new {
            if active == 2 || (active == 0 && new) || (active == 1 && !new) {
                r[pin] |= 1 << 28;
            }
        }
    }
}

impl Regs for AmdModel {
    fn read(&self, off: u32) -> u32 {
        let r = self.r.lock();
        r.get(off as usize / 4).copied().unwrap_or(!0)
    }
    fn write(&self, off: u32, v: u32) {
        let mut r = self.r.lock();
        let i = off as usize / 4;
        if i >= r.len() {
            return;
        }
        if i == 63 || off >= 0x2f8 {
            self.forbidden_writes.fetch_add(1, Ordering::Relaxed);
        }
        // Status bits 28/29 are write-1-to-clear, bit 16 is read only.
        let keep = r[i] & ((1 << 28) | (1 << 29)) & !(v & ((1 << 28) | (1 << 29)));
        r[i] = (v & !((1 << 28) | (1 << 29) | (1 << 16))) | keep | (r[i] & (1 << 16));
        self.refresh(&mut r, i);
    }
}

fn test_amd(c: &mut Check) {
    let m = AmdModel::new(0x800);
    let chip = Arc::new(amd::AmdGpio::new(m.clone(), 0x800, "AMDI0030:00", "/devices/platform"));
    c.ck("amd: pin count from the resource length is capped below the status words", chip.ngpio() == 190);
    let small = amd::AmdGpio::new(m.clone(), 0x100, "x", "/");
    c.ck("amd: 0x100 byte block has 64 pins", small.ngpio() == 64);
    c.ck("amd: master register slot is not a GPIO", !chip.usable(63) && chip.usable(62) && chip.usable(64) && !chip.usable(190));
    c.ck("amd: out of range access is refused", chip.get(500).is_err() && chip.dir_out(63, true).is_err());
    chip.dir_out(5, true).unwrap();
    c.ck("amd: output enable and value bits", m.read(5 * 4) & (3 << 22) == 3 << 22 && chip.is_out(5) == Ok(true) && chip.get(5) == Ok(true));
    chip.set(5, false).unwrap();
    c.ck("amd: set clears the value bit only", m.read(5 * 4) & (3 << 22) == 1 << 23 && chip.get(5) == Ok(false));
    chip.dir_in(5).unwrap();
    m.drive(5, true);
    c.ck("amd: input follows the pad", chip.is_out(5) == Ok(false) && chip.get(5) == Ok(true));
    chip.set_bias(6, Bias::PullUp).unwrap();
    c.ck("amd: pull up bit", m.read(6 * 4) >> 20 & 3 == 1);
    chip.set_bias(6, Bias::PullDown).unwrap();
    c.ck("amd: pull down replaces pull up", m.read(6 * 4) >> 20 & 3 == 2);
    chip.set_bias(6, Bias::Disabled).unwrap();
    c.ck("amd: bias disabled", m.read(6 * 4) >> 20 & 3 == 0);
    // Interrupt through the polling core.
    let e = entry(chip.clone());
    let cnt = Arc::new(Count::default());
    e.request(7, "t").unwrap();
    e.set_irq(7, Trig::Rising, cnt.clone()).unwrap();
    c.ck("amd: rising edge programs type and enables", m.read(7 * 4) >> 11 & 3 == 3 && m.read(7 * 4) >> 9 & 3 == 0 && m.read(7 * 4) & (1 << 8) == 0);
    m.drive(7, true);
    c.ck("amd: edge latches the status bit", chip.irq_status(7));
    e.poll();
    c.ck("amd: rising edge delivered, status acked", counts(&cnt) == (1, 0) && !chip.irq_status(7));
    m.drive(7, false);
    e.poll();
    c.ck("amd: falling edge ignored for a rising trigger", counts(&cnt) == (1, 0));
    // A pulse inside one tick: only the latch shows it.
    m.drive(7, true);
    m.drive(7, false);
    e.poll();
    c.ck("amd: pulse shorter than a tick is caught by the latch", counts(&cnt) == (2, 0));
    e.set_irq(7, Trig::Both, cnt.clone()).unwrap();
    c.ck("amd: both edges", m.read(7 * 4) >> 9 & 3 == 2);
    m.drive(7, true);
    e.poll();
    m.drive(7, false);
    e.poll();
    c.ck("amd: both edges delivered", counts(&cnt) == (3, 1));
    e.set_irq(7, Trig::Low, cnt.clone()).unwrap();
    c.ck("amd: level low type", m.read(7 * 4) >> 8 & 1 == 1 && m.read(7 * 4) >> 9 & 3 == 1);
    e.free(7);
    c.ck("amd: free disables the interrupt", m.read(7 * 4) >> 11 & 3 == 0);
    c.ck("amd: the wake master and status words were never written", m.forbidden_writes.load(Ordering::Relaxed) == 0);
    c.ck("amd: exclusive ownership", e.request(8, "a").is_ok() && e.request(8, "b") == Err(EBUSY) && e.request(63, "m") == Err(EBUSY));
}

// ---------------------------------------------------------------------------------------------
// Intel register model
// ---------------------------------------------------------------------------------------------

struct IntelModel {
    w: Spinlock<Vec<u32>>,
    pad_off: u32,
    nregs: u32,
    ext: Spinlock<Vec<bool>>,
}

const I_IS: u32 = 0x100;
const I_IE: u32 = 0x120;

impl IntelModel {
    fn new(revid: u32, pad_off: u32, len: u32, npins: u32, ngpp: u32) -> Arc<IntelModel> {
        let mut w = alloc::vec![0u32; (len / 4) as usize];
        w[0] = revid << 16;
        w[(PADBAR_OFF / 4) as usize] = pad_off;
        for g in 0..ngpp {
            w[((0xb0 + g * 4) / 4) as usize] = !0; // host mode for every pad
        }
        let nregs = if revid >= 0x092 { 4 } else { 2 };
        let m = Arc::new(IntelModel { w: Spinlock::new(w), pad_off, nregs, ext: Spinlock::new(alloc::vec![false; npins as usize]) });
        // Every pad resets to a GPIO input (mode 0, rx enabled, tx disabled).
        for p in 0..npins {
            let i = ((pad_off + p * nregs * 4) / 4) as usize;
            if let Some(x) = m.w.lock().get_mut(i) {
                *x = 1 << 8;
            }
        }
        m
    }
    fn cfg(&self, pin: u32) -> usize {
        ((self.pad_off + pin * self.nregs * 4) / 4) as usize
    }
    /// Receive level of a pad: its own tx level when it is an output, else the external one.
    fn rx(&self, w: &[u32], pin: u32) -> bool {
        let v = w[self.cfg(pin)];
        if v & (1 << 8) == 0 { v & 1 != 0 } else { self.ext.lock()[pin as usize] }
    }
    /// Drive a pad from outside; latch the status of group `(reg, bit)` if the pad's type matches.
    fn drive(&self, pin: u32, lvl: bool, is_reg: u32, bit: u32) {
        let mut w = self.w.lock();
        let before = self.rx(&w, pin);
        self.ext.lock()[pin as usize] = lvl;
        let after = self.rx(&w, pin);
        let v = w[self.cfg(pin)];
        let inv = v & (1 << 23) != 0;
        let hit = match v >> 25 & 3 {
            0 => after != inv,
            1 => before != after && (after != inv),
            3 => before != after,
            _ => false,
        };
        if hit && w[(I_IE / 4 + is_reg) as usize] >> bit & 1 != 0 {
            w[(I_IS / 4 + is_reg) as usize] |= 1 << bit;
        }
    }
}

const PADBAR_OFF: u32 = 0x00c;

impl Regs for IntelModel {
    fn read(&self, off: u32) -> u32 {
        let w = self.w.lock();
        let i = (off / 4) as usize;
        if i >= w.len() {
            return !0;
        }
        let mut v = w[i];
        if off >= self.pad_off && (off - self.pad_off) % (self.nregs * 4) == 0 {
            let pin = (off - self.pad_off) / (self.nregs * 4);
            if (pin as usize) < self.ext.lock().len() {
                v = (v & !2) | (self.rx(&w, pin) as u32) << 1;
            }
        }
        v
    }
    fn write(&self, off: u32, v: u32) {
        let mut w = self.w.lock();
        let i = (off / 4) as usize;
        if i >= w.len() || off == 0 || off == PADBAR_OFF {
            return;
        }
        if (I_IS..I_IS + 0x20).contains(&off) {
            w[i] &= !v; // write 1 to clear
        } else {
            w[i] = v;
        }
    }
}

fn test_intel(c: &mut Check, hid: &str, name: &str, ngpio: u32, revid: u32) {
    let plat = intel::platform_for(hid).expect("platform");
    let len = 0x8000u32;
    let (npins, ngpp): (Vec<u32>, Vec<u32>) = match name {
        "tgl" => (alloc::vec![67, 104, 89, 17], alloc::vec![3, 5, 5, 2]),
        _ => (alloc::vec![68, 113, 63], alloc::vec![4, 5, 4]),
    };
    let models: Vec<Arc<IntelModel>> = npins.iter().zip(&ngpp).map(|(&n, &g)| IntelModel::new(revid, 0x400, len, n, g)).collect();
    let regs = models.iter().map(|m| (m.clone() as Arc<dyn Regs>, len)).collect();
    let chip = match intel::new_for_model(plat, regs) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            c.ck(&alloc::format!("{name}: model accepted (errno {})", e.0), false);
            return;
        }
    };
    c.ck(&alloc::format!("{name}: GPIO line count {ngpio}"), chip.ngpio() == ngpio);
    c.ck(&alloc::format!("{name}: communities"), plat.ncommunities() == models.len());
    // Offset 0 is pin 0 of community 0; offset 32 is GPP_T's first pad on TGL (pin 26) / GPP_B's on CNL (pin 25).
    c.ck(&alloc::format!("{name}: first pads usable"), chip.usable(0) && chip.usable(32));
    c.ck(&alloc::format!("{name}: holes between pad groups are not GPIOs"), !chip.usable(if name == "tgl" { 28 } else { 26 }) && !chip.usable(ngpio) && !chip.usable(100_000));
    let e = entry(chip.clone());
    // Output.
    e.request(3, "t").unwrap();
    chip.dir_out(3, true).unwrap();
    let cfg3 = models[0].cfg(3);
    c.ck(&alloc::format!("{name}: output: tx enabled, rx disabled, tx state high"), {
        let v = models[0].w.lock()[cfg3];
        v & (1 << 8) == 0 && v & (1 << 9) != 0 && v & 1 != 0
    });
    c.ck(&alloc::format!("{name}: output reads back its tx state"), chip.get(3) == Ok(true) && chip.is_out(3) == Ok(true));
    chip.set(3, false).unwrap();
    c.ck(&alloc::format!("{name}: set low"), chip.get(3) == Ok(false));
    chip.dir_in(3).unwrap();
    c.ck(&alloc::format!("{name}: input: rx enabled, tx disabled"), {
        let v = models[0].w.lock()[cfg3];
        v & (1 << 9) == 0 && v & (1 << 8) != 0
    });
    chip.set_bias(3, Bias::PullUp).unwrap();
    let c1 = models[0].w.lock()[cfg3 + 1];
    c.ck(&alloc::format!("{name}: pull up is 20k with the up bit"), c1 & (1 << 13) != 0 && c1 >> 10 & 7 == 4);
    chip.set_bias(3, Bias::PullDown).unwrap();
    let c1 = models[0].w.lock()[cfg3 + 1];
    c.ck(&alloc::format!("{name}: pull down is 20k without it"), c1 & (1 << 13) == 0 && c1 >> 10 & 7 == 4);
    chip.set_bias(3, Bias::Disabled).unwrap();
    c.ck(&alloc::format!("{name}: bias off"), models[0].w.lock()[cfg3 + 1] & ((1 << 13) | (7 << 10)) == 0);
    // A pad in another mode becomes a GPIO when claimed.
    models[0].w.lock()[models[0].cfg(4)] = 2 << 10 | (1 << 20) | 1 << 9;
    e.request(4, "t").unwrap();
    let v4 = models[0].w.lock()[models[0].cfg(4)];
    c.ck(&alloc::format!("{name}: claim switches to GPIO mode, routing off, input"), v4 & (0xf << 10) == 0 && v4 & (1 << 20) == 0 && v4 & (1 << 9) == 0 && v4 & (1 << 8) != 0);
    // Foreign ownership.
    if revid >= 0x110 {
        models[0].w.lock()[0x20 / 4 + 5] |= 1; // one 3-bit owner field per pad
    } else {
        models[0].w.lock()[0x20 / 4] |= 0x1 << 20; // pad 5 of GPP 0: owner nibble != 0
    }
    c.ck(&alloc::format!("{name}: pad owned by the ME is not usable"), !chip.usable(5) && e.request(5, "x") == Err(EBUSY) && chip.usable(6));
    // Interrupts through the polling core: offset 7 (pad 7, GPP 0 bit 7).
    let cnt = Arc::new(Count::default());
    e.request(7, "irq").unwrap();
    e.set_irq(7, Trig::Rising, cnt.clone()).unwrap();
    let v7 = models[0].w.lock()[models[0].cfg(7)];
    c.ck(&alloc::format!("{name}: rising edge: edge type, no inversion, enabled in GPI_IE"), v7 >> 25 & 3 == 1 && v7 & (1 << 23) == 0 && models[0].w.lock()[(I_IE / 4) as usize] >> 7 & 1 == 1);
    models[0].drive(7, true, 0, 7);
    c.ck(&alloc::format!("{name}: GPI_IS latched"), chip.irq_status(7));
    e.poll();
    c.ck(&alloc::format!("{name}: edge delivered and GPI_IS cleared"), counts(&cnt) == (1, 0) && !chip.irq_status(7));
    models[0].drive(7, false, 0, 7);
    e.poll();
    c.ck(&alloc::format!("{name}: falling ignored"), counts(&cnt) == (1, 0));
    e.set_irq(7, Trig::Falling, cnt.clone()).unwrap();
    c.ck(&alloc::format!("{name}: falling sets RXINV"), models[0].w.lock()[models[0].cfg(7)] & (1 << 23) != 0);
    models[0].drive(7, true, 0, 7);
    e.poll();
    models[0].drive(7, false, 0, 7);
    e.poll();
    c.ck(&alloc::format!("{name}: falling delivered"), counts(&cnt) == (1, 1));
    // ACPI mode: HOSTSW_OWN bit clear.
    models[0].w.lock()[0xb0 / 4] &= !(1 << 9);
    e.request(9, "acpi").unwrap();
    c.ck(&alloc::format!("{name}: pad in ACPI mode cannot take an interrupt"), e.set_irq(9, Trig::Both, cnt.clone()) == Err(EPERM));
    e.free(7);
    c.ck(&alloc::format!("{name}: free masks the pad in GPI_IE"), models[0].w.lock()[(I_IE / 4) as usize] >> 7 & 1 == 0);
    // Bounds: a PADBAR beyond the block, and a missing community.
    let bad = IntelModel::new(revid, 0x7f00, len, 67, 3);
    let mut regs: Vec<(Arc<dyn Regs>, u32)> = alloc::vec![(bad as Arc<dyn Regs>, len)];
    for m in models.iter().skip(1) {
        regs.push((m.clone(), len));
    }
    c.ck(&alloc::format!("{name}: PADBAR beyond the register block is refused"), intel::new_for_model(plat, regs).is_err());
    let few = models.iter().take(models.len() - 1).map(|m| (m.clone() as Arc<dyn Regs>, len)).collect();
    c.ck(&alloc::format!("{name}: too few communities refused"), intel::new_for_model(plat, few).is_err());
    let gone = IntelModel::new(revid, 0x400, len, 67, 3);
    gone.w.lock()[0] = !0;
    let mut regs: Vec<(Arc<dyn Regs>, u32)> = alloc::vec![(gone as Arc<dyn Regs>, len)];
    for m in models.iter().skip(1) {
        regs.push((m.clone(), len));
    }
    c.ck(&alloc::format!("{name}: REVID all ones means absent"), intel::new_for_model(plat, regs).is_err());
}

// ---------------------------------------------------------------------------------------------
// Software chip through the core
// ---------------------------------------------------------------------------------------------

fn test_soft(c: &mut Check) {
    let chip = soft::SoftChip::new();
    let e = entry(chip.clone());
    c.ck("soft: request is exclusive", e.request(3, "a").is_ok() && e.request(3, "b") == Err(EBUSY) && e.request(99, "x") == Err(EINVAL));
    c.ck("soft: consumer name and flags", e.info(3).map(|i| i.used && i.consumer == "a").unwrap_or(false));
    e.free(3);
    c.ck("soft: free releases", e.request(3, "b").is_ok());
    chip.dir_out(9, true).unwrap();
    chip.set(9, true).unwrap();
    c.ck("soft: jumper from pin 9 to pin 8", chip.get(8) == Ok(true));
    chip.set(9, false).unwrap();
    c.ck("soft: jumper follows", chip.get(8) == Ok(false));
    c.ck("soft: pin 6 idles high through its pull-up", chip.get(6) == Ok(true));
    let cnt = Arc::new(Count::default());
    e.request(4, "irq").unwrap();
    e.set_irq(4, Trig::Both, cnt.clone()).unwrap();
    chip.drive(4, true);
    e.poll();
    chip.drive(4, false);
    e.poll();
    c.ck("soft: both edges", counts(&cnt) == (1, 1));
    chip.drive(4, true);
    chip.drive(4, false);
    e.poll();
    c.ck("soft: a pulse inside one tick is not lost", counts(&cnt).0 + counts(&cnt).1 == 3);
    e.set_irq(4, Trig::High, cnt.clone()).unwrap();
    let r0 = counts(&cnt).0;
    chip.drive(4, true);
    e.poll();
    e.poll();
    c.ck("soft: a level fires once until it is re-armed", counts(&cnt).0 == r0 + 1);
    e.rearm(4);
    e.poll();
    c.ck("soft: a re-armed level fires again while active", counts(&cnt).0 == r0 + 2);
    // A hostile mix of operations never panics.
    for off in [0u32, 31, 32, 1000, u32::MAX] {
        let _ = e.request(off, "z");
        let _ = e.info(off);
        e.free(off);
        e.clear_irq(off);
    }
}

pub fn run_requested() {
    if !requested() {
        return;
    }
    let mut c = Check { ok: 0, bad: 0 };
    test_soft(&mut c);
    test_amd(&mut c);
    test_intel(&mut c, "INT34C5", "tgl", 360, 0x092);
    test_intel(&mut c, "INT34BB", "cnl", 312, 0x092);
    // Older revision (2 registers per pad) and the extended pad ownership of 0x110.
    test_intel(&mut c, "INT34BB", "cnl", 312, 0x055);
    test_intel(&mut c, "INTC1055", "tgl", 360, 0x110);
    c.ck("intel: other generations are recognised but not ported", intel::platform_for("INT34C6").is_none() && intel::is_intel_hid("INT34C6") && intel::is_intel_hid("INTC1057") && !intel::is_intel_hid("INT33C2"));
    println!("gpio-selftest: {} checks passed, {} failed", c.ok, c.bad);
    println!("gpio-selftest: {}", if c.bad == 0 { "PASSED" } else { "FAILED" });
}
