// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SCI handling: fixed events (power/sleep button) and general-purpose events (GPEs).
//!
//! The SCI interrupt only reads and acknowledges the event registers and records what happened
//! (no AML runs in interrupt context).  The timer tick then runs the handlers: `_Lxx`/`_Exx`
//! methods under `\_GPE`, the embedded controller's queries and the pending `Notify` calls.  The
//! tick also polls the registers, so a machine whose SCI is wired to an interrupt this kernel
//! cannot route (GSI >= 16) still sees its buttons.

use super::hw::Gas;
use super::tables::{self, Fadt};
use super::{aml, power};
use crate::sync::Spinlock;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const PM1_TMR_STS: u16 = 1 << 0;
pub const PM1_GBL_STS: u16 = 1 << 5;
pub const PM1_PWRBTN: u16 = 1 << 8;
pub const PM1_SLPBTN: u16 = 1 << 9;
pub const PM1_RTC: u16 = 1 << 10;

static FIXED_PENDING: AtomicU32 = AtomicU32::new(0);
static GPE_PENDING: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// GPEs we enabled, with how to run them: bit set in `LEVEL` = level triggered.
static GPE_ENABLED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static GPE_LEVEL: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static GPE_EC: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
pub static SCI_COUNT: AtomicU64 = AtomicU64::new(0);
pub static POLL_HITS: AtomicU64 = AtomicU64::new(0);
static SCANNING: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static GPE_RUNS: AtomicU64 = AtomicU64::new(0);

struct Block {
    gas: Gas,
    /// Number of status registers (half the block length).
    regs: u8,
    /// First GPE number.
    base: u16,
}

static BLOCKS: Spinlock<Vec<Block>> = Spinlock::new(Vec::new());

fn bit_set(a: &[AtomicU64; 4], n: u16) {
    if n < 256 {
        a[(n / 64) as usize].fetch_or(1 << (n % 64), Ordering::Relaxed);
    }
}
fn bit_get(a: &[AtomicU64; 4], n: u16) -> bool {
    n < 256 && a[(n / 64) as usize].load(Ordering::Relaxed) >> (n % 64) & 1 != 0
}

/// Set up the register blocks, clear stale status and enable the fixed events we handle.
pub fn init(f: &Fadt) {
    let mut blocks = BLOCKS.lock();
    for (gas, len, base) in [(f.gpe0, f.gpe0_len, 0u16), (f.gpe1, f.gpe1_len, f.gpe1_base as u16)] {
        if gas.valid() && len >= 2 {
            let regs = (len / 2).min(32);
            // Everything off and acknowledged: firmware may have left events pending.
            for r in 0..regs as u64 {
                gas.write(regs as u64 + r, 8, 0);
                gas.write(r, 8, 0xff);
            }
            blocks.push(Block { gas, regs, base });
        }
    }
    drop(blocks);
    let half = (f.pm1_evt_len as u64 / 2).max(2);
    let mut en = 0u16;
    if f.flags & tables::FLAG_PWR_BUTTON_CTRL_METHOD == 0 {
        en |= PM1_PWRBTN;
    }
    if f.flags & tables::FLAG_SLP_BUTTON_CTRL_METHOD == 0 {
        en |= PM1_SLPBTN;
    }
    if f.pm1a_evt.valid() {
        // Acknowledge, then enable.
        f.pm1a_evt.write(0, 16, (PM1_PWRBTN | PM1_SLPBTN | PM1_RTC | PM1_GBL_STS) as u64);
        f.pm1a_evt.write(half, 16, en as u64);
    }
    if f.pm1b_evt.valid() {
        f.pm1b_evt.write(0, 16, (PM1_PWRBTN | PM1_SLPBTN | PM1_RTC | PM1_GBL_STS) as u64);
        f.pm1b_evt.write(half, 16, en as u64);
    }
    ACTIVE.store(true, Ordering::Release);
}

pub fn shutdown() {
    ACTIVE.store(false, Ordering::Release);
    if let Some(f) = power::fadt() {
        // Leave no event enabled that nobody will service.
        let blocks = BLOCKS.lock();
        for b in blocks.iter() {
            for r in 0..b.regs as u64 {
                b.gas.write(b.regs as u64 + r, 8, 0);
            }
        }
        let half = (f.pm1_evt_len as u64 / 2).max(2);
        if f.pm1a_evt.valid() {
            f.pm1a_evt.write(half, 16, 0);
        }
        if f.pm1b_evt.valid() {
            f.pm1b_evt.write(half, 16, 0);
        }
    }
    *BLOCKS.lock() = Vec::new();
    for a in [&GPE_ENABLED, &GPE_LEVEL, &GPE_EC, &GPE_PENDING] {
        for w in a.iter() {
            w.store(0, Ordering::Relaxed);
        }
    }
}

/// Start delivering GPE `n`; `level` selects level-triggered handling.
pub fn enable_gpe(n: u16, level: bool, ec: bool) -> bool {
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        if n >= b.base && ((n - b.base) as u64) < b.regs as u64 * 8 {
            let reg = ((n - b.base) / 8) as u64;
            let bit = 1u64 << ((n - b.base) % 8);
            b.gas.write(reg, 8, bit); // clear stale status
            let cur = b.gas.read(b.regs as u64 + reg, 8).unwrap_or(0);
            b.gas.write(b.regs as u64 + reg, 8, cur | bit);
            bit_set(&GPE_ENABLED, n);
            if level {
                bit_set(&GPE_LEVEL, n);
            }
            if ec {
                bit_set(&GPE_EC, n);
            }
            return true;
        }
    }
    false
}

/// Read the event registers: acknowledge fixed events, mask and remember pending GPEs.
pub fn scan() {
    if !ACTIVE.load(Ordering::Acquire) || SCANNING.swap(true, Ordering::Acquire) {
        return;
    }
    if let Some(f) = power::fadt() {
        let half = (f.pm1_evt_len as u64 / 2).max(2);
        let mut pending = 0u16;
        for reg in [f.pm1a_evt, f.pm1b_evt] {
            if !reg.valid() {
                continue;
            }
            let sts = reg.read(0, 16).unwrap_or(0) as u16;
            let en = reg.read(half, 16).unwrap_or(0) as u16;
            let p = sts & en & (PM1_PWRBTN | PM1_SLPBTN | PM1_RTC);
            if p != 0 {
                reg.write(0, 16, p as u64);
                pending |= p;
            }
        }
        if pending != 0 {
            FIXED_PENDING.fetch_or(pending as u32, Ordering::Relaxed);
        }
    }
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        for r in 0..b.regs as u64 {
            let sts = b.gas.read(r, 8).unwrap_or(0) as u8;
            let en = b.gas.read(b.regs as u64 + r, 8).unwrap_or(0) as u8;
            let p = sts & en;
            if p == 0 {
                continue;
            }
            b.gas.write(b.regs as u64 + r, 8, (en & !p) as u64); // mask until handled
            for bit in 0..8u16 {
                if p >> bit & 1 != 0 {
                    bit_set(&GPE_PENDING, b.base + (r as u16) * 8 + bit);
                }
            }
        }
    }
    drop(blocks);
    SCANNING.store(false, Ordering::Release);
}

/// The SCI interrupt handler.
pub fn sci_irq() {
    SCI_COUNT.fetch_add(1, Ordering::Relaxed);
    scan();
}

fn gpe_ack_and_unmask(n: u16, ack_before: bool) {
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        if n >= b.base && ((n - b.base) as u64) < b.regs as u64 * 8 {
            let reg = ((n - b.base) / 8) as u64;
            let bit = 1u64 << ((n - b.base) % 8);
            if !ack_before {
                b.gas.write(reg, 8, bit);
            }
            let cur = b.gas.read(b.regs as u64 + reg, 8).unwrap_or(0);
            b.gas.write(b.regs as u64 + reg, 8, cur | bit);
        }
    }
}

fn gpe_ack(n: u16) {
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        if n >= b.base && ((n - b.base) as u64) < b.regs as u64 * 8 {
            b.gas.write(((n - b.base) / 8) as u64, 8, 1u64 << ((n - b.base) % 8));
        }
    }
}

/// Run what the interrupt recorded.  Called from the timer tick.
pub fn process(poll: bool) {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if poll {
        scan();
    }
    let fixed = FIXED_PENDING.swap(0, Ordering::Relaxed) as u16;
    if fixed & PM1_PWRBTN != 0 {
        super::button::power_pressed("fixed event");
        super::run_test_hook();
    }
    if fixed & PM1_SLPBTN != 0 {
        super::button::sleep_pressed();
    }
    for w in 0..4u16 {
        let pend = GPE_PENDING[w as usize].load(Ordering::Relaxed);
        if pend == 0 {
            continue;
        }
        for bit in 0..64u16 {
            if pend >> bit & 1 == 0 {
                continue;
            }
            let n = w * 64 + bit;
            let level = bit_get(&GPE_LEVEL, n);
            let is_ec = bit_get(&GPE_EC, n);
            if is_ec {
                // The EC reports through its own protocol; acknowledge first (edge) so no event is lost.
                gpe_ack(n);
                if super::try_with_tick(|i| super::ec::handle_events(i)).is_none() {
                    continue; // interpreter busy: leave it pending
                }
            } else {
                if !level {
                    gpe_ack(n);
                }
                let name = alloc::format!("_{}{:02X}", if level { 'L' } else { 'E' }, n);
                let ran = super::try_with_tick(|i| {
                    let Some(gpe) = i.find(aml::ROOT, "\\_GPE") else { return };
                    if let Some(m) = i.child(gpe, &name) {
                        GPE_RUNS.fetch_add(1, Ordering::Relaxed);
                        if super::debug() > 0 {
                            println!("acpi: GPE {n:#04x}: running {name}");
                        }
                        let _ = i.eval(m, &[]);
                    }
                });
                if ran.is_none() {
                    continue; // interpreter busy: leave it pending
                }
            }
            GPE_PENDING[w as usize].fetch_and(!(1u64 << bit), Ordering::Relaxed);
            gpe_ack_and_unmask(n, !level);
        }
    }
}

pub fn gpe_runs() -> u64 {
    GPE_RUNS.load(Ordering::Relaxed)
}

/// System sleep: leave only the GPEs in `wake` enabled (all status cleared first).
pub fn pm_gpes_arm(wake: &[u16]) {
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        for r in 0..b.regs as u64 {
            b.gas.write(b.regs as u64 + r, 8, 0);
            b.gas.write(r, 8, 0xff);
        }
        for &n in wake {
            if n >= b.base && ((n - b.base) as u64) < b.regs as u64 * 8 {
                let reg = ((n - b.base) / 8) as u64;
                let cur = b.gas.read(b.regs as u64 + reg, 8).unwrap_or(0);
                b.gas.write(b.regs as u64 + reg, 8, cur | 1 << ((n - b.base) % 8));
            }
        }
    }
}

/// After the sleep: the enable set the driver handlers need, status cleared.
pub fn pm_gpes_restore() {
    let blocks = BLOCKS.lock();
    for b in blocks.iter() {
        for r in 0..b.regs as u64 {
            let n0 = b.base as u64 + r * 8;
            let mut v = 0u8;
            for k in 0..8u64 {
                if bit_get(&GPE_ENABLED, (n0 + k) as u16) {
                    v |= 1 << k;
                }
            }
            b.gas.write(r, 8, 0xff);
            b.gas.write(b.regs as u64 + r, 8, v as u64);
        }
    }
}
