// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Legacy 8259 PIC + 8254 PIT: a 100 Hz tick.  (APIC/HPET/TSC-deadline come later.)

use super::cpu::{inb, outb};
use core::sync::atomic::{AtomicU64, Ordering};

pub const HZ: u64 = 100;
pub const IRQ_BASE: u64 = 32;

static TICKS: AtomicU64 = AtomicU64::new(0);
/// Wall-clock time at boot (seconds since 1970-01-01 UTC), from the CMOS clock.
static BOOT_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn boot_epoch() -> u64 {
    BOOT_EPOCH.load(Ordering::Relaxed)
}

unsafe fn cmos(reg: u8) -> u8 {
    unsafe {
        outb(0x70, reg | 0x80); // keep NMI masked while selecting
        inb(0x71)
    }
}

/// Read the battery-backed real-time clock.  Returns 0 if it looks implausible.
fn read_rtc() -> u64 {
    unsafe {
        // Wait out an update in progress, then read twice until stable.
        let mut last = [0u8; 6];
        for _ in 0..8 {
            let mut spins = 0;
            while cmos(0x0a) & 0x80 != 0 && spins < 100_000 {
                spins += 1;
            }
            let now = [cmos(0), cmos(2), cmos(4), cmos(7), cmos(8), cmos(9)];
            if now == last {
                break;
            }
            last = now;
        }
        let status_b = cmos(0x0b);
        let bcd = status_b & 0x04 == 0;
        let conv = |v: u8| if bcd { (v & 0x0f) as u64 + (v >> 4) as u64 * 10 } else { v as u64 };
        let (sec, min, day, month, year) = (conv(last[0]), conv(last[1]), conv(last[3]), conv(last[4]), 2000 + conv(last[5]));
        let mut hour = conv(last[2] & 0x7f);
        if status_b & 0x02 == 0 {
            // 12-hour mode: bit 7 of the raw value means PM.
            hour %= 12;
            if last[2] & 0x80 != 0 {
                hour += 12;
            }
        }
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
            return 0;
        }
        // Days since 1970-01-01 (civil-from-days algorithm, valid for the Gregorian calendar).
        let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
        let era_day = y / 4 - y / 100 + y / 400 + y * 365 + (153 * m + 2) / 5 + day - 1;
        let days = era_day - 719_468;
        days * 86_400 + hour * 3600 + min * 60 + sec
    }
}

/// Timer ticks since boot.  `TICKS` is only refreshed by the timer interrupt, which can run late
/// (the kernel runs with interrupts off; under a hypervisor the vCPU may be descheduled), so
/// deadlines computed from it alone could fall in the past of real time and make a sleep return
/// short.  Once the TSC clock runs, derive the value from it too.
pub fn ticks() -> u64 {
    let t = TICKS.load(Ordering::Relaxed);
    if BOOT_TSC.load(Ordering::Relaxed) == 0 {
        return t;
    }
    t.max(now_ns() / (1_000_000_000 / HZ))
}

/// High-resolution deadlines: a blocking deadline normally counts ticks (10 ms).  With bit 63 set the low bits are
/// an absolute time in nanoseconds since boot, which `task::hr` (the boot CPU's one-shot timer) honours exactly.
pub const FINE: u64 = 1 << 63;

/// A deadline `ns` nanoseconds from now: exact if the one-shot timer exists, else in ticks (rounded up, +1 for
/// the tick in progress: never short).
pub fn deadline_in_ns(ns: u64) -> u64 {
    if crate::task::hr::available() {
        FINE | now_ns().saturating_add(ns).min(FINE - 1)
    } else {
        ticks().saturating_add(ns.div_ceil(1_000_000_000 / HZ)).saturating_add(1)
    }
}

/// An absolute deadline `ns` nanoseconds after boot.
pub fn deadline_at_ns(ns: u64) -> u64 {
    // (A tick deadline of 0 means "no deadline" to `Thread::block`: an absolute time at or before boot must still be a deadline.)
    if crate::task::hr::available() { FINE | ns.min(FINE - 1) } else { ns.div_ceil(1_000_000_000 / HZ).max(1) }
}

/// Has the deadline (either kind) passed?
pub fn deadline_passed(d: u64) -> bool {
    if d & FINE != 0 { now_ns() >= d & !FINE } else { ticks() >= d }
}

/// Time left until the deadline, in nanoseconds (0 if passed).
pub fn deadline_left_ns(d: u64) -> u64 {
    if d & FINE != 0 {
        (d & !FINE).saturating_sub(now_ns())
    } else {
        d.saturating_sub(ticks()).saturating_mul(1_000_000_000 / HZ)
    }
}

/// TSC value corresponding to `ns` nanoseconds since boot (for the TSC-deadline timer).
pub fn ns_to_tsc(ns: u64) -> u64 {
    BOOT_TSC.load(Ordering::Relaxed).saturating_add((ns as u128 * crate::drivers::tsc_hz() as u128 / 1_000_000_000) as u64)
}

/// Last value returned by [`now_ns`], so that the clock never goes backwards.
static LAST_NS: AtomicU64 = AtomicU64::new(0);

/// Called from the timer interrupt.  The tick count is derived from the TSC
/// clock rather than incremented: interrupts can arrive faster or slower than
/// programmed (and merge while the kernel runs with interrupts off), but
/// sleeps and time slices measured in ticks must follow real time.
pub fn tick() {
    if BOOT_TSC.load(Ordering::Relaxed) == 0 {
        TICKS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let t = now_ns() / (1_000_000_000 / HZ);
    TICKS.fetch_max(t, Ordering::Relaxed);
}

/// Nanoseconds added to the TSC-derived time (system sleep: the monotonic clock continues where it stopped).
static NS_OFFSET: AtomicU64 = AtomicU64::new(0);

/// TSC value when the clock started (0 = not yet).
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

/// Nanoseconds since boot, from the calibrated time stamp counter.
///
/// The timer tick cannot be the clock: kernel mode runs with interrupts off,
/// so ticks that fall due while a long system call runs are merged into one
/// and time would be lost (a 50 ms `fsync` would look like 10 ms).  The TSC
/// keeps counting regardless.
pub fn now_ns() -> u64 {
    let base = BOOT_TSC.load(Ordering::Relaxed);
    let ns = if base == 0 {
        ticks() * (1_000_000_000 / HZ)
    } else {
        let cycles = super::cpu::rdtsc().saturating_sub(base);
        (cycles as u128 * 1_000_000_000 / crate::drivers::tsc_hz() as u128) as u64 + NS_OFFSET.load(Ordering::Relaxed)
    };
    // fetch_max returns the previous value: never report less than that.
    LAST_NS.fetch_max(ns, Ordering::Relaxed).max(ns)
}

/// True once the TSC clock runs (boot stage stamps can be converted to milliseconds).
pub fn clock_started() -> bool {
    BOOT_TSC.load(Ordering::Relaxed) != 0
}

/// Start the TSC clock (after the TSC has been calibrated).
pub fn start_clock() {
    let _ = crate::drivers::tsc_hz();
    BOOT_TSC.store(super::cpu::rdtsc().max(1), Ordering::Relaxed);
}

unsafe fn io_wait() {
    unsafe { outb(0x80, 0) }
}

pub fn init() {
    BOOT_EPOCH.store(read_rtc(), Ordering::Relaxed);
    unsafe {
        // Remap the PICs to vectors 32..47 and mask everything except IRQ0.
        outb(0x20, 0x11);
        io_wait();
        outb(0xa0, 0x11);
        io_wait();
        outb(0x21, IRQ_BASE as u8);
        io_wait();
        outb(0xa1, IRQ_BASE as u8 + 8);
        io_wait();
        outb(0x21, 4);
        io_wait();
        outb(0xa1, 2);
        io_wait();
        outb(0x21, 0x01);
        io_wait();
        outb(0xa1, 0x01);
        io_wait();
        outb(0x21, 0xfe);
        outb(0xa1, 0xff);

        // PIT channel 0, mode 3, HZ interrupts per second.
        let divisor = (1_193_182u64 / HZ) as u16;
        outb(0x43, 0x36);
        outb(0x40, divisor as u8);
        outb(0x40, (divisor >> 8) as u8);
    }
}

/// Returns false for a spurious IRQ (which must not be acknowledged).
pub fn is_real_irq(irq: u8) -> bool {
    if irq != 7 && irq != 15 {
        return true;
    }
    unsafe {
        let port = if irq == 7 { 0x20 } else { 0xa0 };
        outb(port, 0x0b); // read in-service register
        let isr = inb(port);
        if isr & 0x80 != 0 {
            return true;
        }
        if irq == 15 {
            outb(0x20, 0x20); // master still needs an EOI for the cascade
        }
        false
    }
}

pub fn eoi(irq: u8) {
    unsafe {
        if irq >= 8 {
            outb(0xa0, 0x20);
        }
        outb(0x20, 0x20);
    }
}

/// After a system sleep: the TSC restarted (or kept running through the sleep).  Make `now_ns` continue from
/// `ns_at_suspend` (the monotonic clock does not count the time asleep) and move the wall clock forward by
/// `slept_secs` (measured on the RTC).
pub fn resume_clock(ns_at_suspend: u64, slept_secs: u64) {
    if BOOT_TSC.load(Ordering::Relaxed) != 0 {
        BOOT_TSC.store(super::cpu::rdtsc().max(1), Ordering::Relaxed);
        NS_OFFSET.store(ns_at_suspend, Ordering::Relaxed);
        LAST_NS.store(ns_at_suspend, Ordering::Relaxed);
    }
    BOOT_EPOCH.fetch_add(slept_secs, Ordering::Relaxed);
}

/// After a system sleep the chipset may have lost the 8259 and 8254 state: program both again (the I/O APIC
/// restores the routing; the PICs only need to be parked or, without APICs, running).
pub fn resume(apic_on: bool) {
    unsafe {
        outb(0x20, 0x11);
        outb(0xa0, 0x11);
        outb(0x21, if apic_on { 224 } else { IRQ_BASE as u8 });
        outb(0xa1, if apic_on { 232 } else { IRQ_BASE as u8 + 8 });
        outb(0x21, 4);
        outb(0xa1, 2);
        outb(0x21, 0x01);
        outb(0xa1, 0x01);
        outb(0x21, if apic_on { 0xff } else { 0xfe });
        outb(0xa1, 0xff);
        let divisor = (1_193_182u64 / HZ) as u16;
        outb(0x43, 0x36);
        outb(0x40, divisor as u8);
        outb(0x40, (divisor >> 8) as u8);
    }
}
