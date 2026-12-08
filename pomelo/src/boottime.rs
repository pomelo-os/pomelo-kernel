// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Boot stage time stamps (docs/BOOT.md): `/proc/pomelo_boot_times`, and one serial line per stage.
//!
//! Stamps are raw TSC values (no allocation, usable from the first instruction of the kernel); the loader
//! passes its own start and kernel-read-done TSC on the command line (`pomelo.splash=...:<tsc0>:<tsc1>`),
//! so the table starts at the loader.  Conversion to milliseconds happens when the TSC frequency is known
//! (after `pic::start_clock`).  User space adds stages with `echo "mark <name>" > /proc/pomelo_splash`.

use crate::arch::cpu::rdtsc;
use crate::sync::Spinlock;
use alloc::string::String;
use core::fmt::Write;

const MAX: usize = 64;
const NAME: usize = 28;

struct Table {
    n: usize,
    /// TSC of the loader start (0 = unknown: the first stamp is the origin).
    origin: u64,
    t: [(u64, [u8; NAME]); MAX],
    /// How many stamps have been printed to the serial port already.
    printed: usize,
}

static TABLE: Spinlock<Table> = Spinlock::new(Table { n: 0, origin: 0, t: [(0, [0; NAME]); MAX], printed: 0 });

fn push(t: &mut Table, tsc: u64, name: &str) {
    if t.n == MAX {
        return;
    }
    let mut b = [0u8; NAME];
    let n = name.len().min(NAME);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
    t.t[t.n] = (tsc, b);
    t.n += 1;
}

/// Record the loader's stamps (from the command line `pomelo.splash=<phase>:<tsc0>:<tsc1>`).
pub fn from_loader(arg: &str) {
    let mut it = arg.split(':').skip(2);
    let (a, b) = (it.next().and_then(|s| u64::from_str_radix(s, 16).ok()), it.next().and_then(|s| u64::from_str_radix(s, 16).ok()));
    let mut t = TABLE.lock();
    if let Some(a) = a.filter(|&a| a != 0) {
        t.origin = a;
        push(&mut t, a, "loader-start");
        if let Some(b) = b.filter(|&b| b != 0) {
            push(&mut t, b, "loader-kernel-read");
        }
    }
}

/// Record an earlier moment (a TSC value read before the table could be used).
pub fn push_raw(tsc: u64, name: &str) {
    let mut t = TABLE.lock();
    if t.origin == 0 {
        t.origin = tsc;
    }
    push(&mut t, tsc, name);
}

/// Record "now" under `name` and, once the TSC frequency is known, print the stage.
/// `pomelo.bootstep=1`: name every boot stage on the console (and the early frame buffer) the moment it is reached.
pub static BOOTSTEP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn stamp(name: &str) {
    if BOOTSTEP.load(core::sync::atomic::Ordering::Relaxed) {
        println!("stage: {name}");
    }
    let now = rdtsc();
    {
        let mut t = TABLE.lock();
        if t.origin == 0 {
            t.origin = now;
        }
        push(&mut t, now, name);
    }
    flush();
}

/// Like `stamp`, but only the first time a name is used.
pub fn stamp_once(name: &str) {
    {
        let t = TABLE.lock();
        let nb = name.as_bytes();
        if t.t[..t.n].iter().any(|(_, b)| b.starts_with(nb) && b.get(nb.len()).is_none_or(|&c| c == 0)) {
            return;
        }
    }
    stamp(name);
}

pub fn stamp_dyn(name: &str) {
    let clean: String = name.chars().filter(|c| c.is_ascii_graphic()).take(NAME).collect();
    if !clean.is_empty() {
        stamp(&clean);
    }
}

fn ms(cycles: u64, hz: u64) -> (u64, u64) {
    let us = (cycles as u128 * 1_000_000 / hz as u128) as u64;
    (us / 1000, us % 1000)
}

/// Print the stamps not printed yet (needs the calibrated TSC, so it is a no-op before `pic::start_clock`).
pub fn flush() {
    if !crate::arch::pic::clock_started() {
        return;
    }
    let hz = crate::drivers::tsc_hz();
    let mut lines = String::new();
    {
        let mut t = TABLE.lock();
        while t.printed < t.n {
            let i = t.printed;
            let (tsc, name) = t.t[i];
            let prev = if i == 0 { tsc } else { t.t[i - 1].0 };
            let (m, f) = ms(tsc.saturating_sub(t.origin), hz);
            let (dm, df) = ms(tsc.saturating_sub(prev), hz);
            let end = name.iter().position(|&c| c == 0).unwrap_or(NAME);
            let _ = writeln!(lines, "boottime: {:6}.{:03} ms  (+{}.{:03})  {}", m, f, dm, df, core::str::from_utf8(&name[..end]).unwrap_or("?"));
            t.printed += 1;
        }
    }
    if !lines.is_empty() {
        crate::print!("{}", lines);
    }
}

/// Contents of `/proc/pomelo_boot_times`: `<name> <ms since loader start> <ms since previous stage>`.
pub fn proc_text() -> String {
    let hz = crate::drivers::tsc_hz();
    let t = TABLE.lock();
    let mut s = String::from("# stage  ms-since-loader-start  ms-since-previous-stage  (TSC clock)\n");
    for i in 0..t.n {
        let (tsc, name) = t.t[i];
        let prev = if i == 0 { tsc } else { t.t[i - 1].0 };
        let (m, f) = ms(tsc.saturating_sub(t.origin), hz);
        let (dm, df) = ms(tsc.saturating_sub(prev), hz);
        let end = name.iter().position(|&c| c == 0).unwrap_or(NAME);
        let _ = writeln!(s, "{} {}.{:03} {}.{:03}", core::str::from_utf8(&name[..end]).unwrap_or("?"), m, f, dm, df);
    }
    s
}
