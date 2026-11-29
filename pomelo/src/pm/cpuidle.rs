// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! CPU idle states: the idle loop's way of waiting.  `hlt` as before, or `mwait` / an I/O port read for the
//! states ACPI `_CST` (or CPUID leaf 5) describes, chosen by a conservative governor (see cstate.rs).
//!
//! Boot arguments: `cpuidle=off|halt|mwait|io` (off and halt: `hlt` only, exactly the old behaviour; mwait: also
//! the deeper states CPUID leaf 5 enumerates when there is no usable `_CST`; io: allow `P_LVL2/3` port states),
//! `max_cstate=N`.  Default: `_CST` states when the firmware gives them, else `mwait` C1 when the CPU has it,
//! else `hlt`.

use super::cstate::{self, CState, Entry, Predictor, MAX_STATES};
use crate::arch::acpi::MAX_CPUS;
use crate::arch::cpu;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Off,
    Halt,
    Mwait,
    Io,
}

struct Table {
    mode: Mode,
    driver: &'static str,
    states: [CState; MAX_STATES],
    n: usize,
    allowed: u32,
    ibe: bool,
    line: usize,
    arat: bool,
    inv_tsc: bool,
    max_cstate: u8,
}

const HALT_STATE: CState = CState { kind: 1, entry: Entry::Halt, latency_us: 1, power_mw: 0, residency_us: 1 };

static TABLE: crate::sync::RacyCell<Table> = crate::sync::RacyCell::new(Table {
    mode: Mode::Auto,
    driver: "halt_idle",
    states: [HALT_STATE; MAX_STATES],
    n: 1,
    allowed: 1,
    ibe: false,
    line: 64,
    arat: false,
    inv_tsc: false,
    max_cstate: 255,
});
static READY: AtomicBool = AtomicBool::new(false);
static LATENCY_LIMIT_US: AtomicU32 = AtomicU32::new(1000);

#[repr(align(128))]
struct PerCpu {
    usage: [AtomicU64; MAX_STATES],
    time_us: [AtomicU64; MAX_STATES],
    idle_cycles: AtomicU64,
    last_state: AtomicU8,
    pred: crate::sync::RacyCell<Predictor>,
    /// Monitored line (one per CPU, its own cache line).
    line: AtomicU64,
}

static PCPU: [PerCpu; MAX_CPUS] = [const {
    PerCpu {
        usage: [const { AtomicU64::new(0) }; MAX_STATES],
        time_us: [const { AtomicU64::new(0) }; MAX_STATES],
        idle_cycles: AtomicU64::new(0),
        last_state: AtomicU8::new(0),
        pred: crate::sync::RacyCell::new(Predictor::new()),
        line: AtomicU64::new(0),
    }
}; MAX_CPUS];

fn table() -> &'static Table {
    // Safety: written once at boot (`init`) before the idle loops use it.
    unsafe { &*TABLE.get() }
}

fn fadt_latencies() -> Option<(u16, u16)> {
    let t = crate::acpi::find_table(b"FACP")?;
    Some((u16::from_le_bytes([*t.get(96)?, *t.get(97)?]), u16::from_le_bytes([*t.get(98)?, *t.get(99)?])))
}

/// Decide the state table.  Call after `acpi::start` (needs the interpreter), on the boot CPU.
pub fn init(boot: &crate::arch::pvh::BootInfo) {
    let t = unsafe { &mut *TABLE.get() };
    t.mode = match boot.arg("cpuidle") {
        Some("off") => Mode::Off,
        Some("halt") => Mode::Halt,
        Some("mwait") => Mode::Mwait,
        Some("io") => Mode::Io,
        _ => Mode::Auto,
    };
    t.max_cstate = boot.arg("max_cstate").and_then(|v| v.parse().ok()).unwrap_or(255);
    let (max_leaf, ..) = cpu::cpuid(0, 0);
    let has_mwait = max_leaf >= 5 && cpu::cpuid(1, 0).2 & (1 << 3) != 0;
    let info = if has_mwait {
        let (a, b, c, d) = cpu::cpuid(5, 0);
        Some(cstate::mwait_info(a, b, c, d))
    } else {
        None
    };
    // Only usable when the monitor line size is sane and interrupts break MWAIT even with IF clear.
    let mwait_ok = info.is_some_and(|i| i.extensions && i.ibe && i.max_line != 0 && i.max_line <= 4096);
    t.arat = max_leaf >= 6 && cpu::cpuid(6, 0).0 & (1 << 2) != 0;
    t.inv_tsc = cpu::cpuid(0x8000_0000, 0).0 >= 0x8000_0007 && cpu::cpuid(0x8000_0007, 0).3 & (1 << 8) != 0;
    t.ibe = mwait_ok;
    t.line = info.map_or(64, |i| (i.max_line as usize).max(64));
    let mut list: alloc::vec::Vec<CState> = alloc::vec::Vec::new();
    let mut driver = "halt_idle";
    if matches!(t.mode, Mode::Auto | Mode::Mwait | Mode::Io) {
        if let Some(item) = crate::acpi::processor_object("_CST") {
            let v = cstate::decode_cst(&item, mwait_ok);
            let v: alloc::vec::Vec<CState> = v.into_iter().filter(|s| t.mode == Mode::Io || !matches!(s.entry, Entry::Io(_))).collect();
            if !v.is_empty() {
                list = v;
                driver = "acpi_idle";
            }
        }
    }
    if list.is_empty() && t.mode == Mode::Io {
        if let Some((l2, l3)) = fadt_latencies() {
            let pblk = crate::acpi::aml_tables().iter().flat_map(|t| cstate::scan_processors(t)).map(|p| p.1).find(|&p| p != 0).unwrap_or(0);
            let v = cstate::from_fadt(l2, l3, pblk);
            if v.len() > 1 {
                list = v;
                driver = "acpi_idle";
            }
        }
    }
    if list.is_empty() && mwait_ok && t.mode != Mode::Halt && t.mode != Mode::Off {
        list = cstate::from_mwait(info.as_ref().unwrap(), t.mode == Mode::Mwait);
        driver = "mwait_idle";
    }
    // State 0 must be shallow and always usable; an HLT-only list is the fallback.
    if list.first().is_none_or(|s| s.kind != 1) {
        list.insert(0, CState { kind: 1, entry: Entry::Halt, latency_us: 1, power_mw: 0, residency_us: 1 });
        if driver != "acpi_idle" {
            driver = if driver == "mwait_idle" { driver } else { "halt_idle" };
        }
    }
    list.retain(|s| cstate::usable(s, t.arat, t.inv_tsc, t.max_cstate) || s.kind == 1);
    list.truncate(MAX_STATES);
    t.n = list.len();
    t.allowed = 0;
    for (i, s) in list.iter().enumerate() {
        t.states[i] = *s;
        t.allowed |= 1 << i;
    }
    t.driver = driver;
    if matches!(t.mode, Mode::Off | Mode::Halt) {
        t.n = 1;
        t.allowed = 1;
        t.states[0] = HALT_STATE;
        t.driver = "halt_idle";
    }
    READY.store(true, Ordering::Release);
    println!(
        "cpuidle: driver {}, {} state(s){}{}{}",
        t.driver,
        t.n,
        if t.arat { ", ARAT" } else { "" },
        if t.inv_tsc { ", invariant TSC" } else { "" },
        if t.mode == Mode::Off { " (cpuidle=off)" } else { "" }
    );
}

#[inline]
unsafe fn halt() {
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) }
}

#[inline]
unsafe fn mwait(line: *const u8, hint: u32, ibe: bool) {
    unsafe {
        core::arch::asm!("monitor", in("rax") line, in("ecx") 0u32, in("edx") 0u32, options(nostack, preserves_flags));
        core::arch::asm!("sti", "mwait", "cli", in("eax") hint, in("ecx") ibe as u32, options(nostack));
    }
}

/// Wait for an interrupt in the best state.  Replaces the `sti; hlt; cli` of the idle loop; returns with
/// interrupts disabled like it.
pub fn enter(cpu_id: usize) {
    if !READY.load(Ordering::Acquire) || cpu_id >= MAX_CPUS {
        unsafe { halt() };
        return;
    }
    let t = table();
    let p = &PCPU[cpu_id];
    let mut sel = 0usize;
    if t.n > 1 {
        let next_tick_us = if cpu_id == 0 { (10_000 - (crate::arch::pic::now_ns() / 1000) % 10_000) as u32 } else { 10_000 };
        // Safety: only this CPU touches its predictor.
        let pred = unsafe { &*p.pred.get() }.predict(next_tick_us);
        sel = cstate::choose(&t.states[..t.n], t.allowed, pred, LATENCY_LIMIT_US.load(Ordering::Relaxed));
    }
    let st = t.states[sel];
    let t0 = cpu::rdtsc();
    unsafe {
        match st.entry {
            Entry::Halt => halt(),
            Entry::Mwait(h) => mwait(p.line.as_ptr() as *const u8, h, t.ibe),
            Entry::Io(port) => {
                // Read the C-state register, then a dummy chipset read so the access completes before sti.
                core::arch::asm!("in al, dx", in("dx") port, out("al") _, options(nomem, nostack));
                halt();
            }
        }
    }
    super::cpufreq::poll(cpu_id);
    let cycles = cpu::rdtsc().wrapping_sub(t0);
    let us = crate::drivers::tsc_to_us(cycles);
    p.idle_cycles.fetch_add(cycles, Ordering::Relaxed);
    p.usage[sel].fetch_add(1, Ordering::Relaxed);
    p.time_us[sel].fetch_add(us, Ordering::Relaxed);
    p.last_state.store(sel as u8, Ordering::Relaxed);
    unsafe { &mut *p.pred.get() }.record(us.min(u32::MAX as u64) as u32);
}

/// Cycles `cpu` has spent in the idle wait (scheduler idle accounting, used by the cpufreq governor).
pub fn idle_cycles(cpu: usize) -> u64 {
    PCPU.get(cpu).map_or(0, |p| p.idle_cycles.load(Ordering::Relaxed))
}

pub fn driver() -> &'static str {
    table().driver
}

pub fn state_count() -> usize {
    table().n
}

/// Files for /sys (see `pm::sysfs_files`).
pub fn sysfs_files(out: &mut alloc::vec::Vec<super::PmFile>, ncpus: usize) {
    use alloc::format;
    use alloc::string::ToString;
    use super::PmFile::Ro;
    let t = table();
    if t.mode == Mode::Off {
        return;
    }
    let base = "/sys/devices/system/cpu/cpuidle";
    out.push(Ro(format!("{base}/current_driver"), alloc::boxed::Box::new(|| driver().to_string())));
    out.push(Ro(format!("{base}/current_governor"), alloc::boxed::Box::new(|| "pm-lite".to_string())));
    out.push(Ro(format!("{base}/current_governor_ro"), alloc::boxed::Box::new(|| "pm-lite".to_string())));
    out.push(Ro(format!("{base}/available_governors"), alloc::boxed::Box::new(|| "pm-lite".to_string())));
    for c in 0..ncpus.min(MAX_CPUS) {
        for m in 0..t.n {
            let st = t.states[m];
            let d = format!("/sys/devices/system/cpu/cpu{c}/cpuidle/state{m}");
            let desc = match st.entry {
                Entry::Halt => "HLT".to_string(),
                Entry::Mwait(h) => format!("MWAIT {h:#04x}"),
                Entry::Io(p) => format!("ACPI IOPORT {p:#x}"),
            };
            let name = if st.entry == Entry::Halt && st.kind == 1 && t.driver == "halt_idle" { "HALT" } else { cstate::state_name(st.kind) };
            out.push(Ro(format!("{d}/name"), alloc::boxed::Box::new(move || name.to_string())));
            out.push(Ro(format!("{d}/desc"), alloc::boxed::Box::new(move || desc.clone())));
            out.push(Ro(format!("{d}/latency"), alloc::boxed::Box::new(move || st.latency_us.to_string())));
            out.push(Ro(format!("{d}/residency"), alloc::boxed::Box::new(move || st.residency_us.to_string())));
            out.push(Ro(format!("{d}/power"), alloc::boxed::Box::new(move || st.power_mw.to_string())));
            out.push(Ro(format!("{d}/usage"), alloc::boxed::Box::new(move || PCPU[c].usage[m].load(Ordering::Relaxed).to_string())));
            out.push(Ro(format!("{d}/time"), alloc::boxed::Box::new(move || PCPU[c].time_us[m].load(Ordering::Relaxed).to_string())));
            out.push(Ro(format!("{d}/disable"), alloc::boxed::Box::new(|| "0".to_string())));
        }
    }
}
