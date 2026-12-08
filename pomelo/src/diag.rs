// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Performance diagnostics (docs/BROWSER-SPEED.md): per-system-call counters and big-lock statistics, shown in
//! `/proc/pomelo_syscalls`.  Off by default (`diag=1` on the kernel command line turns it on): the counters cost two `rdtsc`
//! and a few atomic additions per system call.  Per-process CPU time and fault counts (`/proc/PID/stat`) are always on.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const NSYS: usize = 512;

pub static ON: AtomicBool = AtomicBool::new(false);
/// System calls by number: calls, cycles from entry to exit (sleeping included), cycles spent waiting for the big lock.
pub static COUNT: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
pub static CYCLES: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
pub static WAIT: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
/// Calls that ran without the big lock (fast.rs), by number.
pub static FAST: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
/// Big lock: acquisitions, acquisitions that had to wait, cycles waited, cycles held.
pub static BKL_ACQ: AtomicU64 = AtomicU64::new(0);
pub static BKL_CONTENDED: AtomicU64 = AtomicU64::new(0);
pub static BKL_WAIT: AtomicU64 = AtomicU64::new(0);
pub static BKL_HOLD: AtomicU64 = AtomicU64::new(0);
/// Big-lock hold cycles by what the CPU entered the kernel for: 0..511 system call, 512 + vector (0x1000 + vector in `bkl::note`).
pub static HOLD_BY: [AtomicU64; 768] = [const { AtomicU64::new(0) }; 768];
pub static BKL_SINCE: AtomicU64 = AtomicU64::new(0);
/// Longest single big-lock hold (cycles) seen for an interrupt (`what` 0x1000 + vector) and for anything else, and what it was.
pub static MAX_HOLD_IRQ: AtomicU64 = AtomicU64::new(0);
pub static MAX_HOLD_IRQ_WHAT: AtomicU64 = AtomicU64::new(0);
pub static MAX_HOLD_WORKER: AtomicU64 = AtomicU64::new(0);
pub static MAX_HOLD_OTHER: AtomicU64 = AtomicU64::new(0);
pub static MAX_HOLD_OTHER_WHAT: AtomicU64 = AtomicU64::new(0);

pub fn note_hold(what: u64, held: u64) {
    let irq = what >> 16 == 0 && (0x1020..0x10fd).contains(&what);
    if what == 0x10fd {
        MAX_HOLD_WORKER.fetch_max(held, Ordering::Relaxed);
    }
    let (m, w) = if irq { (&MAX_HOLD_IRQ, &MAX_HOLD_IRQ_WHAT) } else { (&MAX_HOLD_OTHER, &MAX_HOLD_OTHER_WHAT) };
    if held > m.load(Ordering::Relaxed) {
        m.store(held, Ordering::Relaxed);
        w.store(what, Ordering::Relaxed);
    }
}

/// `/proc/pomelo_bklhold`-style summary (also printed by the USB tests): longest holds in microseconds.
pub fn hold_text() -> alloc::string::String {
    let khz = crate::arch::cpuinfo::tsc_khz().max(1);
    let note = if on() { "" } else { "(hold times are only recorded with diag=1 on the kernel command line)\n" };
    alloc::format!(
        "{note}bkl_max_hold_irq_us {} (what {:#x})\nbkl_max_hold_other_us {} (what {:#x})\nbkl_max_hold_worker_us {}\n",
        MAX_HOLD_IRQ.load(Ordering::Relaxed) * 1000 / khz,
        MAX_HOLD_IRQ_WHAT.load(Ordering::Relaxed),
        MAX_HOLD_OTHER.load(Ordering::Relaxed) * 1000 / khz,
        MAX_HOLD_OTHER_WHAT.load(Ordering::Relaxed),
        MAX_HOLD_WORKER.load(Ordering::Relaxed) * 1000 / khz
    )
}
/// Page faults: resolved without the big lock / under it, and cycles spent in the latter.
pub static PF_FAST: AtomicU64 = AtomicU64::new(0);
pub static PF_SLOW: AtomicU64 = AtomicU64::new(0);
/// Page faults that took the full path, by kind: 0 anon not present, 1 anon write to a present page (copy on write, mprotect),
/// 2 file read, 3 file write, 4 device, 5 other.
pub static PF_KIND: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
pub static PF_SLOW_CYC: AtomicU64 = AtomicU64::new(0);

/// Memory-management statistics (always on, a few relaxed additions per disk read or file fault; `/proc/pomelo_mmstat`).
/// 0 page-cache fills (one `read_pages` call each), 1 pages read by them, 2 cycles in them, 3 file-mapping faults on the locked
/// path, 4 cycles in those (disk time included), 5 neighbour pages mapped by fault-around, 6 fills that were one page long.
pub const MM_N: usize = 12;
pub static MM: [AtomicU64; MM_N] = [const { AtomicU64::new(0) }; MM_N];

#[inline]
pub fn mm(i: usize, n: u64) {
    MM[i].fetch_add(n, Ordering::Relaxed);
}

pub fn mm_text() -> alloc::string::String {
    let khz = crate::arch::cpuinfo::tsc_khz().max(1);
    let us = |c: u64| c * 1000 / khz;
    let g = |i: usize| MM[i].load(Ordering::Relaxed);
    alloc::format!(
        "fills {} pages {} single_page_fills {} fill_us {}\nfile_faults {} file_fault_us {} fault_around_pages {}\nfill_alloc_us {}\nprefetch_chunks {} prefetch_pages {} prefetch_us {}\n",
        g(0), g(1), g(6), us(g(2)), g(3), us(g(4)), g(5), us(g(7)), g(10), g(8), us(g(9))
    )
}

// ---------------------------------------------------------------------------
// ktrace=1: a ring of timestamped events (system calls, page faults, idle stretches) for cold-start profiling
// (docs/perf-notes.md G).  Memory is reserved only when the option is given; the hot paths test one relaxed boolean.
// Reading /proc/pomelo_ktrace prints a summary of what happened since the previous read of that file.
// ---------------------------------------------------------------------------
pub static KT_ON: AtomicBool = AtomicBool::new(false);
/// `ktrace=2`: also record the idle stretches of the CPUs (costs a shared counter increment per wake-up).
pub static KT_IDLE_ON: AtomicBool = AtomicBool::new(false);
static KT_BASE: AtomicU64 = AtomicU64::new(0);
static KT_N: AtomicU64 = AtomicU64::new(0);
static KT_MARK: AtomicU64 = AtomicU64::new(0);

/// `/proc/pomelo_ktmark`: reading it sets the start of the window that `/proc/pomelo_ktrace` reports.
pub fn kt_mark_text() -> alloc::string::String {
    if KT_BASE.load(Ordering::Relaxed) != 0 {
        KT_N.store(0, Ordering::Relaxed);
        KT_MARK.store(crate::arch::cpu::rdtsc(), Ordering::Relaxed);
        KT_ON.store(true, Ordering::Release);
    }
    alloc::string::String::from("mark set\n")
}
static KT_CAPV: AtomicU64 = AtomicU64::new(1 << 16);
const KT_W: usize = 5; // words per event: t0, duration, meta (cpu | kind << 8 | nr << 16 | tid << 32), arg, result
pub const KT_SYS: u8 = 1;
pub const KT_SYS_FAST: u8 = 2;
pub const KT_PF: u8 = 3;
pub const KT_PF_FAST: u8 = 4;
pub const KT_IDLE: u8 = 5;

pub fn kt_init(cap: u64) {
    KT_CAPV.store(cap, Ordering::Relaxed);
    if let Some(pa) = crate::mm::phys::alloc_contiguous((KT_CAPV.load(Ordering::Relaxed) as usize * KT_W * 8).div_ceil(4096)) {
        KT_BASE.store(crate::mm::paging::phys_to_virt(pa), Ordering::Relaxed);
    }
}

#[inline]
pub fn kt_on() -> bool {
    KT_ON.load(Ordering::Relaxed)
}

/// Record one event that started at `t0` (TSC) and ends now.
pub fn kt(kind: u8, nr: u32, tid: u32, t0: u64, arg: u64, res: u64) {
    let i = KT_N.fetch_add(1, Ordering::Relaxed);
    if i >= KT_CAPV.load(Ordering::Relaxed) {
        return;
    }
    let cpu = crate::arch::gdt::cpu_id() as u64;
    let dur = crate::arch::cpu::rdtsc().wrapping_sub(t0);
    let p = (KT_BASE.load(Ordering::Relaxed) as *mut u64).wrapping_add(i as usize * KT_W);
    unsafe {
        core::ptr::write_volatile(p, t0);
        core::ptr::write_volatile(p.add(1), dur);
        core::ptr::write_volatile(p.add(2), cpu | (kind as u64) << 8 | (nr as u64 & 0xffff) << 16 | (tid as u64) << 32);
        core::ptr::write_volatile(p.add(3), arg);
        core::ptr::write_volatile(p.add(4), res);
    }
}

pub fn kt_text() -> alloc::string::String {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt::Write;
    let mut s = String::new();
    if KT_BASE.load(Ordering::Relaxed) == 0 {
        s.push_str("ktrace is off (boot with ktrace=1)\n");
        return s;
    }
    let khz = crate::arch::cpuinfo::tsc_khz().max(1);
    let now = crate::arch::cpu::rdtsc();
    let base = KT_MARK.load(Ordering::Relaxed);
    let us = |c: u64| c * 1000 / khz;
    let n = KT_N.load(Ordering::Relaxed).min(KT_CAPV.load(Ordering::Relaxed)) as usize;
    let _ = writeln!(s, "ktrace: {} events (cap {}), window {} ms since /proc/pomelo_ktmark", n, KT_CAPV.load(Ordering::Relaxed), us(now.wrapping_sub(base)) / 1000);
    struct Ev { t: u64, d: u64, cpu: u8, kind: u8, nr: u16, tid: u32, arg: u64, res: u64 }
    let p = KT_BASE.load(Ordering::Relaxed) as *const u64;
    let mut evs: Vec<Ev> = Vec::new();
    for i in 0..n {
        let (t, d, m, a, r) = unsafe { (*p.add(i * KT_W), *p.add(i * KT_W + 1), *p.add(i * KT_W + 2), *p.add(i * KT_W + 3), *p.add(i * KT_W + 4)) };
        if t < base {
            continue;
        }
        evs.push(Ev { t: t - base, d, cpu: m as u8, kind: (m >> 8) as u8, nr: (m >> 16) as u16, tid: (m >> 32) as u32, arg: a, res: r });
    }
    // Per system call and per fault kind.
    let mut sys: alloc::collections::BTreeMap<(u8, u16), (u64, u64, u64)> = alloc::collections::BTreeMap::new();
    let mut idle = [0u64; 64];
    for e in &evs {
        match e.kind {
            KT_SYS | KT_SYS_FAST | KT_PF | KT_PF_FAST => {
                let x = sys.entry((e.kind, e.nr)).or_insert((0, 0, 0));
                x.0 += 1;
                x.1 += e.d;
                x.2 = x.2.max(e.d);
            }
            KT_IDLE => idle[(e.cpu as usize).min(63)] += e.d,
            _ => {}
        }
    }
    let _ = writeln!(s, "-- summary: kind(1 sys,2 fast sys,3 pf,4 fast pf) nr count total_us max_us");
    for ((k, nr), (c, t, m)) in &sys {
        let _ = writeln!(s, "sum {} {} {} {} {}", k, nr, c, us(*t), us(*m));
    }
    // Per thread and call: the main thread of a cold start is the interesting one.
    let mut tn: alloc::collections::BTreeMap<(u32, u8, u16), (u64, u64, u64)> = alloc::collections::BTreeMap::new();
    let mut tspan: alloc::collections::BTreeMap<u32, (u64, u64)> = alloc::collections::BTreeMap::new();
    for e in &evs {
        if e.kind == KT_IDLE {
            continue;
        }
        let k = (e.tid, if e.kind == KT_SYS_FAST { KT_SYS } else if e.kind == KT_PF_FAST { KT_PF } else { e.kind }, e.nr);
        let x = tn.entry(k).or_insert((0, 0, 0));
        x.0 += 1;
        x.1 += e.d;
        x.2 = x.2.max(e.d);
        let sp = tspan.entry(e.tid).or_insert((u64::MAX, 0));
        sp.0 = sp.0.min(e.t);
        sp.1 = sp.1.max(e.t + e.d);
    }
    let _ = writeln!(s, "-- threads: tid first_us last_us");
    for (t, (a, z)) in &tspan {
        let _ = writeln!(s, "thr {} {} {}", t, us(*a), us(*z));
    }
    let mut rows: Vec<_> = tn.iter().collect();
    rows.sort_by_key(|(_, v)| core::cmp::Reverse(v.1));
    let _ = writeln!(s, "-- per thread and call (top 150 by time): tid kind nr count total_us max_us");
    for (k, v) in rows.iter().take(150) {
        let _ = writeln!(s, "tn {} {} {} {} {} {}", k.0, k.1, k.2, v.0, us(v.1), us(v.2));
    }
    // Where the faults come from (user RIP in 32-byte buckets), by count.
    let mut rips: alloc::collections::BTreeMap<(u32, u64), (u64, u64)> = alloc::collections::BTreeMap::new();
    for e in &evs {
        if matches!(e.kind, KT_PF | KT_PF_FAST) {
            let x = rips.entry((e.tid, e.res >> 5 << 5)).or_insert((0, 0));
            x.0 += 1;
            x.1 += e.d;
        }
    }
    let mut rr: Vec<_> = rips.iter().collect();
    rr.sort_by_key(|(_, v)| core::cmp::Reverse(v.1));
    let _ = writeln!(s, "-- fault sites (top 60): tid rip count total_us");
    for (k, v) in rr.iter().take(60) {
        let _ = writeln!(s, "rip {} {:#x} {} {}", k.0, k.1, v.0, us(v.1));
    }
    let w = us(now.wrapping_sub(base));
    for c in 0..64 {
        if idle[c] != 0 {
            let _ = writeln!(s, "idle cpu {} us {} of {}", c, us(idle[c]), w);
        }
    }
    let _ = writeln!(s, "-- milestones and long events (>= 300 us): t_us dur_us cpu tid kind nr arg res");
    let mut shown = 0;
    for e in &evs {
        let mile = matches!(e.kind, KT_SYS | KT_SYS_FAST) && matches!(e.nr, 56 | 57 | 59 | 435 | 41 | 49 | 50 | 43 | 288 | 231 | 60 | 28 | 149 | 150 | 12)
            || matches!(e.kind, KT_SYS | KT_SYS_FAST) && matches!(e.nr, 9 | 10 | 11) && e.arg >= (1 << 20);
        if (mile || us(e.d) >= 300) && e.kind != KT_IDLE && shown < 700 {
            shown += 1;
            let _ = writeln!(s, "ev {} {} {} {} {} {} {:#x} {:#x}", us(e.t), us(e.d), e.cpu, e.tid, e.kind, e.nr, e.arg, e.res as i64);
        }
    }
    // 20 ms bins: fault time, system call time not counting the usual waits, idle time.
    let bin = 20_000u64;
    let nb = (w / bin + 1).min(400) as usize;
    let mut pf = alloc::vec![(0u64, 0u64); nb];
    let mut sc = alloc::vec![(0u64, 0u64); nb];
    let mut id = alloc::vec![0u64; nb];
    for e in &evs {
        let b = (us(e.t) / bin) as usize;
        if b >= nb {
            continue;
        }
        match e.kind {
            KT_PF | KT_PF_FAST => { pf[b].0 += 1; pf[b].1 += us(e.d); }
            KT_SYS | KT_SYS_FAST if !matches!(e.nr, 202 | 7 | 232 | 230 | 35 | 23 | 281 | 271 | 61 | 45) => { sc[b].0 += 1; sc[b].1 += us(e.d); }
            KT_IDLE => {
                // Spread the stretch over the bins it covers.
                let (mut a, z) = (us(e.t), us(e.t + e.d));
                while a < z {
                    let bb = (a / bin) as usize;
                    let end = ((bb as u64 + 1) * bin).min(z);
                    if bb < nb { id[bb] += end - a; }
                    a = end;
                }
            }
            _ => {}
        }
    }
    let _ = writeln!(s, "-- bins of 20 ms: start_ms pf_count pf_us sys_count sys_us(no waits) idle_us(all cpus)");
    for b in 0..nb {
        let _ = writeln!(s, "bin {} {} {} {} {} {}", b as u64 * bin / 1000, pf[b].0, pf[b].1, sc[b].0, sc[b].1, id[b]);
    }
    s
}

#[inline]
pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

pub fn syscall(nr: u64, cycles: u64, wait: u64) {
    let i = (nr as usize).min(NSYS - 1);
    COUNT[i].fetch_add(1, Ordering::Relaxed);
    CYCLES[i].fetch_add(cycles, Ordering::Relaxed);
    WAIT[i].fetch_add(wait, Ordering::Relaxed);
}

pub fn fast(nr: u64) {
    FAST[(nr as usize).min(NSYS - 1)].fetch_add(1, Ordering::Relaxed);
}

/// The text of `/proc/pomelo_syscalls`.
pub fn text() -> alloc::string::String {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt::Write;
    let khz = crate::arch::cpuinfo::tsc_khz().max(1);
    let ms = |c: u64| Ms(c * 10 / khz);
    let mut s = String::new();
    if !on() {
        s.push_str("diagnostics are off (boot with diag=1)\n");
        return s;
    }
    let _ = writeln!(
        s,
        "bkl acquisitions {} contended {} wait_ms {} hold_ms {}",
        BKL_ACQ.load(Ordering::Relaxed),
        BKL_CONTENDED.load(Ordering::Relaxed),
        ms(BKL_WAIT.load(Ordering::Relaxed)),
        ms(BKL_HOLD.load(Ordering::Relaxed))
    );
    let _ = writeln!(
        s,
        "pagefaults lockfree {} locked {} locked_ms {}",
        PF_FAST.load(Ordering::Relaxed),
        PF_SLOW.load(Ordering::Relaxed),
        ms(PF_SLOW_CYC.load(Ordering::Relaxed))
    );
    let mut hold: Vec<(u64, usize)> = (0..768).map(|i| (HOLD_BY[i].load(Ordering::Relaxed), i)).filter(|&(c, _)| c != 0).collect();
    hold.sort_by(|a, b| b.cmp(a));
    let _ = writeln!(
        s,
        "locked fault kinds: anon-missing {} anon-present {} file-read {} file-write {} device {} other {}",
        PF_KIND[0].load(Ordering::Relaxed),
        PF_KIND[1].load(Ordering::Relaxed),
        PF_KIND[2].load(Ordering::Relaxed),
        PF_KIND[3].load(Ordering::Relaxed),
        PF_KIND[4].load(Ordering::Relaxed),
        PF_KIND[5].load(Ordering::Relaxed)
    );
    let _ = writeln!(s, "bkl hold by entry (sys:N = system call N, vec:N = trap/interrupt vector N), ms:");
    for (c, i) in hold.into_iter().take(14) {
        if i < 512 {
            let _ = writeln!(s, "  sys:{} {}", i, ms(c));
        } else {
            let _ = writeln!(s, "  vec:{} {}", i - 512, ms(c));
        }
    }
    let _ = writeln!(s, "nr calls_locked calls_lockfree elapsed_ms(incl. sleep) bkl_wait_ms");
    let mut rows: Vec<(u64, usize)> = (0..NSYS)
        .map(|i| (CYCLES[i].load(Ordering::Relaxed), i))
        .filter(|&(_, i)| COUNT[i].load(Ordering::Relaxed) + FAST[i].load(Ordering::Relaxed) != 0)
        .collect();
    rows.sort_by(|a, b| b.cmp(a));
    for (c, i) in rows {
        let _ = writeln!(
            s,
            "{} {} {} {} {}",
            i,
            COUNT[i].load(Ordering::Relaxed),
            FAST[i].load(Ordering::Relaxed),
            ms(c),
            ms(WAIT[i].load(Ordering::Relaxed))
        );
    }
    s
}

/// Tenths of a millisecond, printed as `12.3`.
struct Ms(u64);
impl core::fmt::Display for Ms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}
