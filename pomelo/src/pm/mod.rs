// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Power management: CPU idle states, CPU frequency, system sleep (docs/power-management.md).
//!
//! System sleep (`/sys/power/state`):
//!  * `freeze` (suspend to idle): file systems and disks are synced, every thread but the one doing the sleep
//!    is parked in the scheduler, the CPUs idle in their deepest allowed C-state and the system waits for a
//!    wake event (RTC alarm, key press, power button).  No firmware is involved: the safe milestone.
//!  * `mem` (ACPI S3): the same, then devices are suspended, the other CPUs parked, the boot CPU's state saved
//!    and `SLP_TYP/SLP_EN` written.  The firmware resumes at the waking vector (a real-mode stub: the AP
//!    start-up trampoline) and the kernel restores the chipset, the CPUs and the drivers.
//!  * `standby` is `freeze`.  Hibernation (S4) is not implemented.

pub mod cpufreq;
pub mod cpuidle;
pub mod cstate;
pub mod pci;
pub mod pstate;
pub mod sleep;

use crate::errno::*;
use crate::sync::Spinlock;
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// A file this module wants in /sys.
pub enum PmFile {
    Ro(String, Box<dyn Fn() -> String + Send + Sync>),
    Rw(String, Box<dyn Fn() -> String + Send + Sync>, Box<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Freeze,
    Mem,
}

// ---- driver suspend/resume registry ----

pub type SuspendFn = fn(State) -> Result<(), Errno>;
pub type ResumeFn = fn(State);

struct Handler {
    name: &'static str,
    suspend: SuspendFn,
    resume: ResumeFn,
}

static HANDLERS: Spinlock<Vec<Handler>> = Spinlock::new(Vec::new());

/// Register a device (or subsystem) for system sleep.  Devices are suspended in reverse registration order and
/// resumed in registration order, so register the things others depend on (bus, interrupt controller) first.
/// If a `suspend` fails, the sleep is aborted and every handler that already suspended is resumed.
pub fn register(name: &'static str, suspend: SuspendFn, resume: ResumeFn) {
    HANDLERS.lock().push(Handler { name, suspend, resume });
}

fn suspend_all(state: State) -> Result<(), Errno> {
    let hs: Vec<(&'static str, SuspendFn, ResumeFn)> = HANDLERS.lock().iter().map(|h| (h.name, h.suspend, h.resume)).collect();
    for k in (0..hs.len()).rev() {
        if let Err(e) = (hs[k].1)(state) {
            println!("pm: {} refused to suspend (errno {}), aborting", hs[k].0, e.0);
            for h in &hs[k + 1..] {
                (h.2)(state);
            }
            return Err(e);
        }
    }
    Ok(())
}

fn resume_all(state: State) {
    let hs: Vec<(&'static str, ResumeFn)> = HANDLERS.lock().iter().map(|h| (h.name, h.resume)).collect();
    for h in hs {
        (h.1)(state);
    }
}

// ---- hooks for the hypervisor (src/virt, when present) ----

static VIRT_BUSY: AtomicUsize = AtomicUsize::new(0);
static VIRT_LEAVE: AtomicUsize = AtomicUsize::new(0);
static VIRT_ENTER: AtomicUsize = AtomicUsize::new(0);

/// The hypervisor registers: `busy()` is true while any vCPU exists (sleep is refused then); `leave()` takes the
/// CPU out of VMX/SVM operation before the machine sleeps, `enter()` puts it back afterwards.
#[allow(dead_code)]
pub fn set_virt_hooks(busy: fn() -> bool, leave: fn(), enter: fn()) {
    VIRT_BUSY.store(busy as usize, Ordering::Relaxed);
    VIRT_LEAVE.store(leave as usize, Ordering::Relaxed);
    VIRT_ENTER.store(enter as usize, Ordering::Relaxed);
}

fn call_hook(h: &AtomicUsize) -> bool {
    let v = h.load(Ordering::Relaxed);
    if v == 0 {
        return false;
    }
    // Safety: stored from a `fn()`/`fn() -> bool` by `set_virt_hooks`.
    unsafe {
        if core::ptr::eq(h, &VIRT_BUSY) {
            core::mem::transmute::<usize, fn() -> bool>(v)()
        } else {
            core::mem::transmute::<usize, fn()>(v)();
            false
        }
    }
}

// ---- wake events and state ----

static SLEEPING: AtomicBool = AtomicBool::new(false);
static WAKE: AtomicU32 = AtomicU32::new(0);
static WAKE_REASON: Spinlock<&'static str> = Spinlock::new("");
static BUSY: AtomicBool = AtomicBool::new(false);
static MEM_DEEP: AtomicBool = AtomicBool::new(false);
static MEM_SLEEP_SET: AtomicU32 = AtomicU32::new(0); // 0 default, 1 s2idle, 2 deep
static NO_S3: AtomicBool = AtomicBool::new(false);
static TEST_FAIL: AtomicBool = AtomicBool::new(false);
static S3_TYPE: AtomicU32 = AtomicU32::new(0);
static COUNT_FREEZE: AtomicU64 = AtomicU64::new(0);
static COUNT_S3: AtomicU64 = AtomicU64::new(0);
static LAST_WAKE: Spinlock<String> = Spinlock::new(String::new());

pub fn sleeping() -> bool {
    SLEEPING.load(Ordering::Relaxed)
}

/// Something that should end a `freeze` happened (called from interrupt/tick context).
pub fn wake_event(reason: &'static str) {
    if SLEEPING.load(Ordering::Relaxed) && WAKE.swap(1, Ordering::AcqRel) == 0 {
        *WAKE_REASON.lock() = reason;
    }
}

/// A key went down (input layer).
pub fn key_pressed() {
    wake_event("key press");
}

pub fn init(boot: &crate::arch::pvh::BootInfo) {
    cpuidle::init(boot);
    cpufreq::init();
    NO_S3.store(boot.arg("pm.nos3").is_some_and(|v| v != "0"), Ordering::Relaxed);
    TEST_FAIL.store(boot.arg("pm.test_fail").is_some_and(|v| v != "0"), Ordering::Relaxed);
    let s3 = if NO_S3.load(Ordering::Relaxed) || !crate::acpi::power::fadt().is_some_and(|f| f.flags & crate::acpi::tables::FLAG_HW_REDUCED == 0) {
        None
    } else {
        crate::acpi::sleep_type(3)
    };
    if let Some((a, b)) = s3 {
        S3_TYPE.store(0x8000_0000 | (b as u32) << 8 | a as u32, Ordering::Relaxed);
    }
    MEM_DEEP.store(s3.is_some() && crate::drivers::iommu::pm_supported(), Ordering::Relaxed);
    println!("pm: sleep states: freeze{}", if MEM_DEEP.load(Ordering::Relaxed) { " mem(S3)" } else { "" });
    // Resume order = registration order.
    if TEST_FAIL.load(Ordering::Relaxed) {
        register("test-injector", |_| Err(EIO), |_| {});
    }
    register("pci", |s| { if s == State::Mem { pci::save() } Ok(()) }, |s| { if s == State::Mem { pci::restore() } });
    register(
        "iommu",
        |s| if s == State::Mem && !crate::drivers::iommu::pm_supported() { Err(EOPNOTSUPP) } else { Ok(()) },
        |s| {
            if s == State::Mem && !crate::drivers::iommu::pm_resume() {
                println!("pm: the IOMMU did not come back");
            }
        },
    );
    register("rtc", |_| Ok(()), |s| { if s == State::Mem { crate::drivers::rtc::pm_resume() } });
    register("storage", storage_suspend, storage_resume);
    register("ps2", |_| Ok(()), |s| { if s == State::Mem { crate::drivers::ps2::pm_resume() } });
}

fn storage_suspend(_s: State) -> Result<(), Errno> {
    for d in crate::drivers::block::devices() {
        d.flush()?;
    }
    crate::drivers::virtio_blk::pm_suspend_all()?;
    crate::drivers::ahci::pm_suspend_all()?;
    crate::drivers::nvme::pm_suspend_all()?;
    Ok(())
}

fn storage_resume(s: State) {
    if s == State::Mem {
        crate::drivers::virtio_blk::pm_resume_all();
        crate::drivers::ahci::pm_resume_all();
        crate::drivers::nvme::pm_resume_all();
    }
}

pub fn shutdown() {
    *HANDLERS.lock() = Vec::new();
    pci::forget();
    *LAST_WAKE.lock() = String::new();
}

// ---- /sys ----

fn have_deep() -> bool {
    MEM_DEEP.load(Ordering::Relaxed)
}

fn mem_sleep_mode() -> u32 {
    match MEM_SLEEP_SET.load(Ordering::Relaxed) {
        0 => if have_deep() { 2 } else { 0 },
        x => x,
    }
}

pub fn sysfs_files(ncpus: usize) -> Vec<PmFile> {
    let mut v = Vec::new();
    cpuidle::sysfs_files(&mut v, ncpus);
    cpufreq::sysfs_files(&mut v, ncpus);
    v.push(PmFile::Rw(
        "/sys/power/state".into(),
        Box::new(|| {
            let mut s = String::from("freeze");
            if mem_sleep_mode() != 0 {
                s.push_str(" mem");
            }
            s
        }),
        Box::new(|buf| {
            let s = core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim();
            let st = match s {
                "freeze" | "standby" => State::Freeze,
                "mem" => match mem_sleep_mode() {
                    2 => State::Mem,
                    1 => State::Freeze,
                    _ => return Err(EOPNOTSUPP),
                },
                _ => return Err(EINVAL),
            };
            suspend(st)
        }),
    ));
    v.push(PmFile::Rw(
        "/sys/power/mem_sleep".into(),
        Box::new(|| {
            let m = mem_sleep_mode();
            let mut s = String::new();
            s.push_str(if m == 1 { "[s2idle]" } else { "s2idle" });
            if have_deep() {
                s.push_str(if m == 2 { " [deep]" } else { " deep" });
            }
            s
        }),
        Box::new(|buf| match core::str::from_utf8(buf).map_err(|_| EINVAL)?.trim() {
            "s2idle" => {
                MEM_SLEEP_SET.store(1, Ordering::Relaxed);
                Ok(())
            }
            "deep" if have_deep() => {
                MEM_SLEEP_SET.store(2, Ordering::Relaxed);
                Ok(())
            }
            "deep" => Err(EOPNOTSUPP),
            _ => Err(EINVAL),
        }),
    ));
    v.push(PmFile::Ro("/sys/power/pm_stats".into(), Box::new(|| alloc::format!("freeze {}\nmem {}\nlast_wake {}", COUNT_FREEZE.load(Ordering::Relaxed), COUNT_S3.load(Ordering::Relaxed), LAST_WAKE.lock().as_str()))));
    v
}

// ---- the sleep itself ----

/// Carry out a system sleep and return after wake-up.  Called from the write to /sys/power/state in the writing
/// thread (so it runs with the big kernel lock, interrupts off between yields).
pub fn suspend(state: State) -> Result<(), Errno> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err(EBUSY);
    }
    let r = suspend_locked(state);
    BUSY.store(false, Ordering::Release);
    r
}

fn suspend_locked(state: State) -> Result<(), Errno> {
    if call_hook(&VIRT_BUSY) {
        println!("pm: refusing to sleep while a virtual machine exists");
        return Err(EBUSY);
    }
    if state == State::Mem && crate::virt::pm_blocks_s3() {
        println!("pm: S3 is refused while Intel VMX is enabled (boot with kvm=off); freeze works");
        return Err(EOPNOTSUPP);
    }
    println!("pm: sleep to {} requested: syncing file systems", if state == State::Mem { "mem (S3)" } else { "freeze" });
    // Nothing may be dirty when the machine goes away: a failed sync refuses the sleep.
    if let Err(e) = crate::fs::mount::sync_all() {
        println!("pm: sync failed (errno {}), not sleeping", e.0);
        return Err(EIO);
    }
    for d in crate::drivers::block::devices() {
        if let Err(e) = d.flush() {
            println!("pm: flushing {} failed (errno {}), not sleeping", d.name(), e.0);
            return Err(EIO);
        }
    }
    // Park the world: every other thread stops being scheduled, the other CPUs go idle.
    let old = crate::task::pm_freeze_begin();
    let t0 = crate::arch::pic::ticks();
    while !crate::task::pm_others_idle() {
        if crate::arch::pic::ticks() > t0 + 3 * crate::arch::pic::HZ {
            println!("pm: the other CPUs did not become idle, not sleeping");
            crate::task::pm_freeze_end(old);
            return Err(EBUSY);
        }
        crate::task::schedule();
    }
    // A last sync with everything parked: nothing can have been dirtied since the first one.
    let r = (|| -> Result<(), Errno> {
        crate::fs::mount::sync_all().map_err(|_| EIO)?;
        suspend_all(state)?;
        let r = match state {
            State::Freeze => do_freeze(),
            State::Mem => do_s3(),
        };
        resume_all(state);
        if state == State::Mem {
            s3_finish();
        }
        r
    })();
    SLEEPING.store(false, Ordering::Release);
    crate::task::pm_freeze_end(old);
    match &r {
        Ok(()) => println!("pm: resumed from {}", if state == State::Mem { "S3" } else { "freeze" }),
        Err(e) => println!("pm: sleep failed (errno {})", e.0),
    }
    r
}

fn do_freeze() -> Result<(), Errno> {
    let armed = crate::drivers::rtc::wake_armed();
    WAKE.store(0, Ordering::Release);
    SLEEPING.store(true, Ordering::Release);
    println!("pm: entering freeze (suspend to idle), wake sources: key press, power button{}", if armed { ", RTC alarm" } else { "" });
    loop {
        if WAKE.load(Ordering::Acquire) != 0 {
            break;
        }
        if armed && !crate::drivers::rtc::wake_armed() {
            wake_event("RTC alarm");
            break;
        }
        let now = crate::arch::pic::ticks();
        if crate::task::sleep_until(now + 1).is_err() {
            wake_event("signal");
            *LAST_WAKE.lock() = "signal".to_string();
            COUNT_FREEZE.fetch_add(1, Ordering::Relaxed);
            return Err(EINTR);
        }
    }
    let why = *WAKE_REASON.lock();
    *LAST_WAKE.lock() = why.to_string();
    COUNT_FREEZE.fetch_add(1, Ordering::Relaxed);
    println!("pm: freeze ended by {why}");
    Ok(())
}

extern "C" fn sleep_now() {
    let v = S3_TYPE.load(Ordering::Relaxed);
    crate::acpi::power::enter_sleep((v & 0xff) as u8, ((v >> 8) & 0xff) as u8);
}

fn rtc_epoch() -> Option<i64> {
    crate::drivers::rtc::read_time().ok().map(|t| crate::drivers::rtc::tm_to_epoch(&t))
}

fn do_s3() -> Result<(), Errno> {
    let v = S3_TYPE.load(Ordering::Relaxed);
    if v == 0 || !MEM_DEEP.load(Ordering::Relaxed) {
        return Err(EOPNOTSUPP);
    }
    let info = crate::arch::acpi::info().ok_or(EOPNOTSUPP)?;
    let cpus = crate::arch::smp::online();
    let tables = crate::arch::smp::make_trampoline_tables().ok_or(ENOMEM)?;
    let free_tables = |t: [u64; 3]| {
        for f in t {
            crate::mm::phys::free_frame(f);
        }
    };
    call_hook(&VIRT_LEAVE);
    crate::acpi::sleep_method("_TTS", 3);
    crate::acpi::sleep_method("_PTS", 3);
    crate::acpi::sleep_method("_SST", 3);
    let wake = crate::acpi::wake_gpes();
    let en_before = crate::acpi::power::pm1_enable();
    WAKE.store(0, Ordering::Release);
    SLEEPING.store(true, Ordering::Release);
    println!("pm: entering S3 (SLP_TYP {}/{}), {} CPU(s), wake GPEs {:?}", v & 0xff, (v >> 8) & 0xff, cpus, wake);
    crate::acpi::events::pm_gpes_arm(&wake);
    crate::acpi::power::pm1_clear_status(0xffff);
    crate::acpi::power::pm1_set_enable((1 << 8) | (1 << 10));
    crate::arch::apic::pm_save();
    let (ns0, r0) = (crate::arch::pic::now_ns(), rtc_epoch());
    unsafe { core::arch::asm!("cli") };
    if cpus > 1 && !crate::mm::tlb::park_others() {
        println!("pm: another CPU did not stop; sleep aborted");
        crate::sync::bkl::pm_forget_waiters();
        crate::mm::tlb::unpark_all();
        let _ = crate::arch::smp::restart_aps(cpus);
        free_tables(tables);
        crate::acpi::power::pm1_set_enable(en_before);
        crate::acpi::events::pm_gpes_restore();
        SLEEPING.store(false, Ordering::Release);
        call_hook(&VIRT_ENTER);
        return Err(EBUSY);
    }
    crate::sync::bkl::pm_forget_waiters();
    // Real-mode wake stub = the AP trampoline, entering `pm_resume_entry` on temporary page tables.
    let rsp_now: u64;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp_now) };
    crate::arch::smp::trampoline_for_resume(tables[0], sleep::resume_entry_address(), rsp_now - 2048);
    if !crate::acpi::power::set_waking_vector(crate::arch::smp::TRAMPOLINE_PHYS as u32) {
        println!("pm: cannot write the firmware waking vector; sleep aborted");
        crate::mm::tlb::unpark_all();
        let _ = crate::arch::smp::restart_aps(cpus);
        free_tables(tables);
        SLEEPING.store(false, Ordering::Release);
        call_hook(&VIRT_ENTER);
        return Err(EIO);
    }
    crate::acpi::sleep_method("_GTS", 3);
    let woke = unsafe { sleep::enter(sleep_now) };
    // ---- the kernel is running again (either woke at the vector, or the sleep never happened) ----
    crate::arch::xsave::init_ap();
    if woke {
        crate::arch::pic::resume(crate::arch::apic::active());
        crate::arch::apic::pm_resume(&info);
    }
    crate::mm::tlb::unpark_all();
    let online = if cpus > 1 { crate::arch::smp::restart_aps(cpus) } else { 1 };
    free_tables(tables);
    // The chipset lost its PCI configuration too (PMBASE of the ACPI registers, the RTC's ports ...): the PCI
    // handler of the registry restores it first, so everything that needs PM1, the RTC or AML waits for it.
    let slept = match (r0, rtc_epoch()) {
        (Some(x), Some(y)) if y >= x => (y - x) as u64,
        _ => 0,
    };
    crate::arch::pic::resume_clock(ns0, slept);
    crate::task::pm_reset_stamp();
    *S3_AFTER.lock() = Some(S3After { en_before, slept, woke, online });
    if woke { Ok(()) } else { Err(EBUSY) }
}

struct S3After {
    en_before: u16,
    slept: u64,
    woke: bool,
    online: usize,
}

static S3_AFTER: Spinlock<Option<S3After>> = Spinlock::new(None);

/// Second half of an S3 resume, after the drivers (PCI first) came back.
fn s3_finish() {
    let Some(a) = S3_AFTER.lock().take() else { return };
    let sts = crate::acpi::power::pm1_status();
    crate::acpi::power::pm1_clear_status(0xffff);
    crate::acpi::power::pm1_set_enable(a.en_before);
    crate::acpi::events::pm_gpes_restore();
    crate::acpi::sleep_method("_WAK", 3);
    crate::acpi::sleep_method("_SST", 1);
    let slept = a.slept;
    call_hook(&VIRT_ENTER);
    *LAST_WAKE.lock() = alloc::format!("S3 PM1 status {sts:#06x}");
    COUNT_S3.fetch_add(1, Ordering::Relaxed);
    println!("pm: woke from S3 ({}), PM1 status {:#06x}, {} CPU(s) online, slept {} s by the RTC", if a.woke { "via waking vector" } else { "sleep refused by the chipset" }, sts, a.online, slept);
}
