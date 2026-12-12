// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pomelo OS kernel, aarch64 port, phase 1: minimal boot on QEMU `virt` (docs/arm64.md).
//!
//! What exists: entry (boot.S), device tree, PL011 console, exception vectors, the kernel address space,
//! frame allocator + heap, GIC v2/v3, generic timer tick, PSCI, a self-test.  What does not: user mode, system
//! calls, processes, file systems, any other driver.

#![no_std]
#![no_main]

extern crate alloc;

core::arch::global_asm!(include_str!("boot.S"));

mod bluetooth;
mod audit;
mod console;
mod cred;
mod cpu;
mod drivers;
mod drm;
mod exec;
mod fdt;
mod fs;
mod futex;
mod gic;
mod i2c;
mod i2cdev;
mod hardening;
mod kprot;
mod spec;
mod kaslr;
#[allow(dead_code)]
mod kaslr_math;
mod inet;
mod mm;
mod net;
mod mntflags;
mod secstat;
mod netdef;
mod netlink;
mod netstack;
mod pfilter;
mod seccomp;
mod pi;
mod platform;
mod psci;
mod rng;
mod sched;
mod selftest;
mod signal;
mod smp;
mod sync;
mod syscall;
mod tcp;
mod task;
mod time;
mod timer;
mod touch;
mod trap;
mod uaccess;
mod user;

/// Linux error numbers: the x86_64 kernel's file, shared unchanged.
#[path = "../../src/errno.rs"]
mod errno;

use mm::paging;
use platform::Platform;

/// PL011 of QEMU's `virt` machine.  Used **only** to report a device tree in which no console can be found
/// (`early_fail`); the normal path takes the address from the tree.
const FALLBACK_UART: u64 = 0x0900_0000;
/// The early mapping of boot.S covers 4 MiB from the 2 MiB boundary below the blob.
const DTB_MAX: usize = 2 << 20;
const HEAP_INITIAL: usize = 4 << 20;

/// What boot.S handed over, for the self-test.
pub struct BootInfo {
    pub dtb_phys: u64,
    pub dtb_size: usize,
    pub kernel_phys: u64,
    pub entry_el: u64,
}

/// Parse the blob at physical `dtb` through the early mapping.
fn early_fdt(dtb: u64) -> Result<(Platform, usize), fdt::Error> {
    if dtb == 0 {
        return Err(fdt::Error::Missing("device tree pointer in x0"));
    }
    let base = (paging::early_fdt_va() + (dtb & 0x1f_ffff)) as *const u8;
    let total = fdt::total_size(unsafe { core::slice::from_raw_parts(base, 40) })?;
    if total > DTB_MAX {
        return Err(fdt::Error::Invalid("device tree larger than 2 MiB"));
    }
    let blob = unsafe { core::slice::from_raw_parts(base, total) };
    Ok((platform::probe(&fdt::Fdt::new(blob)?)?, total))
}

/// Nothing can be printed yet and the device tree cannot be used: map the image and QEMU's UART, say why.
fn early_fail(what: &str, err: Option<fdt::Error>) -> ! {
    if paging::init(None).is_ok()
        && let Ok(va) = paging::ioremap(FALLBACK_UART, 0x1000)
    {
        console::init(va);
        match err {
            Some(e) => println!("arm64: cannot boot: {what}: {e:?}"),
            None => println!("arm64: cannot boot: {what}"),
        }
        println!("arm64: phase 1 FAILED (before the console; printed through the QEMU virt fallback UART)");
    }
    cpu::park()
}

/// A step failed after the console came up: report and power off.
pub fn fail(step: u32, name: &str, why: &str) -> ! {
    println!("arm64: selftest {step}/8 {name}: FAIL ({why})");
    println!("arm64: phase 1 FAILED at step {step}");
    psci::system_off()
}

/// The GIC or timer cannot be brought up: print everything the next failure analysis needs, query PSCI (which does
/// not need interrupts) for more boot information, then fail as `fail` does.
fn fail_gic(p: &Platform, info: &BootInfo, why: &str) -> ! {
    println!("arm64: selftest 6/8 gic+timer: FAIL ({why})");
    gic::diag();
    let g = match p.gic {
        platform::Gic::Local { base } => alloc::format!("bcm2836 local controller at {:#x}", base.start),
        platform::Gic::V2 { dist, cpu } => alloc::format!("GICv2 dist {:#x} cpu {:#x}", dist.start, cpu.start),
        platform::Gic::V3 { dist, redist, nredist } => {
            alloc::format!("GICv3 (arm,gic-v3) dist {:#x} len {:#x}, {} redistributor region(s), first {:#x} len {:#x}", dist.start, dist.len, nredist, redist[0].start, redist[0].len)
        }
    };
    let m = match p.psci { Some(platform::PsciMethod::Hvc) => "hvc", Some(platform::PsciMethod::Smc) => "smc", None => "none" };
    println!(
        "gic: dt: {}; timer irqs: phys {} virt {} (CNTV is used), CNTFRQ_EL0 {} Hz, dt clock-frequency {}; psci method {}; entered at EL{}; cpu mpidr {:#x}; {} cpu(s) in the dt",
        g, p.timer_phys_irq, p.timer_virt_irq, timer::frequency(), p.timer_freq, m, info.entry_el, cpu::mpidr(), p.ncpus
    );
    match psci::version() {
        Some((a, b)) => println!("psci: PSCI_VERSION {}.{} over {}", a, b, m),
        None => println!("psci: PSCI_VERSION failed or no PSCI ({})", m),
    }
    println!("arm64: items 7-8 (smp, psci CPU_ON, summary) skipped: no interrupt controller");
    println!("arm64: phase 1 FAILED at step 6");
    psci::system_off()
}

#[unsafe(no_mangle)]
extern "C" fn kmain(dtb: u64, kernel_phys: u64, entry_el: u64, kaslr_report: u64) -> ! {
    cpu::set_cpu_id(0);
    kaslr::record(kaslr_report);
    paging::set_kernel_phys_base(kernel_phys);

    let (mut platform, dtb_size) = match early_fdt(dtb) {
        Ok(v) => v,
        Err(e) => early_fail("device tree", Some(e)),
    };
    hardening::init_early(&platform, entry_el);
    if let Err(msg) = paging::init(Some(&platform)) {
        early_fail(msg, None);
    }
    // From here on: final page tables, TTBR0 off, the early device tree window is gone.
    match paging::ioremap(platform.uart.start, platform.uart.len.min(0x1000)) {
        Ok(va) => match platform.uart_kind {
            platform::UartKind::Pl011 => console::init(va),
            // Mini UART clock: the core clock the firmware fixes for the console (see console::init_aux).
            platform::UartKind::Aux => console::init_aux(va, if platform.soc == platform::Soc::Bcm283x { 250_000_000 } else { 500_000_000 }),
        },
        Err(_) => cpu::park(),
    }
    psci::init(platform.psci);
    cpu::init_idregs();
    cpu::record_midr(0);
    println!("{}", console::rx_mode());
    pi::init(&platform);
    drivers::vcfb::init(&platform);
    timer::set_fallback_frequency(platform.timer_freq);
    println!();
    println!("Pomelo aarch64 kernel, phase 1 (minimal boot; no user mode yet)");
    println!(
        "boot: entered at EL{}, image at {:#x}, device tree at {:#x} ({} bytes), bootargs \"{}\"",
        entry_el, kernel_phys, dtb, dtb_size, platform.bootargs()
    );
    let info = BootInfo { dtb_phys: dtb, dtb_size, kernel_phys, entry_el };

    // Physical memory: everything the tree calls RAM, minus the image, the blob and the tree's reservations.
    let mut reserved = [(0u64, 0u64); platform::MAX_RESERVED + 3 + platform::MAX_CPUS];
    reserved[0] = paging::kernel_phys_range();
    reserved[1] = (dtb, dtb.saturating_add(dtb_size as u64));
    for (slot, r) in reserved[2..].iter_mut().zip(platform.reserved()) {
        *slot = (r.start, r.end());
    }
    let mut nres = 2 + platform.nreserved;
    if let Some(r) = platform.initrd {
        reserved[nres] = (r.start, r.end());
        nres += 1;
    }
    // Spin-table release words live in low RAM, polled by the parked CPUs: their pages are not ours.
    for &a in platform.cpu_release[..platform.ncpus].iter().filter(|&&a| a != 0) {
        reserved[nres] = (a & !0xfff, (a & !0xfff) + 0x1000);
        nres += 1;
    }
    mm::phys::init(platform.memory(), &reserved[..nres]);
    paging::frames_ready();
    let (free, total) = mm::phys::stats();
    println!("mem: {} of {} frames free ({} MiB)", free, total, free * 4096 >> 20);
    if free < 2 * HEAP_INITIAL / 4096 {
        fail(5, "frames+heap", "not enough memory");
    }
    mm::heap::init(HEAP_INITIAL, true);
    mm::phys::refs_init();

    platform.args_from_initrd();
    *platform::CMDLINE.lock() = alloc::string::String::from(platform.bootargs());
    if !platform.bootargs().is_empty() {
        println!("boot: arguments with the initrd flags: \"{}\"", platform.bootargs());
    }
    hardening::init_late(&platform);
    let platform = platform;
    mm::heap::set_enabled(!platform.has_arg("heap.pcpu=0")); // per-CPU free-block cache (mm/shared), on by default
    console::BOOT_TIME.store(platform.has_arg("arm64.boot_time"), core::sync::atomic::Ordering::Relaxed);
    let probe = gic::Probe::from_args(&platform);
    if let Err(why) = gic::init(&platform.gic, platform.timer_virt_irq, probe).and_then(|_| gic::init_cpu()) {
        fail_gic(&platform, &info, why);
    }
    if let Err(why) = timer::init_cpu() {
        fail_gic(&platform, &info, why);
    }
    gic::diag();
    cpu::irq_enable();
    let cpus = match smp::start_all(&platform) {
        Ok(n) => n,
        Err(why) => fail(7, "psci", why),
    };
    println!("smp: {} of {} cpus online", cpus, platform.ncpus);
    cpu::report(cpus);

    selftest::run(&platform, &info);
    // Test hook (off unless the boot argument is there): see mm/kstack.rs.
    mm::kstack::set_test_hook(platform.bootargs().split_ascii_whitespace().any(|w| w.starts_with("arm64.test_kstack")));
    if let Some(a) = platform.bootargs().split_ascii_whitespace().find_map(|w| w.strip_prefix("arm64.test_kstack=boot")) {
        mm::kstack::test_overflow(a.strip_prefix(':').unwrap_or("recurse").as_bytes());
    }

    if platform.initrd.is_some() && !platform.has_arg("arm64.test=reset") {
        user::boot(&platform);
    }
    if platform.has_arg("arm64.test=reset") {
        println!("arm64: resetting through PSCI");
        psci::system_reset()
    }
    println!("arm64: powering off through PSCI");
    psci::system_off()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    cpu::irq_disable();
    unsafe { console::force_unlock() };
    println!("arm64: PANIC on cpu {}: {}", cpu::cpu_id(), info);
    // Frame-pointer backtrace (the kernel is built with force-frame-pointers): resolve with `addr2line -e <elf> -f`.
    let mut fp: u64;
    unsafe { core::arch::asm!("mov {}, x29", out(reg) fp) };
    for _ in 0..24 {
        if fp < 0xffff_0000_0000_0000 || fp & 15 != 0 {
            break;
        }
        let (next, ret) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
        println!("arm64:   backtrace: {:#x}", ret);
        if next <= fp {
            break;
        }
        fp = next;
    }
    println!("arm64: phase 1 FAILED (panic)");
    if console::ready() && cpu::cpu_id() == 0 {
        psci::system_off()
    }
    cpu::park()
}
