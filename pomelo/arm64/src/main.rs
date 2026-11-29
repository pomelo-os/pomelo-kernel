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

mod console;
mod cpu;
mod fdt;
mod gic;
mod mm;
mod platform;
mod psci;
mod selftest;
mod smp;
mod sync;
mod timer;
mod trap;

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
    let base = (paging::EARLY_FDT_VA + (dtb & 0x1f_ffff)) as *const u8;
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

#[unsafe(no_mangle)]
extern "C" fn kmain(dtb: u64, kernel_phys: u64, entry_el: u64) -> ! {
    cpu::set_cpu_id(0);
    paging::set_kernel_phys_base(kernel_phys);

    let (platform, dtb_size) = match early_fdt(dtb) {
        Ok(v) => v,
        Err(e) => early_fail("device tree", Some(e)),
    };
    if let Err(msg) = paging::init(Some(&platform)) {
        early_fail(msg, None);
    }
    // From here on: final page tables, TTBR0 off, the early device tree window is gone.
    match paging::ioremap(platform.uart.start, platform.uart.len.min(0x1000)) {
        Ok(va) => console::init(va),
        Err(_) => cpu::park(),
    }
    psci::init(platform.psci);
    println!();
    println!("Pomelo aarch64 kernel, phase 1 (minimal boot; no user mode yet)");
    println!(
        "boot: entered at EL{}, image at {:#x}, device tree at {:#x} ({} bytes), bootargs \"{}\"",
        entry_el, kernel_phys, dtb, dtb_size, platform.bootargs()
    );
    let info = BootInfo { dtb_phys: dtb, dtb_size, kernel_phys, entry_el };

    // Physical memory: everything the tree calls RAM, minus the image, the blob and the tree's reservations.
    let mut reserved = [(0u64, 0u64); platform::MAX_RESERVED + 2];
    reserved[0] = paging::kernel_phys_range();
    reserved[1] = (dtb, dtb.saturating_add(dtb_size as u64));
    for (slot, r) in reserved[2..].iter_mut().zip(platform.reserved()) {
        *slot = (r.start, r.end());
    }
    mm::phys::init(platform.memory(), &reserved[..2 + platform.nreserved]);
    paging::frames_ready();
    let (free, total) = mm::phys::stats();
    println!("mem: {} of {} frames free ({} MiB)", free, total, free * 4096 >> 20);
    if free < 2 * HEAP_INITIAL / 4096 {
        fail(5, "frames+heap", "not enough memory");
    }
    mm::heap::init(HEAP_INITIAL);

    if let Err(why) = gic::init(&platform.gic, platform.timer_virt_irq).and_then(|_| gic::init_cpu()) {
        fail(6, "gic+timer", why);
    }
    if let Err(why) = timer::init_cpu() {
        fail(6, "gic+timer", why);
    }
    cpu::irq_enable();
    let cpus = match smp::start_all(&platform) {
        Ok(n) => n,
        Err(why) => fail(7, "psci", why),
    };
    println!("smp: {} of {} cpus online", cpus, platform.ncpus);

    selftest::run(&platform, &info);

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
    println!("arm64: phase 1 FAILED (panic)");
    if console::ready() && cpu::cpu_id() == 0 {
        psci::system_off()
    }
    cpu::park()
}
