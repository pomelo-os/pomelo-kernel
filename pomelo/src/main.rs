// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The Pomelo OS kernel – memory-safe, written in Rust, speaking the Linux
//! system call ABI.
//!
//! Boot order matters and is spelled out in [`kmain`].

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
mod console;
mod diag;
#[cfg(feature = "bklprof")]
mod bklprof;
mod acpi;
mod arch;
mod drivers;
mod elf;
mod macho;
mod macho_fixup;
mod macho_parse;
mod darwin_abi;
mod fbcon;
mod errno;
mod fs;
mod mm;
mod pm;
mod net;
mod rng;
mod splash;
mod boottime;
mod bootlog;
mod sync;
mod syscall;
mod task;
mod virt;

use arch::{cpu, gdt, pic, pvh, serial, trap, uefi};
use core::panic::PanicInfo;
use task::ExitStatus;

/// The initial root file system (cpio "newc"), built by the Makefile.
static INITRAMFS: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/build/initramfs.cpio"));

/// Rust entry point of the PVH path, called from `arch::boot` on the boot
/// stack with interrupts disabled and the boot page tables active.
#[unsafe(no_mangle)]
extern "C" fn kmain(start_info: u64) -> ! {
    early_init();
    let boot = unsafe { pvh::parse(start_info) };
    boot_main(boot)
}

/// Rust entry point of the UEFI path: the loader's page tables are active and
/// `handoff` is the physical address of its hand-off block.
#[unsafe(no_mangle)]
extern "C" fn kmain_uefi(handoff: u64) -> ! {
    let entry_tsc = cpu::rdtsc();
    // Own GDT and IDT first: a fault while touching the frame buffer or parsing the hand-off then reports itself
    // (panic text on the early frame buffer and on the serial port) instead of ending in a silent triple fault.
    unsafe {
        gdt::init();
        trap::init();
    }
    // Safety: the loader's hand-off block, reachable through its direct map.
    unsafe { uefi::early_fb(handoff) };
    early_init_uefi();
    arch::earlyfb::mark(1);
    let boot = unsafe { uefi::parse(handoff) };
    serial::early_options(boot.cmdline());
    if let Some(a) = boot.arg("pomelo.splash") {
        boottime::from_loader(a);
    }
    boottime::push_raw(entry_tsc, "kernel-entry");
    // Progress on the screen even if the real console never comes up (see `arch::earlyfb::log`).
    if boot.arg("pomelo.verbose") == Some("1") || boot.arg("pomelo.bootstep") == Some("1") {
        let mut tail = [0u8; 2048];
        let n = console::kmsg_tail(&mut tail);
        arch::earlyfb::set_log(true);
        arch::earlyfb::log(&tail[..n]);
    }
    boottime::BOOTSTEP.store(boot.arg("pomelo.bootstep") == Some("1"), core::sync::atomic::Ordering::Relaxed);
    boot_main(boot)
}

fn early_init() {
    serial::init();
    println!("\nPomelo {} - Rust kernel with a Linux-compatible ABI (x86_64)", env!("CARGO_PKG_VERSION"));

    unsafe {
        gdt::init();
        trap::init();
    }
}

/// `early_init` for the UEFI path (GDT and IDT are already loaded).
fn early_init_uefi() {
    serial::init();
    println!("\nPomelo {} - Rust kernel with a Linux-compatible ABI (x86_64)", env!("CARGO_PKG_VERSION"));
}

/// Everything after the loader-specific part: both entry points produce the same `BootInfo`.
fn boot_main(boot: arch::pvh::BootInfo) -> ! {
    println!("boot: {}, {} memory region(s)", boot.method, boot.nr_regions);
    let t0 = cpu::rdtsc();
    let max_phys = mm::phys::init(boot.regions());
    mm::phys::reserve_low_dma(); // 32 KiB below 16 MiB for an ISA sound card; handed back by the audio driver if there is none
    arch::earlyfb::mark(3);
    arch::earlyfb::pause();
    unsafe { mm::paging::init(max_phys) };
    let t1 = cpu::rdtsc();
    mm::phys::init_full(boot.regions());
    let t2 = cpu::rdtsc();
    println!(
        "phys: direct map {} Mcycles, frame tables {} Mcycles (TSC)",
        t1.wrapping_sub(t0) >> 20,
        t2.wrapping_sub(t1) >> 20
    );
    arch::earlyfb::remap();
    arch::earlyfb::mark(4);
    // The direct map is built from 2 MiB pages, so it reaches the next 2 MiB
    // boundary above `max_phys`; firmware tables placed right after the last
    // usable byte (as QEMU does) are readable through it.  Tables elsewhere
    // are not found yet.
    let direct_map_end = (max_phys + (2 << 20) - 1) & !((2 << 20) - 1);
    let acpi = unsafe { arch::acpi::init(boot.rsdp, direct_map_end) };
    crate::acpi::early(boot.rsdp, direct_map_end);
    arch::earlyfb::mark(5);
    boottime::stamp("memory-map");
    let (_, total) = mm::phys::stats();
    // Kernel heap: an eighth of RAM, between 4 and 64 MiB.
    let heap_size = (total * 4096 / 8).clamp(4 << 20, 64 << 20) & !0xfff;
    mm::heap::init(heap_size, boot.arg("heap.zero") == Some("1"));
    arch::earlyfb::mark(6);
    if boot.arg("earlyfb.halt") == Some("panic") {
        arch::earlyfb::print(format_args!("KERNEL PANIC: earlyfb text test 0123\nsecond line"));
        loop {
            unsafe { core::arch::asm!("cli; hlt") };
        }
    }
    if boot.arg("earlyfb.halt").is_some() {
        // Test knob: stop here so a screendump shows exactly the squares painted so far.
        loop {
            unsafe { core::arch::asm!("cli; hlt") };
        }
    }
    boottime::stamp("heap-up");
    let (free, _) = mm::phys::stats();
    println!(
        "memory: {} MiB usable, {} MiB free, kernel heap {} MiB",
        total * 4 / 1024,
        free * 4 / 1024,
        heap_size >> 20
    );

    // The firmware's own frame buffer (UEFI GOP) is the console display when there is one;
    // device drivers only look for a display of their own if it is missing.
    splash::init(&boot);
    if let Some(mut info) = boot.fb {
        // Test knob: pretend the firmware reported another pixel layout, to exercise the colour
        // conversion paths that QEMU's all-BGRX displays never reach (tools/uefi-test.py checks the result).
        match boot.arg("fb.assume") {
            Some("rgbx") => info.format = arch::handoff::FB_RGBX,
            Some("bitmask") => {
                (info.format, info.red_mask, info.green_mask, info.blue_mask) =
                    (arch::handoff::FB_MASK, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff)
            }
            _ => {}
        }
        match drivers::display::init_boot_fb(&info) {
            Some(fb) => {
                console::attach_display(fb);
                println!("display: firmware frame buffer {}x{} at {:#x}", fb.width, fb.height, fb.phys);
            }
            None => println!("display: unusable firmware frame buffer (format {})", info.format),
        }
    }
    uefi::log();

    let f = cpu::harden();
    let on = |b: bool| if b { "on" } else { "UNAVAILABLE" };
    println!(
        "hardening: W^X on, NX {}, WP {}, SMEP {}, SMAP {}, UMIP {}, user ASLR on",
        on(f.nx),
        on(f.wp),
        on(f.smep),
        on(f.smap),
        on(f.umip)
    );
    arch::spec::init(boot.arg("spec"));
    println!("{}", arch::spec::summary());
    if boot.arg("fbmap") == Some("uc") {
        drivers::display::FB_UNCACHED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("fillcopy").is_some() {
        fs::ramfs::FILL_COPY.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("faultaround") == Some("off") {
        mm::vm::FAULT_AROUND_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(n) = boot.arg("mmra").and_then(|v| v.parse::<u64>().ok()) {
        fs::ramfs::MMAP_MIN_WINDOW.store(n.clamp(1, 256), core::sync::atomic::Ordering::Relaxed);
    }
    arch::xsave::init_bsp(boot.arg("xsave"));
    arch::xsave::init_template();
    if !rng::init() {
        println!("warning: no RDSEED/RDRAND - the random pool is seeded from timing only");
    }

    match acpi {
        Some(a) => {
            println!(
                "acpi: {} CPU(s), local APIC at {:#x}, {} I/O APIC(s), {} IRQ override(s){}",
                a.cpus,
                a.lapic_address,
                a.nr_ioapics,
                a.nr_overrides,
                if a.ecam_base != 0 { ", PCIe ECAM" } else { "" }
            );
            for unit in &a.iommus[..a.nr_iommus] {
                println!(
                    "acpi: IOMMU (Intel VT-d) at {:#x}, segment {}, {}-bit addresses{}",
                    unit.address,
                    unit.segment,
                    a.iommu_address_bits,
                    if unit.include_all { ", all devices".into() } else { alloc::format!(", {} listed device scope(s)", unit.scopes) }
                );
            }
        }
        None => println!("acpi: no usable tables (root pointer at {:#x})", boot.rsdp),
    }

    pic::init();
    boottime::stamp("pre-tsc-calibration");
    pic::start_clock(); // calibrates the TSC against the PIT (about 20 ms)
    boottime::stamp("tsc-calibrated");
    // Prefer the APICs when the firmware describes them; the PIC remains the fallback.
    arch::apic::set_x2apic_policy(boot.arg("x2apic"));
    let apic_on = acpi.is_some_and(|a| unsafe { arch::apic::init(&a) });
    println!("interrupts: {}", if apic_on { "local APIC + I/O APIC" } else { "legacy PIC" });
    if let (true, Some(a)) = (apic_on, acpi) {
        // Console input by interrupt (the timer tick keeps polling as a safety net).
        arch::apic::register(arch::apic::ISA_BASE + 4, fs::tty::poll_input);
        if arch::apic::route_isa(&a, 4) {
            serial::enable_rx_interrupt();
        }
    }
    trap::init_syscall();
    virt::init(boot.arg("kvm"), boot.arg("kvm.verbose")); // SVM/VMX on the boot CPU; the others follow in smp::init
    // Start the application processors (they only idle for now: docs/SMP.md, phase A).
    if let (true, Some(a)) = (apic_on, acpi) {
        let limit = match boot.arg("maxcpus") {
            Some(n) => n.parse::<usize>().unwrap_or(usize::MAX).max(1),
            None if boot.arg("nosmp").is_some() => 1,
            None => usize::MAX,
        };
        let n = unsafe { arch::smp::init(&a, limit) };
        println!("smp: {} cpus online ({} listed by ACPI)", n, a.cpus);
        boottime::stamp("smp-up");
        if n > 1 {
            println!("smp: IPI ping of the other CPUs {}", if arch::smp::ping_all() { "ok" } else { "FAILED" });
        }
    }

    virt::finish(); // /dev/kvm exists only if every CPU enabled the extension
    task::init_cpus(); // the boot CPU's idle stack (permanent: allocated before the leak baseline)

    // Everything allocated from here on must be gone again at shutdown.
    // (Kernel page-table frames are permanent; count the ones that exist already
    // on the same side of the ledger as the final check does.)
    let baseline_frames = mm::phys::stats().0 + mm::paging::kernel_table_frames() + mm::heap::grown_frames();
    let low_dma_released_at_baseline = mm::phys::low_dma_released();
    let entries = fs::ramfs::mount_root(INITRAMFS).expect("cannot unpack the initramfs");
    println!("rootfs: {} entries from a {} KiB initramfs", entries, INITRAMFS.len() / 1024);
    boottime::stamp("initramfs-unpacked");
    // Self-test: with every DMA mapping withheld, devices must be unable to do I/O.
    if boot.arg("iommu.selftest") == Some("withhold") {
        drivers::iommu::withhold_mappings();
    }
    fs::prefetch::boot_args(boot.cmdline());
    drivers::iommu::boot_args(boot.cmdline());
    drivers::drm::early_args(boot.cmdline());
    serial::set_options(boot.cmdline());
    drivers::usb::set_options(boot.cmdline());
    drivers::ps2::set_options(boot.cmdline());
    drivers::devhost::set_selftest(boot.arg("devhost.selftest").is_some());
    drivers::block::set_read_only_all(boot.arg("blk.ro").is_some_and(|v| v != "0"));
    if let Some(us) = boot.arg("idle.poll").and_then(|v| v.parse::<u32>().ok()) {
        task::IDLE_POLL_US.store(us, core::sync::atomic::Ordering::Relaxed); // idle.poll=0: halt at once
    }
    if boot.arg("sched") == Some("rr") {
        task::sched::FAIR.store(false, core::sync::atomic::Ordering::Relaxed); // sched=rr: plain round robin, nice ignored
    }
    drivers::devhost::reserve_from_arg(boot.arg("devhost.reserve"));
    drivers::hda::boot_args(boot.cmdline());
    drivers::ac97::boot_args(boot.cmdline());
    drivers::sb16::boot_args(boot.cmdline());
    drivers::rtc::boot_args(boot.cmdline());
    if boot.arg("pf.selftest").is_some() {
        arch::trap::pf_selftest();
    }
    drivers::i2c::boot_args(boot.cmdline());
    drivers::gpio::boot_args(boot.cmdline());
    drivers::spi::boot_args(boot.cmdline());
    drivers::pci::boot_args(boot.cmdline(), boot.regions());
    drivers::init();
    boottime::stamp("drivers-probed");
    crate::acpi::start(&boot);
    boottime::stamp("acpi-started");
    pm::init(&boot);
    drivers::tpm::late_init(); // TPMs started through ACPI methods need the interpreter
    net::init();
    boottime::stamp("net-init");
    if let (true, Some(a)) = (arch::apic::active(), acpi) {
        arch::apic::register(arch::apic::ISA_BASE + 1, fs::tty::irq1_input);
        if arch::apic::route_isa(&a, 1) {
            drivers::ps2::enable_interrupt();
        }
        if drivers::ps2::has_aux() {
            arch::apic::register(arch::apic::ISA_BASE + 12, fs::tty::irq12_input);
            if arch::apic::route_isa(&a, 12) {
                drivers::ps2::enable_aux_interrupt();
            }
        }
    }
    // `rootdisk=none`: leave the disks alone (benchmarks and tests that mount them themselves).
    if boot.arg("rootdisk") != Some("none") {
        drivers::mount_disk();
    }
    // /dev/vda, /dev/sda, /dev/nvme0n1, ... for every disk found
    boottime::stamp("root-disk-mounted");
    if let Err(e) = fs::ramfs::add_block_devices(&drivers::block::node_names()) {
        println!("dev: cannot create disk nodes (errno {})", e.0);
    }
    if let Err(e) = fs::ramfs::add_block_aliases(&[drivers::lvm::aliases(), drivers::part::aliases()].concat()) {
        println!("dev: cannot create logical volume nodes (errno {})", e.0);
    }
    if boot.arg("usb.selftest") == Some("parse") {
        drivers::usb::selftest();
    }
    drivers::usb::publish_nodes(); // /dev/input/event*, /dev/ttyUSB*, ...
    bootlog::init(boot.arg("pomelo.nolog") == Some("1"), boot.arg("pomelo.panictest").and_then(|v| v.parse().ok()).unwrap_or(0));
    bootlog::hwreport();
    drivers::usb::bt::late_setup(); // Bluetooth controllers that need firmware: the root file system is there now
    drivers::i2c::selftest_args(boot.cmdline());
    drivers::gpio::selftest_args();
    drivers::spi::selftest_args();
    drivers::ahci::boot_args(boot.cmdline());
    drivers::gbe_selftest::boot_args(boot.cmdline());
    drivers::virtio_gpu_selftest::boot_args(boot.cmdline());
    drivers::sdhci::boot_args(boot.cmdline());
    // Destructive write/read-back test of a scratch disk, by block device name.
    if let Some(name) = boot.arg("nvme.selftest") {
        if name == "1" {
            drivers::nvme::model_self_test();
        } else {
            drivers::nvme::self_test(name);
        }
    }

    if let Some(name) = boot.arg("blk.verify") {
        drivers::blkbench::verify(name, boot.arg("blk.force") == Some("1"));
    }
    if let Some(name) = boot.arg("blk.bench") {
        drivers::blkbench::run(name, boot.arg("blk.force") == Some("1"));
    }

    // Read/write self-test of the ext4 driver on a scratch disk: `ext4.selftest=<disk name>[:ro|:crash]`.
    if let Some(spec) = boot.arg("ext4.selftest") {
        fs::ext4::selftest::run(spec);
    }
    if let Some(secs) = boot.arg("stalldump").and_then(|v| v.parse::<u32>().ok()) {
        task::STALL_SECS.store(secs, core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(secs) = boot.arg("dumpat").and_then(|v| v.parse::<u32>().ok()) {
        task::DUMP_AT.store(secs, core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("ktrace").is_some_and(|v| v != "0") {
        diag::kt_init(boot.arg("ktrace").and_then(|v| v.parse::<u64>().ok()).filter(|&v| v > 2).unwrap_or(262144));
        diag::KT_IDLE_ON.store(boot.arg("ktrace") == Some("2"), core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("pomelo.hold").is_some_and(|v| v != "0") {
        PANIC_HOLD.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("diag").is_some_and(|v| v != "0") {
        diag::ON.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(mask) = boot.arg("fastoff").and_then(|v| v.parse::<u64>().ok()) {
        syscall::fast::OFF.store(mask, core::sync::atomic::Ordering::Relaxed);
    }
    if boot.arg("tickfast") == Some("0") || boot.arg("nofast").is_some() {
        task::TICK_QUIET_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Sleeping without the big lock pays off from about 8 CPUs up (docs/lock-scaling/X86-BKL.md 11.9): that is the default;
    // `lfsleep=1` / `lfsleep=0` force it on / off.
    let lf = match boot.arg("lfsleep") {
        Some("1") => true,
        Some("0") => false,
        _ => arch::smp::online() >= 8,
    };
    task::LF_SLEEP.store(lf, core::sync::atomic::Ordering::Relaxed);
    if boot.arg("nofast").is_some() {
        syscall::fast::DISABLED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    let init = boot.arg("init").unwrap_or("/init");
    println!("starting {}\n", init);
    println!("{}", console::sink_report());
    boottime::stamp("init-start");
    splash::set_stage(splash::Stage::Desktop);
    let status = match task::run_init(init) {
        Ok(status) => status,
        Err(e) if e.0 == 2 && !drivers::ROOT_MOUNTED.load(core::sync::atomic::Ordering::Relaxed) => {
            if drivers::part::TRUNCATED_MEDIUM.load(core::sync::atomic::Ordering::Relaxed) {
                panic!("cannot start {}: no root file system - the installation medium is truncated (cut-off copy): re-copy it and verify the sha256", init)
            }
            panic!("cannot start {}: errno 2 and no root file system was found on any disk or partition (see the 'disk:' lines above)", init)
        }
        Err(e) => panic!("cannot start {}: errno {}", init, e.0),
    };

    syscall::reset_state();
    splash::control(if task::reboot_action() == task::RebootAction::Restart { b"restart" } else { b"shutdown" });
    let restarting = task::reboot_action() == task::RebootAction::Restart;
    bootlog::shutdown();
    fs::mount::shutdown();
    let _ = fs::mount::sync_all();
    fs::ramfs::unmount_root();
    pm::shutdown();
    crate::acpi::shutdown(!restarting);
    drivers::shutdown();
    bootlog::release_report();
    // (frames the heap grew into are in use by design, count them on the same side as the page tables)
    let free_frames = mm::phys::stats().0 + mm::paging::kernel_table_frames() + mm::heap::grown_frames();
    let heap_used = mm::heap::used();
    // (the ISA DMA buffer reserved at boot may have been handed back after the baseline: those frames were not in it)
    let baseline_frames = baseline_frames + (mm::phys::low_dma_released() - low_dma_released_at_baseline);
    let leaked = free_frames != baseline_frames || heap_used != 0;
    println!("\npomelo: init exited: {:?}", status);
    println!(
        "pomelo: {} frames free (baseline {}), kernel heap {} bytes in use{}",
        free_frames,
        baseline_frames,
        heap_used,
        if leaked { "  ** LEAK **" } else { " - no leaks" }
    );
    if diag::on() {
        println!("{}{}", diag::hold_text(), drivers::usb::stats_text());
    }
    println!("pomelo: uptime {} ticks ({} Hz), powering off", pic::ticks(), pic::HZ);
    if task::reboot_action() == task::RebootAction::Restart {
        println!("pomelo: restarting");
        crate::acpi::restart();
    }
    crate::acpi::power_off(status == ExitStatus::Exited(0) && !leaked, false)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Several CPUs can panic at once (a stuck big lock makes all waiters give up together): only the first one reports,
    // the others stop, so the screen shows one readable message instead of interleaved copies.
    if !sync::debug::claim_panic() {
        arch::cpu::halt_forever();
    }
    // `pomelo.hold=1`: keep the screen as it is (no splash wipe), and never power off.
    if !PANIC_HOLD.load(core::sync::atomic::Ordering::Relaxed) {
        splash::on_panic();
    }
    arch::earlyfb::set_log(false);
    arch::earlyfb::clear_text();
    arch::earlyfb::print(format_args!("KERNEL PANIC: {}\n", info));
    console::_print_panic(format_args!("\n*** KERNEL PANIC ***\n{}\n", info));
    // The last log lines, so that a photo of the screen shows what led up to it.
    let mut tail = [0u8; 1200];
    let n = console::kmsg_tail(&mut tail);
    if let Ok(t) = core::str::from_utf8(&tail[..n]) {
        // The text area of the early frame buffer has 16 rows and does not scroll: panic message (2 rows), then the newest log.
        let mut lines = t.lines().rev().take(13).collect::<alloc::vec::Vec<_>>();
        lines.reverse();
        for l in lines.iter().skip(if n == tail.len() { 1 } else { 0 }) {
            arch::earlyfb::print(format_args!("{}\n", l));
        }
    }
    bootlog::panic_dump(format_args!("{}", info));
    arch::earlyfb::print(format_args!("(log on the stick: \\POMELO.LOG; photograph this screen: docs/REALHW.md)\n"));
    if PANIC_HOLD.load(core::sync::atomic::Ordering::Relaxed) {
        arch::earlyfb::print(format_args!("(pomelo.hold: halted, power off disabled)\n"));
        arch::cpu::halt_forever();
    }
    crate::acpi::power_off(false, true)
}

/// `pomelo.hold=1` on the kernel command line: a panic keeps the screen and halts (also in a virtual machine).
pub static PANIC_HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
