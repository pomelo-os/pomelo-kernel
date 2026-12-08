// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The phase 1 self-test: one line per item of docs/arm64.md, then `arm64: phase 1 ok`.
//! tools/arm64-test.py checks these lines; a failing check names itself and the machine powers off.

use crate::mm::{heap, paging, phys};
use crate::platform::{Gic, Platform, PsciMethod};
use crate::{BootInfo, cpu, fail, gic, println, psci, smp, timer, trap};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

unsafe extern "C" {
    static vectors: u8;
    static __boot_stack: u8;
    static __boot_stack_top: u8;
    static __bss_start: u8;
    static __bss_end: u8;
    static early_l0_id: u8;
    fn probe_read(addr: u64) -> u64;
    fn probe_write(addr: u64, byte: u64) -> u64;
    fn probe_brk() -> u64;
    fn probe_fault();
    fn probe_exec(addr: u64) -> u64;
    fn probe_exec_fault();
}

macro_rules! check {
    ($step:expr, $name:expr, $cond:expr, $why:expr) => {
        if !$cond {
            fail($step, $name, $why);
        }
    };
}

/// (ESR, FAR) of the fault if the access faulted.
fn fault_of(f: impl FnOnce() -> u64, recover: u64, show: bool) -> Option<(u64, u64)> {
    trap::expect_fault(recover, show);
    let faulted = f() != 0;
    trap::expect_none();
    faulted.then(|| (trap::LAST_ESR.load(Ordering::Relaxed), trap::LAST_FAR.load(Ordering::Relaxed)))
}

fn read_fault(addr: u64) -> Option<(u64, u64)> {
    fault_of(|| unsafe { probe_read(addr) }, probe_fault as *const () as u64, false)
}

fn write_fault(addr: u64) -> Option<(u64, u64)> {
    fault_of(|| unsafe { probe_write(addr, 0x5a) }, probe_fault as *const () as u64, false)
}

fn exec_fault(addr: u64) -> Option<(u64, u64)> {
    fault_of(|| unsafe { probe_exec(addr) }, probe_exec_fault as *const () as u64, false)
}

fn ec(esr: u64) -> u64 {
    esr >> 26 & 0x3f
}

/// A permission fault of the given class (0x25 data abort, 0x21 instruction abort), on a write or not?
fn is_permission(f: Option<(u64, u64)>, class: u64, addr: u64, write: bool) -> bool {
    matches!(f, Some((esr, far)) if ec(esr) == class && esr & 0x3c == 0x0c && far == addr
        && (class != 0x25 || (esr >> 6 & 1 == 1) == write))
}

fn is_translation(f: Option<(u64, u64)>, addr: u64) -> bool {
    matches!(f, Some((esr, far)) if ec(esr) == 0x25 && esr & 0x3c == 0x04 && far == addr)
}

/// `ret`, in writable memory: must not be executable.
static mut DATA_CODE: [u32; 2] = [0xd65f_03c0, 0xd65f_03c0];
static RODATA_BYTE: u8 = 0x42;

fn boot(info: &BootInfo) {
    const N: u32 = 1;
    const NAME: &str = "boot";
    check!(N, NAME, info.entry_el == 1 || info.entry_el == 2, "entered at an unexpected exception level");
    check!(N, NAME, cpu::current_el() == 1, "not running at EL1");
    check!(N, NAME, crate::sysreg_read!("spsel") & 1 == 1, "not on SP_EL1");
    // The Image header as loaded: magic at 56, image_size at 16.
    let (kstart, _, _, kend) = paging::kernel_layout();
    let head = unsafe { core::slice::from_raw_parts(kstart as *const u8, 64) };
    check!(N, NAME, &head[56..60] == b"ARM\x64", "Image header magic missing");
    let size = u64::from_le_bytes(head[16..24].try_into().unwrap());
    check!(N, NAME, (kstart == paging::KERNEL_VMA || crate::kaslr::active()) && kstart & 0x1f_ffff == 0 && size == kend - kstart, "Image header size is wrong");
    // 2 MiB boundary on QEMU virt / UEFI; the Raspberry Pi firmware loads at 0x80000 (4 KiB pages then, boot.S).
    check!(N, NAME, info.kernel_phys & 0xfff == 0, "image is not page aligned");
    check!(N, NAME, info.dtb_phys != 0 && info.dtb_size >= 40, "no device tree pointer in x0");
    // Stack: the frame of this function is inside the boot stack.
    let sp = &info as *const _ as u64;
    let (lo, hi) = (&raw const __boot_stack as u64, &raw const __boot_stack_top as u64);
    check!(N, NAME, sp >= lo && sp < hi, "not on the boot stack");
    // BSS: the last page of the early identity table is only ever written at one or two entries by boot.S;
    // any other non-zero word means .bss was not cleared.
    let l0 = unsafe { core::slice::from_raw_parts(&raw const early_l0_id as *const u64, 512) };
    check!(N, NAME, l0.iter().filter(|&&e| e != 0).count() == 1, ".bss was not cleared");
    let bss = (&raw const __bss_end as u64) - (&raw const __bss_start as u64);
    println!(
        "arm64: selftest 1/8 boot: ok (Image header, entry at EL{} now EL1h, x0 device tree {:#x} kept, image at {:#x}, {} KiB bss cleared, boot stack)",
        info.entry_el, info.dtb_phys, info.kernel_phys, bss >> 10
    );
}

fn uart_fdt(p: &Platform, info: &BootInfo) {
    const N: u32 = 2;
    const NAME: &str = "uart+fdt";
    // Parse the blob again, this time through the direct map; the result must be the same.
    let (dtb, size) = (info.dtb_phys, info.dtb_size as u64);
    let in_ram = p.memory().iter().filter_map(paging::usable).any(|(s, e)| dtb >= s && dtb + size <= e);
    check!(N, NAME, in_ram, "the device tree blob is not in RAM");
    let blob = unsafe { core::slice::from_raw_parts(paging::phys_to_virt(dtb) as *const u8, size as usize) };
    let again = crate::fdt::Fdt::new(blob).and_then(|f| crate::platform::probe(&f));
    let Ok(mut q) = again else { fail(N, NAME, "second parse of the device tree failed") };
    q.args_from_initrd(); // the same additions the boot made
    check!(
        N, NAME,
        q.uart == p.uart && q.gic == p.gic && q.memory() == p.memory() && q.cpus() == p.cpus()
            && q.timer_virt_irq == p.timer_virt_irq && q.psci == p.psci && q.bootargs() == p.bootargs(),
        "second parse of the device tree differs"
    );
    let ram: u64 = p.memory().iter().map(|r| r.len).sum();
    println!(
        "arm64: selftest 2/8 uart+fdt: ok ({} at {:#x} from {}; ram {} MiB in {} region(s) at {:#x}; {} cpu(s); gic v{}; timer irq {}; psci {}; {} reserved range(s))",
        match p.uart_kind { crate::platform::UartKind::Pl011 => "pl011", crate::platform::UartKind::Aux => "mini-uart" },
        p.uart.start,
        if p.uart_is_stdout { "/chosen/stdout-path" } else { "the first pl011 node" },
        ram >> 20,
        p.nmem,
        p.mem[0].start,
        p.ncpus,
        match p.gic { Gic::Local { .. } => 1, Gic::V2 { .. } => 2, Gic::V3 { .. } => 3 },
        p.timer_virt_irq,
        match p.psci { Some(PsciMethod::Hvc) => "hvc", Some(PsciMethod::Smc) => "smc", None => "absent" },
        p.nreserved,
    );
    if p.cpus_dropped > 0 || p.mem_dropped > 0 {
        println!(
            "arm64: note: the device tree has {} more cpu(s) and {} more memory region(s) than phase 1 uses (limits: {} cpus, {} regions)",
            p.cpus_dropped, p.mem_dropped, crate::platform::MAX_CPUS, crate::platform::MAX_MEM
        );
    }
}

fn exceptions() {
    const N: u32 = 3;
    const NAME: &str = "vectors";
    check!(N, NAME, crate::sysreg_read!("vbar_el1") == &raw const vectors as u64, "VBAR_EL1 is not the vector table");
    // A BRK instruction.
    let brk = fault_of(|| unsafe { probe_brk() }, probe_fault as *const () as u64, false);
    check!(N, NAME, matches!(brk, Some((esr, _)) if ec(esr) == 0x3c && esr & 0xffff == 0x504d), "BRK was not caught");
    let brk_elr = trap::LAST_ELR.load(Ordering::Relaxed);
    check!(N, NAME, brk_elr == probe_brk as *const () as u64, "BRK: wrong ELR");
    // A read of an unmapped address, with the dump on the console.
    const BAD: u64 = 0xffff_fe00_dead_b000;
    println!("arm64: deliberate fault: reading {:#x}", BAD);
    let f = fault_of(|| unsafe { probe_read(BAD) }, probe_fault as *const () as u64, true);
    check!(N, NAME, is_translation(f, BAD), "the read of an unmapped address was not caught as a translation fault");
    check!(N, NAME, trap::LAST_ELR.load(Ordering::Relaxed) == probe_read as *const () as u64, "data abort: wrong ELR");
    println!(
        "arm64: selftest 3/8 vectors: ok (VBAR_EL1 set; BRK caught, ESR {:#x}; data abort caught and dumped, ESR {:#x} FAR {:#x}; both resumed)",
        brk.unwrap().0, f.unwrap().0, f.unwrap().1
    );
}

fn mmu(p: &Platform, info: &BootInfo) {
    const N: u32 = 4;
    const NAME: &str = "mmu";
    let sctlr = crate::sysreg_read!("sctlr_el1");
    let tcr = crate::sysreg_read!("tcr_el1");
    check!(N, NAME, sctlr & 1 == 1, "SCTLR_EL1.M is off");
    check!(N, NAME, sctlr & (1 << 19) != 0, "SCTLR_EL1.WXN is off");
    check!(N, NAME, tcr & 0x3f == 16 && tcr >> 16 & 0x3f == 16, "not 48-bit virtual addresses");
    check!(N, NAME, tcr >> 14 & 3 == 0 && tcr >> 30 & 3 == 2, "not the 4 KiB granule");
    check!(N, NAME, tcr & (1 << 7) != 0, "TTBR0 walks are still enabled");
    check!(N, NAME, crate::sysreg_read!("ttbr1_el1") & 0xffff_ffff_f000 == paging::KERNEL_TTBR1.load(Ordering::Relaxed), "TTBR1");

    // The tables themselves.
    let a = paging::audit();
    check!(N, NAME, a.writable_exec == 0, "a mapping is writable and executable");
    check!(N, NAME, a.exec > 0 && a.exec_outside_text == 0, "something outside the kernel text is executable");
    check!(N, NAME, a.device > 0 && a.device_exec == 0, "device memory is executable");
    check!(N, NAME, a.user == 0, "a kernel mapping is accessible from EL0");
    let ram: u64 = p.memory().iter().filter_map(paging::usable).map(|(s, e)| e - s).sum();
    check!(N, NAME, a.direct_bytes == ram, "the direct map does not cover exactly the RAM");

    // And what the CPU makes of them.
    let (vstart, vtext_end, vro_end, vend) = paging::kernel_layout();
    let text = vstart + 0x40; // inside the Image header
    let rodata = &raw const RODATA_BYTE as u64;
    let data = &raw const DATA_CODE as u64;
    check!(N, NAME, rodata >= vtext_end && rodata < vro_end && data >= vro_end && data < vend, "section layout");
    check!(N, NAME, read_fault(text).is_none() && read_fault(rodata).is_none(), "kernel text or rodata is unreadable");
    check!(N, NAME, is_permission(write_fault(text), 0x25, text, true), "kernel text is writable");
    check!(N, NAME, is_permission(write_fault(rodata), 0x25, rodata, true), "kernel rodata is writable");
    check!(N, NAME, write_fault(data).is_none(), "kernel data is not writable");
    unsafe { core::ptr::write_volatile(&raw mut DATA_CODE[0], 0xd65f_03c0) };
    check!(N, NAME, is_permission(exec_fault(data), 0x21, data, false), "kernel data is executable");
    // Direct map: RAM reads and writes, never executes; the alias of the kernel text is read-only.
    let frame = phys::alloc_frame().unwrap_or_else(|| fail(N, NAME, "no frame"));
    let dm = paging::phys_to_virt(frame);
    unsafe { core::ptr::write_volatile(dm as *mut u32, 0xd65f_03c0) };
    check!(N, NAME, write_fault(dm + 8).is_none() && read_fault(dm + 8).is_none(), "direct map of RAM is not read-write");
    check!(N, NAME, is_permission(exec_fault(dm), 0x21, dm, false), "direct map of RAM is executable");
    phys::free_frame(frame);
    let alias = paging::phys_to_virt(info.kernel_phys) + 0x40;
    check!(N, NAME, read_fault(alias).is_none(), "direct-map alias of the kernel text is unreadable");
    check!(N, NAME, is_permission(write_fault(alias), 0x25, alias, true), "direct-map alias of the kernel text is writable");
    // Device memory (the UART registers): mapped, not executable.
    let uart = paging::MMIO_BASE;
    check!(N, NAME, matches!(paging::lookup(uart), Some((e, 3)) if e >> 2 & 7 == 1), "the UART is not mapped as device memory");
    check!(N, NAME, is_permission(exec_fault(uart), 0x21, uart, false), "device memory is executable");
    // Gone: the identity map (TTBR0), the early device tree window, physical addresses of devices.
    for gone in [info.kernel_phys + 0x40, paging::early_fdt_va(), paging::phys_to_virt(p.uart.start), 0] {
        check!(N, NAME, is_translation(read_fault(gone), gone), "an address that must not be mapped is readable");
    }
    println!(
        "arm64: selftest 4/8 mmu: ok (4K granule, 48-bit VA, kernel at {:#x} via TTBR1, WXN on, TTBR0 off; text RX / rodata R / data RW enforced by faults; {} MiB direct map NX ({} x 1G, {} x 2M blocks); {} device pages NX; 0 W+X of {} leaves)",
        vstart, a.direct_bytes >> 20, a.blocks_1g, a.blocks_2m, a.device, a.pages_4k + a.blocks_2m + a.blocks_1g
    );
}

fn memory() {
    const N: u32 = 5;
    const NAME: &str = "frames+heap";
    let (free0, total) = phys::stats();
    // Frames: distinct, zeroed, writable; zeroed again after being dirtied and freed.
    let mut frames = [0u64; 64];
    for f in frames.iter_mut() {
        *f = phys::alloc_frame().unwrap_or_else(|| fail(N, NAME, "alloc_frame failed"));
        let page = unsafe { core::slice::from_raw_parts_mut(paging::phys_to_virt(*f) as *mut u64, 512) };
        check!(N, NAME, page.iter().all(|&w| w == 0), "a frame was not zeroed");
        page.fill(*f ^ 0x5555_aaaa_5555_aaaa);
    }
    for (i, f) in frames.iter().enumerate() {
        check!(N, NAME, !frames[..i].contains(f) && !phys::is_free(*f), "a frame was handed out twice");
        let page = unsafe { core::slice::from_raw_parts(paging::phys_to_virt(*f) as *const u64, 512) };
        check!(N, NAME, page.iter().all(|&w| w == *f ^ 0x5555_aaaa_5555_aaaa), "frame contents changed");
    }
    check!(N, NAME, phys::stats().0 == free0 - 64, "free count after alloc");
    for f in frames {
        phys::free_frame(f);
    }
    check!(N, NAME, phys::stats().0 == free0, "free count after free");
    let again = phys::alloc_frame().unwrap_or_else(|| fail(N, NAME, "alloc_frame failed"));
    check!(N, NAME, frames.contains(&again), "a freed frame was not reused");
    let page = unsafe { core::slice::from_raw_parts(paging::phys_to_virt(again) as *const u64, 512) };
    check!(N, NAME, page.iter().all(|&w| w == 0), "a reused frame was not zeroed");
    phys::free_frame(again);
    let run = phys::alloc_contiguous(32).unwrap_or_else(|| fail(N, NAME, "alloc_contiguous failed"));
    check!(N, NAME, (0..32).all(|i| !phys::is_free(run + i * 4096)), "contiguous run");
    for i in 0..32 {
        phys::free_frame(run + i * 4096);
    }
    check!(N, NAME, phys::stats().0 == free0, "free count after contiguous");

    // Heap (src/mm/heap.rs of the x86_64 kernel).
    let used0 = heap::used();
    let grown0 = heap::grown_frames();
    {
        let b = Box::new(0x1234_5678_9abc_def0u64);
        let mut v: Vec<u64> = Vec::new();
        for i in 0..100_000u64 {
            v.push(i * i);
        }
        let sum = v.iter().fold(0u64, |a, &x| a.wrapping_add(x));
        let mut map = BTreeMap::new();
        for i in 0..1000u32 {
            map.insert(i.wrapping_mul(2_654_435_761), i);
        }
        let mut s = String::new();
        for i in 0..100 {
            s.push_str(if i % 2 == 0 { "pomelo " } else { "arm64 " });
        }
        check!(N, NAME, *b == 0x1234_5678_9abc_def0 && sum == 333_328_333_350_000, "heap data is wrong");
        check!(N, NAME, map.len() == 1000 && map.values().map(|&v| v as u64).sum::<u64>() == 499_500, "BTreeMap");
        check!(N, NAME, s.len() == 650 && heap::used() > used0 + 800_000, "heap accounting");
        // Larger than the initial heap: it must grow from the frame allocator (slow under emulation: full mode only).
        if full() {
            let big: Vec<u8> = alloc::vec![0xa5; 6 << 20];
            check!(N, NAME, big.iter().step_by(4096).all(|&b| b == 0xa5), "big allocation");
            check!(N, NAME, heap::grown_frames() >= grown0 + (6 << 20) / 4096, "the heap did not grow");
        }
    }
    check!(N, NAME, heap::used() == used0, "heap memory was not returned");
    let (free1, _) = phys::stats();
    println!(
        "arm64: selftest 5/8 frames+heap: ok ({} of {} frames free; 64 frames + 32 contiguous allocated, zeroed, freed; heap Box/Vec/BTreeMap/String, grew by {} frames, {} bytes in use)",
        free1, total, heap::grown_frames() - grown0, heap::used()
    );
}

/// `arm64.selftest=full`: the slow checks too (the default boot keeps only what costs next to nothing).
fn full() -> bool {
    crate::platform::CMDLINE.lock().split_ascii_whitespace().any(|w| w == "arm64.selftest=full")
}

fn interrupts(p: &Platform) {
    const N: u32 = 6;
    const NAME: &str = "gic+timer";
    let want = match p.gic { Gic::Local { .. } => 1, Gic::V2 { .. } => 2, Gic::V3 { .. } => 3 };
    check!(N, NAME, gic::version() == want, "GIC version");
    check!(N, NAME, cpu::irqs_enabled(), "IRQs are masked");
    // A software generated interrupt to ourselves.
    let sgi0 = gic::SGI_COUNT[0].load(Ordering::Relaxed);
    gic::send_self_sgi();
    let deadline = timer::deadline_ms(2000);
    while gic::SGI_COUNT[0].load(Ordering::Relaxed) == sgi0 && timer::now() < deadline {
        core::hint::spin_loop();
    }
    check!(N, NAME, gic::SGI_COUNT[0].load(Ordering::Relaxed) == sgi0 + 1, "the SGI was not delivered exactly once");
    // The periodic tick: it has been running since the timer was started, so the ticks that already happened count
    // (3 by default, 10 with `arm64.selftest=full`: waits for them), and there must be no more than the elapsed time allows.
    let want_ticks: u64 = if full() { 10 } else { 3 };
    let freq = timer::frequency();
    let deadline = timer::deadline_ms(5000);
    while timer::ticks(0) < want_ticks && timer::now() < deadline {
        cpu::wfi();
    }
    let (ticks, elapsed) = (timer::ticks(0), timer::now() - timer::started());
    check!(N, NAME, ticks >= want_ticks, "the timer does not tick");
    check!(N, NAME, ticks <= elapsed / (freq / timer::HZ) + 1, "the timer ticks too fast");
    check!(N, NAME, gic::UNEXPECTED_COUNT.load(Ordering::Relaxed) == 0, "an interrupt nobody asked for arrived");
    println!(
        "arm64: selftest 6/8 gic+timer: ok (GICv{}, {} interrupt lines; SGI {} delivered; virtual timer irq {} at {} Hz: {} ticks in {} ms, counter {} Hz)",
        want, gic::lines(), gic::TEST_SGI, p.timer_virt_irq, timer::HZ, ticks, elapsed * 1000 / freq, freq
    );
}

fn power(p: &Platform) {
    const N: u32 = 7;
    const NAME: &str = "psci";
    // Raspberry Pi 3 / 4 firmware offers no PSCI: CPUs start through the spin table, power goes through the PM block.
    let spin = p.cpu_release[1..p.ncpus].iter().any(|&a| a != 0);
    let (method, major, minor) = match psci::method() {
        Some(m) => {
            let Some((major, minor)) = psci::version() else { fail(N, NAME, "PSCI_VERSION failed") };
            check!(N, NAME, (major, minor) >= (0, 2), "PSCI older than 0.2");
            (Some(m), major, minor)
        }
        None if spin || p.ncpus == 1 => (None, 0, 0),
        None => fail(N, NAME, "no /psci node in the device tree"),
    };
    // Bonus: the secondary CPUs run and take their own timer interrupts.
    let online = smp::online();
    check!(N, NAME, online == p.ncpus, "not every CPU of the device tree is online");
    let before: [u64; crate::platform::MAX_CPUS] = core::array::from_fn(timer::ticks);
    let deadline = timer::deadline_ms(5000);
    while (1..online).any(|c| timer::ticks(c) < before[c] + 3) && timer::now() < deadline {
        cpu::wfi();
    }
    check!(N, NAME, (1..online).all(|c| timer::ticks(c) >= before[c] + 3), "a secondary CPU takes no timer interrupts");
    let cpus = match online {
        1 => alloc::format!("single cpu, CPU_ON not exercised; {} of {} cpu(s) online", online, p.ncpus),
        _ if method.is_none() => alloc::format!("{} of {} cpu(s) online via the spin table, each ticking", online, p.ncpus),
        _ => alloc::format!("{} of {} cpu(s) online via CPU_ON, each ticking", online, p.ncpus),
    };
    match method {
        Some(m) => println!(
            "arm64: selftest 7/8 psci: ok (PSCI {}.{} over {}; {}; SYSTEM_OFF / SYSTEM_RESET are called next and checked by tools/arm64-test.py)",
            major, minor,
            match m { PsciMethod::Hvc => "hvc", PsciMethod::Smc => "smc" },
            cpus
        ),
        None => println!("arm64: selftest 7/8 psci: ok (no PSCI in the device tree; {}; power off / reset through the BCM2835 PM watchdog)", cpus),
    }
}

pub fn run(p: &Platform, info: &BootInfo) {
    boot(info);
    uart_fdt(p, info);
    exceptions();
    mmu(p, info);
    memory();
    interrupts(p);
    power(p);
    println!("arm64: selftest 8/8 summary: ok (items 1-7 passed on cpu 0, {} cpu(s) online)", smp::online());
    println!("arm64: phase 1 ok");
}
