// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Symmetric multiprocessing, phase A: discover the processors listed by the ACPI MADT, start every application
//! processor (AP) with the INIT-SIPI-SIPI sequence through a real-mode trampoline, give each its own GDT, TSS,
//! IST stacks, kernel stack and `%gs`-based per-CPU block, run its local APIC timer, and park it in a halt loop
//! that wakes for interrupts and IPIs.  All scheduling and kernel work stays on the boot CPU (see docs/SMP.md).

use super::acpi::{Info, MAX_CPUS};
use super::{apic, cpu, gdt, trap};
use crate::mm::{paging, phys};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Physical page of the real-mode start-up code (SIPI vector 0x08).  Below 1 MiB, outside the frames the
/// allocator hands out (it starts at 1 MiB).
const TRAMP_PHYS: u64 = 0x8000;
const TIMER_VECTOR: u8 = 240;
const IPI_VECTOR: u8 = 241;
const KSTACK_SIZE: usize = 32 * 1024;

core::arch::global_asm!(
    r#"
    .section .text
    .balign 16
    .global tramp_start
tramp_start:
    .code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    lgdtl {T} + (tramp_gdtp - tramp_start)
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $({T} + (tramp_pm - tramp_start))
    .code32
tramp_pm:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movl %cr4, %eax
    orl $0x20, %eax                 /* PAE */
    movl %eax, %cr4
    movl {T} + (tramp_cr3 - tramp_start), %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl $0x900, %eax                /* LME | NXE */
    wrmsr
    movl %cr0, %eax
    orl $0x80010001, %eax           /* PG | WP | PE */
    movl %eax, %cr0
    ljmpl $0x18, $({T} + (tramp_lm - tramp_start))
    .code64
tramp_lm:
    movq {T} + (tramp_stack - tramp_start), %rsp
    movq {T} + (tramp_entry - tramp_start), %rax
    xorl %ebp, %ebp
    jmp *%rax
    .balign 8
tramp_gdt:
    .quad 0
    .quad 0x00CF9A000000FFFF        /* 0x08 32-bit code */
    .quad 0x00CF92000000FFFF        /* 0x10 data */
    .quad 0x00AF9A000000FFFF        /* 0x18 64-bit code */
tramp_gdtp:
    .word 31
    .long {T} + (tramp_gdt - tramp_start)
    .balign 8
    .global tramp_params
tramp_params:
tramp_cr3:   .quad 0
tramp_stack: .quad 0
tramp_entry: .quad 0
    .global tramp_end
tramp_end:
    .code64
"#,
    T = const TRAMP_PHYS,
    options(att_syntax)
);

unsafe extern "C" {
    static tramp_start: u8;
    static tramp_params: u8;
    static tramp_end: u8;
}

/// Logical CPUs that have reached their idle loop (the boot CPU counts).
static ONLINE: AtomicUsize = AtomicUsize::new(1);
static PRESENT: AtomicUsize = AtomicUsize::new(1);
static AP_UP: AtomicBool = AtomicBool::new(false);
static TIMER_COUNT: AtomicU32 = AtomicU32::new(0);
static APIC_IDS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static IPIS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Per-CPU address of the CPU's `CpuArea`, for the AP that is being started.
static AP_AREA: AtomicU64 = AtomicU64::new(0);
static AP_ID: AtomicUsize = AtomicUsize::new(0);
/// ACPI processor uids by logical CPU (for the local NMI pins).
static AP_UID: AtomicU32 = AtomicU32::new(0);
/// Configuration the application processors copy: ACPI info for the NMI wiring.
/// What is needed to start an AP again after a system sleep: (apic id, area, kernel stack top, acpi uid) by logical CPU.
static AP_REC: crate::sync::RacyCell<[(u32, u64, u64, u32); MAX_CPUS]> = crate::sync::RacyCell::new([(0, 0, 0, 0); MAX_CPUS]);
static AP_INFO: crate::sync::RacyCell<Option<Info>> = crate::sync::RacyCell::new(None);

pub fn online() -> usize {
    ONLINE.load(Ordering::Acquire)
}

pub fn present() -> usize {
    PRESENT.load(Ordering::Relaxed)
}

/// Per-CPU statistics for `/proc/smp`: (apic id, timer ticks, IPIs received).
pub fn stats(cpu: usize) -> (u32, u64, u64) {
    (APIC_IDS[cpu].load(Ordering::Relaxed), TICKS[cpu].load(Ordering::Relaxed), IPIS[cpu].load(Ordering::Relaxed))
}

fn timer_irq() {
    TICKS[gdt::cpu_id()].fetch_add(1, Ordering::Relaxed);
}

fn ipi_irq() {
    IPIS[gdt::cpu_id()].fetch_add(1, Ordering::Relaxed);
}

fn udelay(us: u64) {
    let span = crate::drivers::tsc_hz() / 1_000_000 * us;
    let t0 = cpu::rdtsc();
    while cpu::rdtsc().wrapping_sub(t0) < span {
        core::hint::spin_loop();
    }
}

/// Rust entry of an application processor, reached from the trampoline in 64-bit mode on its own stack with
/// the trampoline's temporary page tables loaded.
extern "C" fn ap_main() -> ! {
    // Safety: boot-time CPU setup; the area was filled by the boot CPU and lives forever.
    unsafe {
        cpu::enable_global_pages();
        cpu::write_cr3(paging::kernel_root());
        cpu::harden();
        super::spec::per_cpu();
        super::xsave::init_ap();
        gdt::load_area(AP_AREA.load(Ordering::Acquire) as *mut gdt::CpuArea);
    }
    trap::load_idt();
    trap::init_syscall();
    apic::enable_local();
    if let Some(info) = unsafe { (*AP_INFO.get()).as_ref() } {
        apic::program_nmi(info, AP_UID.load(Ordering::Relaxed));
    }
    apic::start_timer(TIMER_VECTOR, TIMER_COUNT.load(Ordering::Relaxed));
    crate::virt::init_ap();
    let id = AP_ID.load(Ordering::Relaxed);
    APIC_IDS[id].store(apic::local_id(), Ordering::Relaxed);
    ONLINE.fetch_add(1, Ordering::AcqRel);
    AP_UP.store(true, Ordering::Release);
    // Phase B: the scheduler's idle loop (waits until the boot CPU has started the first thread).
    crate::task::ap_idle()
}

/// Send a fixed-delivery IPI with `vector` to logical CPU `cpu`.
pub fn send_vector(cpu: usize, vector: u8) {
    apic::send_ipi(APIC_IDS[cpu].load(Ordering::Relaxed), apic::ICR_FIXED | vector as u32);
}

/// Send an NMI to logical CPU `cpu` (diagnostics: where is it?).
pub fn send_nmi(cpu: usize) {
    apic::send_ipi(APIC_IDS[cpu].load(Ordering::Relaxed), 0x400 | apic::ICR_ASSERT);
}

/// Wake an idle CPU so that it looks at the run queue (the IPI itself does nothing else).
pub fn send_resched(cpu: usize) {
    send_vector(cpu, IPI_VECTOR);
}

/// Build the temporary page tables the trampoline runs on: the kernel's upper half plus an identity map of the
/// first 2 MiB.  All three frames must lie below 4 GiB (loaded into CR3 from 32-bit mode).
fn trampoline_tables() -> Option<[u64; 3]> {
    // The root is loaded into CR3 from 32-bit code: it must lie below 4 GiB (the general allocator prefers memory above).
    let pml4 = phys::alloc_frame_below(phys::DMA32_LIMIT)?;
    let (pdpt, pd) = (phys::alloc_frame()?, phys::alloc_frame()?);
    // Safety: freshly allocated frames, reached through the direct map; the kernel root is a valid table.
    unsafe {
        let kroot = paging::phys_to_virt(paging::kernel_root()) as *const u64;
        let t = paging::phys_to_virt(pml4) as *mut u64;
        for i in 256..512 {
            t.add(i).write(kroot.add(i).read());
        }
        t.write(pdpt | 3);
        (paging::phys_to_virt(pdpt) as *mut u64).write(pd | 3);
        (paging::phys_to_virt(pd) as *mut u64).write(0x83); // 2 MiB identity page: P | W | PS
    }
    Some([pml4, pdpt, pd])
}

/// Start every processor the firmware lists.  Returns the number online (at least 1).
///
/// # Safety
/// Call once on the boot CPU with interrupts disabled, after the heap, the TSC clock and the local APIC are up.
pub unsafe fn init(info: &Info, limit_cpus: usize) -> usize {
    PRESENT.store(info.cpus.clamp(1, MAX_CPUS), Ordering::Relaxed);
    let bsp = apic::local_id();
    APIC_IDS[0].store(bsp, Ordering::Relaxed);
    apic::register(TIMER_VECTOR, timer_irq);
    apic::register(IPI_VECTOR, ipi_irq);
    let want = info.cpus.min(MAX_CPUS).min(limit_cpus);
    if want <= 1 || !apic::active() {
        return 1;
    }
    let Some(tables) = trampoline_tables() else {
        println!("smp: no low frames for the trampoline tables; staying on one CPU");
        return 1;
    };
    TIMER_COUNT.store(apic::calibrate_timer(crate::drivers::tsc_hz()), Ordering::Relaxed);

    // Copy the trampoline to its page and fill in the parameters shared by all processors.
    let len = (&raw const tramp_end as usize) - (&raw const tramp_start as usize);
    let params = (&raw const tramp_params as usize) - (&raw const tramp_start as usize);
    let dest = paging::phys_to_virt(TRAMP_PHYS) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(&raw const tramp_start, dest, len);
        (dest.add(params) as *mut u64).write_volatile(tables[0]);
        (dest.add(params + 16) as *mut u64).write_volatile(ap_main as *const () as u64);
    }

    unsafe { *AP_INFO.get() = Some(*info) };
    if let Some(i) = info.apic_ids[..info.cpus.min(MAX_CPUS)].iter().position(|&a| a == bsp) {
        apic::program_nmi(info, info.uids[i]);
    }
    // One physically contiguous block per CPU: GDT/TSS/per-CPU page, IST stacks, kernel stack.  Allocated for the
    // processors that exist only (a small VM pays for its own CPUs, not for MAX_CPUS).
    let frames = 1 + gdt::IST_TOTAL / 4096 + KSTACK_SIZE / 4096;
    let mut aps: alloc::vec::Vec<(usize, u32, u64, u64)> = alloc::vec::Vec::new(); // (index in info, apic id, area, kstack top)
    for (idx, &apic_id) in info.apic_ids[..want].iter().enumerate().filter(|&(_, &a)| a != bsp) {
        let Some(pa) = phys::alloc_contiguous(frames) else {
            println!("smp: out of memory for CPU {}", aps.len() + 1);
            break;
        };
        let area = paging::phys_to_virt(pa);
        let ist = area + 4096;
        let kstack_top = ist + gdt::IST_TOTAL as u64 + KSTACK_SIZE as u64;
        aps.push((idx, apic_id, area, kstack_top));
    }
    // INIT every processor first (one 10 ms settle time for all of them), then start them one at a time: the
    // trampoline has a single parameter block.
    for &(_, apic_id, _, _) in &aps {
        apic::send_ipi(apic_id, apic::ICR_INIT);
    }
    udelay(10_000);
    let mut next = 1;
    for &(idx, apic_id, area, kstack_top) in &aps {
        let ist = area + 4096;
        apic::alloc_counts(next);
        // Safety: the block was just allocated; nothing else refers to it.
        unsafe { gdt::fill_area(area as *mut gdt::CpuArea, kstack_top, ist, next, apic_id) };
        AP_AREA.store(area, Ordering::Release);
        AP_ID.store(next, Ordering::Relaxed);
        AP_UID.store(info.uids[idx], Ordering::Relaxed);
        AP_UP.store(false, Ordering::Release);
        unsafe {
            (dest.add(params + 8) as *mut u64).write_volatile(kstack_top - 8);
        }
        // Two start-up IPIs (the second is the architecture's insurance).
        for _ in 0..2 {
            apic::send_ipi(apic_id, apic::ICR_STARTUP | (TRAMP_PHYS >> 12) as u32);
            udelay(200);
        }
        let t0 = cpu::rdtsc();
        let timeout = crate::drivers::tsc_hz(); // one second
        while !AP_UP.load(Ordering::Acquire) && cpu::rdtsc().wrapping_sub(t0) < timeout {
            core::hint::spin_loop();
        }
        if AP_UP.load(Ordering::Acquire) {
            unsafe { (*AP_REC.get())[next] = (apic_id, area, kstack_top, info.uids[idx]) };
            next += 1;
        } else {
            println!("smp: CPU with APIC id {} did not start", apic_id);
            // The area stays allocated: the processor may still be running on it.
        }
    }
    // The AP page tables and the trampoline are no longer needed once every processor is up.
    for f in tables {
        phys::free_frame(f);
    }
    online()
}

/// Send a ping IPI to every other online CPU and wait until each has acknowledged it.  Returns true if all did.
pub fn ping_all() -> bool {
    let me = gdt::cpu_id();
    let mut ok = true;
    for cpu in (0..online()).filter(|&c| c != me) {
        let before = IPIS[cpu].load(Ordering::Acquire);
        apic::send_ipi(APIC_IDS[cpu].load(Ordering::Relaxed), apic::ICR_FIXED | IPI_VECTOR as u32);
        let t0 = cpu::rdtsc();
        let timeout = crate::drivers::tsc_hz() / 10;
        while IPIS[cpu].load(Ordering::Acquire) == before && cpu::rdtsc().wrapping_sub(t0) < timeout {
            core::hint::spin_loop();
        }
        ok &= IPIS[cpu].load(Ordering::Acquire) != before;
    }
    ok
}

/// Start the application processors again after a system sleep (they were parked with `tlb::park_others` and lost
/// their state).  Same INIT-SIPI sequence and trampoline as at boot, the same areas and stacks.  Returns the
/// number of CPUs online afterwards.  Call on the boot CPU with the big kernel lock held.
pub fn restart_aps(count: usize) -> usize {
    if count <= 1 {
        return 1;
    }
    let Some(tables) = trampoline_tables() else {
        println!("smp: no low frames to restart the other CPUs");
        return 1;
    };
    let len = (&raw const tramp_end as usize) - (&raw const tramp_start as usize);
    let params = (&raw const tramp_params as usize) - (&raw const tramp_start as usize);
    let dest = paging::phys_to_virt(TRAMP_PHYS) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(&raw const tramp_start, dest, len);
        (dest.add(params) as *mut u64).write_volatile(tables[0]);
        (dest.add(params + 16) as *mut u64).write_volatile(ap_main as *const () as u64);
    }
    ONLINE.store(1, Ordering::Release);
    let rec = unsafe { *AP_REC.get() };
    for &(apic_id, ..) in &rec[1..count] {
        apic::send_ipi(apic_id, apic::ICR_INIT);
    }
    udelay(10_000);
    for cpu in 1..count {
        let (apic_id, area, kstack_top, uid) = rec[cpu];
        // Rebuild the CPU's area (GDT, TSS, per-CPU block) from scratch: nothing the old incarnation left may survive.
        unsafe { gdt::fill_area(area as *mut gdt::CpuArea, kstack_top, area + 4096, cpu, apic_id) };
        crate::task::pm_cpu_restarting(cpu);
        AP_AREA.store(area, Ordering::Release);
        AP_ID.store(cpu, Ordering::Relaxed);
        AP_UID.store(uid, Ordering::Relaxed);
        AP_UP.store(false, Ordering::Release);
        unsafe { (dest.add(params + 8) as *mut u64).write_volatile(kstack_top - 8) };
        for _ in 0..2 {
            apic::send_ipi(apic_id, apic::ICR_STARTUP | (TRAMP_PHYS >> 12) as u32);
            udelay(200);
        }
        let t0 = cpu::rdtsc();
        while !AP_UP.load(Ordering::Acquire) && cpu::rdtsc().wrapping_sub(t0) < crate::drivers::tsc_hz() {
            core::hint::spin_loop();
        }
        if !AP_UP.load(Ordering::Acquire) {
            println!("smp: CPU {cpu} did not come back after the sleep");
        }
    }
    for f in tables {
        phys::free_frame(f);
    }
    online()
}

/// Physical page and size of the start-up trampoline, for the S3 wake path (it reuses the same code).
pub fn trampoline_for_resume(cr3: u64, entry: u64, stack: u64) {
    let len = (&raw const tramp_end as usize) - (&raw const tramp_start as usize);
    let params = (&raw const tramp_params as usize) - (&raw const tramp_start as usize);
    let dest = paging::phys_to_virt(TRAMP_PHYS) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(&raw const tramp_start, dest, len);
        (dest.add(params) as *mut u64).write_volatile(cr3);
        (dest.add(params + 8) as *mut u64).write_volatile(stack);
        (dest.add(params + 16) as *mut u64).write_volatile(entry);
    }
}

pub const TRAMPOLINE_PHYS: u64 = TRAMP_PHYS;

/// Build the temporary page tables the trampoline needs (3 frames below 4 GiB); free with `free_trampoline_tables`.
pub fn make_trampoline_tables() -> Option<[u64; 3]> {
    trampoline_tables()
}

