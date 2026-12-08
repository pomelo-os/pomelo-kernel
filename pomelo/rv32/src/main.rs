// SPDX-License-Identifier: GPL-2.0-only
//! Pomelo OS kernel, RISC-V rv32 no-MMU port (ESP32-C3 / C5 / C6 / P4 class).  Verified on QEMU `virt` only; see docs/RV32.md.
//!
//! M-mode kernel, U-mode tasks, PMP isolation, preemptive round-robin scheduler, ecall ABI, RAM fs, pipes, message queues.
#![no_std]
#![no_main]
// The shared errno table, the abi constants and a few helpers exist for completeness; not every item is used on every chip/feature set.
#![allow(dead_code)]

extern crate alloc;

core::arch::global_asm!(
    include_str!("boot.S"),
    fp = const cfg!(pomelo_fpu) as usize,
    smp = const (chip::NUM_HARTS > 1) as usize,
    nharts = const chip::NUM_HARTS
);

#[macro_use]
mod console;
mod abi;
mod chip;
mod csr;
mod heap;
mod ipc;
mod ktest;
mod ktest_p4;
mod fpu;
mod pmp;
mod psram;
mod sched;
mod sec;
mod smp;
mod sync;
mod syscall;
mod task;
mod trap;
mod uaccess;
mod vfs;
// ---- storage (BEGIN) ----
mod stor_ktest;
mod storage;
// ---- storage (END) ----

/// Linux error numbers: the x86_64 kernel's file, shared unchanged (as the arm64 port does).
#[path = "../../src/errno.rs"]
mod errno;

use core::sync::atomic::{AtomicU32, Ordering};

pub static BOOT_T0: AtomicU32 = AtomicU32::new(0);
pub static BOOT_I0: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" {
    static __heap_start: u8;
    static __heap_end: u8;
    static __ktext_start: u8;
    static __ktext_end: u8;
}

#[unsafe(no_mangle)]
extern "C" fn rust_main() -> ! {
    // Time zero for the boot measurement: first instruction of Rust code (the asm prologue is ~20 instructions + the bss loop).
    BOOT_T0.store(chip::timer_now() as u32, Ordering::Relaxed);
    BOOT_I0.store(chip::instret(), Ordering::Relaxed);
    chip::early_init();
    chip::console_init();
    fpu::boot_init();
    // SAFETY: linker-provided symbols; the heap region is unused RAM between .bootstack and the end of RAM.
    unsafe {
        let (s, e) = (core::ptr::addr_of!(__heap_start) as usize, core::ptr::addr_of!(__heap_end) as usize);
        heap::HEAP.init(s, e);
    }
    let psram_bytes = psram::init_heap();
    pmp::init();
    sec::rng::mix();
    let pi = pmp::info();
    println!(
        "Pomelo rv32 0.1 [{}] hart {} {} RAM heap {} KiB, PMP {} entries granule {}, Smepmp {}",
        chip::NAME,
        csr::hartid(),
        if cfg!(target_has_atomic = "32") { "A-ext" } else { "no-A" },
        heap::HEAP.stats().2 / 1024,
        pi.implemented,
        pi.granule,
        if pi.smepmp { "on (MML)" } else { "absent" }
    );
    // SAFETY: only the linker symbols' addresses are used.
    let (ts, te) = unsafe { (core::ptr::addr_of!(__ktext_start) as usize, core::ptr::addr_of!(__ktext_end) as usize) };
    println!("kernel text+rodata {:#x}..{:#x} locked R-X in PMP; user image {} bytes", ts, te, sched::user_image().1);
    println!(
        "config: lock {}, FPU {}, harts {}, PSRAM {} KiB",
        sync::LOCK_KIND,
        if chip::HAS_FPU { "lazy-FS" } else { "none" },
        chip::NUM_HARTS,
        psram_bytes / 1024
    );
    sched::init(heap::HEAP.free_bytes());
    let (bi, bt) = (chip::instret(), chip::timer_now() as u32);
    let online = smp::bring_up();
    // the wait for the other harts is not boot work of this hart: keep the boot measurement comparable with the single-hart builds
    BOOT_I0.store(BOOT_I0.load(Ordering::Relaxed).wrapping_add(chip::instret().wrapping_sub(bi)), Ordering::Relaxed);
    BOOT_T0.store(BOOT_T0.load(Ordering::Relaxed).wrapping_add((chip::timer_now() as u32).wrapping_sub(bt)), Ordering::Relaxed);
    if chip::NUM_HARTS > 1 {
        println!("smp: {online} of {} harts online", chip::NUM_HARTS);
    }
    // 1) the first user task, 2) the kernel self-test thread
    match sched::spawn_user("init", 0, 0, 0, 0, 0, task::ROOT) {
        Ok(pid) => println!("init: pid {pid}"),
        Err(e) => println!("init: cannot start the user image: errno {}", e.0),
    }
    let _ = sched::spawn_kernel("ktest", ktest::thread, 0);
    csr::irq_enable();
    chip::irq_init();
    // run the first task now instead of waiting for the first tick
    sched::yield_now();
    loop {
        csr::wfi();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    csr::irq_save();
    println!("\n*** KERNEL PANIC: {info}");
    // Registers at the panic site are not available here (we are past the trap); a trap-originated panic dumps them through
    // trap::panic_frame.  Dump the few CSRs that say where we were.
    println!(
        "  mepc={:#010x} mcause={:#010x} mtval={:#010x} mstatus={:#010x} sp={:#010x}",
        csr::csr_read!("mepc"),
        csr::csr_read!("mcause"),
        csr::csr_read!("mtval"),
        csr::csr_read!("mstatus"),
        {
            let sp: usize;
            // SAFETY: reads sp.
            unsafe { core::arch::asm!("mv {0}, sp", out(reg) sp) };
            sp
        }
    );
    chip::poweroff(1)
}
