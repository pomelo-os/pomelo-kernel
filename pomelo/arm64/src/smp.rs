// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Secondary CPUs (bonus item of phase 1): started with PSCI CPU_ON, each enters boot.S `secondary_entry`
//! with the MMU off, turns it on with the kernel's tables, enables its GIC CPU interface and timer tick, and
//! then idles in WFI.  There is no scheduler: the only work a secondary does is count its ticks.

use crate::mm::paging;
use crate::platform::{MAX_CPUS, Platform};
use crate::sync::RacyCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Handed to a starting CPU in x0 (boot.S reads `stack_top` at offset 0).
#[repr(C)]
struct SecondaryBoot {
    stack_top: u64,
    cpu: u64,
}

static BOOT: [RacyCell<SecondaryBoot>; MAX_CPUS] = [const { RacyCell::new(SecondaryBoot { stack_top: 0, cpu: 0 }) }; MAX_CPUS];
/// 0 = not started, 1 = running, 2 = failed during its own initialisation.
static STATE: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
pub static MPIDR: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static ONLINE: AtomicU32 = AtomicU32::new(1);

/// Boot contexts of CPUs started through the spin table: such a CPU arrives with x0 = 0, so boot.S
/// (`secondary_spin`) finds its context here by its own MPIDR Aff0.
#[unsafe(no_mangle)]
static SPIN_BOOT: [RacyCell<SecondaryBoot>; 8] = [const { RacyCell::new(SecondaryBoot { stack_top: 0, cpu: 0 }) }; 8];

unsafe extern "C" {
    fn secondary_entry();
    fn secondary_spin();
}

pub fn online() -> usize {
    ONLINE.load(Ordering::Acquire) as usize
}

/// Start every CPU of the device tree except the running one.  Returns the number of CPUs online.
pub fn start_all(platform: &Platform) -> Result<usize, &'static str> {
    let me = crate::cpu::mpidr();
    MPIDR[0].store(me, Ordering::Relaxed);
    if !platform.cpus().contains(&me) {
        return Err("the boot CPU is not in the device tree");
    }
    let entry = paging::kernel_virt_to_phys(secondary_entry as *const () as u64);
    let spin_entry = paging::kernel_virt_to_phys(secondary_spin as *const () as u64);
    // boot.S reads these two with the MMU (and so the data cache) off: push them out to memory.  KIMAGE_VOFFSET is the
    // image's KASLR offset (the entry points above are physical, the code after the MMU switch needs virtual ones).
    unsafe {
        for p in [&paging::KIMAGE_VOFFSET as *const _ as u64, &paging::KERNEL_TTBR1 as *const _ as u64] {
            core::arch::asm!("dc civac, {0}", in(reg) p, options(nostack));
        }
        core::arch::asm!("dsb sy", options(nostack));
    }
    let mut idx = 1usize;
    for (di, &mpidr) in platform.cpus().iter().enumerate().filter(|&(_, &m)| m != me) {
        let release = platform.cpu_release[di];
        if release == 0 && crate::psci::method().is_none() {
            crate::println!("smp: cpu mpidr {:#x}: neither PSCI nor a spin-table release address, left off", mpidr);
            continue;
        }
        let stack_top = crate::mm::kstack::alloc(crate::mm::kstack::STACK_PAGES).ok_or("no memory for a CPU stack")?;
        let boot = if release != 0 { SPIN_BOOT[(mpidr & 7) as usize].get() } else { BOOT[idx].get() };
        unsafe {
            (*boot).stack_top = stack_top;
            (*boot).cpu = idx as u64;
        }
        MPIDR[idx].store(mpidr, Ordering::Relaxed);
        if release != 0 {
            // Spin table (Raspberry Pi 3 / 4 firmware, enable-method "spin-table"): the parked CPU polls the 64-bit
            // word at `release`; write the physical entry address there, push it out of the data cache (the parked
            // CPU polls with its caches off), and wake it with SEV.
            let slot = paging::phys_to_virt(release) as *mut u64;
            unsafe {
                core::ptr::write_volatile(slot, spin_entry);
                core::arch::asm!("dc civac, {0}", "dsb sy", "sev", in(reg) slot, options(nostack));
            }
        } else {
            let rc = crate::psci::cpu_on(mpidr, entry, boot as u64);
            if rc != 0 {
                crate::println!("smp: PSCI CPU_ON for mpidr {:#x} failed: {}", mpidr, rc);
                return Err("PSCI CPU_ON failed");
            }
        }
        let deadline = crate::timer::deadline_ms(10_000);
        while STATE[idx].load(Ordering::Acquire) == 0 {
            if crate::timer::now() > deadline {
                return Err("a secondary CPU did not come up within 10 s");
            }
            core::hint::spin_loop();
        }
        if STATE[idx].load(Ordering::Acquire) != 1 {
            return Err("a secondary CPU failed to initialise its GIC interface or timer");
        }
        idx += 1;
    }
    Ok(online())
}

#[unsafe(no_mangle)]
extern "C" fn secondary_main(boot: &SecondaryBoot) -> ! {
    let cpu = boot.cpu as usize;
    crate::cpu::set_cpu_id(cpu);
    paging::disable_ttbr0();
    crate::cpu::record_midr(cpu);
    let ok = crate::cpu::mpidr() == MPIDR[cpu].load(Ordering::Relaxed)
        && crate::gic::init_cpu().is_ok()
        && crate::timer::init_cpu().is_ok();
    if !ok {
        STATE[cpu].store(2, Ordering::Release);
        crate::cpu::park();
    }
    ONLINE.fetch_add(1, Ordering::AcqRel);
    STATE[cpu].store(1, Ordering::Release);
    crate::cpu::irq_enable();
    loop {
        crate::cpu::wfi();
        if crate::sched::LIVE.load(Ordering::Acquire) {
            crate::user::secondary_join(cpu);
        }
    }
}
