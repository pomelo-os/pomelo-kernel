// SPDX-License-Identifier: GPL-2.0-only
//! RISC-V PMP: the memory protection of this MMU-less kernel.
//!
//! Entry map (16 entries, lower number wins):
//!   0      LOCKED NAPOT, 32 bytes, no access for anybody: guard below the boot stack (kernel stack overflow -> access fault -> panic)
//!   1,2    LOCKED OFF + TOR R-X over kernel text+rodata: even M-mode cannot write it.  Without Smepmp this entry also lets U-mode
//!          read/execute kernel text (permissions apply to all modes); with Smepmp (mseccfg.MML=1) the same encoding is M-only.
//!   3..15  the running task (13 entries): rebuilt from its region list at every context switch.  Chained TOR: each region costs
//!          one TOR entry plus one OFF "base" entry unless it starts where the previous region ended; adjacent regions with the same
//!          permissions are merged.
//! U-mode access that matches no entry is denied (hardware rule once any entry is implemented), so everything not listed - the
//! rest of RAM, MMIO, other tasks - is invisible to a task.  M-mode ignores unlocked entries (unless Smepmp MML), so the kernel
//! sees everything except what the locked entries forbid.
use crate::csr::{csr_read, csr_write};
use crate::errno::*;
use crate::task::Region;
use core::arch::asm;
use core::cell::Cell;

pub const R: u8 = 1;
pub const W: u8 = 2;
pub const X: u8 = 4;
pub const NENT: usize = 16;
pub const FIRST_TASK: usize = 3;
pub const TASK_BUDGET: usize = NENT - FIRST_TASK;
const A_TOR: u32 = 1 << 3;
const A_NAPOT: u32 = 3 << 3;
const L: u32 = 0x80;

#[derive(Clone, Copy)]
pub struct PmpImage {
    pub cfg: [u32; 4],
    pub addr: [u32; NENT],
    pub used: usize,
}

struct G(Cell<Info>);
// SAFETY: written once at boot on hart 0 before tasks run; read-only afterwards.
unsafe impl Sync for G {}
#[derive(Clone, Copy)]
pub struct Info {
    pub smepmp: bool,
    pub implemented: usize,
    pub granule: usize,
    pub kernel: PmpImage,
}
static INFO: G = G(Cell::new(Info { smepmp: false, implemented: 0, granule: 4, kernel: PmpImage { cfg: [0; 4], addr: [0; NENT], used: 0 } }));
pub fn info() -> Info {
    INFO.0.get()
}
pub fn smepmp() -> bool {
    INFO.0.get().smepmp
}

// ---- probing: execute an instruction that may trap, from M-mode, and survive ----
struct P(Cell<(bool, bool)>);
// SAFETY: single hart, only used with interrupts masked at boot / in tests.
unsafe impl Sync for P {}
static PROBE: P = P(Cell::new((false, false)));
/// Called from the trap handler: if a probe is armed and the trap came from M, record it and skip the (4-byte) instruction.
pub fn probe_trap(f: &mut crate::trap::TrapFrame) -> bool {
    let (armed, _) = PROBE.0.get();
    if armed && !f.from_user() {
        PROBE.0.set((true, true));
        f.mepc = f.mepc.wrapping_add(4);
        true
    } else {
        false
    }
}
fn arm() {
    PROBE.0.set((true, false));
}
fn disarm() -> bool {
    let (_, hit) = PROBE.0.get();
    PROBE.0.set((false, false));
    hit
}
/// Does the CSR exist (illegal-instruction probe)?  Only mseccfg is probed.
fn has_mseccfg() -> bool {
    arm();
    // SAFETY: .option norvc keeps the probed instruction at 4 bytes; an absent CSR traps and the handler skips it.
    unsafe {
        asm!(".option push", ".option norvc", "csrr {0}, 0x747", ".option pop", out(reg) _, options(nostack));
    }
    !disarm()
}
/// Store a word to `addr` from M-mode; false if the hardware refused (used to prove the locked entries work).
pub fn probe_store(addr: usize) -> bool {
    arm();
    let mut tmp: u32 = 0;
    // SAFETY: deliberate probe of a protected address; a refused access traps and the handler skips the (4-byte, .option norvc)
    // instruction.  The store writes back the word just loaded, so an allowed access leaves the location unchanged; if the load
    // was refused, PMP never grants a store without a load, so the store is refused too.
    unsafe {
        asm!(".option push", ".option norvc", "lw {1}, 0({0})", "sw {1}, 0({0})", ".option pop", in(reg) addr, inout(reg) tmp, options(nostack));
    }
    let _ = tmp;
    !disarm()
}

/// Write `pat` to the word at `addr` and read it back, from M-mode, surviving access faults.  True only if both worked and the value
/// came back.  Used to find out whether an optional memory window (PSRAM) is really there.  Needs the probe armed state of this module.
pub fn probe_word(addr: usize, pat: u32) -> bool {
    let mut back: u32 = !pat;
    arm();
    // SAFETY: deliberate probe: an unmapped/refused access traps and the handler skips the (4-byte, .option norvc) instruction.
    unsafe {
        asm!(".option push", ".option norvc", "sw {1}, 0({0})", "lw {2}, 0({0})", ".option pop", in(reg) addr, in(reg) pat, inout(reg) back, options(nostack));
    }
    !disarm() && back == pat
}

macro_rules! wr_addr {
    ($i:expr, $v:expr) => {
        // SAFETY: M-mode PMP CSR write; entry i is not locked (callers only touch task entries) or the write is ignored.
        match $i {
            0 => unsafe { asm!("csrw pmpaddr0, {0}", in(reg) $v) },
            1 => unsafe { asm!("csrw pmpaddr1, {0}", in(reg) $v) },
            2 => unsafe { asm!("csrw pmpaddr2, {0}", in(reg) $v) },
            3 => unsafe { asm!("csrw pmpaddr3, {0}", in(reg) $v) },
            4 => unsafe { asm!("csrw pmpaddr4, {0}", in(reg) $v) },
            5 => unsafe { asm!("csrw pmpaddr5, {0}", in(reg) $v) },
            6 => unsafe { asm!("csrw pmpaddr6, {0}", in(reg) $v) },
            7 => unsafe { asm!("csrw pmpaddr7, {0}", in(reg) $v) },
            8 => unsafe { asm!("csrw pmpaddr8, {0}", in(reg) $v) },
            9 => unsafe { asm!("csrw pmpaddr9, {0}", in(reg) $v) },
            10 => unsafe { asm!("csrw pmpaddr10, {0}", in(reg) $v) },
            11 => unsafe { asm!("csrw pmpaddr11, {0}", in(reg) $v) },
            12 => unsafe { asm!("csrw pmpaddr12, {0}", in(reg) $v) },
            13 => unsafe { asm!("csrw pmpaddr13, {0}", in(reg) $v) },
            14 => unsafe { asm!("csrw pmpaddr14, {0}", in(reg) $v) },
            _ => unsafe { asm!("csrw pmpaddr15, {0}", in(reg) $v) },
        }
    };
}
fn rd_addr15() -> u32 {
    csr_read!("pmpaddr15") as u32
}

/// Switch the task entries (and cfg bytes) to `img`.  ~17 CSR writes; locked entries ignore their writes.
#[inline]
pub fn load(img: &PmpImage) {
    // Disable the task entries first (cfg bytes of locked entries ignore the write): a half-updated image (new addresses with the
    // old permissions) could transiently cover kernel memory, and with Smepmp MML that includes the image we are reading from.
    // (Always rewrite the locked bytes with their own value: spec-wise ignored, and QEMU 8.2 under MML would honour a changed value.)
    csr_write!("pmpcfg0", (img.cfg[0] & 0x00ff_ffff) as usize);
    csr_write!("pmpcfg1", 0usize);
    csr_write!("pmpcfg2", 0usize);
    csr_write!("pmpcfg3", 0usize);
    wr_addr!(3, img.addr[3]);
    wr_addr!(4, img.addr[4]);
    wr_addr!(5, img.addr[5]);
    wr_addr!(6, img.addr[6]);
    wr_addr!(7, img.addr[7]);
    wr_addr!(8, img.addr[8]);
    wr_addr!(9, img.addr[9]);
    wr_addr!(10, img.addr[10]);
    wr_addr!(11, img.addr[11]);
    wr_addr!(12, img.addr[12]);
    wr_addr!(13, img.addr[13]);
    wr_addr!(14, img.addr[14]);
    wr_addr!(15, img.addr[15]);
    csr_write!("pmpcfg0", img.cfg[0] as usize);
    csr_write!("pmpcfg1", img.cfg[1] as usize);
    csr_write!("pmpcfg2", img.cfg[2] as usize);
    csr_write!("pmpcfg3", img.cfg[3] as usize);
}

fn set_cfg(img: &mut PmpImage, i: usize, v: u32) {
    img.cfg[i / 4] = (img.cfg[i / 4] & !(0xff << (8 * (i % 4)))) | (v << (8 * (i % 4)));
}

/// An image that grants nothing to U-mode (the kernel entries only).
pub fn empty() -> PmpImage {
    INFO.0.get().kernel
}

/// Build the task part of an image from `regs` (any order).  `Err(ENOSPC)` if more than TASK_BUDGET entries would be needed.
pub fn build(regs: &[Region]) -> Result<PmpImage, Errno> {
    let mut img = INFO.0.get().kernel;
    let mut order = [0usize; crate::task::MAX_REGIONS];
    let mut n = 0;
    for (i, r) in regs.iter().enumerate() {
        if r.end > r.base {
            let mut j = n;
            while j > 0 && regs[order[j - 1]].base > r.base {
                order[j] = order[j - 1];
                j -= 1;
            }
            order[j] = i;
            n += 1;
        }
    }
    let mut idx = FIRST_TASK;
    let mut prev_end = usize::MAX;
    let mut prev_perm = 0u8;
    for k in 0..n {
        let r = &regs[order[k]];
        if r.perm & W != 0 && r.perm & X != 0 {
            return Err(EPERM); // W^X: no PMP entry with both W and X is ever built
        }
        if k > 0 && r.base < prev_end {
            return Err(EINVAL); // overlap: kernel bug, never user-controlled
        }
        if r.base == prev_end && r.perm == prev_perm {
            img.addr[idx - 1] = (r.end >> 2) as u32; // merge into the previous TOR entry
            prev_end = r.end;
            continue;
        }
        if r.base != prev_end {
            if idx >= NENT {
                return Err(ENOSPC);
            }
            img.addr[idx] = (r.base >> 2) as u32;
            set_cfg(&mut img, idx, 0);
            idx += 1;
        }
        if idx >= NENT {
            return Err(ENOSPC);
        }
        img.addr[idx] = (r.end >> 2) as u32;
        set_cfg(&mut img, idx, A_TOR | r.perm as u32);
        idx += 1;
        prev_end = r.end;
        prev_perm = r.perm;
    }
    img.used = idx - FIRST_TASK;
    Ok(img)
}

/// `mseccfg` (0 if the CSR does not exist).
pub fn mseccfg_read() -> u32 {
    if !INFO.0.get().smepmp {
        return 0;
    }
    csr_read!("0x747") as u32
}

/// A secondary hart: PMP is per hart, so it programs its own copy of the locked entries (same text rule, its own stack guard at
/// `guard`), enables MML like hart 0 did, and starts with the kernel-only image.  Uses the `Info` hart 0 detected.
pub fn init_secondary(guard: usize) {
    let info = INFO.0.get();
    let mut k = info.kernel;
    k.addr[0] = ((guard | (32 / 2 - 1)) >> 2) as u32;
    wr_addr!(0, k.addr[0]);
    wr_addr!(1, k.addr[1]);
    wr_addr!(2, k.addr[2]);
    csr_write!("pmpcfg0", k.cfg[0] as usize);
    if info.smepmp {
        csr_write!("0x747", 1usize);
    }
    load(&k);
}

/// Boot: detect, program the locked entries, enable Smepmp MML if present.
pub fn init() {
    // implemented entries / granularity: write all-ones to the last entry and look at what sticks
    csr_write!("pmpaddr15", usize::MAX);
    let v = rd_addr15();
    let granule = if v == 0 { 0 } else { 4usize << v.trailing_zeros().min(28) };
    csr_write!("pmpaddr15", 0usize);
    let smepmp = has_mseccfg();

    unsafe extern "C" {
        static __stack_guard: u8;
        static __ktext_start: u8;
        static __ktext_end: u8;
    }
    let (g, ts, te) = (core::ptr::addr_of!(__stack_guard) as usize, core::ptr::addr_of!(__ktext_start) as usize, core::ptr::addr_of!(__ktext_end) as usize);
    let mut k = PmpImage { cfg: [0; 4], addr: [0; NENT], used: 0 };
    k.addr[0] = ((g | (32 / 2 - 1)) >> 2) as u32;
    set_cfg(&mut k, 0, L | A_NAPOT);
    k.addr[1] = (ts >> 2) as u32;
    set_cfg(&mut k, 1, L);
    k.addr[2] = (te >> 2) as u32;
    set_cfg(&mut k, 2, L | A_TOR | (R | X) as u32);
    wr_addr!(0, k.addr[0]);
    wr_addr!(1, k.addr[1]);
    wr_addr!(2, k.addr[2]);
    csr_write!("pmpcfg0", k.cfg[0] as usize);
    if smepmp {
        csr_write!("0x747", 1usize); // mseccfg.MML = 1 (sticky): L entries become M-only rules, unlocked entries U-only rules
    }
    INFO.0.set(Info { smepmp, implemented: if granule != 0 { NENT } else { 0 }, granule, kernel: k });
    load(&k);
}
