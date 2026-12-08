// SPDX-License-Identifier: GPL-2.0-only
// ---- storage (BEGIN) ----
//! Kernel-side storage self tests: the same code as `pomelo_stor::selftest` (host `cargo test`), compiled for riscv32 and run on
//! QEMU.  Flash models live in raw RAM windows (the heap is only ~211 KiB): 0x8020_0000 + slot * 0xA_0000 (slots 0..2).
use crate::println;
use pomelo_stor::ramnor::Mem;
use pomelo_stor::selftest::{run_each, Env};

const BASE: usize = 0x8020_0000;
const STRIDE: usize = 0xA_0000;

struct Qemu;
impl Env for Qemu {
    fn mem(&mut self, slot: usize, len: usize) -> Mem {
        assert!(slot < 3 && len <= STRIDE);
        // SAFETY: 0x80200000..0x803E0000 is plain RAM of the QEMU machine (-m 8M), above the linked image and the board
        // window of storage.rs (0x80100000..0x80200000); tests run one at a time on the ktest thread.
        Mem::Raw(unsafe { core::slice::from_raw_parts_mut((BASE + slot * STRIDE) as *mut u8, len) })
    }
    fn scale(&self) -> u32 {
        1
    }
}

static RESULT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const STACK: usize = 64 * 1024;

extern "C" fn body() {
    let probe = 0u32;
    let _ = &probe;
    RESULT.store(run_tests(), core::sync::atomic::Ordering::Relaxed);
}

/// The self tests need more than the 3 KiB kernel stack of the ktest thread (format!, Pfs states): run them on a heap block.
/// (Only the tests do this; the syscall paths of storage.rs run on the normal kernel stack and are probed separately.)
pub fn run() -> u32 {
    let mut stack = alloc::vec::Vec::<u8>::new();
    if stack.try_reserve_exact(STACK).is_err() {
        println!("ktest stor-stack: FAIL (no {STACK} bytes of heap)");
        return 1;
    }
    stack.resize(STACK, 0xA5); // painted: the high-water mark tells how deep the tests went
    let top = (stack.as_mut_ptr() as usize + STACK) & !15;
    // SAFETY: `top` is the end of a live 64 KiB heap block owned by this frame; `body` is a plain extern "C" fn that returns normally
    // (panics abort); the old sp is saved on the new stack and restored; all caller-saved registers are declared clobbered.
    let g = crate::csr::irq_save(); // no trap may run on the borrowed stack (trap entry assumes the task's own kstack)
    unsafe {
        core::arch::asm!(
            "mv t0, sp", "mv sp, {top}", "addi sp, sp, -16", "sw t0, 0(sp)", "jalr {f}", "lw sp, 0(sp)",
            top = in(reg) top, f = in(reg) body as extern "C" fn() as usize, out("t0") _, clobber_abi("C"),
        );
    }
    crate::csr::irq_restore(g);
    let untouched = stack.iter().take_while(|&&b| b == 0xA5).count();
    println!("ktest stor-stack: {} ({} of {} bytes of the borrowed stack used by the deepest test)", if untouched > 512 { "ok" } else { "FAIL" }, STACK - untouched, STACK);
    drop(stack);
    RESULT.load(core::sync::atomic::Ordering::Relaxed)
}

/// Returns the number of failed tests; prints `ktest stor-NAME: ok|FAIL (detail)`.
fn run_tests() -> u32 {
    let mut fails = 0;
    run_each(&mut Qemu, &mut |name, ok, detail| {
        if !ok {
            fails += 1;
        }
        let (used, peak, _, fails) = crate::heap::HEAP.stats();
        println!("ktest stor-{name}: {} {detail} [heap used {used} peak {peak} failed {fails}]", if ok { "ok" } else { "FAIL" });
    });
    fails
}
// ---- storage (END) ----
