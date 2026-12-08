// SPDX-License-Identifier: GPL-2.0-only
//! Atomic types that exist on every target.
//!
//! Where the target has the matching atomic (`target_has_atomic = "N"`) this re-exports `core::sync::atomic` unchanged,
//! so aarch64/x86_64/riscv32imac code is byte-for-byte what it was.  On targets without them (riscv32imc, ESP32-C3) it
//! provides a same-API fallback whose every operation runs with machine interrupts masked (single hart assumed, which
//! is true for every riscv32 part without the A extension).  Other no-atomic architectures get a compile error rather
//! than a silently racy type.  Identical copy lives in pomelofs/src/portable.rs.
pub use core::sync::atomic::Ordering;

#[cfg(target_has_atomic = "32")]
pub use core::sync::atomic::AtomicU32;
#[cfg(not(target_has_atomic = "32"))]
pub use emu::AtomicU32;

#[cfg(any(test, not(target_has_atomic = "32")))]
mod emu {
    use core::cell::UnsafeCell;
    use core::sync::atomic::Ordering;

    #[cfg(target_arch = "riscv32")]
    #[inline(always)]
    fn critical<R>(f: impl FnOnce() -> R) -> R {
        let prev: usize;
        // Safety: clears mstatus.MIE (bit 3), returns the old mstatus; restored below.  Single hart.
        unsafe { core::arch::asm!("csrrci {0}, mstatus, 8", out(reg) prev, options(nostack)) };
        let r = f();
        if prev & 8 != 0 {
            unsafe { core::arch::asm!("csrsi mstatus, 8", options(nostack)) };
        }
        r
    }
    #[cfg(all(test, not(target_arch = "riscv32")))]
    fn critical<R>(f: impl FnOnce() -> R) -> R {
        f() // host tests exercise the logic only; single-threaded use
    }
    #[cfg(all(not(test), not(target_arch = "riscv32")))]
    compile_error!("no native 32-bit atomics and no interrupt-masking fallback for this architecture");

    pub struct AtomicU32(UnsafeCell<u32>);
    // Safety: every access goes through `critical` on a single hart.
    unsafe impl Sync for AtomicU32 {}
    impl AtomicU32 {
        pub const fn new(v: u32) -> Self {
            AtomicU32(UnsafeCell::new(v))
        }
        #[inline]
        fn with<R>(&self, f: impl FnOnce(&mut u32) -> R) -> R {
            // Safety: exclusive for the duration of the critical section.
            critical(|| f(unsafe { &mut *self.0.get() }))
        }
        pub fn load(&self, _: Ordering) -> u32 {
            self.with(|p| *p)
        }
        #[allow(dead_code)]
        pub fn store(&self, v: u32, _: Ordering) {
            self.with(|p| *p = v)
        }
        pub fn fetch_add(&self, v: u32, _: Ordering) -> u32 {
            self.with(|p| core::mem::replace(p, p.wrapping_add(v)))
        }
        pub fn fetch_sub(&self, v: u32, _: Ordering) -> u32 {
            self.with(|p| core::mem::replace(p, p.wrapping_sub(v)))
        }
        pub fn compare_exchange(&self, cur: u32, new: u32, _: Ordering, _: Ordering) -> Result<u32, u32> {
            self.with(|p| if *p == cur { *p = new; Ok(cur) } else { Err(*p) })
        }
        pub fn compare_exchange_weak(&self, cur: u32, new: u32, s: Ordering, f: Ordering) -> Result<u32, u32> {
            self.compare_exchange(cur, new, s, f)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn emulated_matches_native_semantics() {
            let a = AtomicU32::new(u32::MAX);
            assert_eq!(a.fetch_add(2, Ordering::AcqRel), u32::MAX);
            assert_eq!(a.load(Ordering::Relaxed), 1);
            assert_eq!(a.fetch_sub(2, Ordering::AcqRel), 1);
            assert_eq!(a.load(Ordering::Relaxed), u32::MAX);
            assert_eq!(a.compare_exchange(u32::MAX, 7, Ordering::AcqRel, Ordering::Acquire), Ok(u32::MAX));
            assert_eq!(a.compare_exchange(0, 9, Ordering::AcqRel, Ordering::Acquire), Err(7));
            a.store(3, Ordering::Release);
            assert_eq!(a.compare_exchange_weak(3, 4, Ordering::AcqRel, Ordering::Relaxed), Ok(3));
        }
    }
}
