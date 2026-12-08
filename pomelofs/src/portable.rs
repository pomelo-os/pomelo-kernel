// SPDX-License-Identifier: GPL-2.0-only
//! Atomic types that exist on every target (same idea as cred-core/src/portable.rs).
//!
//! Native `core::sync::atomic` types where `target_has_atomic` says they exist; otherwise a same-API fallback whose
//! operations run with machine interrupts masked (single hart; riscv32imc / ESP32-C3).  Other architectures without
//! the atomics get a compile error.
pub use core::sync::atomic::Ordering;

#[cfg(target_has_atomic = "8")]
pub use core::sync::atomic::AtomicBool;
#[cfg(target_has_atomic = "ptr")]
pub use core::sync::atomic::AtomicUsize;
#[cfg(not(target_has_atomic = "8"))]
pub use emu::AtomicBool;
#[cfg(not(target_has_atomic = "ptr"))]
pub use emu::AtomicUsize;

#[cfg(any(test, not(target_has_atomic = "8"), not(target_has_atomic = "ptr")))]
mod emu {
    use core::cell::UnsafeCell;
    use core::sync::atomic::Ordering;

    #[cfg(target_arch = "riscv32")]
    #[inline(always)]
    fn critical<R>(f: impl FnOnce() -> R) -> R {
        let prev: usize;
        // Safety: clears mstatus.MIE (bit 3) and returns the old mstatus; restored below.  Single hart.
        unsafe { core::arch::asm!("csrrci {0}, mstatus, 8", out(reg) prev, options(nostack)) };
        let r = f();
        if prev & 8 != 0 {
            unsafe { core::arch::asm!("csrsi mstatus, 8", options(nostack)) };
        }
        r
    }
    #[cfg(all(test, not(target_arch = "riscv32")))]
    fn critical<R>(f: impl FnOnce() -> R) -> R {
        f() // host tests exercise the logic only
    }
    #[cfg(all(not(test), not(target_arch = "riscv32")))]
    compile_error!("no native atomics and no interrupt-masking fallback for this architecture");

    macro_rules! emu {
        ($name:ident, $t:ty $(, $arith:ident)?) => {
            pub struct $name(UnsafeCell<$t>);
            // Safety: every access goes through `critical` on a single hart.
            unsafe impl Sync for $name {}
            impl $name {
                pub const fn new(v: $t) -> Self {
                    $name(UnsafeCell::new(v))
                }
                #[inline]
                fn with<R>(&self, f: impl FnOnce(&mut $t) -> R) -> R {
                    // Safety: exclusive inside the critical section.
                    critical(|| f(unsafe { &mut *self.0.get() }))
                }
                pub fn load(&self, _: Ordering) -> $t {
                    self.with(|p| *p)
                }
                pub fn store(&self, v: $t, _: Ordering) {
                    self.with(|p| *p = v)
                }
            }
            $( emu!(@$arith $name, $t); )?
        };
        (@arith $name:ident, $t:ty) => {
            impl $name {
                pub fn fetch_add(&self, v: $t, _: Ordering) -> $t {
                    self.with(|p| core::mem::replace(p, p.wrapping_add(v)))
                }
                pub fn fetch_sub(&self, v: $t, _: Ordering) -> $t {
                    self.with(|p| core::mem::replace(p, p.wrapping_sub(v)))
                }
            }
        };
    }
    emu!(AtomicBool, bool);
    emu!(AtomicUsize, usize, arith);

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn emulated_matches_native_semantics() {
            let a = AtomicUsize::new(usize::MAX);
            assert_eq!(a.fetch_add(2, Ordering::Relaxed), usize::MAX);
            assert_eq!(a.load(Ordering::Relaxed), 1);
            assert_eq!(a.fetch_sub(2, Ordering::Relaxed), 1);
            assert_eq!(a.load(Ordering::Relaxed), usize::MAX);
            let b = AtomicBool::new(false);
            b.store(true, Ordering::Release);
            assert!(b.load(Ordering::Acquire));
        }
    }
}
