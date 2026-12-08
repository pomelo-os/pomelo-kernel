// SPDX-License-Identifier: GPL-2.0-only
//! Spinlock for the rv32 port.  Like the aarch64 one it masks interrupts while held (the kernel takes timer interrupts in
//! kernel threads).  On chips without the A extension (ESP32-C3: RV32IMC) there is no atomic read-modify-write, and with one
//! hart masking interrupts IS mutual exclusion; the lock word is then only a re-entrancy check.  With A (C5/C6/P4) the lock
//! word is a real test-and-set (amoswap) spinlock, ready for the second P4 core (docs/RV32.md, "SMP plan").
use crate::csr;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};

pub struct Spinlock<T> {
    #[cfg(target_has_atomic = "32")]
    locked: core::sync::atomic::AtomicU32,
    #[cfg(not(target_has_atomic = "32"))]
    locked: core::cell::Cell<bool>,
    data: UnsafeCell<T>,
}

// SAFETY: access to `data` is only through a guard, which holds the lock (interrupts masked; plus the amo lock where present).
unsafe impl<T: Send> Sync for Spinlock<T> {}
unsafe impl<T: Send> Send for Spinlock<T> {}

impl<T> Spinlock<T> {
    pub const fn new(v: T) -> Self {
        Self {
            #[cfg(target_has_atomic = "32")]
            locked: core::sync::atomic::AtomicU32::new(0),
            #[cfg(not(target_has_atomic = "32"))]
            locked: core::cell::Cell::new(false),
            data: UnsafeCell::new(v),
        }
    }

    #[inline]
    #[track_caller]
    pub fn lock(&self) -> SpinGuard<'_, T> {
        let saved = csr::irq_save();
        #[cfg(target_has_atomic = "32")]
        {
            use core::sync::atomic::Ordering;
            let me = csr::hartid() as u32 + 1;
            while self.locked.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_err() {
                if self.locked.load(Ordering::Relaxed) == me {
                    panic!("spinlock: re-entrant lock {:p} (now at {})", self, core::panic::Location::caller());
                }
                core::hint::spin_loop();
            }
        }
        #[cfg(not(target_has_atomic = "32"))]
        {
            if self.locked.get() {
                panic!("spinlock: re-entrant lock {:p} (now at {})", self, core::panic::Location::caller());
            }
            self.locked.set(true);
        }
        SpinGuard { lock: self, saved }
    }

    /// Release the lock if held (the holder faulted and will never run again): panic path only.
    ///
    /// # Safety
    /// Only from the panic handler.
    pub unsafe fn force_unlock(&self) {
        #[cfg(target_has_atomic = "32")]
        self.locked.store(0, core::sync::atomic::Ordering::Release);
        #[cfg(not(target_has_atomic = "32"))]
        self.locked.set(false);
    }
}

pub struct SpinGuard<'a, T> {
    lock: &'a Spinlock<T>,
    saved: usize,
}
impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard proves the lock is held.
        unsafe { &*self.lock.data.get() }
    }
}
impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and the guard is unique.
        unsafe { &mut *self.lock.data.get() }
    }
}
impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        #[cfg(target_has_atomic = "32")]
        self.lock.locked.store(0, core::sync::atomic::Ordering::Release);
        #[cfg(not(target_has_atomic = "32"))]
        self.lock.locked.set(false);
        csr::irq_restore(self.saved);
    }
}
