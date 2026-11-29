// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Synchronisation primitives of the aarch64 port.
//!
//! The x86_64 kernel's `src/sync.rs` cannot be shared yet: its `Spinlock` reads the TSC, polls TLB
//! shoot-downs and knows the big kernel lock.  This is the same interface (`Spinlock::new`, `lock`, a guard
//! that derefs) reduced to what phase 1 needs, so that `src/mm/heap.rs` compiles unchanged against it.
//! Unlike on x86 (where kernel code always runs with interrupts off) the lock masks IRQs while it is held:
//! the phase 1 kernel takes timer interrupts in kernel mode.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct Spinlock<T> {
    /// 0 = free, otherwise (holder CPU + 1).
    locked: AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Spinlock<T> {}
unsafe impl<T: Send> Send for Spinlock<T> {}

impl<T> Spinlock<T> {
    pub const fn new(value: T) -> Self {
        Self { locked: AtomicU32::new(0), data: UnsafeCell::new(value) }
    }

    #[inline]
    pub fn lock(&self) -> SpinGuard<'_, T> {
        let daif = crate::cpu::irq_save();
        let me = crate::cpu::cpu_id() as u32 + 1;
        while self.locked.compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed).is_err() {
            if self.locked.load(Ordering::Relaxed) == me {
                panic!("spinlock: re-entrant lock {:p} on cpu {}", self, me - 1);
            }
            core::hint::spin_loop();
        }
        SpinGuard { lock: self, daif }
    }

    /// Release the lock if this CPU holds it (the code that held it faulted and will never run again).
    ///
    /// # Safety
    /// Only for the panic path.
    pub unsafe fn force_unlock(&self) {
        let me = crate::cpu::cpu_id() as u32 + 1;
        let _ = self.locked.compare_exchange(me, 0, Ordering::Release, Ordering::Relaxed);
    }
}

pub struct SpinGuard<'a, T> {
    lock: &'a Spinlock<T>,
    daif: u64,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(0, Ordering::Release);
        crate::cpu::irq_restore(self.daif);
    }
}

/// Data written once during single-threaded boot and only read afterwards.
#[repr(transparent)]
pub struct RacyCell<T>(UnsafeCell<T>);

unsafe impl<T> Sync for RacyCell<T> {}

impl<T> RacyCell<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}
