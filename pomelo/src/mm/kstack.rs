// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Per-process kernel stacks.
//!
//! Each stack lives in its own slot of the kernel stack region, below a run of
//! unmapped guard pages: overflowing a kernel stack faults (and then double
//! faults onto the IST stack) instead of silently corrupting a neighbour.

use super::paging::{self, KSTACK_BASE, PAGE_SIZE};
use super::phys;
use crate::sync::Spinlock;
use alloc::vec::Vec;

const STACK_PAGES: u64 = 8; // 32 KiB
const GUARD_PAGES: u64 = 8;
const SLOT_SIZE: u64 = (STACK_PAGES + GUARD_PAGES) * PAGE_SIZE;
const MAX_SLOTS: u32 = 1 << 20;

struct Slots {
    free: Vec<u32>,
    next: u32,
}

static SLOTS: Spinlock<Slots> = Spinlock::new(Slots { free: Vec::new(), next: 0 });

pub struct KStack {
    slot: u32,
}

impl KStack {
    pub fn new() -> Option<KStack> {
        let slot = {
            let mut s = SLOTS.lock();
            match s.free.pop() {
                Some(slot) => slot,
                None if s.next < MAX_SLOTS => {
                    s.next += 1;
                    s.next - 1
                }
                None => return None,
            }
        };
        let stack = KStack { slot };
        for page in 0..STACK_PAGES {
            let frame = phys::alloc_frame()?; // on failure `stack` is dropped and cleans up
            if !unsafe { paging::kmap(stack.bottom() + page * PAGE_SIZE, frame) } {
                phys::free_frame(frame);
                return None;
            }
        }
        Some(stack)
    }

    fn bottom(&self) -> u64 {
        KSTACK_BASE + self.slot as u64 * SLOT_SIZE + GUARD_PAGES * PAGE_SIZE
    }

    pub fn top(&self) -> u64 {
        self.bottom() + STACK_PAGES * PAGE_SIZE
    }
}

impl Drop for KStack {
    fn drop(&mut self) {
        let mut frames = [0u64; STACK_PAGES as usize];
        for page in 0..STACK_PAGES {
            frames[page as usize] = unsafe { paging::kunmap_noflush(self.bottom() + page * PAGE_SIZE) }.unwrap_or(0);
        }
        // Other CPUs may still cache the translations: flush everywhere before the frames are reused.
        super::tlb::flush_kernel(self.bottom(), self.top());
        for frame in frames.into_iter().filter(|&f| f != 0) {
            phys::free_frame(frame);
        }
        SLOTS.lock().free.push(self.slot);
    }
}

/// Release the allocator's own bookkeeping (used by the shutdown leak check).
pub fn reset() {
    let mut s = SLOTS.lock();
    s.free = Vec::new();
}
