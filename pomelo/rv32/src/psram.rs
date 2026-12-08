// SPDX-License-Identifier: GPL-2.0-only
//! Memory regions and the PSRAM policy (docs/P4.md section 5).
//!
//! `MemRegion` describes a RAM region the heap can use.  Two kinds exist: internal SRAM (always) and external PSRAM (optional).  The
//! PSRAM on the real board needs the PSRAM controller, the cache and the MMU window set up before the first access; this port does NOT
//! do that (UNVERIFIED territory, left to the bootloader or a future driver): `chip::psram()` only reports a window, and for the P4 chip
//! file that report is the result of a read/write probe.  On QEMU a second RAM region from the linker script (`psram-sim`) stands in.
//!
//! Policy:
//!  * kernel structures, kernel stacks, queues, `Box`/`Vec` (the global allocator) -> SRAM only;
//!  * a task's block (user stack + arena) -> PSRAM when `prefer(arena)` and the PSRAM arena has room, else SRAM;
//!  * PMP regions work on physical addresses, so a task block in PSRAM needs no extra entry (it is one contiguous RW region as before).
//! Consequences to know: user stacks of big-arena tasks are slow (cache-backed external RAM) and, until the cache setup is verified,
//! unproven; DMA buffers must come from SRAM (or an uncached alias): not provided by this port.
use crate::heap::HEAP;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Sram,
    Psram,
}

pub trait MemRegion {
    fn name(&self) -> &'static str;
    fn kind(&self) -> Kind;
    /// Address range [start, end) as the CPU sees it.
    fn range(&self) -> (usize, usize);
    /// Make the region usable.  SRAM: nothing.  PSRAM: would configure controller/cache/MMU; here only a check (see module doc).
    fn setup(&self) -> bool;
}

/// Internal SRAM = the linker's RAM minus kernel data/stack (the heap range).
pub struct SramRegion {
    pub start: usize,
    pub end: usize,
}
impl MemRegion for SramRegion {
    fn name(&self) -> &'static str {
        "sram"
    }
    fn kind(&self) -> Kind {
        Kind::Sram
    }
    fn range(&self) -> (usize, usize) {
        (self.start, self.end)
    }
    fn setup(&self) -> bool {
        true
    }
}

/// The PSRAM window the chip file reports (probed on the P4, a linker region on qemu-virt `psram-sim`).
pub struct ChipPsram;
impl MemRegion for ChipPsram {
    fn name(&self) -> &'static str {
        "psram"
    }
    fn kind(&self) -> Kind {
        Kind::Psram
    }
    fn range(&self) -> (usize, usize) {
        crate::chip::psram().unwrap_or((0, 0))
    }
    fn setup(&self) -> bool {
        crate::chip::psram().is_some() // UNVERIFIED on P4: no controller/cache/MMU programming here
    }
}

/// Minimum arena size for which a task block is placed in PSRAM (small tasks stay in SRAM: stack speed, no PMP/cache surprises).
pub const MIN_ARENA: usize = 8 * 1024;
pub fn prefer(arena: usize) -> bool {
    arena >= MIN_ARENA
}

/// Register the PSRAM region with the heap if there is one.  Returns its size in bytes (0 = none).
pub fn init_heap() -> usize {
    let r = ChipPsram;
    if !r.setup() {
        return 0;
    }
    let (s, e) = r.range();
    let s = (s + 15) & !15;
    if e <= s {
        return 0;
    }
    // SAFETY: the chip reported [s, e) as usable RAM that nothing else owns (linker region PSRAM / probed window).
    unsafe { HEAP.add_psram(s, e) };
    e - s
}
