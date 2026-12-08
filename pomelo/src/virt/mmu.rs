// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Second-level address translation tables (AMD nested page tables, Intel EPT): one 4-level walker, 4 KiB leaves
//! only, with the vendor's entry encoding supplied through `Slat`.
//!
//! No kernel dependencies: memory is reached through `Frames`, so the walker runs unchanged in the host-side
//! tests (`tools/virt-host`) against a fake physical memory.
//!
//! Every leaf entry holds one reference on the frame it maps (taken by the caller before `map`, dropped by the
//! caller for every address handed to the `released` callback of the zap functions).

/// Vendor-specific entry encoding.
pub trait Slat {
    /// Entry that points at the next-level table at `pa`.
    fn table(&self, pa: u64) -> u64;
    /// Leaf entry for the 4 KiB frame at `pa` (always readable and executable; `write` as given).
    fn leaf(&self, pa: u64, write: bool) -> u64;
    fn present(&self, e: u64) -> bool;
    fn writable(&self, e: u64) -> bool;
    fn addr(&self, e: u64) -> u64 {
        e & 0x000f_ffff_ffff_f000
    }
}

/// AMD nested page tables use the ordinary long-mode format; every nested access is a "user" access, so U must be set.
pub struct Npt;

impl Slat for Npt {
    fn table(&self, pa: u64) -> u64 {
        pa | 0x7 // P | W | U
    }
    fn leaf(&self, pa: u64, write: bool) -> u64 {
        pa | 0x5 | if write { 0x2 } else { 0 } // P | U (| W); NX clear
    }
    fn present(&self, e: u64) -> bool {
        e & 1 != 0
    }
    fn writable(&self, e: u64) -> bool {
        e & 2 != 0
    }
}

/// Intel EPT: R (0), W (1), X (2), memory type in bits 3..5 of a leaf (6 = write-back).
pub struct Ept;

pub const EPT_R: u64 = 1;
pub const EPT_W: u64 = 2;
pub const EPT_X: u64 = 4;
pub const EPT_MT_WB: u64 = 6 << 3;

impl Slat for Ept {
    fn table(&self, pa: u64) -> u64 {
        pa | EPT_R | EPT_W | EPT_X
    }
    fn leaf(&self, pa: u64, write: bool) -> u64 {
        pa | EPT_R | EPT_X | EPT_MT_WB | if write { EPT_W } else { 0 }
    }
    fn present(&self, e: u64) -> bool {
        e & (EPT_R | EPT_W | EPT_X) != 0
    }
    fn writable(&self, e: u64) -> bool {
        e & EPT_W != 0
    }
}

/// The EPT pointer for a 4-level table at `root`: write-back paging-structure memory, page-walk length 4.
pub const fn eptp(root: u64) -> u64 {
    (root & 0x000f_ffff_ffff_f000) | 6 | 3 << 3
}

/// Physical memory as the walker sees it.
pub trait Frames {
    /// A zeroed frame for a table.
    fn alloc(&mut self) -> Option<u64>;
    fn free(&mut self, pa: u64);
    /// Pointer to the 512 entries of the table at `pa`.
    fn table(&self, pa: u64) -> *mut u64;
}

/// Guest-physical addresses the tables can describe (4 levels of 9 bits + 12).
pub const GPA_LIMIT: u64 = 1 << 48;

fn index(gpa: u64, level: u32) -> usize {
    ((gpa >> (12 + 9 * level)) & 0x1ff) as usize
}

#[derive(Debug, PartialEq, Eq)]
pub enum MapError {
    NoMemory,
    OutOfRange,
}

pub struct Tables {
    pub root: u64,
    /// Table frames in use, the root included.
    pub frames: usize,
    /// Leaf entries present.
    pub leaves: usize,
}

impl Tables {
    pub fn new(f: &mut impl Frames) -> Option<Tables> {
        Some(Tables { root: f.alloc()?, frames: 1, leaves: 0 })
    }

    /// Entry slot for `gpa` at the last level, creating intermediate tables when `create`.
    fn slot(&mut self, s: &impl Slat, f: &mut impl Frames, gpa: u64, create: bool) -> Result<Option<*mut u64>, MapError> {
        if gpa >= GPA_LIMIT {
            return Err(MapError::OutOfRange);
        }
        let mut table = self.root;
        for level in (1..4).rev() {
            // Safety: `table` is a table frame owned by this structure; the index is below 512.
            let e = unsafe { f.table(table).add(index(gpa, level)) };
            let v = unsafe { e.read_volatile() };
            if s.present(v) {
                table = s.addr(v);
            } else if create {
                let new = f.alloc().ok_or(MapError::NoMemory)?;
                self.frames += 1;
                unsafe { e.write_volatile(s.table(new)) };
                table = new;
            } else {
                return Ok(None);
            }
        }
        Ok(Some(unsafe { f.table(table).add(index(gpa, 0)) }))
    }

    /// The leaf entry for `gpa`, if present: (frame, writable).
    pub fn lookup(&mut self, s: &impl Slat, f: &mut impl Frames, gpa: u64) -> Option<(u64, bool)> {
        let e = self.slot(s, f, gpa, false).ok()??;
        let v = unsafe { e.read_volatile() };
        s.present(v).then(|| (s.addr(v), s.writable(v)))
    }

    /// Map the page of `gpa` to frame `pa`.  Returns the frame that was mapped there before (the caller drops its
    /// reference *after* flushing the guest's TLBs), if any.
    pub fn map(&mut self, s: &impl Slat, f: &mut impl Frames, gpa: u64, pa: u64, write: bool) -> Result<Option<u64>, MapError> {
        let e = self.slot(s, f, gpa, true)?.ok_or(MapError::NoMemory)?;
        let old = unsafe { e.read_volatile() };
        unsafe { e.write_volatile(s.leaf(pa & !0xfff, write)) };
        if s.present(old) {
            Ok(Some(s.addr(old)))
        } else {
            self.leaves += 1;
            Ok(None)
        }
    }

    /// Clear every leaf in `[start, end)`; each frame that was mapped is passed to `released`.  Tables stay.
    pub fn zap_range(&mut self, s: &impl Slat, f: &mut impl Frames, start: u64, end: u64, released: &mut impl FnMut(u64)) {
        let end = end.min(GPA_LIMIT);
        if start >= end {
            return;
        }
        let root = self.root;
        let mut cleared = 0;
        Self::zap_level(s, f, root, 3, 0, start, end, &mut cleared, released);
        self.leaves -= cleared.min(self.leaves);
    }

    #[allow(clippy::too_many_arguments)]
    fn zap_level(s: &impl Slat, f: &mut impl Frames, table: u64, level: u32, base: u64, start: u64, end: u64, cleared: &mut usize, released: &mut impl FnMut(u64)) {
        let span = 1u64 << (12 + 9 * level);
        for i in 0..512u64 {
            let lo = base + i * span;
            let hi = lo + span;
            if hi <= start {
                continue;
            }
            if lo >= end {
                break;
            }
            let e = unsafe { f.table(table).add(i as usize) };
            let v = unsafe { e.read_volatile() };
            if !s.present(v) {
                continue;
            }
            if level == 0 {
                unsafe { e.write_volatile(0) };
                *cleared += 1;
                released(s.addr(v));
            } else {
                Self::zap_level(s, f, s.addr(v), level - 1, lo, start, end, cleared, released);
            }
        }
    }

    /// Clear every leaf and free every table except the root.
    pub fn zap_all(&mut self, s: &impl Slat, f: &mut impl Frames, released: &mut impl FnMut(u64)) {
        let root = self.root;
        Self::free_level(s, f, root, 3, released);
        unsafe { core::ptr::write_bytes(f.table(root), 0, 512) };
        self.frames = 1;
        self.leaves = 0;
    }

    fn free_level(s: &impl Slat, f: &mut impl Frames, table: u64, level: u32, released: &mut impl FnMut(u64)) {
        for i in 0..512 {
            let v = unsafe { f.table(table).add(i).read_volatile() };
            if !s.present(v) {
                continue;
            }
            if level == 0 {
                released(s.addr(v));
            } else {
                Self::free_level(s, f, s.addr(v), level - 1, released);
                f.free(s.addr(v));
            }
        }
    }

    /// Free everything, the root included.  The structure must not be used afterwards.
    pub fn destroy(&mut self, s: &impl Slat, f: &mut impl Frames, released: &mut impl FnMut(u64)) {
        self.zap_all(s, f, released);
        f.free(self.root);
        self.root = 0;
        self.frames = 0;
    }
}
