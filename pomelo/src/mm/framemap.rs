// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The data structure behind the physical frame allocator (`phys.rs`): a bitmap with one bit per 4 KiB frame
//! (set = free) and a summary bitmap with one bit per bitmap word (set = the word has a free frame), so that "find
//! the next free frame" and "find a run" skip 64 words (4096 frames, 16 MiB of RAM) per step.
//!
//! Nothing in here depends on the rest of the kernel: the storage is handed in as raw pointers and the planning
//! of where that storage lives (`carve`) is a pure function of the memory map.  That is what lets
//! `tools/bigmem-host` compile this very file on the host and run it against memory maps with RAM at 1 TiB and
//! 16 TiB, holes, unaligned regions and a clamp at the top.

pub const PAGE: u64 = 4096;

/// Bitmap words needed for `frames` frames.
pub const fn words_for(frames: u64) -> usize {
    frames.div_ceil(64) as usize
}

/// Summary words needed for `words` bitmap words.
pub const fn sum_words_for(words: usize) -> usize {
    words.div_ceil(64)
}

/// Bytes of backing store (bitmap, then summary), rounded up to whole pages, for `frames` frames.
pub const fn storage_bytes(frames: u64) -> u64 {
    let w = words_for(frames);
    let b = ((w + sum_words_for(w)) * 8) as u64;
    b.div_ceil(PAGE) * PAGE
}

pub struct Bitmap {
    bits: *mut u64,
    sum: *mut u64,
    /// Capacity in words.
    words: usize,
    /// Lowest word that might contain a free frame (of the low zone when there is a split).
    pub hint: usize,
    /// Zone split (word index; 0 = none): frames from this word up are the "high zone" and are handed out first,
    /// so that memory below it (what 32-bit DMA devices can reach) is left for those who need it.
    pub split: usize,
    /// Lowest word of the high zone that might contain a free frame.
    pub hint_hi: usize,
    /// One past the highest word containing usable RAM.
    pub limit: usize,
    pub free: usize,
    pub total: usize,
}

// The storage is owned by the allocator and only touched under its lock.
unsafe impl Send for Bitmap {}

impl Bitmap {
    pub const fn empty() -> Bitmap {
        Bitmap { bits: core::ptr::null_mut(), sum: core::ptr::null_mut(), words: 0, hint: 0, split: 0, hint_hi: 0, limit: 0, free: 0, total: 0 }
    }

    /// Use `bits` (`words` zeroed words) and `sum` (`sum_words_for(words)` zeroed words) as storage.
    ///
    /// # Safety
    /// Both areas must be valid, writable, zeroed, and exclusively owned by this bitmap from now on.
    pub unsafe fn new(bits: *mut u64, sum: *mut u64, words: usize) -> Bitmap {
        Bitmap { bits, sum, words, hint: 0, split: 0, hint_hi: 0, limit: 0, free: 0, total: 0 }
    }

    /// Capacity in frames.
    pub fn frames(&self) -> usize {
        self.words * 64
    }

    #[inline]
    fn word(&self, w: usize) -> u64 {
        assert!(w < self.words);
        unsafe { *self.bits.add(w) }
    }

    #[inline]
    fn put_word(&mut self, w: usize, v: u64) {
        assert!(w < self.words);
        unsafe {
            *self.bits.add(w) = v;
            let s = self.sum.add(w / 64);
            if v != 0 {
                *s |= 1 << (w % 64);
            } else {
                *s &= !(1 << (w % 64));
            }
        }
    }

    /// Is frame `idx` free?
    #[inline]
    pub fn is_free(&self, idx: usize) -> bool {
        self.word(idx / 64) & (1 << (idx % 64)) != 0
    }

    /// Mark frame `idx` allocated (it must be free).  Does not touch the counters.
    #[inline]
    #[allow(dead_code)]
    pub fn take(&mut self, idx: usize) {
        let w = idx / 64;
        let v = self.word(w);
        debug_assert!(v & (1 << (idx % 64)) != 0);
        self.put_word(w, v & !(1 << (idx % 64)));
    }

    /// Mark frame `idx` free (it must be allocated).  Does not touch the counters.
    #[inline]
    pub fn put(&mut self, idx: usize) {
        let w = idx / 64;
        let v = self.word(w);
        debug_assert!(v & (1 << (idx % 64)) == 0);
        self.put_word(w, v | (1 << (idx % 64)));
    }

    /// First word at or after `from` (below `limit`) that has a free frame.
    pub fn next_word(&self, from: usize) -> Option<usize> {
        if from >= self.limit {
            return None;
        }
        let mut s = from / 64;
        let mut m = unsafe { *self.sum.add(s) } & (!0u64 << (from % 64));
        loop {
            if m != 0 {
                let w = s * 64 + m.trailing_zeros() as usize;
                return (w < self.limit).then_some(w);
            }
            s += 1;
            if s * 64 >= self.limit {
                return None;
            }
            m = unsafe { *self.sum.add(s) };
        }
    }

    /// Start preferring frames from word `split` up (see `split`).
    pub fn set_split(&mut self, split: usize) {
        self.split = split;
        self.hint_hi = split;
    }

    /// Take a free frame: the lowest one of the high zone if there is one, else the lowest one of all.
    pub fn alloc_one(&mut self) -> Option<usize> {
        if self.split != 0 {
            if let Some(w) = self.next_word(self.hint_hi.max(self.split)) {
                self.hint_hi = w;
                return Some(self.take_lowest(w));
            }
        }
        let w = self.next_word(self.hint)?;
        self.hint = w;
        Some(self.take_lowest(w))
    }

    fn take_lowest(&mut self, w: usize) -> usize {
        let v = self.word(w);
        self.put_word(w, v & (v - 1));
        self.free -= 1;
        w * 64 + v.trailing_zeros() as usize
    }

    /// Return a frame; `false` if it was free already (double free) or is not managed.
    pub fn free_one(&mut self, idx: usize) -> bool {
        if idx / 64 >= self.limit || self.is_free(idx) {
            return false;
        }
        self.put(idx);
        self.free += 1;
        let w = idx / 64;
        if self.split != 0 && w >= self.split {
            self.hint_hi = self.hint_hi.min(w);
        } else {
            self.hint = self.hint.min(w);
        }
        true
    }

    /// Set (`free = true`) or clear the bits of frames `[a, b)`; the number of bits that changed.
    fn range(&mut self, a: usize, b: usize, free: bool) -> usize {
        assert!(a <= b && b <= self.frames());
        let (mut i, mut n) = (a, 0);
        while i < b {
            let w = i / 64;
            let (lo, hi) = (i - w * 64, (b - w * 64).min(64));
            let mask = if hi - lo == 64 { !0u64 } else { ((1u64 << (hi - lo)) - 1) << lo };
            let old = self.word(w);
            let new = if free { old | mask } else { old & !mask };
            if new != old {
                n += (old ^ new).count_ones() as usize;
                self.put_word(w, new);
            }
            i = (w + 1) * 64;
        }
        n
    }

    /// Mark `[a, b)` free; counts the newly freed frames in both `free` and `total` (RAM that was not managed before).
    pub fn add_ram(&mut self, a: usize, b: usize) {
        let n = self.range(a, b, true);
        self.free += n;
        self.total += n;
    }

    /// Take `[a, b)` out of the pool for good, as if it had never been RAM (the kernel image).
    pub fn remove_ram(&mut self, a: usize, b: usize) {
        let n = self.range(a, b, false);
        self.free -= n;
        self.total -= n;
    }

    /// Allocate `[a, b)` (all of it was free or not): frames stay counted in `total`.
    pub fn reserve(&mut self, a: usize, b: usize) {
        let n = self.range(a, b, false);
        self.free -= n;
    }

    /// Highest allocated frame in `[a, b)`.
    pub fn highest_used(&self, a: usize, b: usize) -> Option<usize> {
        let mut i = b;
        while i > a {
            let w = (i - 1) / 64;
            let lo = (w * 64).max(a);
            let (lo_bit, hi_bit) = (lo - w * 64, i - w * 64);
            let mask = if hi_bit - lo_bit == 64 { !0u64 } else { ((1u64 << (hi_bit - lo_bit)) - 1) << lo_bit };
            let used = !self.word(w) & mask;
            if used != 0 {
                return Some(w * 64 + 63 - used.leading_zeros() as usize);
            }
            i = lo;
        }
        None
    }

    /// Copy the first `words` words of `src` (and its counters).
    pub fn copy_from(&mut self, src: &Bitmap, words: usize) {
        for w in 0..words {
            let v = src.word(w);
            if v != 0 {
                self.put_word(w, v);
            }
        }
        self.hint = src.hint;
        self.free = src.free;
        self.total = src.total;
    }

    /// Take `count` consecutive free frames (the high zone first); the index of the first.
    pub fn take_run(&mut self, count: usize) -> Option<usize> {
        if self.split != 0 {
            if let Some(i) = self.scan_run(self.hint_hi.max(self.split), count, usize::MAX) {
                return Some(i);
            }
        }
        self.scan_run(self.hint, count, usize::MAX)
    }

    /// As `take_run`, but the whole run must end at or below frame `max_end` (exclusive): DMA zones.
    pub fn take_run_below(&mut self, count: usize, max_end: usize) -> Option<usize> {
        self.scan_run(self.hint, count, max_end)
    }

    /// First run of `count` free frames that starts at or after word `from` and ends at or below `max_end`; taken.
    fn scan_run(&mut self, from: usize, count: usize, max_end: usize) -> Option<usize> {
        assert!(count > 0);
        let end = self.limit.saturating_mul(64).min(max_end);
        let (mut run, mut start) = (0usize, 0usize);
        let mut w = self.next_word(from)?;
        loop {
            if w * 64 >= end {
                return None;
            }
            let v = self.word(w);
            let base = w * 64;
            if v == 0 {
                // A used word ends any run; jump to the next word that has a free frame.
                run = 0;
                w = self.next_word(w + 1)?;
                continue;
            }
            if v == !0u64 {
                if run == 0 {
                    start = base;
                }
                run += 64;
            } else {
                let mut pos = 0usize;
                while pos < 64 && run < count {
                    let x = v >> pos;
                    if x & 1 != 0 {
                        let ones = ((!x).trailing_zeros() as usize).min(64 - pos);
                        if run == 0 {
                            start = base + pos;
                        }
                        run += ones;
                        pos += ones;
                    } else {
                        run = 0;
                        pos += (x.trailing_zeros() as usize).min(64 - pos);
                    }
                }
            }
            if run >= count {
                // Later runs start higher: if this one does not fit below `max_end`, nothing does.
                if start + count > end {
                    return None;
                }
                self.range(start, start + count, false);
                self.free -= count;
                return Some(start);
            }
            w += 1;
            if w >= self.limit {
                return None;
            }
        }
    }

    /// Take one frame below frame index `max_end`.
    #[allow(dead_code)]
    pub fn alloc_below(&mut self, max_end: usize) -> Option<usize> {
        self.take_run_below(1, max_end)
    }
}

/// Where to put `bytes` of metadata at boot, before the allocator exists: the highest page-aligned spot inside one
/// RAM range `ram` (`(start, end)` pairs, page aligned) that overlaps none of `taken` and, where it lies below
/// `window`, only frames that are still free in `early`.  The top of the highest region is used: it keeps low memory
/// (DMA zones, the boot mapping) for the things that need it.  `None` if no single range is big enough.
pub fn carve(ram: &[(u64, u64)], taken: &[(u64, u64)], bytes: u64, early: &Bitmap, window: u64) -> Option<u64> {
    let bytes = bytes.div_ceil(PAGE) * PAGE;
    let mut bound = (u64::MAX, u64::MAX);
    loop {
        // The region with the highest (end, start) below the last one tried.
        let mut best: Option<(u64, u64)> = None;
        for &(s, e) in ram {
            if (e, s) < bound && e > s && best.is_none_or(|b| (e, s) > (b.1, b.0)) {
                best = Some((s, e));
            }
        }
        let (s, e) = best?;
        bound = (e, s);
        let mut end = e;
        'cand: while end >= s + bytes {
            let a = end - bytes;
            for &(ts, te) in taken {
                if a < te && ts < end {
                    end = ts & !(PAGE - 1);
                    continue 'cand;
                }
            }
            if a < window {
                let hi = end.min(window);
                if let Some(used) = early.highest_used((a / PAGE) as usize, (hi / PAGE) as usize) {
                    end = used as u64 * PAGE;
                    continue 'cand;
                }
            }
            return Some(a);
        }
    }
}

/// Never hand out anything below 1 MiB (firmware data, legacy devices).
pub const LOW_RESERVED: u64 = 0x10_0000;
/// Devices limited to 32-bit DMA addresses reach everything below this.
pub const DMA32_LIMIT: u64 = 1 << 32;

/// Normalise the RAM entries of a memory map (`(start, len)`): whole frames only, nothing below `LOW_RESERVED`,
/// nothing at or above `max_phys`.  Returns how many ranges were written to `out` (`out.len() >= ram.len()`), the
/// end of the highest one, and whether anything had to be cut off at `max_phys`.
pub fn collect_ram(ram: &[(u64, u64)], max_phys: u64, out: &mut [(u64, u64)]) -> (usize, u64, bool) {
    let (mut n, mut top, mut clamped) = (0, 0u64, false);
    for &(start, len) in ram {
        let Some(end) = start.checked_add(len) else { continue };
        let s = start.max(LOW_RESERVED).div_ceil(PAGE) * PAGE;
        let mut e = end & !(PAGE - 1);
        if e > max_phys {
            clamped = true;
            e = max_phys;
        }
        if e > s {
            out[n] = (s, e);
            n += 1;
            top = top.max(e);
        }
    }
    (n, top, clamped)
}

/// First stage, with the small statically allocated bitmap `bm` (capacity at least `window` frames): the RAM below
/// `window`, minus the kernel image.  Everything the kernel needs before its direct map is complete comes from here.
pub fn early_fill(bm: &mut Bitmap, ram: &[(u64, u64)], kernel: (u64, u64), top: u64, window: u64) {
    for &(s, e) in ram {
        let e = e.min(window);
        if e > s {
            bm.add_ram((s / PAGE) as usize, (e / PAGE) as usize);
        }
    }
    bm.remove_ram((kernel.0 / PAGE).min(window / PAGE) as usize, kernel.1.div_ceil(PAGE).min(window / PAGE) as usize);
    bm.hint = (LOW_RESERVED / PAGE) as usize / 64;
    bm.limit = words_for(top.min(window) / PAGE);
}

/// Where the second stage puts its metadata: (bitmap + summary, reference counts), physical addresses.
pub fn plan(ram: &[(u64, u64)], kernel: (u64, u64), top: u64, window: u64, early: &Bitmap) -> Option<(u64, u64)> {
    let frames = top / PAGE;
    let bm_bytes = storage_bytes(frames);
    let refs_bytes = (frames * 4).div_ceil(PAGE) * PAGE;
    let mut taken = [kernel, (0, 0)];
    let bm = carve(ram, &taken[..1], bm_bytes, early, window)?;
    taken[1] = (bm, bm + bm_bytes);
    let refs = carve(ram, &taken, refs_bytes, early, window)?;
    Some((bm, refs))
}

/// Second stage: fill `new` (zeroed, capacity for `top`) from the first stage `early` and the RAM above `window`,
/// keeping out the kernel image and the metadata (`carved`: still counted as RAM, never free).  Afterwards `new`
/// replaces `early`.
pub fn full_fill(new: &mut Bitmap, early: &Bitmap, ram: &[(u64, u64)], kernel: (u64, u64), carved: &[(u64, u64)], top: u64, window: u64) {
    new.copy_from(early, early.limit);
    for &(s, e) in ram {
        let s = s.max(window);
        if e > s {
            new.add_ram((s / PAGE) as usize, (e / PAGE) as usize);
        }
    }
    // The kernel image above the window (below it the first stage left it out already).
    let top_frames = top / PAGE;
    new.remove_ram((kernel.0 / PAGE).max(window / PAGE).min(top_frames) as usize, kernel.1.div_ceil(PAGE).max(window / PAGE).min(top_frames) as usize);
    for &(s, e) in carved {
        new.reserve((s / PAGE) as usize, (e / PAGE) as usize);
    }
    new.limit = words_for(top / PAGE);
    // Above 4 GiB there is a high zone: generic allocations take from it first and leave the low memory to the
    // 32-bit DMA devices and the real-mode trampoline.
    let split = (DMA32_LIMIT / PAGE / 64) as usize;
    if new.limit > split {
        new.set_split(split);
    }
}
