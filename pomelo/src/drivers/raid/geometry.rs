// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Where the bytes of an array live on its members.
//!
//! Pure address arithmetic, no I/O.  The formulas follow what Linux MD does
//! on disk (they have to: the point is to read arrays made by mdadm); the
//! comments name the corresponding Linux concept where that helps.
//!
//! All offsets and sizes in this file are in **bytes**.  Members are
//! addressed by *slot* (their role number, `0..raid_disks`), and member
//! offsets are relative to the start of the member's data area.

use alloc::vec::Vec;

/// One RAID 0 zone: a range of the array striped over the members that are
/// long enough to reach it.  Members of equal size give a single zone.
pub struct Zone {
    /// Array offset where the zone ends (it starts where the previous ends).
    pub end: u64,
    /// Offset on every participating member where this zone's chunks start.
    pub dev_start: u64,
    /// The participating slots, in slot order.
    pub slots: Vec<u8>,
}

pub struct Raid0 {
    pub chunk: u64,
    pub zones: Vec<Zone>,
    /// The "alternate" multi-zone layout (Linux 3.14 and later behaviour)
    /// instead of the "original" one.  They differ only in which member of a
    /// zone beyond the first holds a given chunk.
    pub alternate: bool,
}

impl Raid0 {
    /// Location of array byte `offset`: slot, member offset, and how many
    /// bytes from there on are contiguous on that member.
    pub fn map(&self, offset: u64) -> Option<(usize, u64, u64)> {
        let mut zone_start = 0u64;
        for (index, zone) in self.zones.iter().enumerate() {
            if offset < zone.end {
                let width = zone.slots.len() as u64;
                let in_zone = offset - zone_start;
                let in_chunk = offset % self.chunk;
                // The original layout picks the member by the chunk's number
                // in the whole array, the alternate one by its number in the
                // zone.  (Zone 0 starts at 0, so both agree there.)
                let selector = (if self.alternate && index > 0 { in_zone } else { offset }) / self.chunk;
                let slot = zone.slots[(selector % width) as usize] as usize;
                let row = in_zone / (self.chunk * width);
                return Some((slot, zone.dev_start + row * self.chunk + in_chunk, self.chunk - in_chunk));
            }
            zone_start = zone.end;
        }
        None
    }
}

/// RAID 10, "near" layout: each chunk is stored `copies` times on
/// consecutive slots, wrapping to the next row of chunks after the last slot.
pub struct Raid10 {
    pub chunk: u64,
    pub disks: u32,
    pub copies: u32,
}

impl Raid10 {
    /// Location of copy `copy` of array byte `offset`: slot and member offset.
    pub fn map(&self, offset: u64, copy: u32) -> (usize, u64) {
        let position = offset / self.chunk * self.copies as u64 + copy as u64;
        let slot = (position % self.disks as u64) as usize;
        let row = position / self.disks as u64;
        (slot, row * self.chunk + offset % self.chunk)
    }
}

/// RAID 5 and RAID 6 with one of the four rotating layouts.
pub struct Parity {
    pub chunk: u64,
    pub disks: u32,
    /// 0 left-asymmetric, 1 right-asymmetric, 2 left-symmetric, 3 right-symmetric.
    pub layout: u32,
    /// RAID 6: a second parity block (Q) follows P.
    pub raid6: bool,
}

impl Parity {
    pub fn data_disks(&self) -> u64 {
        self.disks as u64 - if self.raid6 { 2 } else { 1 }
    }

    /// Bytes of array data per stripe.
    pub fn stripe_bytes(&self) -> u64 {
        self.chunk * self.data_disks()
    }

    /// Slots of the P and (RAID 6) Q blocks of `stripe`.
    pub fn parity_slots(&self, stripe: u64) -> (usize, Option<usize>) {
        let n = self.disks as u64;
        let turn = stripe % n;
        // "Left" layouts walk P from the last slot down, "right" from 0 up.
        let p = if self.layout & 1 == 0 { n - 1 - turn } else { turn };
        let q = self.raid6.then_some(((p + 1) % n) as usize);
        (p as usize, q)
    }

    /// Slot holding data chunk `index` (`0..data_disks`) of `stripe`.
    pub fn data_slot(&self, stripe: u64, index: u64) -> usize {
        let n = self.disks as u64;
        let (p, q) = self.parity_slots(stripe);
        let p = p as u64;
        let slot = if self.layout >= 2 {
            // Symmetric: data continues right after the parity, wrapping.
            (p + if self.raid6 { 2 } else { 1 } + index) % n
        } else if !self.raid6 {
            // Asymmetric: data in slot order, stepping over P.
            if index >= p { index + 1 } else { index }
        } else if q == Some(0) {
            // P in the last slot, Q wrapped to slot 0: data in 1..n-1.
            index + 1
        } else if index >= p {
            index + 2
        } else {
            index
        };
        slot as usize
    }

    /// The exponent of 2 that `slot`'s data is multiplied by in the Q
    /// syndrome of a stripe whose Q is in `q`.  Linux numbers the data blocks
    /// starting with the slot after Q and wrapping around, in every layout -
    /// which equals the data index only for the symmetric ones.
    pub fn syndrome_index(&self, q: usize, slot: usize) -> usize {
        let n = self.disks as usize;
        (slot + n - q - 1) % n
    }
}

pub enum Geometry {
    /// Members appended one after the other; `ends[slot]` is the array
    /// offset where that member's part ends.
    Linear { ends: Vec<u64> },
    Raid0(Raid0),
    /// Every member holds the whole array.
    Raid1,
    Raid10(Raid10),
    Parity(Parity),
}
