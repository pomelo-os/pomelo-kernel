// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Software RAID: Linux MD arrays, assembled from their on-disk superblocks.
//!
//! A set of disks that was created with `mdadm` on Linux is recognised at
//! boot ([`init`]), checked, and exposed as one [`BlockDevice`] named
//! `md<N>` (node `/dev/md<N>`); the member disks are *claimed*
//! (`fs::mount::claim_disk`) so that nothing mounts them directly and LVM does
//! not scan them.  Members with legacy 0.90 metadata are claimed too, but not
//! assembled.  Supported: linear, RAID 0 (including members of different
//! sizes), RAID 1, RAID 5 and RAID 6 (the four rotating layouts), RAID 10
//! (near layout); metadata versions 1.0, 1.1 and 1.2.  Arrays with a
//! write-intent bitmap, journal or bad-block list are read-only (a writer
//! would have to maintain those).
//!
//! What it does on disk, in one place:
//!
//! * Reading never changes anything.  Redundant levels survive missing
//!   members and read errors: mirrors fall back to another copy, the parity
//!   levels recompute the block from the rest of the stripe.
//! * Before the first write to an array, every member's superblock is marked
//!   "not in sync" with a higher event count; [`shutdown`] marks them clean
//!   again.  If the machine dies in between, Linux sees an unclean array and
//!   resynchronises it - which is what makes it safe that a stripe update
//!   here is not atomic.
//! * There is **no resync or rebuild**.  An array that needs one (unclean,
//!   or a parity level with a member missing) is therefore read-only; a
//!   mirror that loses a member keeps accepting writes and records the loss
//!   in the remaining superblocks, so Linux will not trust the lost member
//!   when it reappears.
//!
//! Whole devices only: partition tables are not read, nor are arrays built
//! from other arrays.
//!
//! Locking: one spinlock per array, held for the whole of a read or write.
//! All block I/O is synchronous and single-CPU, so this costs nothing and
//! makes every stripe update atomic with respect to other requests.

mod assemble;
mod geometry;
mod gf;
mod superblock;

use super::block::{self, BlockDevice, SECTOR_SIZE};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use geometry::{Geometry, Parity};
use superblock::Superblock;

/// The most members an array may have.  MD allows far more; the limit keeps
/// "set of slots" a plain `u64` and bounds the work per request.
const MAX_DISKS: u32 = 64;
/// Parity computations work on pieces of at most this many bytes, which
/// bounds the temporary buffers no matter how large the chunks are.
const PIECE: usize = 64 * 1024;

/// One member disk of a started array.
struct Member {
    dev: Arc<dyn BlockDevice>,
    /// Byte offset of the data area on the device.
    data_start: u64,
    /// Bytes of the data area the array may use (validated against the device).
    data_len: u64,
    /// Byte offset of the superblock on the device.
    sb_at: u64,
}

/// The part of an array that changes while it runs.
struct State {
    /// Slots that cannot be used: no member at assembly, or failed since.
    gone: u64,
    /// Superblocks say "not in sync" (we wrote to the array).
    dirty: bool,
    /// Writes are refused with `EROFS`.
    read_only: bool,
    /// A write failed half-way on a level where that leaves redundancy
    /// inconsistent: never mark the array clean again, Linux must resync.
    broken: bool,
    /// Event count of the newest superblocks.
    events: u64,
    /// Superblock of each slot's member, for rewriting.
    superblocks: Vec<Option<Superblock>>,
}

pub struct Array {
    name: String,
    /// Indexed by slot; `None` where the array is degraded.
    members: Vec<Option<Member>>,
    geometry: Geometry,
    /// Size in bytes (a multiple of the sector size).
    capacity: u64,
    /// Requests sent to members (statistics).
    requests: AtomicU64,
    state: Spinlock<State>,
}

impl Array {
    fn disks(&self) -> usize {
        self.members.len()
    }

    fn live(&self, st: &State, slot: usize) -> bool {
        st.gone & (1 << slot) == 0 && self.members[slot].is_some()
    }

    /// Can the array still serve every block with the slots in `gone` unusable?
    fn enough(&self, gone: u64) -> bool {
        assemble::enough(&self.geometry, self.disks() as u32, gone)
    }

    /// Whether a member can be dropped from the running array (mirrors) or
    /// its failure has to fail the request (everything else: without a
    /// resync afterwards, carrying on would leave parity stale).
    fn mirrored(&self) -> bool {
        matches!(self.geometry, Geometry::Raid1 | Geometry::Raid10(_))
    }

    // ---- member I/O -------------------------------------------------------

    fn member_read(&self, st: &State, slot: usize, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let Some(member) = self.members.get(slot).and_then(|m| m.as_ref()) else { return Err(EIO) };
        if st.gone & (1 << slot) != 0 {
            return Err(EIO);
        }
        // Cannot happen if the geometry is right; cheap insurance against
        // reading another array's data or the superblock if it is not.
        let end = offset.checked_add(buf.len() as u64).ok_or(EIO)?;
        if end > member.data_len {
            return Err(EIO);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        member.dev.read(member.data_start + offset, buf).map_err(|_| EIO)
    }

    fn member_write(&self, st: &State, slot: usize, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        let Some(member) = self.members.get(slot).and_then(|m| m.as_ref()) else { return Err(EIO) };
        if st.gone & (1 << slot) != 0 {
            return Err(EIO);
        }
        let end = offset.checked_add(buf.len() as u64).ok_or(EIO)?;
        if end > member.data_len {
            return Err(EIO);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        member.dev.write(member.data_start + offset, buf).map_err(|_| EIO)
    }

    // ---- superblock maintenance -------------------------------------------

    /// Write the current state (event count, clean or not, lost slots) to
    /// every usable member.  A mirror member that cannot be written is
    /// dropped and the rest updated again; anywhere else that is an error.
    fn write_superblocks(&self, st: &mut State, clean: bool) -> Result<(), Errno> {
        // Each round either succeeds or loses at least one more member.
        for _ in 0..=self.disks() {
            let mut failed = 0u64;
            for slot in 0..self.disks() {
                if !self.live(st, slot) {
                    continue;
                }
                let (Some(member), Some(sb)) = (&self.members[slot], st.superblocks[slot].as_mut()) else { continue };
                let image = sb.update(st.events, clean, st.gone);
                self.requests.fetch_add(1, Ordering::Relaxed);
                // Flush too: the "not in sync" mark must be durable before any data is written.
                if member.dev.write(member.sb_at, image).is_err() || member.dev.flush().is_err() {
                    failed |= 1 << slot;
                }
            }
            if failed == 0 {
                return Ok(());
            }
            if !self.mirrored() || !self.enough(st.gone | failed) {
                println!("raid: {}: cannot update the superblocks, array is now read-only", self.name);
                st.broken = true;
                st.read_only = true;
                return Err(EIO);
            }
            self.drop_slots(st, failed);
        }
        Err(EIO)
    }

    /// Record that the slots in `failed` are lost.  The event count moves by
    /// two because Linux accepts a member that is exactly one event behind.
    fn drop_slots(&self, st: &mut State, failed: u64) {
        for slot in 0..self.disks() {
            if failed & (1 << slot) != 0 {
                if let Some(member) = &self.members[slot] {
                    println!("raid: {}: {} failed, continuing without it", self.name, member.dev.name());
                }
            }
        }
        st.gone |= failed;
        st.events = st.events.saturating_add(2);
    }

    /// A write to mirror member `slot` failed.  Drop the member if the array
    /// can live without it; `Err` if it cannot.
    fn mirror_write_failed(&self, st: &mut State, slot: usize) -> Result<(), Errno> {
        if !self.enough(st.gone | 1 << slot) {
            println!("raid: {}: write failed on the last copy, array is now read-only", self.name);
            st.broken = true;
            st.read_only = true;
            return Err(EIO);
        }
        self.drop_slots(st, 1 << slot);
        self.write_superblocks(st, false)
    }

    /// Called before any data is written: make sure the superblocks say the
    /// array is in use.
    fn begin_write(&self, st: &mut State) -> Result<(), Errno> {
        if st.read_only {
            return Err(EROFS);
        }
        if st.dirty {
            return Ok(());
        }
        // Degraded: the missing members must end up at least two events
        // behind (see `drop_slots`), whatever they have on them.
        st.events = st.events.saturating_add(if st.gone != 0 { 2 } else { 1 });
        self.write_superblocks(st, false)?;
        st.dirty = true;
        Ok(())
    }

    /// Mark the array clean again (shutdown).
    fn finish(&self) {
        let mut st = self.state.lock();
        if !st.dirty {
            return;
        }
        if st.broken {
            println!("raid: {}: left marked unclean, Linux will resynchronise it", self.name);
            return;
        }
        st.events = st.events.saturating_add(1);
        if self.write_superblocks(&mut st, true).is_ok() {
            st.dirty = false;
        }
    }

    // ---- reading ----------------------------------------------------------

    /// Read the start of `buf` from array offset `offset`: as much as lies
    /// in one contiguous run on the members.  Returns the number of bytes.
    fn read_run(&self, st: &State, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        match &self.geometry {
            Geometry::Linear { ends } => {
                let (slot, at, run) = linear_map(ends, offset).ok_or(EIO)?;
                let n = clamp(run, buf.len());
                self.member_read(st, slot, at, &mut buf[..n])?;
                Ok(n)
            }
            Geometry::Raid0(g) => {
                let (slot, at, run) = g.map(offset).ok_or(EIO)?;
                let n = clamp(run, buf.len());
                self.member_read(st, slot, at, &mut buf[..n])?;
                Ok(n)
            }
            Geometry::Raid1 => {
                // Any copy will do; move on to the next when one fails.
                for slot in 0..self.disks() {
                    if self.live(st, slot) && self.member_read(st, slot, offset, buf).is_ok() {
                        return Ok(buf.len());
                    }
                }
                Err(EIO)
            }
            Geometry::Raid10(g) => {
                let n = clamp(g.chunk - offset % g.chunk, buf.len());
                for copy in 0..g.copies {
                    let (slot, at) = g.map(offset, copy);
                    if self.live(st, slot) && self.member_read(st, slot, at, &mut buf[..n]).is_ok() {
                        return Ok(n);
                    }
                }
                Err(EIO)
            }
            Geometry::Parity(g) => {
                let stripe = offset / g.stripe_bytes();
                let in_stripe = offset % g.stripe_bytes();
                let (index, in_chunk) = (in_stripe / g.chunk, in_stripe % g.chunk);
                let n = clamp(g.chunk - in_chunk, buf.len());
                let slot = g.data_slot(stripe, index);
                let at = stripe.checked_mul(g.chunk).and_then(|s| s.checked_add(in_chunk)).ok_or(EIO)?;
                if self.live(st, slot) && self.member_read(st, slot, at, &mut buf[..n]).is_ok() {
                    return Ok(n);
                }
                // Missing member or read error: recompute from the others.
                for (i, piece) in buf[..n].chunks_mut(PIECE).enumerate() {
                    self.reconstruct(st, g, stripe, at + (i * PIECE) as u64, slot, piece)?;
                }
                Ok(n)
            }
        }
    }

    /// Recompute what data slot `target` holds at member offset `at` of
    /// `stripe` from the other members.  `out.len() <= PIECE`.
    fn reconstruct(
        &self,
        st: &State,
        g: &Parity,
        stripe: u64,
        at: u64,
        target: usize,
        out: &mut [u8],
    ) -> Result<(), Errno> {
        let (p, q) = g.parity_slots(stripe);
        let mut tmp = vec![0u8; out.len()];
        // `out` accumulates the XOR of all readable data blocks; for RAID 6
        // `q_sum` accumulates their Q syndrome.
        out.fill(0);
        let mut q_sum = if q.is_some() { vec![0u8; out.len()] } else { Vec::new() };
        // A second data block that cannot be read (RAID 6 can afford one).
        let mut other: Option<usize> = None;
        for slot in 0..self.disks() {
            if slot == target || slot == p || Some(slot) == q {
                continue;
            }
            if self.member_read(st, slot, at, &mut tmp).is_err() {
                if q.is_none() || other.is_some() {
                    return Err(EIO);
                }
                other = Some(slot);
                continue;
            }
            gf::xor_into(out, &tmp);
            if let Some(q) = q {
                gf::mul_xor_into(&mut q_sum, gf::pow2(g.syndrome_index(q, slot)), &tmp);
            }
        }
        let p_ok = self.member_read(st, p, at, &mut tmp).is_ok();
        if p_ok {
            // out = P ^ (sum of readable data) = XOR of the unreadable data blocks.
            gf::xor_into(out, &tmp);
            if other.is_none() {
                return Ok(());
            }
        }
        // From here on Q is needed: either P is gone too, or two data blocks are.
        let Some(q) = q else { return Err(EIO) };
        if self.member_read(st, q, at, &mut tmp).is_err() {
            return Err(EIO);
        }
        // q_sum = Q ^ (syndrome of readable data) = syndrome of the unreadable blocks.
        gf::xor_into(&mut q_sum, &tmp);
        let gx = gf::pow2(g.syndrome_index(q, target));
        match other {
            // One unknown, no P:  q_sum = g^x * Dx.
            None => {
                gf::scale(&mut q_sum, gf::inv(gx));
                out.copy_from_slice(&q_sum);
                Ok(())
            }
            // Two unknowns, P and Q:  out = Dx ^ Dz,  q_sum = g^x*Dx ^ g^z*Dz
            // =>  Dx = (q_sum ^ g^z * out) / (g^x ^ g^z).
            Some(z) if p_ok => {
                let gz = gf::pow2(g.syndrome_index(q, z));
                gf::mul_xor_into(&mut q_sum, gz, out);
                gf::scale(&mut q_sum, gf::inv(gx ^ gz));
                out.copy_from_slice(&q_sum);
                Ok(())
            }
            // Two data blocks and P: more than RAID 6 can take.
            Some(_) => Err(EIO),
        }
    }

    // ---- writing ----------------------------------------------------------

    /// Write the start of `buf` at array offset `offset`; returns how many
    /// bytes were taken (see `read_run`).
    fn write_run(&self, st: &mut State, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        match &self.geometry {
            Geometry::Linear { ends } => {
                let (slot, at, run) = linear_map(ends, offset).ok_or(EIO)?;
                let n = clamp(run, buf.len());
                self.member_write(st, slot, at, &buf[..n]).inspect_err(|_| self.striped_write_failed(st))?;
                Ok(n)
            }
            Geometry::Raid0(g) => {
                let (slot, at, run) = g.map(offset).ok_or(EIO)?;
                let n = clamp(run, buf.len());
                self.member_write(st, slot, at, &buf[..n]).inspect_err(|_| self.striped_write_failed(st))?;
                Ok(n)
            }
            Geometry::Raid1 => {
                for slot in 0..self.disks() {
                    if self.live(st, slot) && self.member_write(st, slot, offset, buf).is_err() {
                        self.mirror_write_failed(st, slot)?;
                    }
                }
                Ok(buf.len())
            }
            Geometry::Raid10(g) => {
                let n = clamp(g.chunk - offset % g.chunk, buf.len());
                for copy in 0..g.copies {
                    let (slot, at) = g.map(offset, copy);
                    if self.live(st, slot) && self.member_write(st, slot, at, &buf[..n]).is_err() {
                        self.mirror_write_failed(st, slot)?;
                    }
                }
                Ok(n)
            }
            Geometry::Parity(g) => {
                let result = self.write_parity(st, g, offset, buf);
                if result == Err(EIO) {
                    // Data and parity of a stripe may now disagree.
                    println!("raid: {}: write failed, array is now read-only", self.name);
                    st.broken = true;
                    st.read_only = true;
                }
                result
            }
        }
    }

    /// A member of a level without redundancy rejected a write.  Nothing to
    /// repair; just stop writing.
    fn striped_write_failed(&self, st: &mut State) {
        println!("raid: {}: write failed, array is now read-only", self.name);
        st.read_only = true;
    }

    fn write_parity(&self, st: &State, g: &Parity, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        let stripe_bytes = g.stripe_bytes();
        let stripe = offset / stripe_bytes;
        let in_stripe = offset % stripe_bytes;
        let (p, q) = g.parity_slots(stripe);
        let base = stripe.checked_mul(g.chunk).ok_or(EIO)?;

        if in_stripe == 0 && buf.len() as u64 >= stripe_bytes {
            // The whole stripe is replaced: parity comes from the new data
            // alone, nothing has to be read.
            let chunk = g.chunk as usize;
            let mut done = 0usize;
            while done < chunk {
                let len = (chunk - done).min(PIECE);
                let mut p_new = vec![0u8; len];
                let mut q_new = if q.is_some() { vec![0u8; len] } else { Vec::new() };
                for index in 0..g.data_disks() {
                    let slot = g.data_slot(stripe, index);
                    let from = index as usize * chunk + done;
                    let data = &buf[from..from + len];
                    gf::xor_into(&mut p_new, data);
                    if let Some(q) = q {
                        gf::mul_xor_into(&mut q_new, gf::pow2(g.syndrome_index(q, slot)), data);
                    }
                    self.member_write(st, slot, base + done as u64, data)?;
                }
                self.member_write(st, p, base + done as u64, &p_new)?;
                if let Some(q) = q {
                    self.member_write(st, q, base + done as u64, &q_new)?;
                }
                done += len;
            }
            return Ok(stripe_bytes as usize);
        }

        // Read-modify-write of one piece of one chunk: parity changes by
        // exactly the difference between the old and the new data.
        let (index, in_chunk) = (in_stripe / g.chunk, in_stripe % g.chunk);
        let n = clamp(g.chunk - in_chunk, buf.len()).min(PIECE);
        let slot = g.data_slot(stripe, index);
        let at = base + in_chunk;
        let mut delta = vec![0u8; n];
        let mut parity = vec![0u8; n];
        // The old data must be exact; anything else is an error that leaves
        // the stripe untouched (hence not EIO from here: see `write_run`).
        self.member_read(st, slot, at, &mut delta).map_err(|_| EAGAIN)?;
        self.member_read(st, p, at, &mut parity).map_err(|_| EAGAIN)?;
        gf::xor_into(&mut delta, &buf[..n]);
        gf::xor_into(&mut parity, &delta);
        let mut q_parity = Vec::new();
        if let Some(q) = q {
            q_parity = vec![0u8; n];
            self.member_read(st, q, at, &mut q_parity).map_err(|_| EAGAIN)?;
            gf::mul_xor_into(&mut q_parity, gf::pow2(g.syndrome_index(q, slot)), &delta);
        }
        self.member_write(st, slot, at, &buf[..n])?;
        self.member_write(st, p, at, &parity)?;
        if let Some(q) = q {
            self.member_write(st, q, at, &q_parity)?;
        }
        Ok(n)
    }
}

fn clamp(run: u64, len: usize) -> usize {
    run.min(len as u64) as usize
}

/// Linear arrays: slot, member offset and contiguous run for array `offset`.
fn linear_map(ends: &[u64], offset: u64) -> Option<(usize, u64, u64)> {
    let mut start = 0u64;
    for (slot, &end) in ends.iter().enumerate() {
        if offset < end {
            return Some((slot, offset - start, end - offset));
        }
        start = end;
    }
    None
}

impl BlockDevice for Array {
    fn name(&self) -> &str {
        &self.name
    }

    fn capacity_sectors(&self) -> u64 {
        self.capacity / SECTOR_SIZE as u64
    }

    fn read_only(&self) -> bool {
        self.state.lock().read_only
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.capacity {
            return Err(EINVAL);
        }
        let st = self.state.lock();
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.read_run(&st, offset + done as u64, &mut buf[done..])?;
            // A run is never empty inside the array; never loop on a bug.
            if n == 0 {
                return Err(EIO);
            }
            done += n;
        }
        Ok(())
    }

    fn write(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        let end = offset.checked_add(buf.len() as u64).ok_or(EINVAL)?;
        if end > self.capacity {
            return Err(EINVAL);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock();
        self.begin_write(&mut st)?;
        let mut done = 0usize;
        while done < buf.len() {
            if st.read_only {
                return Err(EIO);
            }
            let n = match self.write_run(&mut st, offset + done as u64, &buf[done..]) {
                Ok(0) => return Err(EIO),
                Ok(n) => n,
                // An untouched stripe whose old contents could not be read.
                Err(e) if e == EAGAIN => return Err(EIO),
                Err(e) => return Err(e),
            };
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Errno> {
        let st = self.state.lock();
        let mut result = Ok(());
        for (slot, member) in self.members.iter().enumerate() {
            if let (true, Some(member)) = (self.live(&st, slot), member) {
                if member.dev.flush().is_err() {
                    result = Err(EIO);
                }
            }
        }
        result
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// The set of running arrays.
// ---------------------------------------------------------------------------

static ARRAYS: Spinlock<Vec<Arc<Array>>> = Spinlock::new(Vec::new());

/// Look for MD superblocks on every block device registered so far, start
/// the arrays that are complete enough and register them as block devices.
/// Must run after all disk drivers and before a file system is chosen.
pub fn init() {
    let arrays = assemble::scan(&block::devices());
    for array in &arrays {
        block::register(array.clone());
    }
    *ARRAYS.lock() = arrays;
}

/// Mark every array we wrote to as clean and let go of the arrays (and with
/// them of the member disks).  Runs before the disk drivers shut down; the
/// file systems on the arrays are already unmounted.
pub fn shutdown() {
    let arrays = core::mem::take(&mut *ARRAYS.lock());
    for array in &arrays {
        array.finish();
    }
}
