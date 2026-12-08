// SPDX-License-Identifier: GPL-2.0-only
//! A/B OTA: `otadata` is two 4 KB sectors, each holding one 32-byte record `{seq u32, label[20], state u32, crc u32}`
//! (ESP-IDF layout; crc = `crc32_le(0xFFFFFFFF, seq)`).  The active app slot is `(seq - 1) % n_slots` of the record with
//! the highest valid seq; blank (all 0xFF) or CRC-failing records are ignored.
//!
//! Differences from ESP-IDF that matter for power-fail safety: records are programmed state first, crc second and
//! `seq` last, so a record only becomes valid with its final 4 bytes; a state change rewrites one sector, and a cut
//! during that rewrite falls back to the record in the other sector (the previous image) - never to a half-written one.
//!
//! Verify-before-boot is structural: [`select_boot`] asks the [`Verifier`] about every candidate and returns a [`Boot`]
//! only for one that passed; [`set_boot`] needs a [`VerifiedSlot`], which only [`verify_slot`] can produce.

use crate::table::{Table, SUB_APP_FACTORY, SUB_APP_OTA_MIN, SUB_DATA_OTA, TYPE_APP, TYPE_DATA};
use nor_core::{crc::crc32_le, is_blank, Error, NorFlash, Region, Result};

pub const SECTOR: u32 = 0x1000;
pub const REC_SIZE: usize = 32;

pub const STATE_NEW: u32 = 0;
pub const STATE_PENDING_VERIFY: u32 = 1;
pub const STATE_VALID: u32 = 2;
pub const STATE_INVALID: u32 = 3;
pub const STATE_ABORTED: u32 = 4;
pub const STATE_UNDEFINED: u32 = 0xFFFF_FFFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u32,
    pub state: u32,
}

impl Record {
    pub fn encode(&self) -> [u8; REC_SIZE] {
        let mut b = [0xFFu8; REC_SIZE];
        b[0..4].copy_from_slice(&self.seq.to_le_bytes());
        b[24..28].copy_from_slice(&self.state.to_le_bytes());
        b[28..32].copy_from_slice(&crc32_le(u32::MAX, &self.seq.to_le_bytes()).to_le_bytes());
        b
    }
    /// `None` for blank, CRC-failing or seq 0 / 0xFFFFFFFF records.
    pub fn decode(b: &[u8; REC_SIZE]) -> Option<Record> {
        let seq = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let crc = u32::from_le_bytes([b[28], b[29], b[30], b[31]]);
        if seq == 0 || seq == u32::MAX || crc != crc32_le(u32::MAX, &b[0..4]) {
            return None;
        }
        Some(Record { seq, state: u32::from_le_bytes([b[24], b[25], b[26], b[27]]) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Factory,
    Ota(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub kind: SlotKind,
    pub offset: u32,
    pub size: u32,
}

/// Where things are, extracted once from a validated table.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub otadata_offset: u32,
    pub factory: Option<SlotInfo>,
    slots: [Option<SlotInfo>; 16],
    pub n_slots: u8,
    /// ESP "app rollback": new images boot in PENDING_VERIFY and must be confirmed.
    pub rollback: bool,
}

impl Layout {
    pub fn from_table(t: &Table, rollback: bool) -> Result<Layout> {
        let mut l = Layout { otadata_offset: 0, factory: None, slots: [None; 16], n_slots: 0, rollback };
        let (_, od) = t.find(TYPE_DATA, SUB_DATA_OTA).ok_or(Error::NotFound)?;
        if od.size < 2 * SECTOR {
            return Err(Error::Corrupt);
        }
        l.otadata_offset = od.offset;
        if let Some((_, f)) = t.find(TYPE_APP, SUB_APP_FACTORY) {
            l.factory = Some(SlotInfo { kind: SlotKind::Factory, offset: f.offset, size: f.size });
        }
        for e in t.entries().iter().filter(|e| e.is_ota_slot()) {
            let k = e.subtype - SUB_APP_OTA_MIN;
            l.slots[k as usize] = Some(SlotInfo { kind: SlotKind::Ota(k), offset: e.offset, size: e.size });
            l.n_slots += 1;
        }
        // contiguous 0..n
        for k in 0..l.n_slots as usize {
            if l.slots[k].is_none() {
                return Err(Error::Corrupt);
            }
        }
        if l.n_slots == 0 && l.factory.is_none() {
            return Err(Error::NotFound);
        }
        Ok(l)
    }
    pub fn slot(&self, k: u8) -> Option<SlotInfo> {
        self.slots.get(k as usize).copied().flatten()
    }
    /// The slot an update should be written to when `running` is booted (the other one; round-robin for n > 2).
    pub fn next_update_slot(&self, running: SlotKind) -> Option<u8> {
        if self.n_slots == 0 {
            return None;
        }
        Some(match running {
            SlotKind::Ota(k) => (k + 1) % self.n_slots,
            SlotKind::Factory => 0,
        })
    }
    fn slot_for_seq(&self, seq: u32) -> Option<SlotInfo> {
        if self.n_slots == 0 {
            return None;
        }
        self.slot(((seq - 1) % self.n_slots as u32) as u8)
    }
}

/// Verdict of the caller's image check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The image is bad (hash/signature/header mismatch).  The slot is marked INVALID.
    Rejected,
    /// The check could not run (I/O error): nothing is marked, the error propagates.
    Io(Error),
}

/// Caller-supplied image check.  `image` is a read-only window on the slot, offset 0 = start of the partition.
pub trait Verifier {
    fn verify(&mut self, slot: &SlotInfo, image: &mut dyn NorFlash) -> core::result::Result<(), VerifyError>;
}

impl<T: FnMut(&SlotInfo, &mut dyn NorFlash) -> core::result::Result<(), VerifyError>> Verifier for T {
    fn verify(&mut self, slot: &SlotInfo, image: &mut dyn NorFlash) -> core::result::Result<(), VerifyError> {
        self(slot, image)
    }
}

fn run_verify<F: NorFlash>(flash: &mut F, slot: &SlotInfo, v: &mut dyn Verifier) -> Result<bool> {
    let mut img = Region::new(&mut *flash, slot.offset, slot.size, true)?;
    match v.verify(slot, &mut img) {
        Ok(()) => Ok(true),
        Err(VerifyError::Rejected) => Ok(false),
        Err(VerifyError::Io(e)) => Err(e),
    }
}

/// Proof that a slot passed verification (cannot be built by hand).
#[derive(Clone, Copy, Debug)]
pub struct VerifiedSlot {
    slot: SlotInfo,
}
impl VerifiedSlot {
    pub fn slot(&self) -> SlotInfo {
        self.slot
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootState {
    /// Booting a confirmed image (or one without rollback tracking).
    Confirmed,
    /// First boot of a new image: the application must call [`mark_valid`] or the next boot rolls back.
    PendingVerify,
    /// Fallback to the factory image.
    Factory,
}

/// A verified boot decision.
#[derive(Clone, Copy, Debug)]
pub struct Boot {
    slot: SlotInfo,
    pub state: BootState,
    seq: Option<u32>,
    sector: u8,
}
impl Boot {
    pub fn slot(&self) -> SlotInfo {
        self.slot
    }
    pub fn seq(&self) -> Option<u32> {
        self.seq
    }
}

fn rec_off(l: &Layout, sector: u8) -> u32 {
    l.otadata_offset + sector as u32 * SECTOR
}

/// Read both records.
pub fn read_records<F: NorFlash>(flash: &mut F, l: &Layout) -> Result<[Option<Record>; 2]> {
    let mut out = [None; 2];
    for s in 0..2u8 {
        let mut b = [0u8; REC_SIZE];
        flash.read(rec_off(l, s), &mut b)?;
        out[s as usize] = Record::decode(&b);
    }
    Ok(out)
}

/// Erase `sector` and write `rec` with the crash-safe order (state, crc, seq).
fn write_record<F: NorFlash>(flash: &mut F, l: &Layout, sector: u8, rec: Record) -> Result<()> {
    let off = rec_off(l, sector);
    flash.erase(off, SECTOR)?;
    let b = rec.encode();
    if rec.state != STATE_UNDEFINED {
        flash.program(off + 24, &b[24..28])?;
    }
    flash.program(off + 28, &b[28..32])?;
    flash.program(off, &b[0..4])?;
    let mut back = [0u8; REC_SIZE];
    flash.read(off, &mut back)?;
    if Record::decode(&back) != Some(rec) {
        return Err(Error::Verify);
    }
    Ok(())
}

fn set_state<F: NorFlash>(flash: &mut F, l: &Layout, sector: u8, rec: Record, state: u32) -> Result<()> {
    write_record(flash, l, sector, Record { seq: rec.seq, state })
}

/// Decide what to boot.  Candidates, newest record first: records marked INVALID/ABORTED are skipped; an unconfirmed
/// (PENDING_VERIFY) image is rolled back (marked ABORTED); every remaining candidate goes through `verifier` and is
/// marked INVALID if rejected.  Falls back to the factory slot, or to slot 0 when the table has no factory app.
/// `Err(NoBootable)` when nothing passes.
pub fn select_boot<F: NorFlash>(flash: &mut F, l: &Layout, verifier: &mut dyn Verifier) -> Result<Boot> {
    let recs = read_records(flash, l)?;
    let mut order: [(u8, Option<Record>); 2] = [(0, recs[0]), (1, recs[1])];
    order.sort_unstable_by(|a, b| b.1.map(|r| r.seq).cmp(&a.1.map(|r| r.seq)));
    for (sector, rec) in order {
        let Some(rec) = rec else { continue };
        let Some(slot) = l.slot_for_seq(rec.seq) else { continue };
        match rec.state {
            STATE_INVALID | STATE_ABORTED => continue,
            STATE_PENDING_VERIFY if l.rollback => {
                set_state(flash, l, sector, rec, STATE_ABORTED)?;
                continue;
            }
            STATE_NEW | STATE_PENDING_VERIFY | STATE_VALID | STATE_UNDEFINED => {}
            // not a state this code (or ESP-IDF) writes: a torn state word.  Fail safe: never boot it.
            _ => continue,
        }
        if !run_verify(flash, &slot, verifier)? {
            set_state(flash, l, sector, rec, STATE_INVALID)?;
            continue;
        }
        if rec.state == STATE_NEW && l.rollback {
            set_state(flash, l, sector, rec, STATE_PENDING_VERIFY)?;
            return Ok(Boot { slot, state: BootState::PendingVerify, seq: Some(rec.seq), sector });
        }
        return Ok(Boot { slot, state: BootState::Confirmed, seq: Some(rec.seq), sector });
    }
    let fallback = l.factory.or_else(|| l.slot(0));
    if let Some(slot) = fallback {
        if run_verify(flash, &slot, verifier)? {
            return Ok(Boot { slot, state: BootState::Factory, seq: None, sector: 0 });
        }
    }
    Err(Error::NoBootable)
}

/// Run the verifier on an OTA slot (e.g. right after writing it).
pub fn verify_slot<F: NorFlash>(flash: &mut F, l: &Layout, slot_idx: u8, verifier: &mut dyn Verifier) -> Result<VerifiedSlot> {
    let slot = l.slot(slot_idx).ok_or(Error::NotFound)?;
    if run_verify(flash, &slot, verifier)? { Ok(VerifiedSlot { slot }) } else { Err(Error::VerifyRejected) }
}

fn confirmed_fallback(recs: &[Option<Record>; 2]) -> Option<u8> {
    let mut best: Option<(u8, u32)> = None;
    for (i, r) in recs.iter().enumerate() {
        if let Some(r) = r {
            if matches!(r.state, STATE_VALID | STATE_UNDEFINED) && best.is_none_or(|(_, s)| r.seq > s) {
                best = Some((i as u8, r.seq));
            }
        }
    }
    best.map(|b| b.0)
}

/// Make a verified slot the one to boot next.  Writes the new record into the sector that does not hold the current
/// confirmed record, so the previous image stays bootable until the new record is complete.  Refused (`Busy`) while
/// the newest image is still unconfirmed.
pub fn set_boot<F: NorFlash>(flash: &mut F, l: &Layout, v: &VerifiedSlot) -> Result<()> {
    let SlotKind::Ota(idx) = v.slot.kind else { return Err(Error::InvalidArg) };
    let recs = read_records(flash, l)?;
    if let Some(newest) = recs.iter().flatten().max_by_key(|r| r.seq) {
        if matches!(newest.state, STATE_NEW | STATE_PENDING_VERIFY) {
            return Err(Error::Busy);
        }
    }
    let max_seq = recs.iter().flatten().map(|r| r.seq).max().unwrap_or(0);
    let n = l.n_slots as u32;
    if n == 0 {
        return Err(Error::InvalidArg);
    }
    let mut seq = max_seq.checked_add(1).ok_or(Error::Overflow)?;
    for _ in 0..n {
        if (seq - 1) % n == idx as u32 {
            break;
        }
        seq = seq.checked_add(1).ok_or(Error::Overflow)?;
    }
    if seq == u32::MAX {
        return Err(Error::Overflow);
    }
    let target = match confirmed_fallback(&recs) {
        Some(keep) => 1 - keep,
        None => match (recs[0], recs[1]) {
            (None, _) => 0,
            (_, None) => 1,
            (Some(a), Some(b)) => if a.seq < b.seq { 0 } else { 1 },
        },
    };
    let state = if l.rollback { STATE_NEW } else { STATE_UNDEFINED };
    write_record(flash, l, target, Record { seq, state })
}

/// Confirm the running image (PENDING_VERIFY -> VALID).
pub fn mark_valid<F: NorFlash>(flash: &mut F, l: &Layout, boot: &Boot) -> Result<()> {
    let Some(seq) = boot.seq else { return Ok(()) };
    let recs = read_records(flash, l)?;
    match recs[boot.sector as usize] {
        Some(r) if r.seq == seq => {
            if r.state == STATE_VALID {
                return Ok(());
            }
            set_state(flash, l, boot.sector, r, STATE_VALID)
        }
        _ => Err(Error::InvalidArg),
    }
}

/// Reject the running image (it will not be selected again).  The next boot uses the previous confirmed image.
pub fn mark_invalid<F: NorFlash>(flash: &mut F, l: &Layout, boot: &Boot) -> Result<()> {
    let Some(seq) = boot.seq else { return Err(Error::InvalidArg) };
    let recs = read_records(flash, l)?;
    match recs[boot.sector as usize] {
        Some(r) if r.seq == seq => set_state(flash, l, boot.sector, r, STATE_INVALID),
        _ => Err(Error::InvalidArg),
    }
}

/// Streaming writer for one OTA slot.  Sectors are erased lazily, just before their first write.
pub struct OtaWriter {
    slot: SlotInfo,
    idx: u8,
    total: u32,
    pos: u32,
    erased_to: u32,
}

impl OtaWriter {
    /// `total` is the image length; refused if the slot is too small.  Refuses to overwrite the running slot.
    pub fn begin(l: &Layout, slot_idx: u8, total: u32, running: Option<SlotKind>) -> Result<OtaWriter> {
        let slot = l.slot(slot_idx).ok_or(Error::NotFound)?;
        if running == Some(slot.kind) {
            return Err(Error::Busy);
        }
        if total == 0 || total > slot.size {
            return Err(Error::OutOfBounds);
        }
        Ok(OtaWriter { slot, idx: slot_idx, total, pos: 0, erased_to: 0 })
    }
    pub fn written(&self) -> u32 {
        self.pos
    }
    pub fn slot_index(&self) -> u8 {
        self.idx
    }
    pub fn write<F: NorFlash>(&mut self, flash: &mut F, data: &[u8]) -> Result<()> {
        let end = self.pos.checked_add(u32::try_from(data.len()).map_err(|_| Error::OutOfBounds)?).ok_or(Error::OutOfBounds)?;
        if end > self.total {
            return Err(Error::OutOfBounds);
        }
        let es = flash.erase_size().max(1);
        let need = end.div_ceil(es) * es;
        if need > self.erased_to {
            let limit = need.min(self.slot.size);
            flash.erase(self.slot.offset + self.erased_to, limit - self.erased_to)?;
            self.erased_to = limit;
        }
        flash.program(self.slot.offset + self.pos, data)?;
        self.pos = end;
        Ok(())
    }
    /// All bytes written?  The slot still has to pass [`verify_slot`] before [`set_boot`].
    pub fn finish(self) -> Result<u8> {
        if self.pos != self.total {
            return Err(Error::InvalidArg);
        }
        Ok(self.idx)
    }
}

/// Is the otadata area blank (never written)?  Helper for first-boot logic.
pub fn otadata_blank<F: NorFlash>(flash: &mut F, l: &Layout) -> Result<bool> {
    let mut b = [0u8; REC_SIZE];
    for s in 0..2 {
        flash.read(rec_off(l, s), &mut b)?;
        if !is_blank(&b) {
            return Ok(false);
        }
    }
    Ok(true)
}
