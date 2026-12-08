//! Partition table parser for untrusted media.
//!
//! The kernel hands in a byte-offset reader and the capacity in 512-byte
//! sectors; it gets back the partitions that are safe to expose: inside the
//! device, non-empty, not overlapping each other.  Nothing here panics or
//! loops without bound on corrupt input: every table walk has a hard cap and
//! every allocation is derived from a validated, capped size.
//!
//! Validation rules follow what Linux's block/partitions/{msdos,efi}.c accept
//! (protective MBR, header + array CRC32, boot-flag sanity check against
//! superfloppy file systems), written independently.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod gpt;
mod mbr;
pub mod names;

use alloc::string::String;
use alloc::vec::Vec;

pub const SECTOR: u64 = 512;
/// Most partitions ever reported for one disk (Linux: 256 minors, we stay lower).
pub const MAX_PARTS: usize = 128;

/// Reads `buf.len()` bytes at byte offset; false if unreadable.
pub type Reader<'a> = &'a mut dyn FnMut(u64, &mut [u8]) -> bool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    None,
    Mbr,
    Gpt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Mbr { ptype: u8, active: bool, logical: bool, extended: bool },
    Gpt { type_guid: [u8; 16], guid: [u8; 16], attrs: u64, name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// 1-based number as in `/dev/sda<N>` (MBR logicals start at 5, GPT: entry index + 1).
    pub number: u32,
    pub start: u64,
    pub sectors: u64,
    pub kind: Kind,
}

#[derive(Debug, Clone)]
pub struct Parsed {
    pub scheme: Scheme,
    pub parts: Vec<Part>,
    /// MBR disk signature (NT disk id); 0 if none.
    pub mbr_signature: u32,
    pub disk_guid: Option<[u8; 16]>,
    /// True if the GPT in use was the backup copy at the end of the disk.
    pub used_backup_gpt: bool,
    /// Human-readable notes about entries that were dropped or clamped.
    pub notes: Vec<String>,
}

pub fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// CRC-32 (IEEE, reflected), as GPT uses it.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Parse the partition table of a disk of `total` sectors.
pub fn scan(read: Reader, total: u64) -> Parsed {
    let mut out = Parsed { scheme: Scheme::None, parts: Vec::new(), mbr_signature: 0, disk_guid: None, used_backup_gpt: false, notes: Vec::new() };
    if total < 2 {
        return out;
    }
    let mut sector0 = [0u8; 512];
    if !read(0, &mut sector0) {
        return out;
    }
    if gpt::scan(read, &sector0, total, &mut out) {
        return out;
    }
    mbr::scan(read, &sector0, total, &mut out);
    out
}

/// Keep only partitions that fit the device and do not overlap an earlier one.
/// MBR extended containers are exempt as *earlier* entries: the logicals inside them are legal.
pub(crate) fn admit(out: &mut Parsed, part: Part, total: u64) {
    let mut part = part;
    if part.sectors == 0 || part.start >= total {
        out.notes.push(alloc::format!("p{}: empty or beyond end of disk", part.number));
        return;
    }
    let Some(end) = part.start.checked_add(part.sectors) else {
        out.notes.push(alloc::format!("p{}: size overflows", part.number));
        return;
    };
    if end > total {
        out.notes.push(alloc::format!("p{}: truncated to the end of the disk", part.number));
        part.sectors = total - part.start;
    }
    let end = part.start + part.sectors;
    for other in &out.parts {
        if matches!(other.kind, Kind::Mbr { extended: true, .. }) {
            continue;
        }
        if part.start < other.start + other.sectors && other.start < end {
            out.notes.push(alloc::format!("p{}: overlaps p{}, ignored", part.number, other.number));
            return;
        }
    }
    if out.parts.len() >= MAX_PARTS {
        out.notes.push(alloc::format!("p{}: too many partitions", part.number));
        return;
    }
    out.parts.push(part);
}

#[cfg(test)]
mod tests;
