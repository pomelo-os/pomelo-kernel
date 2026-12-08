//! MBR: four primary slots, extended partition chain of EBRs.

use crate::{admit, le16, le32, Kind, Parsed, Part, Reader, Scheme};

/// Longest EBR chain we follow; a hostile image can make it cyclic.
const MAX_LOGICAL: u32 = 60;

fn is_extended(t: u8) -> bool {
    matches!(t, 0x05 | 0x0f | 0x85)
}

/// A FAT/NTFS/exFAT boot sector also ends in 55 AA; its BPB bytes must not be read as slots.
fn looks_like_boot_sector(s: &[u8; 512]) -> bool {
    &s[0x52..0x5a] == b"FAT32   " || &s[0x36..0x39] == b"FAT" || &s[3..11] == b"NTFS    " || &s[3..11] == b"EXFAT   "
}

struct Entry {
    boot: u8,
    ptype: u8,
    start: u32,
    size: u32,
}

fn entries(s: &[u8; 512]) -> [Entry; 4] {
    core::array::from_fn(|i| {
        let o = 446 + i * 16;
        Entry { boot: s[o], ptype: s[o + 4], start: le32(s, o + 8), size: le32(s, o + 12) }
    })
}

pub fn scan(read: Reader, sector0: &[u8; 512], total: u64, out: &mut Parsed) {
    if le16(sector0, 510) != 0xAA55 || looks_like_boot_sector(sector0) {
        return;
    }
    let slots = entries(sector0);
    // 0x00 / 0x80 are the only legal boot flags; anything else means this is data, not a table.
    if slots.iter().any(|e| e.boot != 0 && e.boot != 0x80) {
        return;
    }
    out.scheme = Scheme::Mbr;
    out.mbr_signature = u32::from_le_bytes([sector0[440], sector0[441], sector0[442], sector0[443]]);
    let mut extended: Option<(u64, u64)> = None;
    for (i, e) in slots.iter().enumerate() {
        if e.ptype == 0 || e.size == 0 {
            continue;
        }
        let ext = is_extended(e.ptype);
        admit(
            out,
            Part { number: i as u32 + 1, start: e.start as u64, sectors: e.size as u64, kind: Kind::Mbr { ptype: e.ptype, active: e.boot == 0x80, logical: false, extended: ext } },
            total,
        );
        // Only the first extended partition that survived validation is followed (as Linux does).
        if ext && extended.is_none() {
            if let Some(p) = out.parts.last() {
                if p.number == i as u32 + 1 {
                    extended = Some((p.start, p.sectors));
                }
            }
        }
    }
    if let Some((base, len)) = extended {
        logicals(read, base, len, total, out);
    }
}

/// Walk the EBR chain.  The link field is relative to the *extended* partition's start,
/// the logical partition's start relative to the *current EBR*.
fn logicals(read: Reader, base: u64, len: u64, total: u64, out: &mut Parsed) {
    let end = base + len;
    let mut ebr = base;
    let mut number = 5u32;
    let mut last = None;
    for _ in 0..MAX_LOGICAL {
        // Chains must move forward: that alone rules out cycles.
        if last.is_some_and(|l| ebr <= l) || ebr >= end || ebr >= total {
            return;
        }
        last = Some(ebr);
        let mut s = [0u8; 512];
        if !read(ebr * 512, &mut s) || le16(&s, 510) != 0xAA55 {
            return;
        }
        let slots = entries(&s);
        if slots.iter().any(|e| e.boot != 0 && e.boot != 0x80) {
            return;
        }
        let mut next = None;
        for (i, e) in slots.iter().enumerate() {
            if e.ptype == 0 || e.size == 0 {
                continue;
            }
            if i >= 2 {
                continue; // only slots 0 (logical) and 1 (link) are defined
            }
            if is_extended(e.ptype) {
                next = Some(base + e.start as u64);
            } else if i == 0 {
                let start = ebr + e.start as u64;
                let size = e.size as u64;
                // A logical partition must stay inside its container.
                if start < base || start + size > end {
                    out.notes.push(alloc::format!("p{}: outside the extended partition, ignored", number));
                } else {
                    admit(out, Part { number, start, sectors: size, kind: Kind::Mbr { ptype: e.ptype, active: e.boot == 0x80, logical: true, extended: false } }, total);
                }
                number += 1;
            }
        }
        match next {
            Some(n) => ebr = n,
            None => return,
        }
    }
    out.notes.push(alloc::format!("extended chain longer than {} logical partitions, truncated", MAX_LOGICAL));
}
