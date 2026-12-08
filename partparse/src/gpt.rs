//! GPT: protective MBR, primary/backup header with CRC32, entry array.

use crate::{admit, crc32, le16, le32, le64, Kind, Parsed, Part, Reader, Scheme, SECTOR};
use alloc::string::String;
use alloc::vec;

/// Entry array limits: UEFI mandates >= 128 entries of >= 128 bytes; hostile headers must not make us allocate.
const MAX_ENTRIES: u32 = 1024;
const MAX_ENTRY_SIZE: u32 = 4096;

struct Header {
    current: u64,
    backup: u64,
    first_usable: u64,
    last_usable: u64,
    guid: [u8; 16],
    entries_lba: u64,
    count: u32,
    entry_size: u32,
    array_crc: u32,
}

/// A protective MBR: signature plus a 0xEE slot starting at LBA 1 (hybrid MBRs also qualify).
fn protective(s: &[u8; 512]) -> bool {
    if le16(s, 510) != 0xAA55 {
        return false;
    }
    (0..4).any(|i| {
        let o = 446 + i * 16;
        s[o + 4] == 0xEE && le32(s, o + 8) == 1
    })
}

fn header_at(read: Reader, lba: u64, total: u64) -> Option<Header> {
    if lba == 0 || lba >= total {
        return None;
    }
    let mut b = [0u8; 512];
    if !read(lba * SECTOR, &mut b) || &b[0..8] != b"EFI PART" {
        return None;
    }
    let size = le32(&b, 12) as usize;
    if !(92..=512).contains(&size) {
        return None;
    }
    let stored = le32(&b, 16);
    let mut copy = b;
    copy[16..20].fill(0);
    if crc32(&copy[..size]) != stored {
        return None;
    }
    let h = Header {
        current: le64(&b, 24),
        backup: le64(&b, 32),
        first_usable: le64(&b, 40),
        last_usable: le64(&b, 48),
        guid: b[56..72].try_into().ok()?,
        entries_lba: le64(&b, 72),
        count: le32(&b, 80),
        entry_size: le32(&b, 84),
        array_crc: le32(&b, 88),
    };
    let last_lba = total - 1;
    if h.current != lba
        || h.first_usable > h.last_usable
        || h.last_usable > last_lba
        || h.count == 0
        || h.count > MAX_ENTRIES
        || h.entry_size < 128
        || h.entry_size > MAX_ENTRY_SIZE
        || !h.entry_size.is_power_of_two()
        || h.entries_lba < 2
    {
        return None;
    }
    let bytes = h.count as u64 * h.entry_size as u64;
    let sectors = bytes.div_ceil(SECTOR);
    if h.entries_lba.checked_add(sectors)? > total {
        return None;
    }
    // The array must not sit inside the usable area (it would be data).
    if h.entries_lba + sectors > h.first_usable && h.entries_lba <= h.last_usable {
        return None;
    }
    Some(h)
}

fn read_array(read: Reader, h: &Header) -> Option<alloc::vec::Vec<u8>> {
    let bytes = (h.count * h.entry_size) as usize;
    let mut buf = vec![0u8; bytes];
    if !read(h.entries_lba * SECTOR, &mut buf) || crc32(&buf) != h.array_crc {
        return None;
    }
    Some(buf)
}

fn utf16_name(raw: &[u8]) -> String {
    let units = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0);
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')).collect()
}

pub fn scan(read: Reader, sector0: &[u8; 512], total: u64, out: &mut Parsed) -> bool {
    if !protective(sector0) {
        return false;
    }
    // Primary first; fall back to the backup at the last LBA (Linux only follows the primary's pointer).
    let mut chosen = None;
    if let Some(h) = header_at(read, 1, total) {
        if let Some(arr) = read_array(read, &h) {
            chosen = Some((h, arr, false));
        }
    }
    if chosen.is_none() {
        if let Some(h) = header_at(read, total - 1, total) {
            if let Some(arr) = read_array(read, &h) {
                chosen = Some((h, arr, true));
            }
        }
    }
    let Some((h, arr, backup)) = chosen else { return false };
    out.scheme = Scheme::Gpt;
    out.disk_guid = Some(h.guid);
    out.used_backup_gpt = backup;
    out.mbr_signature = u32::from_le_bytes([sector0[440], sector0[441], sector0[442], sector0[443]]);
    if backup {
        out.notes.push(String::from("primary GPT invalid, using the backup"));
    }
    let _ = h.backup;
    for i in 0..h.count as usize {
        let e = &arr[i * h.entry_size as usize..(i + 1) * h.entry_size as usize];
        let type_guid: [u8; 16] = e[0..16].try_into().unwrap_or([0; 16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let (first, last) = (le64(e, 32), le64(e, 40));
        if first > last || first < h.first_usable || last > h.last_usable {
            out.notes.push(alloc::format!("p{}: outside the usable area, ignored", i + 1));
            continue;
        }
        let sectors = last - first + 1;
        admit(
            out,
            Part {
                number: i as u32 + 1,
                start: first,
                sectors,
                kind: Kind::Gpt { type_guid, guid: e[16..32].try_into().unwrap_or([0; 16]), attrs: le64(e, 48), name: utf16_name(&e[56..128]) },
            },
            total,
        );
    }
    true
}
