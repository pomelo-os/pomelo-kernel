//! The PV label (sector 1 usually) and the metadata area.

use crate::SECTOR;
use crate::crc::{INITIAL, crc};
use alloc::string::String;
use alloc::vec::Vec;

pub const LABEL_ID: &[u8; 8] = b"LABELONE";
pub const LABEL_TYPE: &[u8; 8] = b"LVM2 001";
pub const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
pub const MDA_HEADER_SIZE: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvInfo {
    /// The PV's UUID without dashes (32 characters).
    pub uuid: String,
    pub device_size: u64,
    /// (offset, size) of data areas in bytes; size 0 = to the end of the device.
    pub data_areas: Vec<(u64, u64)>,
    /// (offset, size) of metadata areas in bytes.
    pub meta_areas: Vec<(u64, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LabelError {
    NotLvm,
    BadChecksum,
    Truncated,
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

/// Parse the first four sectors of a device.
pub fn parse_label(first_sectors: &[u8]) -> Result<PvInfo, LabelError> {
    for sector in 0..4usize {
        let at = sector * SECTOR as usize;
        let Some(s) = first_sectors.get(at..at + SECTOR as usize) else { return Err(LabelError::Truncated) };
        if &s[..8] != LABEL_ID {
            continue;
        }
        if u64_at(s, 8) != sector as u64 || &s[24..32] != LABEL_TYPE {
            continue;
        }
        if u32_at(s, 16) != crc(INITIAL, &s[20..]) {
            return Err(LabelError::BadChecksum);
        }
        let off = u32_at(s, 20) as usize;
        if off < 32 || off + 40 > s.len() {
            return Err(LabelError::Truncated);
        }
        let h = &s[off..];
        let uuid = core::str::from_utf8(&h[..32]).map_err(|_| LabelError::NotLvm)?;
        let device_size = u64_at(h, 32);
        let mut at = 40;
        let mut areas = |out: &mut Vec<(u64, u64)>| -> Result<(), LabelError> {
            loop {
                if at + 16 > h.len() {
                    return Err(LabelError::Truncated);
                }
                let (o, z) = (u64_at(h, at), u64_at(h, at + 8));
                at += 16;
                if o == 0 && z == 0 {
                    return Ok(());
                }
                out.push((o, z));
            }
        };
        let (mut data_areas, mut meta_areas) = (Vec::new(), Vec::new());
        areas(&mut data_areas)?;
        areas(&mut meta_areas)?;
        return Ok(PvInfo { uuid: String::from(uuid), device_size, data_areas, meta_areas });
    }
    Err(LabelError::NotLvm)
}

#[derive(Debug, PartialEq, Eq)]
pub enum MetaError {
    BadHeader,
    BadChecksum,
    Empty,
    TooBig,
}

/// Read the current volume-group metadata text from a metadata area.
/// `read(offset, buf)` reads bytes of the device; `(area_offset, area_size)` is the area.
pub fn read_metadata(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, area: (u64, u64)) -> Result<(String, u32), MetaError> {
    let (start, size) = area;
    if size < MDA_HEADER_SIZE as u64 {
        return Err(MetaError::BadHeader);
    }
    let mut h = alloc::vec![0u8; MDA_HEADER_SIZE];
    if !read(start, &mut h) {
        return Err(MetaError::BadHeader);
    }
    if &h[4..20] != MDA_MAGIC || u32_at(&h, 20) != 1 || u32_at(&h, 0) != crc(INITIAL, &h[4..]) {
        return Err(MetaError::BadHeader);
    }
    if u64_at(&h, 24) != start || u64_at(&h, 32) > size && u64_at(&h, 32) != 0 {
        return Err(MetaError::BadHeader);
    }
    // First raw location: offset, size, checksum, flags (relative to the area).
    let (off, len, sum) = (u64_at(&h, 40), u64_at(&h, 48), u32_at(&h, 56));
    if len == 0 {
        return Err(MetaError::Empty);
    }
    if len > 16 << 20 || off >= size {
        return Err(MetaError::TooBig);
    }
    // The text lives in a ring that starts after the header.
    let ring_start = MDA_HEADER_SIZE as u64;
    let ring_len = size - ring_start;
    if off < ring_start || len > ring_len {
        return Err(MetaError::BadHeader);
    }
    let mut text = alloc::vec![0u8; len as usize];
    let first = (size - off).min(len);
    if !read(start + off, &mut text[..first as usize]) {
        return Err(MetaError::BadHeader);
    }
    if first < len && !read(start + ring_start, &mut text[first as usize..]) {
        return Err(MetaError::BadHeader);
    }
    if crc(INITIAL, &text) != sum {
        return Err(MetaError::BadChecksum);
    }
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    text.truncate(end);
    String::from_utf8(text).map(|s| (s, u32_at(&h, 56))).map_err(|_| MetaError::BadHeader)
}
