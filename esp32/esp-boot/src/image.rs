// SPDX-License-Identifier: GPL-2.0-only
//! ESP app image (esp_image_format.h), as consumed by the ESP-IDF second-stage bootloader:
//!
//! ```text
//! 0x00  u8  magic 0xE9
//! 0x01  u8  segment_count
//! 0x02  u8  spi_mode (0 QIO, 1 QOUT, 2 DIO, 3 DOUT)
//! 0x03  u8  spi_speed (low nibble) | flash_size (high nibble)
//! 0x04  u32 entry_addr
//! 0x08  u8  wp_pin (0xEE = disabled)   0x09 u8[3] spi_pin_drv
//! 0x0C  u16 chip_id   0x0E u8 min_chip_rev (deprecated)   0x0F u16 min_chip_rev_full   0x11 u16 max_chip_rev_full
//! 0x13  u8[4] reserved                0x17 u8 hash_appended        -> 24 bytes
//! then per segment: u32 load_addr, u32 data_len, data[data_len]
//! then zero padding so that the checksum byte is the last byte of a 16-byte block, the checksum byte
//! (XOR of all segment data bytes with 0xEF), and, if hash_appended, a 32-byte SHA-256 over everything before it.
//! ```
//! Flash-mapped segments (IROM/DROM) must satisfy `file_offset_of_data % 64K == load_addr % 64K` (MMU page mapping);
//! [`build_image`] inserts zero-address padding segments to achieve that, as esptool does.
use crate::flash::{FlashDev, FlashError};
use crate::sha256::Sha256;
use alloc::vec::Vec;
use esp_regs::{Chip, chip::memmap};

pub const MAGIC: u8 = 0xE9;
pub const CHECKSUM_INIT: u8 = 0xEF;
pub const HEADER_LEN: usize = 24;
pub const SEG_HDR_LEN: usize = 8;
pub const MAX_SEGMENTS: usize = 16;
pub const MMU_PAGE: u32 = 0x1_0000;
pub const DIGEST_LEN: usize = 32;
/// esp_app_desc_t magic, first u32 of the app descriptor at image offset 0x20.
pub const APP_DESC_MAGIC: u32 = 0xABCD_5432;
pub const APP_DESC_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    Truncated,
    BadMagic,
    TooManySegments,
    /// Segment extends past the image bound given by the caller.
    SegmentTooLarge,
    ChecksumMismatch,
    HashMismatch,
    ChipMismatch,
    /// Segment load address range does not fit any region of the chip's memory map.
    BadSegmentAddress(usize),
    /// Entry point is not inside an executable region covered by a segment.
    BadEntry,
    /// Flash-mapped segment cannot be aligned (internal inconsistency in the inputs).
    Alignment,
    NoSegments,
    Flash(FlashError),
}

impl From<FlashError> for ImageError {
    fn from(e: FlashError) -> Self {
        ImageError::Flash(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageHeader {
    pub segment_count: u8,
    pub spi_mode: u8,
    pub spi_speed: u8,
    pub flash_size: u8,
    pub entry: u32,
    pub wp_pin: u8,
    pub spi_pin_drv: [u8; 3],
    pub chip_id: u16,
    pub min_chip_rev_full: u16,
    pub max_chip_rev_full: u16,
    pub hash_appended: bool,
}

impl ImageHeader {
    pub fn new(chip: Chip, entry: u32) -> Self {
        ImageHeader {
            segment_count: 0,
            spi_mode: 2,
            spi_speed: 0,
            flash_size: 2,
            entry,
            wp_pin: 0xEE,
            spi_pin_drv: [0; 3],
            chip_id: chip.image_chip_id(),
            min_chip_rev_full: 0,
            max_chip_rev_full: 0xFFFF,
            hash_appended: true,
        }
    }
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = MAGIC;
        b[1] = self.segment_count;
        b[2] = self.spi_mode;
        b[3] = (self.flash_size << 4) | (self.spi_speed & 0xF);
        b[4..8].copy_from_slice(&self.entry.to_le_bytes());
        b[8] = self.wp_pin;
        b[9..12].copy_from_slice(&self.spi_pin_drv);
        b[12..14].copy_from_slice(&self.chip_id.to_le_bytes());
        b[14] = if self.min_chip_rev_full <= 255 { self.min_chip_rev_full as u8 } else { 0 };
        b[15..17].copy_from_slice(&self.min_chip_rev_full.to_le_bytes());
        b[17..19].copy_from_slice(&self.max_chip_rev_full.to_le_bytes());
        b[23] = self.hash_appended as u8;
        b
    }
    pub fn parse(b: &[u8]) -> Result<ImageHeader, ImageError> {
        if b.len() < HEADER_LEN {
            return Err(ImageError::Truncated);
        }
        if b[0] != MAGIC {
            return Err(ImageError::BadMagic);
        }
        if b[1] as usize > MAX_SEGMENTS {
            return Err(ImageError::TooManySegments);
        }
        Ok(ImageHeader {
            segment_count: b[1],
            spi_mode: b[2],
            spi_speed: b[3] & 0xF,
            flash_size: b[3] >> 4,
            entry: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            wp_pin: b[8],
            spi_pin_drv: [b[9], b[10], b[11]],
            chip_id: u16::from_le_bytes([b[12], b[13]]),
            min_chip_rev_full: u16::from_le_bytes([b[15], b[16]]),
            max_chip_rev_full: u16::from_le_bytes([b[17], b[18]]),
            hash_appended: b[23] == 1,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegInfo {
    pub load_addr: u32,
    pub data_len: u32,
    /// Offset of the segment data from the start of the image.
    pub file_offset: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageInfo {
    pub header: ImageHeader,
    pub segments: Vec<SegInfo>,
    /// Total image length including checksum padding and digest.
    pub total_len: u32,
    pub sha256: Option<[u8; 32]>,
}

/// Stream through an image stored at `base` on `dev`, never reading beyond `base + max_len`, checking structure, the XOR
/// checksum and the appended SHA-256 (if the header says there is one).  `chip`, when given, must match the chip id.
pub fn verify_image<F: FlashDev>(dev: &mut F, base: u32, max_len: u32, chip: Option<Chip>) -> Result<ImageInfo, ImageError> {
    let max_len = max_len.min(dev.size().saturating_sub(base));
    let mut hdr = [0u8; HEADER_LEN];
    if (max_len as usize) < HEADER_LEN {
        return Err(ImageError::Truncated);
    }
    dev.read(base, &mut hdr)?;
    let header = ImageHeader::parse(&hdr)?;
    if let Some(c) = chip {
        if header.chip_id != c.image_chip_id() {
            return Err(ImageError::ChipMismatch);
        }
    }
    let mut sha = Sha256::new();
    sha.update(&hdr);
    let mut pos: u32 = HEADER_LEN as u32;
    let mut csum = CHECKSUM_INIT;
    let mut segments = Vec::new();
    let mut buf = [0u8; 256];
    for _ in 0..header.segment_count {
        let end = pos.checked_add(SEG_HDR_LEN as u32).ok_or(ImageError::Truncated)?;
        if end > max_len {
            return Err(ImageError::Truncated);
        }
        let mut sh = [0u8; SEG_HDR_LEN];
        dev.read(base + pos, &mut sh)?;
        sha.update(&sh);
        let load_addr = u32::from_le_bytes([sh[0], sh[1], sh[2], sh[3]]);
        let data_len = u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]);
        let dend = end.checked_add(data_len).ok_or(ImageError::SegmentTooLarge)?;
        if dend > max_len {
            return Err(ImageError::SegmentTooLarge);
        }
        segments.push(SegInfo { load_addr, data_len, file_offset: end });
        let mut left = data_len as usize;
        let mut at = base + end;
        while left > 0 {
            let n = left.min(buf.len());
            dev.read(at, &mut buf[..n])?;
            for &b in &buf[..n] {
                csum ^= b;
            }
            sha.update(&buf[..n]);
            at += n as u32;
            left -= n;
        }
        pos = dend;
    }
    // padding up to the checksum byte (last byte of a 16-byte block)
    let csum_pos = pos | 0xF;
    if csum_pos >= max_len {
        return Err(ImageError::Truncated);
    }
    let mut at = base + pos;
    let mut left = (csum_pos - pos) as usize;
    while left > 0 {
        let n = left.min(buf.len());
        dev.read(at, &mut buf[..n])?;
        sha.update(&buf[..n]);
        at += n as u32;
        left -= n;
    }
    let mut cb = [0u8; 1];
    dev.read(base + csum_pos, &mut cb)?;
    sha.update(&cb);
    if cb[0] != csum {
        return Err(ImageError::ChecksumMismatch);
    }
    let mut total = csum_pos + 1;
    let mut digest = None;
    if header.hash_appended {
        let dend = total.checked_add(DIGEST_LEN as u32).ok_or(ImageError::Truncated)?;
        if dend > max_len {
            return Err(ImageError::Truncated);
        }
        let mut stored = [0u8; DIGEST_LEN];
        dev.read(base + total, &mut stored)?;
        let want = sha.finalize();
        if want != stored {
            return Err(ImageError::HashMismatch);
        }
        digest = Some(want);
        total = dend;
    }
    Ok(ImageInfo { header, segments, total_len: total, sha256: digest })
}

/// Check that an image fits `chip`'s memory map: chip id, every segment inside flash window or internal RAM (padding
/// segments with address 0 and the RTC region are tolerated), entry inside an executable segment.
pub fn check_for_chip(info: &ImageInfo, chip: Chip) -> Result<(), ImageError> {
    if info.header.chip_id != chip.image_chip_id() {
        return Err(ImageError::ChipMismatch);
    }
    let mm = memmap(chip);
    let mut entry_ok = false;
    for (i, s) in info.segments.iter().enumerate() {
        if s.load_addr == 0 {
            continue; // padding segment
        }
        if !(mm.is_flash_mapped_range(s.load_addr, s.data_len) || mm.is_internal_ram_range(s.load_addr, s.data_len)) {
            return Err(ImageError::BadSegmentAddress(i));
        }
        let end = s.load_addr as u64 + s.data_len as u64;
        if (s.load_addr as u64..end).contains(&(info.header.entry as u64)) && (mm.irom.contains(info.header.entry) || mm.iram.contains(info.header.entry)) {
            entry_ok = true;
        }
    }
    if entry_ok { Ok(()) } else { Err(ImageError::BadEntry) }
}

/// One segment to place in an image.
#[derive(Clone, Debug)]
pub struct BuildSeg {
    pub addr: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct BuildOpts {
    pub chip: Chip,
    pub entry: u32,
    pub spi_mode: u8,
    pub spi_speed: u8,
    pub flash_size: u8,
    pub hash: bool,
    pub min_rev: u16,
    pub max_rev: u16,
}

impl BuildOpts {
    pub fn new(chip: Chip, entry: u32) -> Self {
        BuildOpts { chip, entry, spi_mode: 2, spi_speed: 0, flash_size: 2, hash: true, min_rev: 0, max_rev: 0xFFFF }
    }
}

/// Build the image bytes.  Flash-mapped segments come first (in address order), then RAM segments in input order; padding
/// segments are inserted so flash-mapped data keeps `offset % 64K == addr % 64K`.  Segment data is zero-padded to 4 bytes.
pub fn build_image(segs: &[BuildSeg], o: &BuildOpts) -> Result<Vec<u8>, ImageError> {
    if segs.is_empty() {
        return Err(ImageError::NoSegments);
    }
    let mm = memmap(o.chip);
    let mut flash: Vec<&BuildSeg> = Vec::new();
    let mut ram: Vec<&BuildSeg> = Vec::new();
    for (i, s) in segs.iter().enumerate() {
        let len = s.data.len().div_ceil(4) as u64 * 4;
        if len > u32::MAX as u64 / 2 || s.data.is_empty() {
            return Err(ImageError::BadSegmentAddress(i));
        }
        let len = len as u32;
        if mm.is_flash_mapped_range(s.addr, len) {
            flash.push(s);
        } else if mm.is_internal_ram_range(s.addr, len) {
            ram.push(s);
        } else {
            return Err(ImageError::BadSegmentAddress(i));
        }
        if s.addr % 4 != 0 {
            return Err(ImageError::BadSegmentAddress(i));
        }
    }
    flash.sort_by_key(|s| s.addr);
    let mut out: Vec<u8> = alloc::vec![0u8; HEADER_LEN];
    let mut count = 0usize;
    let mut csum = CHECKSUM_INIT;
    let put = |out: &mut Vec<u8>, addr: u32, data: &[u8], csum: &mut u8, count: &mut usize| {
        out.extend_from_slice(&addr.to_le_bytes());
        let padded = data.len().div_ceil(4) * 4;
        out.extend_from_slice(&(padded as u32).to_le_bytes());
        out.extend_from_slice(data);
        out.resize(out.len() + (padded - data.len()), 0);
        for &b in data {
            *csum ^= b;
        }
        *count += 1;
    };
    for s in flash {
        let data_off = (out.len() + SEG_HDR_LEN) as u64;
        let want = (s.addr % MMU_PAGE) as u64;
        if data_off % MMU_PAGE as u64 != want {
            // filler: header(8) + fl zero bytes, then the real segment header(8): next data offset = off + 16 + fl
            let fl = (want + 2 * MMU_PAGE as u64 - (out.len() as u64 + 2 * SEG_HDR_LEN as u64) % MMU_PAGE as u64) % MMU_PAGE as u64;
            if fl % 4 != 0 {
                return Err(ImageError::Alignment);
            }
            let zeros = alloc::vec![0u8; fl as usize];
            put(&mut out, 0, &zeros, &mut csum, &mut count);
        }
        if (out.len() + SEG_HDR_LEN) as u64 % MMU_PAGE as u64 != (s.addr % MMU_PAGE) as u64 {
            return Err(ImageError::Alignment);
        }
        put(&mut out, s.addr, &s.data, &mut csum, &mut count);
    }
    for s in ram {
        put(&mut out, s.addr, &s.data, &mut csum, &mut count);
    }
    if count > MAX_SEGMENTS {
        return Err(ImageError::TooManySegments);
    }
    // pad so the checksum is the last byte of a 16-byte block
    let target = out.len() | 0xF;
    out.resize(target, 0);
    out.push(csum);
    let mut h = ImageHeader::new(o.chip, o.entry);
    h.segment_count = count as u8;
    h.spi_mode = o.spi_mode;
    h.spi_speed = o.spi_speed;
    h.flash_size = o.flash_size;
    h.hash_appended = o.hash;
    h.min_chip_rev_full = o.min_rev;
    h.max_chip_rev_full = o.max_rev;
    out[..HEADER_LEN].copy_from_slice(&h.to_bytes());
    if o.hash {
        let d = Sha256::digest(&out);
        out.extend_from_slice(&d);
    }
    Ok(out)
}

/// Fields of the app descriptor at image offset 0x20 that Pomelo tooling reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDesc {
    pub secure_version: u32,
    pub version: [u8; 32],
    pub project_name: [u8; 32],
}

impl AppDesc {
    /// Build the 256-byte descriptor (embed at the start of the first flash-mapped data segment).
    pub fn to_bytes(&self) -> [u8; APP_DESC_LEN] {
        let mut b = [0u8; APP_DESC_LEN];
        b[0..4].copy_from_slice(&APP_DESC_MAGIC.to_le_bytes());
        b[4..8].copy_from_slice(&self.secure_version.to_le_bytes());
        b[16..48].copy_from_slice(&self.version);
        b[48..80].copy_from_slice(&self.project_name);
        b
    }
    pub fn parse(b: &[u8]) -> Option<AppDesc> {
        if b.len() < 80 || u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != APP_DESC_MAGIC {
            return None;
        }
        let mut version = [0u8; 32];
        let mut project_name = [0u8; 32];
        version.copy_from_slice(&b[16..48]);
        project_name.copy_from_slice(&b[48..80]);
        Some(AppDesc { secure_version: u32::from_le_bytes([b[4], b[5], b[6], b[7]]), version, project_name })
    }
    pub fn fixed(s: &str) -> [u8; 32] {
        let mut a = [0u8; 32];
        let n = s.len().min(31);
        a[..n].copy_from_slice(&s.as_bytes()[..n]);
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flash::RamFlash;

    fn segs() -> Vec<BuildSeg> {
        vec![
            BuildSeg { addr: 0x3C00_0020, data: (0..100u8).collect() },
            BuildSeg { addr: 0x4200_0020 + 0x1_0000 * 0 + 0x1_0000, data: vec![0x13; 50] },
            BuildSeg { addr: 0x3FC8_0000, data: vec![0xAA; 33] },
        ]
    }

    #[test]
    fn header_layout() {
        let mut h = ImageHeader::new(Chip::C3, 0x4200_1234);
        h.segment_count = 3;
        h.flash_size = 3;
        h.spi_speed = 0xF;
        let b = h.to_bytes();
        assert_eq!(b[0], 0xE9);
        assert_eq!(b[1], 3);
        assert_eq!(b[3], 0x3F);
        assert_eq!(&b[4..8], &0x4200_1234u32.to_le_bytes());
        assert_eq!(b[8], 0xEE);
        assert_eq!(&b[12..14], &5u16.to_le_bytes());
        assert_eq!(&b[17..19], &[0xFF, 0xFF]);
        assert_eq!(b[23], 1);
        assert_eq!(ImageHeader::parse(&b).unwrap(), h);
        assert_eq!(ImageHeader::parse(&b[..23]), Err(ImageError::Truncated));
        let mut bad = b;
        bad[0] = 0;
        assert_eq!(ImageHeader::parse(&bad), Err(ImageError::BadMagic));
        let mut many = b;
        many[1] = 17;
        assert_eq!(ImageHeader::parse(&many), Err(ImageError::TooManySegments));
    }

    #[test]
    fn build_verify_roundtrip_all_chips() {
        for chip in [Chip::C3, Chip::C6] {
            let mm = memmap(chip);
            let (code, data) = if chip == Chip::C3 { (0x4200_0020u32, 0x3C00_0020u32) } else { (0x4200_0020, 0x4210_0020) };
            let ram = mm.dram.base + 0x1000;
            let s = vec![
                BuildSeg { addr: data, data: (0..100u8).collect() },
                BuildSeg { addr: code + 0x1_0000, data: vec![0x13; 50] },
                BuildSeg { addr: ram, data: vec![0xAA; 33] },
            ];
            let o = BuildOpts::new(chip, code + 0x1_0000);
            let img = build_image(&s, &o).unwrap();
            let mut f = RamFlash::new(1 << 20);
            f.load(0x1_0000, &img);
            let info = verify_image(&mut f, 0x1_0000, 1 << 19, Some(chip)).unwrap();
            assert_eq!(info.total_len as usize, img.len());
            assert!(info.sha256.is_some());
            check_for_chip(&info, chip).unwrap();
            // MMU page rule holds for every flash-mapped segment
            for sg in &info.segments {
                if mm.is_flash_mapped(sg.load_addr) {
                    assert_eq!(sg.file_offset % MMU_PAGE, sg.load_addr % MMU_PAGE, "{chip:?} {sg:?}");
                }
            }
            assert!(info.segments.iter().any(|g| g.load_addr == 0), "filler segment expected");
        }
    }

    #[test]
    fn checksum_position_and_value() {
        let s = vec![BuildSeg { addr: 0x3FC8_0000, data: vec![1, 2, 3, 4, 5] }];
        let img = build_image(&s, &BuildOpts { hash: false, ..BuildOpts::new(Chip::C3, 0x4037_C000) }).unwrap();
        // header 24 + seg hdr 8 + 8 data (padded) = 40 -> checksum at 47
        assert_eq!(img.len(), 48);
        assert_eq!(img[47], 0xEF ^ 1 ^ 2 ^ 3 ^ 4 ^ 5);
        assert_eq!(&img[32..40], &[1, 2, 3, 4, 5, 0, 0, 0]);
        assert_eq!(img[1], 1);
        assert_eq!(img[23], 0);
    }

    #[test]
    fn exact_block_boundary_adds_full_padding_block() {
        // header 24 + 8 + 16 data = 48 -> next checksum position is 63 (not 47)
        let s = vec![BuildSeg { addr: 0x3FC8_0000, data: vec![7; 16] }];
        let img = build_image(&s, &BuildOpts { hash: false, ..BuildOpts::new(Chip::C3, 0x4037_C000) }).unwrap();
        assert_eq!(img.len(), 64);
        assert_eq!(img[63], 0xEF ^ 0); // 16 sevens xor to 0
        let mut f = RamFlash::new(4096);
        f.load(0, &img);
        let info = verify_image(&mut f, 0, 4096, None).unwrap();
        assert_eq!(info.total_len, 64);
    }

    #[test]
    fn corruption_is_detected() {
        let img = build_image(&segs(), &BuildOpts::new(Chip::C3, 0x4201_0020)).unwrap();
        let mut f = RamFlash::new(1 << 20);
        f.load(0, &img);
        verify_image(&mut f, 0, 1 << 20, Some(Chip::C3)).unwrap();
        assert_eq!(verify_image(&mut f, 0, 1 << 20, Some(Chip::C6)), Err(ImageError::ChipMismatch));
        // flip one data bit: checksum fails first
        let mut g = RamFlash::new(1 << 20);
        let mut bad = img.clone();
        bad[0x1_0020 + 3] ^= 0x40;
        g.load(0, &bad);
        assert_eq!(verify_image(&mut g, 0, 1 << 20, None), Err(ImageError::ChecksumMismatch));
        // flip a bit in padding (not covered by checksum): hash fails
        let mut bad = img.clone();
        let pad_at = bad.len() - 32 - 2;
        bad[pad_at] ^= 1;
        let mut g = RamFlash::new(1 << 20);
        g.load(0, &bad);
        assert!(matches!(verify_image(&mut g, 0, 1 << 20, None), Err(ImageError::HashMismatch) | Err(ImageError::ChecksumMismatch)));
        // flip digest
        let mut bad = img.clone();
        let l = bad.len();
        bad[l - 1] ^= 1;
        let mut g = RamFlash::new(1 << 20);
        g.load(0, &bad);
        assert_eq!(verify_image(&mut g, 0, 1 << 20, None), Err(ImageError::HashMismatch));
        // truncated by max_len
        assert_eq!(verify_image(&mut f, 0, (img.len() - 1) as u32, None), Err(ImageError::Truncated));
        assert_eq!(verify_image(&mut f, 0, 20, None), Err(ImageError::Truncated));
        assert_eq!(verify_image(&mut f, 0, 0x1_0010, None), Err(ImageError::SegmentTooLarge));
    }

    #[test]
    fn build_rejects_bad_input() {
        let o = BuildOpts::new(Chip::C3, 0x4200_0020);
        assert_eq!(build_image(&[], &o), Err(ImageError::NoSegments));
        assert!(matches!(build_image(&[BuildSeg { addr: 0x1000, data: vec![1] }], &o), Err(ImageError::BadSegmentAddress(0))));
        assert!(matches!(build_image(&[BuildSeg { addr: 0x3FC8_0001, data: vec![1] }], &o), Err(ImageError::BadSegmentAddress(0))));
        assert!(matches!(build_image(&[BuildSeg { addr: 0x3FC8_0000, data: vec![] }], &o), Err(ImageError::BadSegmentAddress(0))));
        // 17 RAM segments
        let many: Vec<BuildSeg> = (0..17u32).map(|i| BuildSeg { addr: 0x3FC8_0000 + i * 16, data: vec![1; 4] }).collect();
        assert_eq!(build_image(&many, &o), Err(ImageError::TooManySegments));
    }

    #[test]
    fn entry_must_be_executable_and_covered() {
        let s = vec![BuildSeg { addr: 0x4200_0020, data: vec![0x13; 8] }];
        let img = build_image(&s, &BuildOpts::new(Chip::C3, 0x4200_0020)).unwrap();
        let mut f = RamFlash::new(1 << 20);
        f.load(0, &img);
        let info = verify_image(&mut f, 0, 1 << 20, None).unwrap();
        check_for_chip(&info, Chip::C3).unwrap();
        let img = build_image(&s, &BuildOpts::new(Chip::C3, 0x4200_0100)).unwrap();
        f.load(0, &img);
        let info = verify_image(&mut f, 0, 1 << 20, None).unwrap();
        assert_eq!(check_for_chip(&info, Chip::C3), Err(ImageError::BadEntry));
    }

    #[test]
    fn app_desc_roundtrip() {
        let d = AppDesc { secure_version: 3, version: AppDesc::fixed("pomelo-rv32 0.1"), project_name: AppDesc::fixed("pomelo") };
        let b = d.to_bytes();
        assert_eq!(&b[0..4], &[0x32, 0x54, 0xCD, 0xAB]);
        assert_eq!(AppDesc::parse(&b), Some(d));
        assert_eq!(AppDesc::parse(&b[..79]), None);
        assert_eq!(AppDesc::parse(&[0u8; 100]), None);
    }
}
