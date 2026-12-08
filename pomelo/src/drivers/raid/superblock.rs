// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The Linux MD version-1 superblock (`struct mdp_superblock_1`).
//!
//! Everything in here is untrusted input.  [`Superblock::parse`] checks each
//! field it hands out against the superblock itself and against the capacity
//! of the device it was read from, so the rest of the RAID code can rely on
//! e.g. `data_offset + data_size` fitting on the member.
//!
//! All multi-byte fields are little-endian.  Sizes and offsets are in
//! 512-byte sectors unless a name says otherwise.

use alloc::vec::Vec;

pub const MAGIC: u32 = 0xa92b_4efc;
/// Fixed part of the superblock; the `dev_roles` array follows.
const HEADER_LEN: usize = 256;
/// The superblock (header plus roles) never exceeds 4 KiB.
pub const SB_BYTES: usize = 4096;
/// Sectors reserved for the superblock at its location.
const SB_SECTORS: u64 = 8;
/// `(SB_BYTES - HEADER_LEN) / 2`: the most `dev_roles` entries that fit.
const MAX_DEVS: u32 = 1920;

// Field offsets.
const OFF_MAGIC: usize = 0;
const OFF_MAJOR: usize = 4;
const OFF_FEATURE_MAP: usize = 8;
const OFF_SET_UUID: usize = 16;
const OFF_LEVEL: usize = 72;
const OFF_LAYOUT: usize = 76;
const OFF_SIZE: usize = 80;
const OFF_CHUNKSIZE: usize = 88;
const OFF_RAID_DISKS: usize = 92;
const OFF_DATA_OFFSET: usize = 128;
const OFF_DATA_SIZE: usize = 136;
const OFF_SUPER_OFFSET: usize = 144;
const OFF_DEV_NUMBER: usize = 160;
const OFF_EVENTS: usize = 200;
const OFF_RESYNC_OFFSET: usize = 208;
const OFF_SB_CSUM: usize = 216;
const OFF_MAX_DEV: usize = 220;
const OFF_DEV_ROLES: usize = 256;

// feature_map bits.
pub const FEATURE_BITMAP_OFFSET: u32 = 1;
pub const FEATURE_RECOVERY_OFFSET: u32 = 2;
pub const FEATURE_RESHAPE_ACTIVE: u32 = 4;
pub const FEATURE_BAD_BLOCKS: u32 = 8;
pub const FEATURE_REPLACEMENT: u32 = 16;
pub const FEATURE_RESHAPE_BACKWARDS: u32 = 32;
pub const FEATURE_NEW_OFFSET: u32 = 64;
pub const FEATURE_RECOVERY_BITMAP: u32 = 128;
pub const FEATURE_CLUSTERED: u32 = 256;
pub const FEATURE_JOURNAL: u32 = 512;
pub const FEATURE_PPL: u32 = 1024;
pub const FEATURE_MULTIPLE_PPLS: u32 = 2048;
pub const FEATURE_RAID0_LAYOUT: u32 = 4096;
const FEATURE_ALL: u32 = 0x1fff;

/// Features whose presence means the array's on-disk state needs machinery
/// that does not exist here; such an array is not started at all.
pub const FEATURES_REFUSED: u32 =
    FEATURE_RESHAPE_ACTIVE | FEATURE_RESHAPE_BACKWARDS | FEATURE_NEW_OFFSET | FEATURE_CLUSTERED;
/// Features that are safe to ignore while reading but that a writer would
/// have to maintain (write-intent bitmap, journal, partial parity log, bad
/// block list): the array is assembled read-only.
pub const FEATURES_READ_ONLY: u32 = FEATURE_BITMAP_OFFSET
    | FEATURE_RECOVERY_BITMAP
    | FEATURE_JOURNAL
    | FEATURE_PPL
    | FEATURE_MULTIPLE_PPLS
    | FEATURE_BAD_BLOCKS;
/// Features that disqualify a single member: it holds no complete copy of
/// its slot (rebuild in progress, or it is a replacement being filled).
pub const FEATURES_MEMBER_INCOMPLETE: u32 = FEATURE_RECOVERY_OFFSET | FEATURE_REPLACEMENT;

/// `dev_roles` values at and above this are not slots in the array.
pub const ROLE_MAX: u16 = 0xff00;
pub const ROLE_FAULTY: u16 = 0xfffe;
/// `resync_offset` of an array whose redundancy is known to be consistent.
pub const RESYNC_DONE: u64 = u64::MAX;

/// Where on a device a superblock lives; this is the minor version.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Location {
    /// 1.0: near the end of the device, data from sector 0.
    End,
    /// 1.1: at the very start.
    Start,
    /// 1.2: 4 KiB from the start (the mdadm default).
    Offset4K,
}

impl Location {
    /// Probe order: most to least common.
    pub const ALL: [Location; 3] = [Location::Offset4K, Location::Start, Location::End];

    pub fn minor(self) -> u8 {
        match self {
            Location::End => 0,
            Location::Start => 1,
            Location::Offset4K => 2,
        }
    }

    /// Sector of the superblock on a device of `capacity` sectors, if the
    /// device is large enough to have one there.
    pub fn sector(self, capacity: u64) -> Option<u64> {
        let sector = match self {
            Location::Offset4K => 8,
            Location::Start => 0,
            // As Linux computes it: 8 KiB before the end, rounded down to 4 KiB.
            Location::End => capacity.checked_sub(16)? & !7,
        };
        (sector.checked_add(SB_SECTORS)? <= capacity).then_some(sector)
    }
}

/// Why a block with the MD magic number was not accepted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    Version,
    RolesTooLong,
    Checksum,
    Location,
    Features,
    DataRange,
    DeviceNumber,
}

impl Reject {
    pub fn describe(self) -> &'static str {
        match self {
            Reject::Version => "unsupported major version",
            Reject::RolesTooLong => "device table larger than the superblock",
            Reject::Checksum => "bad checksum",
            Reject::Location => "superblock offset does not match its location",
            Reject::Features => "unknown feature bits",
            Reject::DataRange => "data area outside the device or overlapping the superblock",
            Reject::DeviceNumber => "device number outside the device table",
        }
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    le32(b, at) as u64 | (le32(b, at + 4) as u64) << 32
}

/// The `sb_csum` algorithm: the 32-bit words of the superblock (with the
/// checksum field taken as zero) summed into 64 bits, plus a trailing 16-bit
/// word if the length is not a multiple of four, folded once to 32 bits.
/// `sb.len()` must be `256 + 2 * max_dev`.
fn checksum(sb: &[u8]) -> u32 {
    let mut sum = 0u64;
    let words = sb.len() / 4;
    for i in 0..words {
        if i * 4 != OFF_SB_CSUM {
            sum += le32(sb, i * 4) as u64;
        }
    }
    if sb.len() % 4 >= 2 {
        sum += le16(sb, words * 4) as u64;
    }
    ((sum & 0xffff_ffff) + (sum >> 32)) as u32
}

/// One member's validated superblock.
pub struct Superblock {
    pub feature_map: u32,
    pub uuid: [u8; 16],
    /// -1 linear, 0, 1, 4, 5, 6, 10 (not validated here: the assembler decides).
    pub level: i32,
    pub layout: u32,
    /// Sectors of each member used by the array (levels with redundancy).
    pub size: u64,
    /// Chunk size in sectors (0 for RAID 1).
    pub chunk_sectors: u32,
    pub raid_disks: u32,
    /// First sector of the data area on this member.
    pub data_offset: u64,
    /// Sectors available for data on this member; `data_offset + data_size`
    /// lies inside the device and clear of the superblock.
    pub data_size: u64,
    /// Sector of the superblock itself.
    pub super_offset: u64,
    /// This member's index into `dev_roles`.
    pub dev_number: u32,
    pub events: u64,
    pub resync_offset: u64,
    /// The superblock as read: header and `dev_roles`, padded with zeros to a
    /// whole number of sectors.  Kept so that an update rewrites exactly what
    /// was there apart from the fields it means to change.
    raw: Vec<u8>,
    /// `256 + 2 * max_dev`: the checksummed prefix of `raw`.
    csum_len: usize,
}

impl Superblock {
    /// True if `block` starts with the MD magic number.
    pub fn has_magic(block: &[u8]) -> bool {
        block.len() >= 4 && le32(block, OFF_MAGIC) == MAGIC
    }

    /// Validate the superblock in `block` (`SB_BYTES` long, read from
    /// `location` on a device of `capacity` sectors).
    pub fn parse(block: &[u8], location: Location, capacity: u64) -> Result<Superblock, Reject> {
        debug_assert!(block.len() >= SB_BYTES && Self::has_magic(block));
        if le32(block, OFF_MAJOR) != 1 {
            return Err(Reject::Version);
        }
        let max_dev = le32(block, OFF_MAX_DEV);
        if max_dev > MAX_DEVS {
            return Err(Reject::RolesTooLong);
        }
        let csum_len = HEADER_LEN + 2 * max_dev as usize;
        if checksum(&block[..csum_len]) != le32(block, OFF_SB_CSUM) {
            return Err(Reject::Checksum);
        }
        let Some(expected) = location.sector(capacity) else { return Err(Reject::Location) };
        let super_offset = le64(block, OFF_SUPER_OFFSET);
        if super_offset != expected {
            return Err(Reject::Location);
        }
        let feature_map = le32(block, OFF_FEATURE_MAP);
        if feature_map & !FEATURE_ALL != 0 {
            return Err(Reject::Features);
        }
        let data_offset = le64(block, OFF_DATA_OFFSET);
        let data_size = le64(block, OFF_DATA_SIZE);
        let data_end = data_offset.checked_add(data_size).ok_or(Reject::DataRange)?;
        let sb_end = super_offset + SB_SECTORS;
        // The data lies wholly before or wholly after the superblock.
        let clear_of_sb = data_end <= super_offset || data_offset >= sb_end;
        if data_size == 0 || data_end > capacity || !clear_of_sb {
            return Err(Reject::DataRange);
        }
        let dev_number = le32(block, OFF_DEV_NUMBER);
        if dev_number >= max_dev {
            return Err(Reject::DeviceNumber);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&block[OFF_SET_UUID..OFF_SET_UUID + 16]);
        let mut raw = Vec::new();
        raw.extend_from_slice(&block[..csum_len]);
        raw.resize(csum_len.next_multiple_of(512), 0);
        Ok(Superblock {
            feature_map,
            uuid,
            level: le32(block, OFF_LEVEL) as i32,
            layout: le32(block, OFF_LAYOUT),
            size: le64(block, OFF_SIZE),
            chunk_sectors: le32(block, OFF_CHUNKSIZE),
            raid_disks: le32(block, OFF_RAID_DISKS),
            data_offset,
            data_size,
            super_offset,
            dev_number,
            events: le64(block, OFF_EVENTS),
            resync_offset: le64(block, OFF_RESYNC_OFFSET),
            raw,
            csum_len,
        })
    }

    fn max_dev(&self) -> u32 {
        ((self.csum_len - HEADER_LEN) / 2) as u32
    }

    /// The role this superblock records for device number `dev_number`
    /// (a slot below `raid_disks`, or one of the special values at and above
    /// `ROLE_MAX`).  Numbers beyond the table are spares.
    pub fn role_of(&self, dev_number: u32) -> u16 {
        if dev_number >= self.max_dev() {
            return 0xffff;
        }
        le16(&self.raw, OFF_DEV_ROLES + 2 * dev_number as usize)
    }

    /// This member's own role.
    pub fn role(&self) -> u16 {
        self.role_of(self.dev_number)
    }

    /// Bring the image up to date for writing: new event count and
    /// clean/dirty state, every device that held one of the slots in
    /// `faulty_slots` (bit per slot) marked faulty, checksum recomputed.
    /// Returns the bytes to write at the superblock's location.
    pub fn update(&mut self, events: u64, clean: bool, faulty_slots: u64) -> &[u8] {
        self.events = events;
        // Linux records "not in sync" as a resync that has to start from 0.
        self.resync_offset = if clean { RESYNC_DONE } else { 0 };
        self.raw[OFF_EVENTS..OFF_EVENTS + 8].copy_from_slice(&events.to_le_bytes());
        self.raw[OFF_RESYNC_OFFSET..OFF_RESYNC_OFFSET + 8].copy_from_slice(&self.resync_offset.to_le_bytes());
        for dev in 0..self.max_dev() {
            let at = OFF_DEV_ROLES + 2 * dev as usize;
            let role = le16(&self.raw, at);
            if role < 64 && faulty_slots & (1 << role) != 0 {
                self.raw[at..at + 2].copy_from_slice(&ROLE_FAULTY.to_le_bytes());
            }
        }
        let csum = checksum(&self.raw[..self.csum_len]);
        self.raw[OFF_SB_CSUM..OFF_SB_CSUM + 4].copy_from_slice(&csum.to_le_bytes());
        &self.raw
    }
}
