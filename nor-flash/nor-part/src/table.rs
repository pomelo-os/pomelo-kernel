// SPDX-License-Identifier: GPL-2.0-only
//! ESP-IDF partition table: 32-byte entries at flash offset 0x8000, an MD5 entry (magic 0xEBEB) closing the list.

use nor_core::{md5::md5, Error, NorFlash, Region};

pub const TABLE_OFFSET: u32 = 0x8000;
pub const TABLE_LEN: usize = 0xC00;
pub const ENTRY_SIZE: usize = 32;
/// 96 slots minus the MD5 entry.
pub const MAX_ENTRIES: usize = 95;
/// First byte partitions may use (bootloader at 0, table sector at 0x8000).
pub const FIRST_FREE: u32 = TABLE_OFFSET + 0x1000;
pub const ENTRY_MAGIC: [u8; 2] = [0xAA, 0x50];
pub const MD5_MAGIC: [u8; 2] = [0xEB, 0xEB];

pub const TYPE_APP: u8 = 0x00;
pub const TYPE_DATA: u8 = 0x01;
pub const SUB_APP_FACTORY: u8 = 0x00;
pub const SUB_APP_OTA_MIN: u8 = 0x10;
pub const SUB_APP_OTA_MAX: u8 = 0x1F;
pub const SUB_APP_TEST: u8 = 0x20;
pub const SUB_DATA_OTA: u8 = 0x00;
pub const SUB_DATA_PHY: u8 = 0x01;
pub const SUB_DATA_NVS: u8 = 0x02;
pub const SUB_DATA_COREDUMP: u8 = 0x03;
pub const SUB_DATA_NVS_KEYS: u8 = 0x04;
pub const SUB_DATA_EFUSE: u8 = 0x05;
pub const SUB_DATA_FAT: u8 = 0x81;
pub const SUB_DATA_SPIFFS: u8 = 0x82;
pub const SUB_DATA_LITTLEFS: u8 = 0x83;
/// Pomelo extension (not in ESP-IDF): a partition holding an `nor-log` store.  0x90 is unassigned in ESP-IDF.
pub const SUB_DATA_NORLOG: u8 = 0x90;

pub const FLAG_ENCRYPTED: u32 = 1;
pub const FLAG_READONLY: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartError {
    Io(Error),
    /// Entry `n` has neither the entry nor the MD5 magic nor is it blank.
    BadMagic(usize),
    BadMd5,
    MissingMd5,
    /// The buffer ended before the table did.
    Truncated,
    /// Entries `a` and `b` overlap.
    Overlap(usize, usize),
    /// Entry lies (partly) outside the flash or wraps around.
    OutOfFlash(usize),
    /// Entry size is zero.
    ZeroSize(usize),
    Misaligned(usize),
    /// Entry overlaps bootloader / table area.
    Reserved(usize),
    BadName(usize),
    DuplicateName(usize, usize),
    TooMany,
    /// OTA app slots are not 0..n contiguous or exceed 16.
    BadOtaSlots,
    NotFound,
    ReadOnly,
}

impl From<Error> for PartError {
    fn from(e: Error) -> Self {
        PartError::Io(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub ptype: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub name: [u8; 16],
    pub flags: u32,
}

impl Entry {
    pub const EMPTY: Entry = Entry { ptype: 0, subtype: 0, offset: 0, size: 0, name: [0; 16], flags: 0 };

    /// `name` is truncated to 16 bytes.
    pub fn new(name: &str, ptype: u8, subtype: u8, offset: u32, size: u32, flags: u32) -> Entry {
        let mut n = [0u8; 16];
        for (d, s) in n.iter_mut().zip(name.bytes()) {
            *d = s;
        }
        Entry { ptype, subtype, offset, size, name: n, flags }
    }
    /// Name bytes up to the first NUL.
    pub fn name_bytes(&self) -> &[u8] {
        let n = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        &self.name[..n]
    }
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(self.name_bytes()).unwrap_or("")
    }
    pub fn is_ota_slot(&self) -> bool {
        self.ptype == TYPE_APP && (SUB_APP_OTA_MIN..=SUB_APP_OTA_MAX).contains(&self.subtype)
    }
    pub fn readonly(&self) -> bool {
        self.flags & FLAG_READONLY != 0
    }
    pub fn end(&self) -> u64 {
        self.offset as u64 + self.size as u64
    }
    fn encode(&self, out: &mut [u8]) {
        out[0..2].copy_from_slice(&ENTRY_MAGIC);
        out[2] = self.ptype;
        out[3] = self.subtype;
        out[4..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.size.to_le_bytes());
        out[12..28].copy_from_slice(&self.name);
        out[28..32].copy_from_slice(&self.flags.to_le_bytes());
    }
    fn decode(b: &[u8]) -> Entry {
        let mut name = [0u8; 16];
        name.copy_from_slice(&b[12..28]);
        Entry {
            ptype: b[2],
            subtype: b[3],
            offset: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            size: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            name,
            flags: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Table {
    entries: [Entry; MAX_ENTRIES],
    len: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct ParseOpts {
    /// Reject tables without an MD5 entry (ESP-IDF before v3.1 wrote none).
    pub require_md5: bool,
}

impl Default for ParseOpts {
    fn default() -> Self {
        ParseOpts { require_md5: true }
    }
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    pub const fn new() -> Table {
        Table { entries: [Entry::EMPTY; MAX_ENTRIES], len: 0 }
    }
    pub fn entries(&self) -> &[Entry] {
        &self.entries[..self.len]
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn push(&mut self, e: Entry) -> Result<(), PartError> {
        if self.len == MAX_ENTRIES {
            return Err(PartError::TooMany);
        }
        self.entries[self.len] = e;
        self.len += 1;
        Ok(())
    }
    pub fn find(&self, ptype: u8, subtype: u8) -> Option<(usize, &Entry)> {
        self.entries().iter().enumerate().find(|(_, e)| e.ptype == ptype && e.subtype == subtype)
    }
    pub fn find_name(&self, name: &str) -> Option<(usize, &Entry)> {
        self.entries().iter().enumerate().find(|(_, e)| e.name_bytes() == name.as_bytes())
    }
    /// Number of OTA app slots (0 when the table has none).
    pub fn ota_count(&self) -> usize {
        self.entries().iter().filter(|e| e.is_ota_slot()).count()
    }

    /// Parse raw table bytes (as found at 0x8000).  Structure and checksum only; call [`Table::validate`] for the
    /// geometry rules.
    pub fn parse(raw: &[u8], opts: ParseOpts) -> Result<Table, PartError> {
        let mut t = Table::new();
        let mut i = 0usize;
        loop {
            if i >= MAX_ENTRIES + 1 {
                return if opts.require_md5 { Err(PartError::MissingMd5) } else { Ok(t) };
            }
            let o = i * ENTRY_SIZE;
            let Some(b) = raw.get(o..o + ENTRY_SIZE) else { return Err(PartError::Truncated) };
            if b.iter().all(|&x| x == 0xFF) {
                return if opts.require_md5 { Err(PartError::MissingMd5) } else { Ok(t) };
            }
            if b[0..2] == MD5_MAGIC {
                if b[2..16].iter().any(|&x| x != 0xFF) {
                    return Err(PartError::BadMd5);
                }
                if md5(&raw[..o])[..] != b[16..32] {
                    return Err(PartError::BadMd5);
                }
                return Ok(t);
            }
            if b[0..2] != ENTRY_MAGIC {
                return Err(PartError::BadMagic(i));
            }
            if i == MAX_ENTRIES {
                return Err(PartError::TooMany);
            }
            t.entries[i] = Entry::decode(b);
            t.len = i + 1;
            i += 1;
        }
    }

    /// Geometry and naming rules for a flash of `flash_size` bytes.
    pub fn validate(&self, flash_size: u32) -> Result<(), PartError> {
        let es = self.entries();
        for (i, e) in es.iter().enumerate() {
            if e.size == 0 {
                return Err(PartError::ZeroSize(i));
            }
            if e.end() > flash_size as u64 {
                return Err(PartError::OutOfFlash(i));
            }
            if e.offset < FIRST_FREE {
                return Err(PartError::Reserved(i));
            }
            let align = if e.ptype == TYPE_APP { 0x10000 } else { 0x1000 };
            if e.offset % align != 0 || e.size % 0x1000 != 0 {
                return Err(PartError::Misaligned(i));
            }
            let nb = e.name_bytes();
            if nb.is_empty() || nb.iter().any(|&c| !(0x20..0x7F).contains(&c)) || e.name[nb.len()..].iter().any(|&c| c != 0) {
                return Err(PartError::BadName(i));
            }
            for (j, f) in es.iter().enumerate().take(i) {
                if (e.offset as u64) < f.end() && (f.offset as u64) < e.end() {
                    return Err(PartError::Overlap(j, i));
                }
                if f.name_bytes() == nb {
                    return Err(PartError::DuplicateName(j, i));
                }
            }
        }
        // OTA slot subtypes: exactly 0..n-1 once each
        let mut seen = 0u32;
        let mut n = 0u32;
        for e in es.iter().filter(|e| e.is_ota_slot()) {
            let k = (e.subtype - SUB_APP_OTA_MIN) as u32;
            if seen & (1 << k) != 0 {
                return Err(PartError::BadOtaSlots);
            }
            seen |= 1 << k;
            n += 1;
        }
        if seen != (1u32 << n) - 1 {
            return Err(PartError::BadOtaSlots);
        }
        Ok(())
    }

    /// Serialise (entries, MD5 entry, 0xFF padding).
    pub fn to_bytes(&self, out: &mut [u8; TABLE_LEN]) {
        out.fill(0xFF);
        for (i, e) in self.entries().iter().enumerate() {
            e.encode(&mut out[i * ENTRY_SIZE..(i + 1) * ENTRY_SIZE]);
        }
        let o = self.len * ENTRY_SIZE;
        let sum = md5(&out[..o]);
        out[o..o + 2].copy_from_slice(&MD5_MAGIC);
        out[o + 16..o + 32].copy_from_slice(&sum);
    }

    /// Read, parse and validate the table of `flash`.
    pub fn read<F: NorFlash>(flash: &mut F, opts: ParseOpts) -> Result<Table, PartError> {
        let mut raw = [0u8; TABLE_LEN];
        flash.read(TABLE_OFFSET, &mut raw)?;
        let t = Table::parse(&raw, opts)?;
        t.validate(flash.capacity())?;
        Ok(t)
    }

    /// Validate, erase the table sector and write the table, then read it back.  Not power-fail atomic (a cut leaves
    /// an invalid table, exactly like `idf.py partition-table-flash`): write it from a factory/recovery context.
    pub fn write<F: NorFlash>(&self, flash: &mut F) -> Result<(), PartError> {
        self.validate(flash.capacity())?;
        let es = flash.erase_size();
        if es == 0 || 0x1000 % es != 0 {
            return Err(Error::Unsupported.into());
        }
        let mut raw = [0u8; TABLE_LEN];
        self.to_bytes(&mut raw);
        flash.erase(TABLE_OFFSET, 0x1000)?;
        flash.program(TABLE_OFFSET, &raw)?;
        let mut back = [0u8; TABLE_LEN];
        flash.read(TABLE_OFFSET, &mut back)?;
        if back != raw {
            return Err(Error::Verify.into());
        }
        Ok(())
    }

    /// Open entry `idx` as a bounds-checked region (offsets relative to the partition).  `write = true` is refused
    /// for entries flagged read-only.
    pub fn open<F: NorFlash>(&self, flash: F, idx: usize, write: bool) -> Result<Region<F>, PartError> {
        let e = self.entries().get(idx).ok_or(PartError::NotFound)?;
        if write && e.readonly() {
            return Err(PartError::ReadOnly);
        }
        Ok(Region::new(flash, e.offset, e.size, !write)?)
    }
}
