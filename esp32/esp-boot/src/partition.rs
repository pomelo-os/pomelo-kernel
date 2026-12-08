// SPDX-License-Identifier: GPL-2.0-only
//! ESP partition table: 32-byte entries (`0xAA 0x50` magic), terminated by an MD5 entry (`0xEB 0xEB`, 14 x 0xFF, MD5 of all
//! preceding entry bytes) and 0xFF fill.  Table lives at flash offset 0x8000 by default, at most 95 entries (0xC00 bytes).
//! Layout from memory of esp_partition.h / gen_esp32part.py; verify against ESP-IDF before trusting images in the field.
//!
//! Everything taking external bytes or text returns `Err`, never panics (fuzz-tested).
use crate::flash::{FlashDev, FlashError};
use crate::md5::Md5;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

pub const ENTRY_LEN: usize = 32;
pub const TABLE_MAX_ENTRIES: usize = 95;
/// Bytes occupied by 95 entries + the MD5 entry.
pub const TABLE_BYTES: usize = (TABLE_MAX_ENTRIES + 1) * ENTRY_LEN;
pub const DEFAULT_TABLE_OFFSET: u32 = 0x8000;
const MAGIC: [u8; 2] = [0xAA, 0x50];
const MD5_MAGIC: [u8; 2] = [0xEB, 0xEB];

pub const TYPE_APP: u8 = 0x00;
pub const TYPE_DATA: u8 = 0x01;
/// Bootloader / partition-table pseudo types used by newer esp-idf.  Confidence: low.
pub const TYPE_BOOTLOADER: u8 = 0x02;
/// First user-defined type (0x40..=0xFE).  Pomelo uses 0x40 for its own data.
pub const TYPE_USER_MIN: u8 = 0x40;
pub const TYPE_POMELO: u8 = 0x40;

pub const APP_FACTORY: u8 = 0x00;
pub const APP_OTA_MIN: u8 = 0x10;
pub const APP_OTA_MAX: u8 = 0x1F;
pub const APP_TEST: u8 = 0x20;
pub const DATA_OTA: u8 = 0x00;
pub const DATA_PHY: u8 = 0x01;
pub const DATA_NVS: u8 = 0x02;
pub const DATA_COREDUMP: u8 = 0x03;
pub const DATA_NVS_KEYS: u8 = 0x04;
pub const DATA_EFUSE_EM: u8 = 0x05;
pub const DATA_FAT: u8 = 0x81;
pub const DATA_SPIFFS: u8 = 0x82;
pub const DATA_LITTLEFS: u8 = 0x83;

pub const FLAG_ENCRYPTED: u32 = 1;
pub const FLAG_READONLY: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtError {
    /// Fewer bytes than one entry (or no entries at all when one is required).
    Truncated,
    /// Entry `n` has neither partition nor MD5 magic and is not erased.
    BadMagic(usize),
    BadMd5,
    MissingMd5,
    TooManyEntries,
    /// Zero size, or offset+size overflows 32 bits.
    BadRange(usize),
    Overlap(usize, usize),
    OutOfFlash(usize),
    Misaligned(usize),
    BadLabel(usize),
    DuplicateLabel(usize, usize),
    BadType(usize),
    MultipleFactory,
    Flash(FlashError),
    Csv(usize),
}

impl From<FlashError> for PtError {
    fn from(e: FlashError) -> Self {
        PtError::Flash(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub ptype: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    /// NUL padded.
    pub label: [u8; 16],
    pub flags: u32,
}

impl Entry {
    /// Label must be 1..=15 printable ASCII characters without commas or spaces at the ends.
    pub fn new(label: &str, ptype: u8, subtype: u8, offset: u32, size: u32, flags: u32) -> Option<Entry> {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 15 || !b.iter().all(|c| (0x21..0x7F).contains(c) && *c != b',') {
            return None;
        }
        let mut l = [0u8; 16];
        l[..b.len()].copy_from_slice(b);
        Some(Entry { ptype, subtype, offset, size, label: l, flags })
    }
    /// Label text up to the first NUL; `None` if it is empty, not ASCII-printable, or not NUL-terminated within 16 bytes
    /// (a full 16-byte label without NUL is accepted by IDF, so it is accepted here too if printable).
    pub fn label_str(&self) -> Option<&str> {
        let n = self.label.iter().position(|&c| c == 0).unwrap_or(16);
        if n == 0 {
            return None;
        }
        // everything after the first NUL must be NUL too
        if self.label[n.min(16)..].iter().any(|&c| c != 0) {
            return None;
        }
        let s = &self.label[..n];
        if !s.iter().all(|c| (0x20..0x7F).contains(c)) {
            return None;
        }
        core::str::from_utf8(s).ok()
    }
    pub fn end(&self) -> u32 {
        self.offset.saturating_add(self.size)
    }
    pub fn is_app(&self) -> bool {
        self.ptype == TYPE_APP
    }
    pub fn to_bytes(&self) -> [u8; ENTRY_LEN] {
        let mut b = [0u8; ENTRY_LEN];
        b[0..2].copy_from_slice(&MAGIC);
        b[2] = self.ptype;
        b[3] = self.subtype;
        b[4..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..12].copy_from_slice(&self.size.to_le_bytes());
        b[12..28].copy_from_slice(&self.label);
        b[28..32].copy_from_slice(&self.flags.to_le_bytes());
        b
    }
    fn from_bytes(b: &[u8]) -> Option<Entry> {
        if b.len() < ENTRY_LEN || b[0..2] != MAGIC {
            return None;
        }
        let u = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut label = [0u8; 16];
        label.copy_from_slice(&b[12..28]);
        Some(Entry { ptype: b[2], subtype: b[3], offset: u(4), size: u(8), label, flags: u(28) })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParseOpts {
    /// Fail with `MissingMd5` if the table has no MD5 entry (old tables lack it).
    pub require_md5: bool,
}

impl Default for ParseOpts {
    fn default() -> Self {
        ParseOpts { require_md5: true }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionTable {
    pub entries: Vec<Entry>,
}

impl PartitionTable {
    /// Parse the raw table bytes (as read from flash).  Structure and MD5 are checked; use [`PartitionTable::validate`] for
    /// the semantic checks.
    pub fn parse(bytes: &[u8], opts: ParseOpts) -> Result<PartitionTable, PtError> {
        if bytes.len() < ENTRY_LEN {
            return Err(PtError::Truncated);
        }
        let limit = bytes.len().min(TABLE_BYTES);
        let mut entries = Vec::new();
        let mut i = 0usize;
        let mut md5_seen = false;
        while (i + 1) * ENTRY_LEN <= limit {
            let e = &bytes[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
            if e.iter().all(|&b| b == 0xFF) {
                break;
            }
            if e[0..2] == MD5_MAGIC {
                let want = Md5::digest(&bytes[..i * ENTRY_LEN]);
                if e[16..32] != want {
                    return Err(PtError::BadMd5);
                }
                md5_seen = true;
                break;
            }
            match Entry::from_bytes(e) {
                Some(en) => {
                    if entries.len() >= TABLE_MAX_ENTRIES {
                        return Err(PtError::TooManyEntries);
                    }
                    entries.push(en);
                }
                None => return Err(PtError::BadMagic(i)),
            }
            i += 1;
        }
        if !md5_seen && opts.require_md5 {
            return Err(PtError::MissingMd5);
        }
        Ok(PartitionTable { entries })
    }

    /// Semantic checks against a flash of `flash_size` bytes (`table_offset` is where the table sector lives).
    /// Rules: non-empty valid unique labels; non-zero sizes inside flash; no overlap with each other or with the
    /// bootloader/table area (`< table_offset + 0x1000`); app partitions 64 KiB aligned, others 4 KiB aligned; at most one
    /// factory app; OTA app subtypes in range.
    pub fn validate(&self, flash_size: u32, table_offset: u32) -> Result<(), PtError> {
        if self.entries.len() > TABLE_MAX_ENTRIES {
            return Err(PtError::TooManyEntries);
        }
        let reserved_end = table_offset.saturating_add(0x1000);
        let mut factory = 0;
        for (i, e) in self.entries.iter().enumerate() {
            if e.label_str().is_none() {
                return Err(PtError::BadLabel(i));
            }
            if e.size == 0 || e.offset.checked_add(e.size).is_none() {
                return Err(PtError::BadRange(i));
            }
            if e.end() > flash_size {
                return Err(PtError::OutOfFlash(i));
            }
            if e.offset < reserved_end {
                return Err(PtError::Overlap(i, i));
            }
            let align = if e.is_app() { 0x1_0000 } else { 0x1000 };
            if e.offset % align != 0 {
                return Err(PtError::Misaligned(i));
            }
            if e.is_app() {
                match e.subtype {
                    APP_FACTORY => factory += 1,
                    APP_TEST | APP_OTA_MIN..=APP_OTA_MAX => {}
                    _ => return Err(PtError::BadType(i)),
                }
            }
            for (j, o) in self.entries.iter().enumerate().take(i) {
                if e.label_str() == o.label_str() {
                    return Err(PtError::DuplicateLabel(j, i));
                }
                if e.offset < o.end() && o.offset < e.end() {
                    return Err(PtError::Overlap(j, i));
                }
            }
        }
        if factory > 1 {
            return Err(PtError::MultipleFactory);
        }
        Ok(())
    }

    /// Serialise to `TABLE_BYTES` bytes: entries, MD5 entry, 0xFF fill.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PtError> {
        if self.entries.len() > TABLE_MAX_ENTRIES {
            return Err(PtError::TooManyEntries);
        }
        let mut v = Vec::with_capacity(TABLE_BYTES);
        for e in &self.entries {
            v.extend_from_slice(&e.to_bytes());
        }
        let digest = Md5::digest(&v);
        v.extend_from_slice(&MD5_MAGIC);
        v.extend_from_slice(&[0xFF; 14]);
        v.extend_from_slice(&digest);
        v.resize(TABLE_BYTES, 0xFF);
        Ok(v)
    }

    pub fn find(&self, label: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.label_str() == Some(label))
    }
    pub fn find_type(&self, ptype: u8, subtype: u8) -> Option<&Entry> {
        self.entries.iter().find(|e| e.ptype == ptype && e.subtype == subtype)
    }
    /// All app slots in table order (factory first if present, then ota_0.. by subtype).
    pub fn app_slots(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.entries.iter().filter(|e| e.is_app()).collect();
        v.sort_by_key(|e| e.subtype);
        v
    }

    /// Read from flash at `table_offset`.
    pub fn read_from<F: FlashDev>(dev: &mut F, table_offset: u32, opts: ParseOpts) -> Result<PartitionTable, PtError> {
        let mut buf = alloc::vec![0u8; TABLE_BYTES];
        dev.read(table_offset, &mut buf)?;
        Self::parse(&buf, opts)
    }
    /// Erase the 4 KiB sector at `table_offset` and program the table.
    pub fn write_to<F: FlashDev>(&self, dev: &mut F, table_offset: u32) -> Result<(), PtError> {
        let bytes = self.to_bytes()?;
        dev.erase(table_offset, 0x1000)?;
        dev.write(table_offset, &bytes)?;
        Ok(())
    }

    // ---------------------------------------------------------------- CSV (gen_esp32part.py style)

    /// Parse `Name, Type, SubType, Offset, Size, Flags` lines.  `#` starts a comment.  Offsets may be empty (auto-placed after
    /// the previous partition, 64 KiB aligned for apps, 4 KiB otherwise, first at `table_offset + 0x1000`).  Numbers: decimal,
    /// `0x` hex, with optional `K`/`M` suffix on sizes.
    pub fn from_csv(text: &str, table_offset: u32) -> Result<PartitionTable, PtError> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut next = table_offset.checked_add(0x1000).ok_or(PtError::Csv(0))?;
        for (ln, line) in text.lines().enumerate() {
            let ln = ln + 1;
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if f.len() < 5 || f.len() > 6 {
                return Err(PtError::Csv(ln));
            }
            let ptype = parse_type(f[1]).ok_or(PtError::Csv(ln))?;
            let subtype = parse_subtype(ptype, f[2]).ok_or(PtError::Csv(ln))?;
            let size = parse_num(f[4]).ok_or(PtError::Csv(ln))?;
            let align = if ptype == TYPE_APP { 0x1_0000 } else { 0x1000 };
            let offset = if f[3].is_empty() {
                next.checked_add(align - 1).ok_or(PtError::Csv(ln))? / align * align
            } else {
                parse_num(f[3]).ok_or(PtError::Csv(ln))?
            };
            let flags = match f.get(5) {
                None | Some(&"") => 0,
                Some(s) => {
                    let mut fl = 0;
                    for w in s.split(':') {
                        match w.trim() {
                            "encrypted" => fl |= FLAG_ENCRYPTED,
                            "readonly" => fl |= FLAG_READONLY,
                            "" => {}
                            _ => return Err(PtError::Csv(ln)),
                        }
                    }
                    fl
                }
            };
            let e = Entry::new(f[0], ptype, subtype, offset, size, flags).ok_or(PtError::Csv(ln))?;
            next = e.end();
            if entries.len() >= TABLE_MAX_ENTRIES {
                return Err(PtError::TooManyEntries);
            }
            entries.push(e);
        }
        Ok(PartitionTable { entries })
    }

    pub fn to_csv(&self) -> String {
        let mut s = String::from("# Name, Type, SubType, Offset, Size, Flags\n");
        for e in &self.entries {
            let mut fl = String::new();
            if e.flags & FLAG_ENCRYPTED != 0 {
                fl.push_str("encrypted");
            }
            if e.flags & FLAG_READONLY != 0 {
                if !fl.is_empty() {
                    fl.push(':');
                }
                fl.push_str("readonly");
            }
            let _ = writeln!(s, "{}, 0x{:x}, 0x{:x}, 0x{:x}, 0x{:x}, {}", e.label_str().unwrap_or("?"), e.ptype, e.subtype, e.offset, e.size, fl);
        }
        s
    }
}

fn parse_num(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (body, mult) = match s.as_bytes()[s.len() - 1] {
        b'K' | b'k' => (&s[..s.len() - 1], 1024u64),
        b'M' | b'm' => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    let v = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) { u64::from_str_radix(h, 16).ok()? } else { body.parse::<u64>().ok()? };
    let v = v.checked_mul(mult)?;
    u32::try_from(v).ok()
}

fn parse_type(s: &str) -> Option<u8> {
    match s {
        "app" => Some(TYPE_APP),
        "data" => Some(TYPE_DATA),
        "pomelo" => Some(TYPE_POMELO),
        _ => parse_num(s).and_then(|v| u8::try_from(v).ok()),
    }
}

fn parse_subtype(ptype: u8, s: &str) -> Option<u8> {
    let named = match (ptype, s) {
        (TYPE_APP, "factory") => Some(APP_FACTORY),
        (TYPE_APP, "test") => Some(APP_TEST),
        (TYPE_APP, x) if x.starts_with("ota_") => {
            let n: u8 = x[4..].parse().ok()?;
            if n > 15 { None } else { Some(APP_OTA_MIN + n) }
        }
        (TYPE_DATA, "ota") => Some(DATA_OTA),
        (TYPE_DATA, "phy") => Some(DATA_PHY),
        (TYPE_DATA, "nvs") => Some(DATA_NVS),
        (TYPE_DATA, "coredump") => Some(DATA_COREDUMP),
        (TYPE_DATA, "nvs_keys") => Some(DATA_NVS_KEYS),
        (TYPE_DATA, "fat") => Some(DATA_FAT),
        (TYPE_DATA, "spiffs") => Some(DATA_SPIFFS),
        (TYPE_DATA, "littlefs") => Some(DATA_LITTLEFS),
        _ => None,
    };
    named.or_else(|| parse_num(s).and_then(|v| u8::try_from(v).ok()))
}

/// Pomelo's default flash layout: nvs, otadata, phy_init, two OTA app slots of `app_size` (rounded up to 64 KiB) and the rest
/// as a `pomelo` data partition (type 0x40 subtype 0).  The bootloader and table sit below 0x9000.
pub fn default_layout(flash_size: u32, app_size: u32) -> Option<PartitionTable> {
    let app = app_size.checked_add(0xFFFF)? / 0x1_0000 * 0x1_0000;
    let mut off = 0x9000u32;
    let mut t = PartitionTable::default();
    let mut push = |label: &str, ty: u8, sub: u8, size: u32, align: u32, t: &mut PartitionTable| -> Option<()> {
        off = off.checked_add(align - 1)? / align * align;
        let e = Entry::new(label, ty, sub, off, size, 0)?;
        off = e.end();
        t.entries.push(e);
        Some(())
    };
    push("nvs", TYPE_DATA, DATA_NVS, 0x6000, 0x1000, &mut t)?;
    push("otadata", TYPE_DATA, DATA_OTA, 0x2000, 0x1000, &mut t)?;
    push("phy_init", TYPE_DATA, DATA_PHY, 0x1000, 0x1000, &mut t)?;
    push("ota_0", TYPE_APP, APP_OTA_MIN, app, 0x1_0000, &mut t)?;
    push("ota_1", TYPE_APP, APP_OTA_MIN + 1, app, 0x1_0000, &mut t)?;
    let start = off.checked_add(0xFFF)? / 0x1000 * 0x1000;
    if start >= flash_size {
        return None;
    }
    let rest = (flash_size - start) / 0x1000 * 0x1000;
    if rest == 0 {
        return None;
    }
    t.entries.push(Entry::new("pomelo", TYPE_POMELO, 0, start, rest, 0)?);
    t.validate(flash_size, DEFAULT_TABLE_OFFSET).ok()?;
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flash::RamFlash;

    fn sample() -> PartitionTable {
        default_layout(4 * 1024 * 1024, 0x30_0000 / 3).unwrap()
    }

    #[test]
    fn default_layout_is_valid_and_roundtrips() {
        let t = sample();
        t.validate(4 << 20, DEFAULT_TABLE_OFFSET).unwrap();
        assert_eq!(t.entries.len(), 6);
        assert_eq!(t.find("nvs").unwrap().offset, 0x9000);
        assert_eq!(t.find("otadata").unwrap().offset, 0xF000);
        assert_eq!(t.find("ota_0").unwrap().offset, 0x2_0000);
        let b = t.to_bytes().unwrap();
        assert_eq!(b.len(), TABLE_BYTES);
        assert_eq!(&b[6 * 32..6 * 32 + 2], &[0xEB, 0xEB]);
        assert!(b[7 * 32..].iter().all(|&x| x == 0xFF));
        let back = PartitionTable::parse(&b, ParseOpts::default()).unwrap();
        assert_eq!(back, t);
        assert_eq!(back.app_slots().len(), 2);
        assert_eq!(back.find_type(TYPE_POMELO, 0).unwrap().label_str(), Some("pomelo"));
    }

    #[test]
    fn md5_covers_entries_and_detects_corruption() {
        let t = sample();
        let mut b = t.to_bytes().unwrap();
        // known structure: md5 of the 6 entries
        let want = Md5::digest(&b[..6 * 32]);
        assert_eq!(&b[6 * 32 + 16..6 * 32 + 32], &want);
        b[5] ^= 1; // flip a bit inside entry 0 (offset field)
        assert_eq!(PartitionTable::parse(&b, ParseOpts::default()), Err(PtError::BadMd5));
    }

    #[test]
    fn missing_md5_and_garbage() {
        let t = sample();
        let mut b = t.to_bytes().unwrap();
        b[6 * 32..7 * 32].fill(0xFF); // erase the md5 entry
        assert_eq!(PartitionTable::parse(&b, ParseOpts::default()), Err(PtError::MissingMd5));
        let ok = PartitionTable::parse(&b, ParseOpts { require_md5: false }).unwrap();
        assert_eq!(ok.entries.len(), 6);
        assert_eq!(PartitionTable::parse(&[], ParseOpts::default()), Err(PtError::Truncated));
        assert_eq!(PartitionTable::parse(&[0u8; 32], ParseOpts::default()), Err(PtError::BadMagic(0)));
        let mut c = t.to_bytes().unwrap();
        c[2 * 32] = 0x00;
        assert_eq!(PartitionTable::parse(&c, ParseOpts::default()), Err(PtError::BadMagic(2)));
    }

    #[test]
    fn too_many_entries() {
        let mut t = PartitionTable::default();
        for i in 0..96u32 {
            t.entries.push(Entry::new("x", TYPE_DATA, 0, 0x9000 + i * 0x1000, 0x1000, 0).unwrap());
        }
        assert_eq!(t.to_bytes(), Err(PtError::TooManyEntries));
        // raw bytes with 96 plain entries and no terminator
        let mut raw = alloc::vec::Vec::new();
        for e in &t.entries {
            raw.extend_from_slice(&e.to_bytes());
        }
        assert_eq!(PartitionTable::parse(&raw, ParseOpts { require_md5: false }), Err(PtError::TooManyEntries));
        // exactly 95 + md5 is fine
        t.entries.pop();
        let b = t.to_bytes().unwrap();
        assert_eq!(PartitionTable::parse(&b, ParseOpts::default()).unwrap().entries.len(), 95);
    }

    #[test]
    fn validation_rules() {
        let fl = 4 << 20;
        let mk = |v: alloc::vec::Vec<Entry>| PartitionTable { entries: v };
        let e = |l: &str, t, s, o, z| Entry::new(l, t, s, o, z, 0).unwrap();
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x9000, 0x1000), e("b", TYPE_DATA, 2, 0x9800, 0x1000)]).validate(fl, 0x8000), Err(PtError::Misaligned(1)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x9000, 0x2000), e("b", TYPE_DATA, 2, 0xA000, 0x1000)]).validate(fl, 0x8000), Err(PtError::Overlap(0, 1)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x9000, 0x1000), e("a", TYPE_DATA, 2, 0xA000, 0x1000)]).validate(fl, 0x8000), Err(PtError::DuplicateLabel(0, 1)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x9000, 0)]).validate(fl, 0x8000), Err(PtError::BadRange(0)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0xFFFF_F000, 0x2000)]).validate(fl, 0x8000), Err(PtError::BadRange(0)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x3F_F000, 0x2000)]).validate(fl, 0x8000), Err(PtError::OutOfFlash(0)));
        assert_eq!(mk(vec![e("a", TYPE_DATA, 2, 0x8000, 0x1000)]).validate(fl, 0x8000), Err(PtError::Overlap(0, 0)));
        assert_eq!(mk(vec![e("a", TYPE_APP, 0, 0x11000, 0x1000)]).validate(fl, 0x8000), Err(PtError::Misaligned(0)));
        assert_eq!(mk(vec![e("a", TYPE_APP, 0x05, 0x10000, 0x1000)]).validate(fl, 0x8000), Err(PtError::BadType(0)));
        assert_eq!(mk(vec![e("a", TYPE_APP, 0, 0x10000, 0x10000), e("b", TYPE_APP, 0, 0x20000, 0x10000)]).validate(fl, 0x8000), Err(PtError::MultipleFactory));
        let mut bad = e("a", TYPE_DATA, 2, 0x9000, 0x1000);
        bad.label = [0; 16];
        assert_eq!(mk(vec![bad]).validate(fl, 0x8000), Err(PtError::BadLabel(0)));
        bad.label = *b"ab\0cd\0\0\0\0\0\0\0\0\0\0\0";
        assert_eq!(mk(vec![bad]).validate(fl, 0x8000), Err(PtError::BadLabel(0)));
        assert!(Entry::new("has,comma", 1, 1, 0, 1, 0).is_none());
        assert!(Entry::new("0123456789abcdef", 1, 1, 0, 1, 0).is_none());
        mk(vec![e("a", TYPE_DATA, 2, 0x9000, 0x1000), e("b", TYPE_DATA, 2, 0xA000, 0x1000)]).validate(fl, 0x8000).unwrap();
    }

    #[test]
    fn csv_roundtrip_and_autoplace() {
        let csv = "# comment\nnvs, data, nvs, , 24K\notadata, data, ota, , 8K\nphy_init, data, phy, , 4K,\nota_0, app, ota_0, , 1M\nota_1, app, ota_1, , 1M, readonly\nfs, 0x40, 0x01, , 0x10000, encrypted:readonly\n";
        let t = PartitionTable::from_csv(csv, 0x8000).unwrap();
        assert_eq!(t.entries[0].offset, 0x9000);
        assert_eq!(t.entries[0].size, 0x6000);
        assert_eq!(t.entries[1].offset, 0xF000);
        assert_eq!(t.entries[3].offset, 0x2_0000);
        assert_eq!(t.entries[3].size, 0x10_0000);
        assert_eq!(t.entries[4].offset, 0x12_0000);
        assert_eq!(t.entries[4].flags, FLAG_READONLY);
        assert_eq!(t.entries[5].flags, FLAG_ENCRYPTED | FLAG_READONLY);
        t.validate(8 << 20, 0x8000).unwrap();
        let again = PartitionTable::from_csv(&t.to_csv(), 0x8000).unwrap();
        assert_eq!(again, t);
        for bad in ["a,b,c", "x, data, nvs, , 1Q", "x, data, bogus, , 1K", "x, data, nvs, 0xZZ, 1K", "x, app, ota_16, , 1K", "x,data,nvs,,1K,wat", "x, data, nvs, , 4294967296"] {
            assert!(matches!(PartitionTable::from_csv(bad, 0x8000), Err(PtError::Csv(1))), "{bad}");
        }
    }

    #[test]
    fn flash_read_write_roundtrip() {
        let t = sample();
        let mut f = RamFlash::new(4 << 20);
        t.write_to(&mut f, DEFAULT_TABLE_OFFSET).unwrap();
        let back = PartitionTable::read_from(&mut f, DEFAULT_TABLE_OFFSET, ParseOpts::default()).unwrap();
        assert_eq!(back, t);
        // table sector erased + rewritten (second write works only because of the erase)
        t.write_to(&mut f, DEFAULT_TABLE_OFFSET).unwrap();
        assert_eq!(PartitionTable::read_from(&mut f, 4 << 20, ParseOpts::default()), Err(PtError::Flash(FlashError::OutOfBounds)));
        // blank flash: no MD5 -> MissingMd5? blank table is "no entries"
        let mut blank = RamFlash::new(1 << 20);
        assert_eq!(PartitionTable::read_from(&mut blank, 0x8000, ParseOpts::default()), Err(PtError::MissingMd5));
        assert_eq!(PartitionTable::read_from(&mut blank, 0x8000, ParseOpts { require_md5: false }).unwrap().entries.len(), 0);
    }

    #[test]
    fn default_layout_limits() {
        assert!(default_layout(0x10000, 0x1000).is_none());
        assert!(default_layout(4 << 20, u32::MAX).is_none());
        let t = default_layout(16 << 20, 0x20_0000).unwrap();
        assert_eq!(t.find("ota_1").unwrap().offset, 0x2_0000 + 0x20_0000);
    }
}
