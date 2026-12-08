// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Recognising what is on a block device ("blkid"): file systems, RAID/LVM
//! members, swap, encryption, partition tables.  Pure magic-number checks with
//! sanity tests on the fields that follow, so that random data or a boot
//! sector of another kind is not mistaken for a volume.  Used by `mount` for
//! automatic type selection and by `/proc/fsprobe`.

use crate::drivers::block::BlockDevice;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// blkid-style TYPE: `ext4`, `vfat`, `exfat`, `ntfs`, `pomelofs`, `xfs`, `btrfs`,
    /// `LVM2_member`, `linux_raid_member`, `swap`, `crypto_LUKS`, `iso9660`, or `gpt` / `dos`
    /// for a disk that holds a partition table instead of a file system.
    pub kind: &'static str,
    pub label: String,
    pub uuid: String,
}

/// What mount(2) type implements `kind`, if anything here does.
pub fn mount_type(kind: &str) -> Option<&'static str> {
    match kind {
        "ext2" => Some("ext2"),
        "ext3" => Some("ext3"),
        "ext4" => Some("ext4"),
        "vfat" => Some("vfat"),
        "exfat" => Some("exfat"),
        "ntfs" => Some("ntfs"),
        "btrfs" => Some("btrfs"),
        "squashfs" => Some("squashfs"),
        "iso9660" => Some("iso9660"),
        "hfsplus" => Some("hfsplus"),
        "apfs" => Some("apfs"),
        "pomelofs" => Some("pomelofs"),
        _ => None,
    }
}

/// Why `kind` cannot be mounted (for the log line and the errno choice).
pub fn unsupported_reason(kind: &str) -> &'static str {
    match kind {
        "xfs" => "XFS is recognised but not supported yet (read-only support is planned)",
        "LVM2_member" => "this is an LVM physical volume: use its logical volumes",
        "linux_raid_member" => "this is a RAID member: use the md array",
        "swap" => "this is swap space",
        "crypto_LUKS" => "this is a LUKS container: it must be unlocked first",
        "gpt" | "dos" => "this disk holds a partition table: mount one of its partitions",
        _ => "no known file system",
    }
}

fn read(dev: &dyn BlockDevice, off: u64, len: usize) -> Option<Vec<u8>> {
    let cap = dev.capacity_sectors().checked_mul(512)?;
    if off.checked_add(len as u64)? > cap {
        return None;
    }
    let mut v = alloc::vec![0u8; len];
    dev.read(off, &mut v).ok()?;
    Some(v)
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s: String = b[..end].iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
    String::from(s.trim_end())
}

/// Printable ASCII except `"` and `\\`; everything else becomes `?`.
pub fn sanitize_label(s: &str) -> String {
    s.chars().take(64).map(|c| if (' '..='~').contains(&c) && c != '"' && c != '\\' { c } else { '?' }).collect()
}

fn uuid_be(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn serial(v: u32) -> String {
    format!("{:04X}-{:04X}", v >> 16, v & 0xffff)
}

fn ext_kind(sb: &[u8]) -> &'static str {
    let (compat, incompat, ro) = (le32(sb, 0x5c), le32(sb, 0x60), le32(sb, 0x64));
    const INCOMPAT4: u32 = 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x1000 | 0x2000 | 0x4000 | 0x20000;
    const RO4: u32 = 0x8 | 0x10 | 0x20 | 0x40 | 0x100 | 0x200 | 0x400 | 0x2000;
    if incompat & INCOMPAT4 != 0 || ro & RO4 != 0 {
        "ext4"
    } else if compat & 0x4 != 0 {
        "ext3"
    } else {
        "ext2"
    }
}

fn fat_sane(b: &[u8]) -> Option<&'static str> {
    if le16(b, 510) != 0xaa55 {
        return None;
    }
    let bps = le16(b, 11);
    let spc = b[13];
    let reserved = le16(b, 14);
    let nfats = b[16];
    let media = b[21];
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() || reserved == 0 || !(1..=2).contains(&nfats) || media < 0xf0 {
        return None;
    }
    let root_entries = le16(b, 17);
    if root_entries == 0 && le16(b, 22) == 0 && &b[0x52..0x5a] == b"FAT32   " {
        return Some("fat32");
    }
    if root_entries != 0 && &b[0x36..0x39] == b"FAT" {
        return Some("fat16");
    }
    None
}

/// Volume label of an exFAT volume: the 0x83 entry in the first cluster of the root directory.
fn exfat_label(dev: &dyn BlockDevice, boot: &[u8]) -> String {
    let (bps_shift, spc_shift) = (boot[108] as u32, boot[109] as u32);
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        return String::new();
    }
    let (heap, root) = (le32(boot, 88) as u64, le32(boot, 96) as u64);
    if root < 2 {
        return String::new();
    }
    let off = (heap << bps_shift) + ((root - 2) << (bps_shift + spc_shift));
    let Some(dir) = read(dev, off, 4096) else { return String::new() };
    for e in dir.chunks_exact(32) {
        if e[0] == 0 {
            break;
        }
        if e[0] == 0x83 {
            let n = (e[1] as usize).min(11);
            let units: Vec<u16> = (0..n).map(|k| le16(e, 2 + 2 * k)).collect();
            return char::decode_utf16(units).map(|r| r.unwrap_or('?')).collect();
        }
    }
    String::new()
}

struct RawDev<'a>(&'a dyn BlockDevice);

impl ntfs_ro::ReadAt for RawDev<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

fn ntfs_label(dev: &dyn BlockDevice) -> String {
    ntfs_ro::Volume::open(RawDev(dev), dev.capacity_sectors() * 512).map(|v| String::from(v.label())).unwrap_or_default()
}

struct HfsDev<'a>(&'a dyn BlockDevice);

impl hfsplus_ro::ReadAt for HfsDev<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read(off, buf).map_err(|_| ())
    }
}

fn hfsplus_label(dev: &dyn BlockDevice) -> String {
    hfsplus_ro::hfs::Volume::open(HfsDev(dev), dev.capacity_sectors() * 512).map(|v| String::from(v.label())).unwrap_or_default()
}

fn apfs_label(dev: &dyn BlockDevice) -> String {
    let Ok(c) = hfsplus_ro::apfs::Container::open(HfsDev(dev), dev.capacity_sectors() * 512) else { return String::new() };
    c.default_volume().and_then(|i| c.volumes().into_iter().find(|v| v.index == i)).map(|v| v.name).unwrap_or_default()
}

/// Identify the contents of `dev`.  `None`: nothing recognisable.
pub fn probe(dev: &dyn BlockDevice) -> Option<Probe> {
    let head = read(dev, 0, 4096.min(dev.capacity_sectors() as usize * 512))?;
    if head.len() < 512 {
        return None;
    }
    // The label comes from the (untrusted) medium: printable ASCII only, no quote or backslash, so it cannot inject
    // control/escape sequences or break the `KEY="value"` syntax of /proc/fsprobe (exFAT/NTFS labels are UTF-16).
    let mk = |kind, label: String, uuid: String| Some(Probe { kind, label: sanitize_label(&label), uuid });
    // The more specific signatures first: NTFS / exFAT also have the 55AA boot signature.
    if &head[3..11] == b"NTFS    " {
        let id = u64::from_le_bytes(head[0x48..0x50].try_into().ok()?);
        return mk("ntfs", ntfs_label(dev), format!("{:016X}", id));
    }
    if &head[3..11] == b"EXFAT   " {
        return mk("exfat", exfat_label(dev, &head), serial(le32(&head, 100)));
    }
    if &head[0..8] == b"POMELOFS" {
        // volume label: superblock bytes 104..136 (pomelofs/src/fs.rs), so LABEL=pomelo-data works for PomeloFS volumes too
        let label = if head.len() >= 136 { text(&head[104..136]) } else { String::new() };
        return mk("pomelofs", label, String::new());
    }
    if &head[0..4] == b"XFSB" {
        return mk("xfs", text(&head[108..120]), uuid_be(&head[32..48]));
    }
    if &head[0..6] == b"LUKS\xba\xbe" {
        return mk("crypto_LUKS", String::new(), String::new());
    }
    if head.len() >= 2048 && le16(&head, 1024 + 56) == 0xef53 {
        let sb = &head[1024..];
        return mk(ext_kind(sb), text(&sb[0x78..0x88]), uuid_be(&sb[0x68..0x78]));
    }
    // HFS+ (version 4) / HFSX (version 5): the volume header at 1024, big-endian
    if head.len() >= 1032 && ((&head[1024..1026] == b"H+" && head[1026..1028] == [0, 4]) || (&head[1024..1026] == b"HX" && head[1026..1028] == [0, 5])) {
        return mk("hfsplus", hfsplus_label(dev), String::new());
    }
    // APFS container superblock: "NXSB" at 32 with a sane block size
    if head.len() >= 48 && &head[32..36] == b"NXSB" && le32(&head, 36).is_power_of_two() && (4096..=65536).contains(&le32(&head, 36)) {
        return mk("apfs", apfs_label(dev), uuid_be(&head[72..88]));
    }
    if let Some(v) = fat_sane(&head) {
        let (label, id) = if v == "fat32" { (&head[0x47..0x52], le32(&head, 0x43)) } else { (&head[0x2b..0x36], le32(&head, 0x27)) };
        let label = text(label);
        return mk("vfat", if label == "NO NAME" { String::new() } else { label }, serial(id));
    }
    // LVM2 label in one of the first four sectors.
    if let Some(l) = read(dev, 0, 4 * 512) {
        for s in 0..4 {
            let sec = &l[s * 512..(s + 1) * 512];
            if &sec[0..8] == b"LABELONE" && &sec[24..32] == b"LVM2 001" {
                // blkid prints the 32-character PV id in groups of 6-4-4-4-4-4-6
                let raw: String = sec[32..64].iter().map(|&c| if c.is_ascii_graphic() { c as char } else { '?' }).collect();
                let uuid = format!("{}-{}-{}-{}-{}-{}-{}", &raw[0..6], &raw[6..10], &raw[10..14], &raw[14..18], &raw[18..22], &raw[22..26], &raw[26..32]);
                return mk("LVM2_member", String::new(), uuid);
            }
        }
    }
    // MD superblocks: 1.1 at 0, 1.2 at 4 KiB, 1.0 near the end, 0.90 at the last 64 KiB boundary.
    let size = dev.capacity_sectors() * 512;
    let mut md_at = alloc::vec![0u64, 4096];
    if size >= 16384 {
        md_at.push((size - 8192) & !4095);
    }
    for at in md_at {
        if let Some(sb) = read(dev, at, 256) {
            if le32(&sb, 0) == 0xa92b_4efc && le32(&sb, 4) == 1 {
                return mk("linux_raid_member", text(&sb[32..64]), uuid_be(&sb[16..32]));
            }
        }
    }
    if size >= 131072 {
        if let Some(sb) = read(dev, (size & !65535) - 65536, 256) {
            if le32(&sb, 0) == 0xa92b_4efc && le32(&sb, 4) == 0 {
                return mk("linux_raid_member", String::new(), String::new());
            }
        }
    }
    if head.len() >= 4096 && (&head[4086..4096] == b"SWAPSPACE2" || &head[4086..4096] == b"SWAP-SPACE") {
        let uuid = if head[0x40c..0x41c].iter().any(|&b| b != 0) { uuid_be(&head[0x40c..0x41c]) } else { String::new() };
        return mk("swap", text(&head[0x41c..0x42c]), uuid);
    }
    // SquashFS 4.0: "hsqs", version 4.0, a power-of-two block size whose log matches
    if &head[0..4] == b"hsqs" && le16(&head, 28) == 4 && le16(&head, 30) == 0 {
        let (bs, log) = (le32(&head, 12), le16(&head, 22));
        if (4096..=1 << 20).contains(&bs) && bs.is_power_of_two() && log <= 20 && 1u32 << log == bs {
            return mk("squashfs", String::new(), String::new());
        }
    }
    // Btrfs superblock at 64 KiB, ISO 9660 descriptor at 32 KiB.
    if let Some(sb) = read(dev, 0x10000, 4096) {
        if &sb[0x40..0x48] == b"_BHRfS_M" {
            return mk("btrfs", text(&sb[0x12b..0x12b + 256]), uuid_be(&sb[0x20..0x30]));
        }
    }
    if let Some(d) = read(dev, 0x8000, 2048) {
        // the primary volume descriptor: type 1, "CD001", version 1; label at 40, creation date at 813 (blkid's UUID)
        if &d[1..6] == b"CD001" && d[0] == 1 && d[6] == 1 {
            let date = &d[813..829];
            let uuid = if date.iter().all(u8::is_ascii_digit) {
                let s = core::str::from_utf8(date).unwrap_or("");
                format!("{}-{}-{}-{}-{}-{}-{}", &s[0..4], &s[4..6], &s[6..8], &s[8..10], &s[10..12], &s[12..14], &s[14..16])
            } else {
                String::new()
            };
            return mk("iso9660", text(&d[40..72]), uuid);
        }
    }
    // A disk with a partition table is not a file system, but say what it is.
    let total = dev.capacity_sectors();
    let mut rd = |off: u64, buf: &mut [u8]| dev.read(off, buf).is_ok();
    match partparse::scan(&mut rd, total).scheme {
        partparse::Scheme::Gpt => return mk("gpt", String::new(), String::new()),
        partparse::Scheme::Mbr => return mk("dos", String::new(), String::new()),
        partparse::Scheme::None => {}
    }
    None
}
