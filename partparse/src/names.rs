//! Printable forms: GUIDs, PARTUUIDs, type names.

use alloc::format;
use alloc::string::String;

/// Mixed-endian GUID text as in `blkid` / EFI.
pub fn guid_string(g: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// Parse the text form back (for tests and mount-by-PARTUUID).
pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let hex: alloc::vec::Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 || s.len() != 36 {
        return None;
    }
    let mut raw = [0u8; 16];
    for i in 0..16 {
        raw[i] = u8::from_str_radix(core::str::from_utf8(&hex[2 * i..2 * i + 2]).ok()?, 16).ok()?;
    }
    let mut g = raw;
    g[0] = raw[3];
    g[1] = raw[2];
    g[2] = raw[1];
    g[3] = raw[0];
    g[4] = raw[5];
    g[5] = raw[4];
    g[6] = raw[7];
    g[7] = raw[6];
    Some(g)
}

/// PARTUUID of an MBR partition: disk signature and partition number.
pub fn mbr_partuuid(signature: u32, number: u32) -> String {
    format!("{:08x}-{:02x}", signature, number)
}

pub fn gpt_type_name(g: &[u8; 16]) -> &'static str {
    match guid_string(g).as_str() {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "EFI System",
        "21686148-6449-6e6f-744e-656564454649" => "BIOS boot",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft reserved",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Microsoft basic data",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows recovery environment",
        "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3" => "Windows LDM metadata",
        "af9b60a0-1431-4f62-bc68-3311714a69ad" => "Windows LDM data",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "a19d880f-05fc-4d3b-a006-743f0f84911e" => "Linux RAID",
        "e6d6d379-f507-44c2-a23c-238f2a3df928" => "Linux LVM",
        "933ac7e1-2eb4-4f13-b844-0e14e2aef915" => "Linux home",
        "4f68bce3-e8cd-4db1-96e7-fbcaf984b709" => "Linux root (x86-64)",
        "bc13c2ff-59e6-4262-a352-b275fd6f7172" => "Linux extended boot",
        "48465300-0000-11aa-aa11-00306543ecac" => "Apple HFS/HFS+",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        "6a898cc3-1dd2-11b2-99a6-080020736631" => "Solaris/ZFS",
        "516e7cba-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD ZFS",
        "83bd6b9d-7f41-11dc-be0b-001560b84f0f" => "FreeBSD boot",
        _ => "unknown",
    }
}

pub fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0e => "FAT16",
        0x05 | 0x0f | 0x85 => "Extended",
        0x07 => "HPFS/NTFS/exFAT",
        0x0b | 0x0c => "FAT32",
        0x27 => "Windows recovery",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8e => "Linux LVM",
        0xee => "GPT protective",
        0xef => "EFI System",
        0xfd => "Linux RAID autodetect",
        0xa5 | 0xa6 | 0xa9 => "BSD",
        0xaf => "Apple HFS",
        _ => "unknown",
    }
}
