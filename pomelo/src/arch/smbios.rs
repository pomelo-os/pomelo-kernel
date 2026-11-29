// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! SMBIOS: the handful of facts about the machine that firmware publishes
//! (vendor, product, serial number, board).
//!
//! The UEFI loader copies the structure table into its own memory, so the
//! parser only ever sees a bounded byte slice.  The table is untrusted
//! firmware data: every length is checked and strings are clamped, so a
//! malformed table can only produce missing or truncated fields.

use crate::sync::RacyCell;

/// A short ASCII string in a fixed buffer (no heap this early in boot).
#[derive(Clone, Copy)]
pub struct Str {
    bytes: [u8; 48],
    len: u8,
}

impl Str {
    const EMPTY: Str = Str { bytes: [0; 48], len: 0 };

    fn from_bytes(src: &[u8]) -> Str {
        let mut s = Str::EMPTY;
        // Keep printable ASCII only: the text ends up in logs and /proc.
        for &b in src.iter().take(s.bytes.len()) {
            s.bytes[s.len as usize] = if (0x20..0x7f).contains(&b) { b } else { b'?' };
            s.len += 1;
        }
        // Firmware likes to pad with blanks.
        while s.len > 0 && s.bytes[s.len as usize - 1] == b' ' {
            s.len -= 1;
        }
        s
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Clone, Copy)]
pub struct Info {
    pub major: u8,
    pub minor: u8,
    pub bios_vendor: Str,
    pub bios_version: Str,
    pub bios_date: Str,
    pub sys_vendor: Str,
    pub product_name: Str,
    pub product_version: Str,
    pub product_serial: Str,
    pub uuid: [u8; 16],
    pub board_vendor: Str,
    pub board_name: Str,
    pub chassis_type: u8,
}

static INFO: RacyCell<Option<Info>> = RacyCell::new(None);

/// What the firmware said about the machine, if it said anything.
pub fn info() -> Option<Info> {
    // Safety: written once during early boot, read-only afterwards.
    unsafe { *INFO.get() }
}

/// The `idx`-th (1-based) string of the structure at `s`; `formatted` is its formatted-area length.
fn string_of(table: &[u8], start: usize, formatted: usize, idx: u8) -> Str {
    if idx == 0 {
        return Str::EMPTY;
    }
    let mut pos = start + formatted;
    for n in 1.. {
        let Some(rest) = table.get(pos..) else { return Str::EMPTY };
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if n == idx {
            return Str::from_bytes(&rest[..end]);
        }
        if end == 0 || pos + end + 1 >= table.len() {
            break; // empty string = end of the string set
        }
        pos += end + 1;
    }
    Str::EMPTY
}

/// Parse the structure table and remember the result.
pub fn parse(table: &[u8], major: u8, minor: u8) {
    let mut info = Info {
        major,
        minor,
        bios_vendor: Str::EMPTY,
        bios_version: Str::EMPTY,
        bios_date: Str::EMPTY,
        sys_vendor: Str::EMPTY,
        product_name: Str::EMPTY,
        product_version: Str::EMPTY,
        product_serial: Str::EMPTY,
        uuid: [0; 16],
        board_vendor: Str::EMPTY,
        board_name: Str::EMPTY,
        chassis_type: 0,
    };
    let mut pos = 0usize;
    // A structure needs at least its 4-byte header; bound the walk by the table size.
    for _ in 0..4096 {
        let Some(hdr) = table.get(pos..pos + 4) else { break };
        let (kind, len) = (hdr[0], hdr[1] as usize);
        if len < 4 || pos + len > table.len() || kind == 127 {
            break;
        }
        let f = &table[pos..pos + len];
        let s = |off: usize| match f.get(off) {
            Some(&i) => string_of(table, pos, len, i),
            None => Str::EMPTY,
        };
        match kind {
            0 => {
                info.bios_vendor = s(4);
                info.bios_version = s(5);
                info.bios_date = s(8);
            }
            1 => {
                info.sys_vendor = s(4);
                info.product_name = s(5);
                info.product_version = s(6);
                info.product_serial = s(7);
                if let Some(u) = f.get(8..24) {
                    info.uuid.copy_from_slice(u);
                }
            }
            2 => {
                info.board_vendor = s(4);
                info.board_name = s(5);
            }
            3 => info.chassis_type = f.get(5).copied().unwrap_or(0) & 0x7f,
            _ => {}
        }
        // Skip the formatted area, then the string set (ends with two NULs).
        let mut p = pos + len;
        loop {
            match table.get(p..p + 2) {
                Some([0, 0]) => {
                    p += 2;
                    break;
                }
                Some(_) => p += 1,
                None => {
                    p = table.len();
                    break;
                }
            }
        }
        pos = p;
    }
    // Safety: boot-time single writer.
    unsafe { *INFO.get() = Some(info) };
}

/// Print the SMBIOS UUID in the usual 8-4-4-4-12 form (the first three fields are little endian).
pub fn format_uuid(u: &[u8; 16]) -> alloc::string::String {
    alloc::format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}
