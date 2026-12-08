// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! PE32+ (Windows x64 executable) header parsing (reserved).
//!
//! Only validates and describes an image; nothing maps it yet.  `execve` still
//! accepts ELF only, so no process can reach the NT personality today.

use crate::errno::*;

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct PeInfo {
    pub machine: u16,
    pub sections: u16,
    pub entry_rva: u32,
    pub image_base: u64,
    pub image_size: u32,
    pub headers_size: u32,
    pub dll: bool,
}

const MACHINE_AMD64: u16 = 0x8664;
const OPT_MAGIC_PE32_PLUS: u16 = 0x20b;
const FILE_DLL: u16 = 0x2000;

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Whether `image` starts like a DOS/PE file (`MZ`).
#[allow(dead_code)]
pub fn looks_like_pe(image: &[u8]) -> bool {
    image.starts_with(b"MZ")
}

/// Parse the headers of an x64 PE image; every offset is bounds-checked.
#[allow(dead_code)]
pub fn parse(image: &[u8]) -> Result<PeInfo, Errno> {
    if !looks_like_pe(image) {
        return Err(ENOEXEC);
    }
    let pe = u32le(image, 0x3c).ok_or(ENOEXEC)? as usize;
    if image.get(pe..pe.checked_add(4).ok_or(ENOEXEC)?) != Some(b"PE\0\0") {
        return Err(ENOEXEC);
    }
    let coff = pe + 4;
    let machine = u16le(image, coff).ok_or(ENOEXEC)?;
    let sections = u16le(image, coff + 2).ok_or(ENOEXEC)?;
    let opt_size = u16le(image, coff + 16).ok_or(ENOEXEC)? as usize;
    let characteristics = u16le(image, coff + 18).ok_or(ENOEXEC)?;
    if machine != MACHINE_AMD64 {
        return Err(ENOEXEC);
    }
    let opt = coff + 20;
    if opt_size < 112 || u16le(image, opt).ok_or(ENOEXEC)? != OPT_MAGIC_PE32_PLUS {
        return Err(ENOEXEC);
    }
    Ok(PeInfo {
        machine,
        sections,
        entry_rva: u32le(image, opt + 16).ok_or(ENOEXEC)?,
        image_base: u64le(image, opt + 24).ok_or(ENOEXEC)?,
        image_size: u32le(image, opt + 56).ok_or(ENOEXEC)?,
        headers_size: u32le(image, opt + 60).ok_or(ENOEXEC)?,
        dll: characteristics & FILE_DLL != 0,
    })
}
