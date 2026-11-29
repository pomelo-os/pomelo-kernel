// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! ELF64 loader for Linux executables: static (ET_EXEC), position-independent
//! (ET_DYN), and the dynamic linker named by PT_INTERP.
//!
//! Segments are mapped straight from the file's page cache (private,
//! copy-on-write), so program text is shared between processes and nothing is
//! read until it is touched.
//!
//! The image is untrusted input: every offset and size is bounds-checked with
//! overflow-checked arithmetic before use, and writable+executable segments
//! are refused.

use crate::errno::{ENOEXEC, Errno};
use crate::fs::ramfs::{Inode, Kind};
use crate::mm::paging::{PAGE_SIZE, page_down, page_up};
use crate::mm::vm::{AddressSpace, Backing, Prot, USER_MAX, USER_MIN};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const MAX_PHDRS: usize = 64;
const MAX_INTERP_PATH: u64 = 255;

pub struct LoadedElf {
    pub entry: u64,
    /// User address of the program header table (for `AT_PHDR`), 0 if not mapped.
    pub phdr: u64,
    pub phnum: u64,
    /// Load bias (the base address for ET_DYN images, 0 for ET_EXEC).
    pub base: u64,
    /// End of the highest loaded segment (page aligned): the initial program break.
    pub end: u64,
    /// Path of the requested dynamic linker, if any.
    pub interp: Option<String>,
}

/// Where to put a position-independent image.
pub enum Placement {
    /// At this (randomised) load bias.
    At(u64),
    /// Wherever the address space has room (used for the dynamic linker).
    Anywhere,
}

struct Segment {
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(off..off.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(off..off.checked_add(8)?)?.try_into().ok()?))
}

/// Read exactly `len` bytes at `pos`, or fail.
fn read_exact(inode: &Inode, pos: u64, len: usize) -> Option<Vec<u8>> {
    let Kind::File(data) = &inode.kind else { return None };
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).ok()?;
    buf.resize(len, 0);
    (data.lock().read_at(&mut buf, pos).ok()? == len).then_some(buf)
}

/// Map the executable `inode` into `mm`.
/// `name` is the path shown for the mappings in `/proc/<pid>/maps`.
pub fn load(mm: &mut AddressSpace, inode: &Arc<Inode>, name: &str, placement: Placement) -> Result<LoadedElf, Errno> {
    parse_and_load(mm, inode, name, placement).ok_or(ENOEXEC)
}

fn parse_and_load(mm: &mut AddressSpace, inode: &Arc<Inode>, name: &str, placement: Placement) -> Option<LoadedElf> {
    let name: Arc<str> = name.into();
    let file_size = inode.size();
    let ehdr = read_exact(inode, 0, EHDR_SIZE)?;
    // \x7fELF, 64-bit, little endian, version 1
    if &ehdr[..7] != b"\x7fELF\x02\x01\x01" {
        return None;
    }
    let etype = u16_at(&ehdr, 16)?;
    if u16_at(&ehdr, 18)? != EM_X86_64 {
        return None;
    }
    let raw_entry = u64_at(&ehdr, 24)?;
    let phoff = u64_at(&ehdr, 32)?;
    let phentsize = u16_at(&ehdr, 54)? as usize;
    let phnum = u16_at(&ehdr, 56)? as usize;
    if phentsize != PHDR_SIZE || phnum == 0 || phnum > MAX_PHDRS {
        return None;
    }
    let ph_end = phoff.checked_add((phnum * PHDR_SIZE) as u64)?;
    if ph_end > file_size {
        return None;
    }
    let phdrs = read_exact(inode, phoff, phnum * PHDR_SIZE)?;

    // Pass 1: validate every header and measure the image.
    let mut segments: Vec<Segment> = Vec::new();
    let mut interp = None;
    let mut phdr_vaddr = None;
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for i in 0..phnum {
        let ph = i * PHDR_SIZE;
        let ptype = u32_at(&phdrs, ph)?;
        let seg = Segment {
            flags: u32_at(&phdrs, ph + 4)?,
            offset: u64_at(&phdrs, ph + 8)?,
            vaddr: u64_at(&phdrs, ph + 16)?,
            filesz: u64_at(&phdrs, ph + 32)?,
            memsz: u64_at(&phdrs, ph + 40)?,
        };
        match ptype {
            PT_INTERP => {
                if seg.filesz == 0 || seg.filesz > MAX_INTERP_PATH + 1 || seg.offset.checked_add(seg.filesz)? > file_size {
                    return None;
                }
                let raw = read_exact(inode, seg.offset, seg.filesz as usize)?;
                let end = raw.iter().position(|&b| b == 0)?;
                interp = Some(String::from(core::str::from_utf8(&raw[..end]).ok()?));
            }
            PT_PHDR => phdr_vaddr = Some(seg.vaddr),
            PT_LOAD if seg.memsz > 0 => {
                if seg.filesz > seg.memsz
                    || seg.vaddr % PAGE_SIZE != seg.offset % PAGE_SIZE
                    || seg.offset.checked_add(seg.filesz)? > file_size
                {
                    return None;
                }
                lo = lo.min(page_down(seg.vaddr));
                hi = hi.max(page_up(seg.vaddr.checked_add(seg.memsz)?)?);
                // If there is no PT_PHDR, the table may still lie inside this segment.
                if phdr_vaddr.is_none() && phoff >= seg.offset && ph_end <= seg.offset + seg.filesz {
                    phdr_vaddr = Some(seg.vaddr.checked_add(phoff - seg.offset)?);
                }
                segments.push(seg);
            }
            _ => {}
        }
    }
    if segments.is_empty() {
        return None;
    }

    let bias = match (etype, placement) {
        (ET_EXEC, _) => 0,
        (ET_DYN, Placement::At(bias)) => bias,
        (ET_DYN, Placement::Anywhere) => mm.find_free(hi - lo)?.checked_sub(lo)?,
        _ => return None,
    };
    let image_start = lo.checked_add(bias)?;
    let image_end = hi.checked_add(bias)?;
    if image_start < USER_MIN || image_end > USER_MAX || !mm.range_is_free(image_start, image_end) {
        return None;
    }

    // Pass 2: map.
    for seg in &segments {
        // PF_X = 1, PF_W = 2, PF_R = 4  ->  PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4
        let linux_prot = ((seg.flags & 4) >> 2) as u64 | (seg.flags & 2) as u64 | ((seg.flags & 1) << 2) as u64;
        let prot = Prot::from_linux(linux_prot).ok()?; // refuses W+X
        let start = seg.vaddr + bias;
        let map_start = page_down(start);
        let file_end = start + seg.filesz;
        let file_map_end = if seg.filesz > 0 { page_up(file_end)? } else { map_start };
        let mem_end = page_up(start + seg.memsz)?;
        if file_map_end > map_start {
            let backing =
                Backing::File { inode: inode.clone(), offset: page_down(seg.offset), shared: false, name: name.clone(), wmap: None };
            mm.map(map_start, file_map_end - map_start, prot, backing).ok()?;
            if seg.memsz > seg.filesz && file_end < file_map_end {
                // The rest of the last file page is .bss, not file contents.
                mm.zero_forced(file_end, file_map_end - file_end).ok()?;
            }
        }
        if mem_end > file_map_end {
            mm.map_fixed(file_map_end, mem_end - file_map_end, prot).ok()?;
        }
    }

    let entry = raw_entry.checked_add(bias)?;
    if entry < image_start || entry >= image_end {
        return None;
    }
    Some(LoadedElf {
        entry,
        phdr: match phdr_vaddr {
            Some(v) => v.checked_add(bias)?,
            None => 0,
        },
        phnum: phnum as u64,
        base: bias,
        end: image_end,
        interp,
    })
}
