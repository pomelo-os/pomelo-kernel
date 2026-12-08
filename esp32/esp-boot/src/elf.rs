// SPDX-License-Identifier: GPL-2.0-only
//! Minimal ELF32 little-endian reader: only what is needed to turn a linked RISC-V kernel into an app image.
//! Every offset/length from the file is range-checked; malformed input yields `Err`.
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    NotElf32Le,
    NotRiscv,
    NotExecutable,
    BadProgramHeaders,
    SegmentOutOfFile,
    TooManySegments,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSeg<'a> {
    /// Physical (load) address, `p_paddr`.
    pub paddr: u32,
    pub vaddr: u32,
    pub data: &'a [u8],
    pub memsz: u32,
    pub flags: u32,
}

#[derive(Debug)]
pub struct Elf<'a> {
    pub entry: u32,
    pub segs: Vec<LoadSeg<'a>>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

const MAX_PHNUM: usize = 64;

/// Parse the PT_LOAD segments that have file data.
pub fn parse(b: &[u8]) -> Result<Elf<'_>, ElfError> {
    if b.len() < 52 {
        return Err(ElfError::TooShort);
    }
    if b[0..4] != [0x7F, b'E', b'L', b'F'] || b[4] != 1 || b[5] != 1 {
        return Err(ElfError::NotElf32Le);
    }
    let etype = u16_at(b, 16).ok_or(ElfError::TooShort)?;
    let machine = u16_at(b, 18).ok_or(ElfError::TooShort)?;
    if machine != 243 {
        return Err(ElfError::NotRiscv);
    }
    if etype != 2 {
        return Err(ElfError::NotExecutable);
    }
    let entry = u32_at(b, 24).ok_or(ElfError::TooShort)?;
    let phoff = u32_at(b, 28).ok_or(ElfError::TooShort)? as usize;
    let phentsize = u16_at(b, 42).ok_or(ElfError::TooShort)? as usize;
    let phnum = u16_at(b, 44).ok_or(ElfError::TooShort)? as usize;
    if phentsize != 32 || phnum > MAX_PHNUM {
        return Err(ElfError::BadProgramHeaders);
    }
    let mut segs = Vec::new();
    for i in 0..phnum {
        let o = phoff.checked_add(i * 32).ok_or(ElfError::BadProgramHeaders)?;
        let ph = b.get(o..o + 32).ok_or(ElfError::BadProgramHeaders)?;
        let w = |k: usize| u32::from_le_bytes([ph[k], ph[k + 1], ph[k + 2], ph[k + 3]]);
        if w(0) != 1 {
            continue; // not PT_LOAD
        }
        let (off, vaddr, paddr, filesz, memsz, flags) = (w(4) as usize, w(8), w(12), w(16) as usize, w(20), w(24));
        if filesz == 0 {
            continue;
        }
        let end = off.checked_add(filesz).ok_or(ElfError::SegmentOutOfFile)?;
        let data = b.get(off..end).ok_or(ElfError::SegmentOutOfFile)?;
        if (memsz as usize) < filesz || paddr.checked_add(filesz as u32).is_none() {
            return Err(ElfError::SegmentOutOfFile);
        }
        segs.push(LoadSeg { paddr, vaddr, data, memsz, flags });
    }
    Ok(Elf { entry, segs })
}

/// Build a minimal ELF32/RISC-V executable with the given `(addr, data, memsz)` PT_LOAD segments (tests and tools).
pub fn build_test_elf(entry: u32, segs: &[(u32, &[u8], u32)]) -> Vec<u8> {
    let phoff = 52usize;
    let mut off = phoff + 32 * segs.len();
    let mut out = alloc::vec![0u8; off];
    out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    out[4] = 1;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&243u16.to_le_bytes());
    out[24..28].copy_from_slice(&entry.to_le_bytes());
    out[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
    out[42..44].copy_from_slice(&32u16.to_le_bytes());
    out[44..46].copy_from_slice(&(segs.len() as u16).to_le_bytes());
    for (i, (addr, data, memsz)) in segs.iter().enumerate() {
        let p = phoff + 32 * i;
        out[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&(off as u32).to_le_bytes());
        out[p + 8..p + 12].copy_from_slice(&addr.to_le_bytes());
        out[p + 12..p + 16].copy_from_slice(&addr.to_le_bytes());
        out[p + 16..p + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        out[p + 20..p + 24].copy_from_slice(&memsz.to_le_bytes());
        out[p + 24..p + 28].copy_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(data);
        off += data.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_and_rejects() {
        let e = build_test_elf(0x4200_0020, &[(0x4200_0020, &[1, 2, 3, 4], 4), (0x3FC8_0000, &[9; 8], 64)]);
        let p = parse(&e).unwrap();
        assert_eq!(p.entry, 0x4200_0020);
        assert_eq!(p.segs.len(), 2);
        assert_eq!(p.segs[1].data, &[9; 8]);
        assert_eq!(p.segs[1].memsz, 64);
        assert!(matches!(parse(&e[..40]), Err(ElfError::TooShort)));
        let mut bad = e.clone();
        bad[4] = 2;
        assert!(matches!(parse(&bad), Err(ElfError::NotElf32Le)));
        let mut bad = e.clone();
        bad[18] = 3;
        assert!(matches!(parse(&bad), Err(ElfError::NotRiscv)));
        let mut bad = e.clone();
        bad[16] = 1;
        assert!(matches!(parse(&bad), Err(ElfError::NotExecutable)));
        let mut bad = e.clone();
        bad[52 + 16] = 0xFF; // filesz huge
        assert!(matches!(parse(&bad), Err(ElfError::SegmentOutOfFile)));
        let mut bad = e.clone();
        bad[44] = 200;
        assert!(matches!(parse(&bad), Err(ElfError::BadProgramHeaders)));
    }
}
