// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A deliberately small x86 instruction decoder for the exits that need one:
//!
//! * memory-mapped I/O (a nested page fault outside every memory slot): the MOV forms compilers emit for device
//!   registers (`88/89/8A/8B`, `C6/C7 /0`, `A0..A3`, `0F B6/B7/BE/BF`);
//! * instruction length when the CPU does not report the next RIP (CPUID, HLT, RDMSR, WRMSR, MOV to/from DRn/CRn).
//!
//! Anything else is `None`: the caller reports KVM_EXIT_INTERNAL_ERROR (emulation failure) instead of guessing.
//! The decoder only reads the byte slice it is given (at most 15 bytes) and has no kernel dependencies.

/// Default operand/address size of the code segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Real16,
    Prot32,
    Long64,
}

/// A register operand: index in hardware numbering; `high8` selects AH/CH/DH/BH (index is then 0..3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reg {
    pub index: u8,
    pub high8: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Store `size` bytes of register `reg` to memory.
    Store { reg: Reg, size: u8 },
    /// Store an immediate (already sign-extended) of `size` bytes to memory.
    StoreImm { imm: u64, size: u8 },
    /// Load `size` bytes from memory into `reg`, which is `dst_size` bytes wide (zero- or sign-extended).
    Load { reg: Reg, size: u8, dst_size: u8, sign: bool },
    Cpuid,
    Hlt,
    Rdmsr,
    Wrmsr,
    /// `mov %gpr, %drN` (write = true) or `mov %drN, %gpr`.
    MovDr { dr: u8, gpr: u8, write: bool },
    /// `mov %gpr, %crN` (write = true) or `mov %crN, %gpr`.
    MovCr { cr: u8, gpr: u8, write: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Insn {
    pub len: u8,
    pub kind: Kind,
}

struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Cur<'_> {
    fn next(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.pos = self.pos.checked_add(n)?;
        (self.pos <= self.b.len()).then_some(())
    }
    fn imm(&mut self, n: usize) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..n {
            v |= (self.next()? as u64) << (8 * i);
        }
        Some(v)
    }
}

/// Skip the displacement/SIB bytes of a memory ModRM.  `None` for a register operand (mod = 3).
fn skip_modrm_mem(c: &mut Cur, modrm: u8, addr_size: u8) -> Option<()> {
    let (md, rm) = (modrm >> 6, modrm & 7);
    if md == 3 {
        return None;
    }
    if addr_size == 2 {
        return match (md, rm) {
            (0, 6) => c.skip(2),
            (0, _) => Some(()),
            (1, _) => c.skip(1),
            _ => c.skip(2),
        };
    }
    let mut disp = match md {
        0 => 0,
        1 => 1,
        _ => 4,
    };
    if rm == 4 {
        let sib = c.next()?;
        if md == 0 && sib & 7 == 5 {
            disp = 4;
        }
    } else if md == 0 && rm == 5 {
        disp = 4; // disp32 (RIP-relative in 64-bit mode)
    }
    c.skip(disp)
}

fn reg8(index: u8, rex: Option<u8>) -> Reg {
    if rex.is_none() && (4..8).contains(&index) {
        Reg { index: index - 4, high8: true }
    } else {
        Reg { index, high8: false }
    }
}

pub fn decode(bytes: &[u8], mode: Mode) -> Option<Insn> {
    let bytes = &bytes[..bytes.len().min(15)];
    let mut c = Cur { b: bytes, pos: 0 };
    let (mut opsize_pfx, mut addrsize_pfx) = (false, false);
    let mut rex: Option<u8> = None;
    let mut op;
    // Legacy prefixes (bounded by the 15-byte slice), then an optional REX in 64-bit mode.
    loop {
        op = c.next()?;
        match op {
            0x66 => opsize_pfx = true,
            0x67 => addrsize_pfx = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => {}
            _ => break,
        }
    }
    if mode == Mode::Long64 && op & 0xf0 == 0x40 {
        rex = Some(op);
        op = c.next()?;
    }
    let rex_bits = rex.unwrap_or(0);
    let (rex_w, rex_r, rex_b) = (rex_bits & 8 != 0, rex_bits & 4 != 0, rex_bits & 1 != 0);
    let opsize: u8 = match mode {
        Mode::Long64 if rex_w => 8,
        Mode::Long64 | Mode::Prot32 => if opsize_pfx { 2 } else { 4 },
        Mode::Real16 => if opsize_pfx { 4 } else { 2 },
    };
    let addr_size: u8 = match mode {
        Mode::Long64 => if addrsize_pfx { 4 } else { 8 },
        Mode::Prot32 => if addrsize_pfx { 2 } else { 4 },
        Mode::Real16 => if addrsize_pfx { 4 } else { 2 },
    };
    let done = |c: &Cur, kind: Kind| Some(Insn { len: c.pos as u8, kind });
    let ext = |r: u8, bit: bool| r | if bit { 8 } else { 0 };
    match op {
        0xf4 => done(&c, Kind::Hlt),
        0x88 | 0x89 | 0x8a | 0x8b => {
            let modrm = c.next()?;
            skip_modrm_mem(&mut c, modrm, addr_size)?;
            let r = ext(modrm >> 3 & 7, rex_r);
            let byte = op & 1 == 0;
            let size = if byte { 1 } else { opsize };
            let reg = if byte { reg8(r, rex) } else { Reg { index: r, high8: false } };
            if op & 2 == 0 {
                done(&c, Kind::Store { reg, size })
            } else {
                done(&c, Kind::Load { reg, size, dst_size: size, sign: false })
            }
        }
        0xc6 | 0xc7 => {
            let modrm = c.next()?;
            if modrm >> 3 & 7 != 0 {
                return None;
            }
            skip_modrm_mem(&mut c, modrm, addr_size)?;
            let size = if op == 0xc6 { 1 } else { opsize };
            let n = if size == 8 { 4 } else { size as usize };
            let mut imm = c.imm(n)?;
            if size == 8 {
                imm = imm as u32 as i32 as i64 as u64;
            }
            done(&c, Kind::StoreImm { imm, size })
        }
        0xa0..=0xa3 => {
            c.skip(addr_size as usize)?;
            let size = if op & 1 == 0 { 1 } else { opsize };
            let reg = Reg { index: 0, high8: false };
            if op & 2 == 0 {
                done(&c, Kind::Load { reg, size, dst_size: size, sign: false })
            } else {
                done(&c, Kind::Store { reg, size })
            }
        }
        0x0f => {
            let op2 = c.next()?;
            match op2 {
                0xa2 => done(&c, Kind::Cpuid),
                0x30 => done(&c, Kind::Wrmsr),
                0x32 => done(&c, Kind::Rdmsr),
                0x20..=0x23 => {
                    // The mod field is ignored: the operand is always a register.
                    let modrm = c.next()?;
                    let n = ext(modrm >> 3 & 7, rex_r);
                    let gpr = ext(modrm & 7, rex_b);
                    let write = op2 & 2 != 0;
                    if op2 & 1 == 0 {
                        done(&c, Kind::MovCr { cr: n, gpr, write })
                    } else {
                        done(&c, Kind::MovDr { dr: n, gpr, write })
                    }
                }
                0xb6 | 0xb7 | 0xbe | 0xbf => {
                    let modrm = c.next()?;
                    skip_modrm_mem(&mut c, modrm, addr_size)?;
                    let r = ext(modrm >> 3 & 7, rex_r);
                    let size = if op2 & 1 == 0 { 1 } else { 2 };
                    done(&c, Kind::Load { reg: Reg { index: r, high8: false }, size, dst_size: opsize, sign: op2 & 8 != 0 })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Read register `r` as a `size`-byte value.
pub fn read_reg(gpr: &[u64; 16], r: Reg, size: u8) -> u64 {
    let v = gpr[(r.index & 15) as usize];
    if r.high8 {
        return v >> 8 & 0xff;
    }
    match size {
        1 => v & 0xff,
        2 => v & 0xffff,
        4 => v & 0xffff_ffff,
        _ => v,
    }
}

/// Write the low `size` bytes of `value` to register `r` with the architecture's rules: 8- and 16-bit writes keep
/// the upper bits, a 32-bit write clears bits 32..63.
pub fn write_reg(gpr: &mut [u64; 16], r: Reg, size: u8, value: u64) {
    let slot = &mut gpr[(r.index & 15) as usize];
    if r.high8 {
        *slot = *slot & !0xff00 | (value & 0xff) << 8;
        return;
    }
    *slot = match size {
        1 => *slot & !0xff | value & 0xff,
        2 => *slot & !0xffff | value & 0xffff,
        4 => value & 0xffff_ffff,
        _ => value,
    };
}

/// The value a `Load` puts in its destination: `raw` holds `size` bytes read from the device.
pub fn extend(raw: u64, size: u8, sign: bool) -> u64 {
    match (size, sign) {
        (1, false) => raw & 0xff,
        (1, true) => raw as u8 as i8 as i64 as u64,
        (2, false) => raw & 0xffff,
        (2, true) => raw as u16 as i16 as i64 as u64,
        (4, false) => raw & 0xffff_ffff,
        (4, true) => raw as u32 as i32 as i64 as u64,
        _ => raw,
    }
}
