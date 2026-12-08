// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! dyld fixup engine for Mach-O images (docs/MACHO.md, phase 2): the classic `LC_DYLD_INFO` rebase / bind / lazy-bind
//! opcode streams, the `LC_DYLD_CHAINED_FIXUPS` chains, and the export trie.  Original code written from the publicly
//! documented stream and chain encodings; nothing is copied from Apple or Darling sources.
//!
//! Pure and allocation free, so it also builds on the host (tools/macho-host) where it is unit tested and fuzzed.  All
//! input is untrusted: every loop is bounded ([`MAX_FIXUPS`], the stream length, the symbol length), every offset is
//! checked with overflow-checked arithmetic, every fixup target must lie inside a mapped segment that is writable while
//! fixups are applied, and every failure is a [`FixError`], never a panic.  The memory the fixups are written to is
//! behind the [`Mem`] trait and symbol lookup behind [`Resolver`], so the kernel supplies the real address space.

/// Upper bound on fixups applied for one image (a real libSystem-sized image has a few thousand).
pub const MAX_FIXUPS: u64 = 1 << 20;
/// Longest accepted symbol name.
pub const MAX_SYMBOL: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FixError {
    /// A stream ended in the middle of an opcode, a ULEB ran past 10 bytes, or a table points outside its blob.
    Truncated,
    BadOpcode,
    /// Segment index out of range or the segment is not mapped.
    BadSegment,
    /// The target address is outside its segment or the segment is not writable during fixups (text relocations and
    /// patches of read-only code are refused).
    BadTarget,
    Overflow,
    /// More than [`MAX_FIXUPS`] fixups.
    TooMany,
    /// A well-formed feature this loader does not implement; the text says which.
    Unsupported(&'static str),
    /// Chained-fixup structure is inconsistent.
    BadChain,
    BadTrie,
    BadSymbol,
    /// The resolver could not find the symbol (the resolver has already reported which).
    Unresolved,
    /// The memory write failed.
    Memory,
}

impl FixError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Truncated => "fixup data truncated",
            Self::BadOpcode => "invalid fixup opcode",
            Self::BadSegment => "fixup names a segment that does not exist",
            Self::BadTarget => "fixup target is outside a writable segment",
            Self::Overflow => "address arithmetic overflow in fixup data",
            Self::TooMany => "too many fixups",
            Self::Unsupported(s) => s,
            Self::BadChain => "inconsistent chained-fixups data",
            Self::BadTrie => "malformed export trie",
            Self::BadSymbol => "malformed symbol name in fixup data",
            Self::Unresolved => "unresolved symbol",
            Self::Memory => "cannot write to image memory",
        }
    }
}

/// One segment of the image being fixed up.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seg {
    /// Linked (unslid) address and size.
    pub vmaddr: u64,
    pub vmsize: u64,
    /// Mapped at all (`__PAGEZERO` is not).
    pub mapped: bool,
    /// Writable while fixups run (initial protection has W; `__DATA_CONST` is, and is protected afterwards).
    pub writable: bool,
}

/// Image geometry for a fixup run.
pub struct Ctx<'a> {
    pub segs: &'a [Seg],
    /// Run-time address minus linked address.
    pub slide: u64,
    /// Linked address of the image base (`__TEXT`).
    pub base: u64,
}

impl Ctx<'_> {
    /// Run-time address of `off` bytes into segment `seg`, if an 8-byte write there stays inside a writable segment.
    fn target(&self, seg: usize, off: u64) -> Result<u64, FixError> {
        let s = self.segs.get(seg).ok_or(FixError::BadSegment)?;
        if !s.mapped {
            return Err(FixError::BadSegment);
        }
        if !s.writable || off.checked_add(8).is_none_or(|e| e > s.vmsize) {
            return Err(FixError::BadTarget);
        }
        s.vmaddr.checked_add(self.slide).and_then(|a| a.checked_add(off)).ok_or(FixError::Overflow)
    }
}

pub trait Mem {
    fn read_u64(&mut self, addr: u64) -> Result<u64, FixError>;
    fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), FixError>;
}

/// A symbol to resolve.  `ordinal`: 1.. = Nth dependent library, 0 = this image, -1 = main executable, -2 = flat
/// lookup in every image, -3 = weak lookup.
pub struct BindReq<'a> {
    pub ordinal: i32,
    pub name: &'a [u8],
    pub weak_import: bool,
    /// From the lazy-bind stream: failure may be deferred to the first call.
    pub lazy: bool,
}

pub trait Resolver {
    /// The run-time address for the symbol (0 for an absent weak import).
    fn resolve(&mut self, req: &BindReq) -> Result<u64, FixError>;
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn done(&self) -> bool {
        self.p >= self.d.len()
    }
    fn u8(&mut self) -> Result<u8, FixError> {
        let b = *self.d.get(self.p).ok_or(FixError::Truncated)?;
        self.p += 1;
        Ok(b)
    }
    fn uleb(&mut self) -> Result<u64, FixError> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            let bits = (b & 0x7f) as u64;
            if i == 9 && bits > 1 {
                return Err(FixError::Overflow);
            }
            v |= bits << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(FixError::Overflow)
    }
    fn sleb(&mut self) -> Result<i64, FixError> {
        let mut v = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Ok(v);
            }
        }
        Err(FixError::Overflow)
    }
    fn cstr(&mut self) -> Result<&'a [u8], FixError> {
        let rest = self.d.get(self.p..).ok_or(FixError::Truncated)?;
        let n = rest.iter().position(|&b| b == 0).ok_or(FixError::Truncated)?;
        if n > MAX_SYMBOL {
            return Err(FixError::BadSymbol);
        }
        self.p += n + 1;
        Ok(&rest[..n])
    }
}

fn count(n: &mut u64, add: u64) -> Result<(), FixError> {
    *n = n.checked_add(add).ok_or(FixError::TooMany)?;
    if *n > MAX_FIXUPS { Err(FixError::TooMany) } else { Ok(()) }
}

/// Apply the rebase opcode stream (`rebase_off` of `LC_DYLD_INFO`).  Returns the number of pointers slid.
pub fn rebase<M: Mem>(ctx: &Ctx, stream: &[u8], mem: &mut M) -> Result<u64, FixError> {
    let mut r = Reader { d: stream, p: 0 };
    let (mut seg, mut off, mut typ) = (usize::MAX, 0u64, 1u8);
    let mut done = 0u64;
    let mut one = |seg: usize, off: u64, typ: u8, mem: &mut M, done: &mut u64| -> Result<(), FixError> {
        if typ != 1 {
            return Err(FixError::Unsupported("text relocation (REBASE_TYPE_TEXT_*) is not supported"));
        }
        count(done, 1)?;
        let a = ctx.target(seg, off)?;
        let v = mem.read_u64(a)?;
        mem.write_u64(a, v.checked_add(ctx.slide).ok_or(FixError::Overflow)?)
    };
    while !r.done() {
        let b = r.u8()?;
        let (op, imm) = (b & 0xf0, (b & 0x0f) as u64);
        match op {
            0x00 => break,
            0x10 => typ = imm as u8,
            0x20 => {
                seg = imm as usize;
                off = r.uleb()?;
            }
            0x30 => off = off.checked_add(r.uleb()?).ok_or(FixError::Overflow)?,
            0x40 => off = off.checked_add(imm * 8).ok_or(FixError::Overflow)?,
            0x50 | 0x60 => {
                let n = if op == 0x50 { imm } else { r.uleb()? };
                count(&mut done, 0)?;
                if n > MAX_FIXUPS {
                    return Err(FixError::TooMany);
                }
                for _ in 0..n {
                    one(seg, off, typ, mem, &mut done)?;
                    off = off.checked_add(8).ok_or(FixError::Overflow)?;
                }
            }
            0x70 => {
                one(seg, off, typ, mem, &mut done)?;
                off = off.checked_add(8).and_then(|o| o.checked_add(r.uleb().ok()?)).ok_or(FixError::Overflow)?;
            }
            0x80 => {
                let n = r.uleb()?;
                let skip = r.uleb()?;
                if n > MAX_FIXUPS {
                    return Err(FixError::TooMany);
                }
                for _ in 0..n {
                    one(seg, off, typ, mem, &mut done)?;
                    off = off.checked_add(8).and_then(|o| o.checked_add(skip)).ok_or(FixError::Overflow)?;
                }
            }
            _ => return Err(FixError::BadOpcode),
        }
    }
    Ok(done)
}

/// Apply a bind stream (`bind_off`, or with `lazy` the `lazy_bind_off` stream, whose entries are separated by DONE
/// opcodes that do not end the stream).  Returns the number of pointers bound.
pub fn bind<M: Mem, R: Resolver>(ctx: &Ctx, stream: &[u8], lazy: bool, mem: &mut M, res: &mut R) -> Result<u64, FixError> {
    let mut r = Reader { d: stream, p: 0 };
    let (mut seg, mut off) = (usize::MAX, 0u64);
    let (mut ordinal, mut flags, mut typ, mut addend) = (0i32, 0u8, 1u8, 0i64);
    let mut name: &[u8] = &[];
    let mut done = 0u64;
    macro_rules! do_bind {
        () => {{
            if typ != 1 {
                return Err(FixError::Unsupported("bind type other than BIND_TYPE_POINTER is not supported"));
            }
            if name.is_empty() {
                return Err(FixError::BadSymbol);
            }
            count(&mut done, 1)?;
            let a = ctx.target(seg, off)?;
            let v = res.resolve(&BindReq { ordinal, name, weak_import: flags & 1 != 0, lazy })?;
            mem.write_u64(a, v.wrapping_add(addend as u64))?;
        }};
    }
    while !r.done() {
        let b = r.u8()?;
        let (op, imm) = (b & 0xf0, (b & 0x0f) as u64);
        match op {
            0x00 => {
                if !lazy {
                    break;
                }
            }
            0x10 => ordinal = imm as i32,
            0x20 => ordinal = i32::try_from(r.uleb()?).map_err(|_| FixError::BadOpcode)?,
            0x30 => ordinal = if imm == 0 { 0 } else { ((0xf0 | imm) as u8) as i8 as i32 },
            0x40 => {
                flags = imm as u8;
                name = r.cstr()?;
            }
            0x50 => typ = imm as u8,
            0x60 => addend = r.sleb()?,
            0x70 => {
                seg = imm as usize;
                off = r.uleb()?;
            }
            0x80 => off = off.wrapping_add(r.uleb()?),
            0x90 => do_bind!(),
            0xa0 => {
                do_bind!();
                off = off.checked_add(8).and_then(|o| o.checked_add(r.uleb().ok()?)).ok_or(FixError::Overflow)?;
            }
            0xb0 => {
                do_bind!();
                off = off.checked_add(8 + imm * 8).ok_or(FixError::Overflow)?;
            }
            0xc0 => {
                let n = r.uleb()?;
                let skip = r.uleb()?;
                if n > MAX_FIXUPS {
                    return Err(FixError::TooMany);
                }
                for _ in 0..n {
                    do_bind!();
                    off = off.checked_add(8).and_then(|o| o.checked_add(skip)).ok_or(FixError::Overflow)?;
                }
            }
            0xd0 => return Err(FixError::Unsupported("BIND_OPCODE_THREADED (arm64e style binding) is not supported")),
            _ => return Err(FixError::BadOpcode),
        }
    }
    Ok(done)
}

fn le32(d: &[u8], at: usize) -> Result<u32, FixError> {
    Ok(u32::from_le_bytes(d.get(at..at.checked_add(4).ok_or(FixError::Truncated)?).ok_or(FixError::Truncated)?.try_into().map_err(|_| FixError::Truncated)?))
}
fn le16(d: &[u8], at: usize) -> Result<u16, FixError> {
    Ok(u16::from_le_bytes(d.get(at..at.checked_add(2).ok_or(FixError::Truncated)?).ok_or(FixError::Truncated)?.try_into().map_err(|_| FixError::Truncated)?))
}
fn le64(d: &[u8], at: usize) -> Result<u64, FixError> {
    Ok(u64::from_le_bytes(d.get(at..at.checked_add(8).ok_or(FixError::Truncated)?).ok_or(FixError::Truncated)?.try_into().map_err(|_| FixError::Truncated)?))
}

/// `DYLD_CHAINED_PTR_64` and `DYLD_CHAINED_PTR_64_OFFSET`, the formats x86_64 uses.
const PTR_64: u16 = 2;
const PTR_64_OFFSET: u16 = 6;
const PAGE_START_NONE: u16 = 0xffff;
const PAGE_START_MULTI: u16 = 0x8000;

/// Apply an `LC_DYLD_CHAINED_FIXUPS` blob: walk every chain, replacing each rebase with the slid pointer and each bind
/// with the resolved address.  Returns the number of fixups.
pub fn chained<M: Mem, R: Resolver>(ctx: &Ctx, blob: &[u8], mem: &mut M, res: &mut R) -> Result<u64, FixError> {
    if le32(blob, 0)? != 0 {
        return Err(FixError::Unsupported("unknown chained-fixups version"));
    }
    let starts_off = le32(blob, 4)? as usize;
    let imports_off = le32(blob, 8)? as usize;
    let symbols_off = le32(blob, 12)? as usize;
    let imports_count = le32(blob, 16)? as usize;
    let imports_fmt = le32(blob, 20)?;
    if le32(blob, 24)? != 0 {
        return Err(FixError::Unsupported("compressed chained-fixups symbol table is not supported"));
    }
    let isize = match imports_fmt {
        1 => 4usize,
        2 => 8,
        3 => 16,
        _ => return Err(FixError::Unsupported("unknown chained-fixups imports format")),
    };
    if imports_count > (1 << 20) || imports_off.checked_add(imports_count * isize).is_none_or(|e| e > blob.len()) || symbols_off > blob.len() {
        return Err(FixError::BadChain);
    }
    let seg_count = le32(blob, starts_off)? as usize;
    if seg_count > ctx.segs.len() {
        return Err(FixError::BadChain);
    }
    let mut done = 0u64;
    for si in 0..seg_count {
        let rel = le32(blob, starts_off + 4 + si * 4)? as usize;
        if rel == 0 {
            continue;
        }
        let at = starts_off.checked_add(rel).ok_or(FixError::BadChain)?;
        let size = le32(blob, at)? as usize;
        let page_size = le16(blob, at + 4)? as u64;
        let fmt = le16(blob, at + 6)?;
        let seg_off = le64(blob, at + 8)?;
        let page_count = le16(blob, at + 20)? as usize;
        if size < 22 || at.checked_add(size).is_none_or(|e| e > blob.len()) || 22 + page_count * 2 > size {
            return Err(FixError::BadChain);
        }
        if fmt != PTR_64 && fmt != PTR_64_OFFSET {
            return Err(FixError::Unsupported("chained pointer format is not DYLD_CHAINED_PTR_64[_OFFSET]"));
        }
        if page_size != 0x1000 && page_size != 0x4000 {
            return Err(FixError::BadChain);
        }
        let seg = ctx.segs[si];
        if !seg.mapped || seg.vmaddr.checked_sub(ctx.base) != Some(seg_off) {
            return Err(FixError::BadChain);
        }
        for pi in 0..page_count {
            let ps = le16(blob, at + 22 + pi * 2)?;
            if ps == PAGE_START_NONE {
                continue;
            }
            if ps & PAGE_START_MULTI != 0 {
                return Err(FixError::Unsupported("chained fixups with multiple starts per page are not supported"));
            }
            if ps as u64 >= page_size {
                return Err(FixError::BadChain);
            }
            let mut off = (pi as u64).checked_mul(page_size).and_then(|o| o.checked_add(ps as u64)).ok_or(FixError::Overflow)?;
            loop {
                count(&mut done, 1)?;
                let a = ctx.target(si, off)?;
                let raw = mem.read_u64(a)?;
                let next = (raw >> 51) & 0xfff;
                let val = if raw >> 63 != 0 {
                    let ord = (raw & 0xff_ffff) as usize;
                    let addend = ((raw >> 24) & 0xff) as i64;
                    if ord >= imports_count {
                        return Err(FixError::BadChain);
                    }
                    let (lib, weak, name_off, imp_addend) = match imports_fmt {
                        1 => {
                            let v = le32(blob, imports_off + ord * 4)?;
                            (v & 0xff, v >> 8 & 1 != 0, (v >> 9) as usize, 0i64)
                        }
                        2 => {
                            let v = le32(blob, imports_off + ord * 8)?;
                            (v & 0xff, v >> 8 & 1 != 0, (v >> 9) as usize, le32(blob, imports_off + ord * 8 + 4)? as i32 as i64)
                        }
                        _ => {
                            let v = le64(blob, imports_off + ord * 16)?;
                            ((v & 0xffff) as u32, v >> 16 & 1 != 0, (v >> 32) as usize, le64(blob, imports_off + ord * 16 + 8)? as i64)
                        }
                    };
                    let ordinal = if imports_fmt == 3 {
                        if lib > 0xfff0 { lib as u16 as i16 as i32 } else { lib as i32 }
                    } else if lib > 0xf0 {
                        lib as u8 as i8 as i32
                    } else {
                        lib as i32
                    };
                    let nstart = symbols_off.checked_add(name_off).ok_or(FixError::BadChain)?;
                    let mut nr = Reader { d: blob, p: nstart };
                    let name = nr.cstr().map_err(|_| FixError::BadSymbol)?;
                    let v = res.resolve(&BindReq { ordinal, name, weak_import: weak, lazy: false })?;
                    v.wrapping_add(imp_addend as u64).wrapping_add(addend as u64)
                } else {
                    let target = raw & 0xf_ffff_ffff;
                    let high8 = (raw >> 36) & 0xff;
                    let base = if fmt == PTR_64 {
                        target.checked_add(ctx.slide)
                    } else {
                        ctx.base.checked_add(ctx.slide).and_then(|b| b.checked_add(target))
                    };
                    base.ok_or(FixError::Overflow)? | (high8 << 56)
                };
                mem.write_u64(a, val)?;
                if next == 0 {
                    break;
                }
                off = off.checked_add(next * 4).ok_or(FixError::Overflow)?;
            }
        }
    }
    Ok(done)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Export<'a> {
    /// Offset from the image base (or an absolute value).
    Addr { value: u64, absolute: bool },
    /// Re-exported from the dependent library `ordinal` under `name` (empty: the same name).
    Reexport { ordinal: u64, name: &'a [u8] },
}

/// Look `name` up in an export trie.  `Ok(None)` if the image does not export it.
pub fn lookup_export<'a>(trie: &'a [u8], name: &[u8]) -> Result<Option<Export<'a>>, FixError> {
    let mut node = 0usize;
    let mut rest = name;
    // Every step consumes at least one byte of `name`, so the loop ends after `name.len() + 1` iterations.
    loop {
        let mut r = Reader { d: trie, p: node };
        let term = r.uleb().map_err(|_| FixError::BadTrie)? as usize;
        if rest.is_empty() {
            if term == 0 {
                return Ok(None);
            }
            let flags = r.uleb().map_err(|_| FixError::BadTrie)?;
            if flags & 0x8 != 0 {
                let ordinal = r.uleb().map_err(|_| FixError::BadTrie)?;
                let n = r.cstr().map_err(|_| FixError::BadTrie)?;
                return Ok(Some(Export::Reexport { ordinal, name: n }));
            }
            if flags & 0x10 != 0 {
                return Err(FixError::Unsupported("exported resolver function (STUB_AND_RESOLVER) is not supported"));
            }
            if flags & 3 == 1 {
                return Err(FixError::Unsupported("exported thread-local variable is not supported"));
            }
            let value = r.uleb().map_err(|_| FixError::BadTrie)?;
            return Ok(Some(Export::Addr { value, absolute: flags & 3 == 2 }));
        }
        r.p = r.p.checked_add(term).ok_or(FixError::BadTrie)?;
        let n = r.u8().map_err(|_| FixError::BadTrie)?;
        let mut next = None;
        for _ in 0..n {
            let label = r.cstr().map_err(|_| FixError::BadTrie)?;
            let child = r.uleb().map_err(|_| FixError::BadTrie)?;
            if label.is_empty() {
                return Err(FixError::BadTrie);
            }
            if next.is_none() && rest.starts_with(label) {
                next = Some((child, label.len()));
            }
        }
        let (child, used) = next.ok_or(FixError::BadTrie).or_else(|_| Ok::<_, FixError>((u64::MAX, 0)))?;
        if used == 0 || child as usize >= trie.len() {
            return Ok(None);
        }
        rest = &rest[used..];
        node = child as usize;
    }
}
