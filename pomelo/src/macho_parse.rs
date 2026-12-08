// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Mach-O (x86_64) and universal ("fat") header parsing.  Original code written from the publicly documented file
//! format; nothing is copied from Apple or Darling sources (docs/MACHO.md).
//!
//! Pure: no allocation, no kernel dependencies, so it also builds on the host (tools/macho-host).  The input is
//! untrusted: every offset and size is checked with overflow-checked arithmetic and every failure is an explicit
//! [`MachoError`], never a panic.

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
#[allow(dead_code)]
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;
/// Position independent executable: may be slid (ASLR).
pub const MH_PIE: u32 = 0x20_0000;
/// Segment flag: the segment is made read-only again after the fixups (`__DATA_CONST`).
pub const SG_READ_ONLY: u32 = 0x10;

pub const MACH_HEADER_SIZE: usize = 32;
const SEGMENT_CMD_SIZE: usize = 72;
const SECTION_SIZE: usize = 80;
/// Fat headers list a handful of architectures; more than this is treated as not a fat file (it also keeps a Java
/// class file, which shares the 0xcafebabe magic, from being taken for one).
pub const MAX_FAT_ARCHS: u32 = 16;
/// Largest accepted `sizeofcmds` (real executables use a few KiB).
pub const MAX_CMDS_SIZE: usize = 64 * 1024;
pub const MAX_LOAD_COMMANDS: u32 = 512;
/// Segments counted with `__PAGEZERO` and `__LINKEDIT`: bind/rebase segment indexes count every `LC_SEGMENT_64`.
pub const MAX_SEGMENTS: usize = 16;
pub const MAX_DYLIBS: usize = 32;
pub const MAX_RPATHS: usize = 8;
pub const MAX_INIT_SECTIONS: usize = 8;
/// Longest accepted library / rpath string.
pub const MAX_PATH_LEN: usize = 1024;
pub const PAGE: u64 = 4096;

const LC_SEGMENT_64: u32 = 0x19;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_THREAD: u32 = 0x4;
const LC_MAIN: u32 = 0x8000_0028;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_DYLINKER: u32 = 0xe;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_ID_DYLIB: u32 = 0xd;
const LC_RPATH: u32 = 0x8000_001c;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const S_MOD_INIT_FUNC_POINTERS: u32 = 9;
const S_INIT_FUNC_OFFSETS: u32 = 0x16;
const X86_THREAD_STATE64: u32 = 4;
const X86_THREAD_STATE64_COUNT: u32 = 42;
const THREAD_STATE_RIP_INDEX: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MachoError {
    /// Not a Mach-O / universal file at all.
    NotMacho,
    Truncated,
    /// Universal file without an x86_64 slice (arm64 only, or other CPUs).
    NoX86Slice,
    BadFat,
    /// The slice is a Mach-O for another CPU, or not a 64-bit little-endian one.
    WrongCpu,
    /// Not an executable (dylib, bundle, object, ...).
    NotExecutable,
    BadHeader,
    BadLoadCommand,
    BadSegment,
    /// A segment that is both writable and executable (W^X).
    WriteExec,
    OverlappingSegments,
    TooManySegments,
    /// A dylib / rpath / dyld-info command that is malformed.
    BadDyld,
    TooManyDylibs,
    /// `LC_DYLD_INFO` with a weak-binding stream (C++ symbol coalescing): not implemented, refused rather than ignored.
    WeakBinding,
    /// A dynamically linked executable needs `LC_MAIN` or `LC_UNIXTHREAD` like any other.
    DylibHasEntry,
    NoEntry,
    BadEntry,
}

impl MachoError {
    pub fn message(self) -> &'static str {
        match self {
            Self::NotMacho => "not a Mach-O file",
            Self::Truncated => "truncated file",
            Self::NoX86Slice => "universal binary has no x86_64 slice (arm64-only binaries cannot run on this CPU)",
            Self::BadFat => "malformed universal header",
            Self::WrongCpu => "not an x86_64 64-bit Mach-O",
            Self::NotExecutable => "not an executable (MH_EXECUTE) Mach-O",
            Self::BadHeader => "malformed Mach-O header",
            Self::BadLoadCommand => "malformed load command",
            Self::BadSegment => "malformed segment",
            Self::WriteExec => "segment is both writable and executable (W^X refused)",
            Self::OverlappingSegments => "overlapping segments",
            Self::TooManySegments => "too many segments",
            Self::BadDyld => "malformed dylib / rpath / dyld-info load command",
            Self::TooManyDylibs => "too many dependent libraries or rpaths",
            Self::WeakBinding => "weak binding (C++ symbol coalescing) is not supported",
            Self::DylibHasEntry => "a dylib must not have an entry point",
            Self::NoEntry => "no entry point (LC_UNIXTHREAD / LC_MAIN)",
            Self::BadEntry => "entry point outside any executable segment",
        }
    }
}

fn u32le(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}
fn u32be(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}
fn u64le(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(off..off.checked_add(8)?)?.try_into().ok()?))
}

pub fn is_fat(head: &[u8]) -> bool {
    u32be(head, 0) == Some(FAT_MAGIC)
}

pub fn is_macho_magic(head: &[u8]) -> bool {
    u32le(head, 0) == Some(MH_MAGIC_64) || is_fat(head) || u32be(head, 0) == Some(FAT_MAGIC_64)
}

/// A byte range of the file holding one Mach-O image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slice {
    pub offset: u64,
    pub size: u64,
}

/// Pick the x86_64 slice of a universal file.  `head` is the beginning of the file (at least 8 + 20 * n bytes for n
/// architectures; [`fat_header_len`] says how much), `file_size` the whole file.  A thin Mach-O is the whole file.
pub fn select_slice(head: &[u8], file_size: u64) -> Result<Slice, MachoError> {
    if u32le(head, 0) == Some(MH_MAGIC_64) {
        return Ok(Slice { offset: 0, size: file_size });
    }
    if u32be(head, 0) == Some(FAT_MAGIC_64) {
        return Err(MachoError::BadFat); // 64-bit fat offsets (>4 GiB files) are not supported
    }
    if !is_fat(head) {
        return Err(MachoError::NotMacho);
    }
    let n = u32be(head, 4).ok_or(MachoError::Truncated)?;
    if n == 0 || n > MAX_FAT_ARCHS {
        return Err(MachoError::BadFat);
    }
    let mut found = None;
    for i in 0..n as usize {
        let at = 8 + i * 20;
        let cpu = u32be(head, at).ok_or(MachoError::Truncated)?;
        let off = u32be(head, at + 8).ok_or(MachoError::Truncated)? as u64;
        let size = u32be(head, at + 12).ok_or(MachoError::Truncated)? as u64;
        if off.checked_add(size).is_none_or(|e| e > file_size) || size < MACH_HEADER_SIZE as u64 {
            return Err(MachoError::BadFat);
        }
        if cpu == CPU_TYPE_X86_64 && found.is_none() {
            found = Some(Slice { offset: off, size });
        }
    }
    found.ok_or(MachoError::NoX86Slice)
}

/// Bytes of a universal header the caller must supply to [`select_slice`] (0 if the file is not universal).
#[allow(dead_code)]
pub fn fat_header_len(head: &[u8]) -> usize {
    if !is_fat(head) {
        return 0;
    }
    match u32be(head, 4) {
        Some(n) if n >= 1 && n <= MAX_FAT_ARCHS => 8 + n as usize * 20,
        _ => 8,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Segment {
    pub vmaddr: u64,
    pub vmsize: u64,
    /// File offset relative to the start of the slice.
    pub fileoff: u64,
    pub filesize: u64,
    /// Linux-style PROT_* bits (R=1, W=2, X=4; Mach VM_PROT bits are the same).
    pub prot: u8,
    /// `segment_command_64.flags` (SG_READ_ONLY ...).
    pub flags: u32,
    /// Nothing is mapped for `__PAGEZERO` and other no-access / empty segments; they still count for segment indexes.
    pub mapped: bool,
}

impl Segment {
    /// Page-rounded end address (callers have already checked that this cannot overflow).
    pub fn mem_end(&self) -> u64 {
        round_up(self.vmaddr + self.vmsize)
    }
    /// Protection after the fixups are applied: `SG_READ_ONLY` segments lose their write permission.
    pub fn final_prot(&self) -> u8 {
        if self.flags & SG_READ_ONLY != 0 { self.prot & !2 } else { self.prot }
    }
}

/// A byte range of the file (relative to the slice).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Range {
    pub off: u32,
    pub size: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DylibKind {
    #[default]
    Normal,
    Weak,
    Reexport,
    Upward,
}

/// Reference to a path stored in the load commands: offset and length within the image buffer given to [`parse`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Str {
    pub off: u32,
    pub len: u32,
}

impl Str {
    pub fn get<'a>(&self, img: &'a [u8]) -> &'a [u8] {
        img.get(self.off as usize..(self.off as usize).saturating_add(self.len as usize)).unwrap_or(&[])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Dylib {
    pub name: Str,
    pub kind: DylibKind,
}

/// A `__mod_init_func` (pointers) or `__init_offsets` (32-bit offsets from the image base) section.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct InitSection {
    pub addr: u64,
    pub size: u64,
    pub offsets: bool,
}

/// Where the dyld information lives (file ranges relative to the slice).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DyldRanges {
    pub rebase: Range,
    pub bind: Range,
    pub lazy_bind: Range,
    pub export: Range,
    pub chained: Range,
    /// LC_DYLD_INFO / LC_DYLD_INFO_ONLY present (classic opcodes).
    pub classic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    /// LC_UNIXTHREAD: absolute entry address, started with the raw process stack.
    Thread(u64),
    /// LC_MAIN: offset of `main` from the start of the __TEXT segment (file offset 0 of the slice).
    Main(u64),
}

#[derive(Debug)]
pub struct Info {
    pub segments: [Segment; MAX_SEGMENTS],
    pub nsegments: usize,
    pub entry: Entry,
    /// The entry address (resolved for LC_MAIN) lies inside an executable segment.
    pub entry_addr: u64,
    pub filetype: u32,
    pub flags: u32,
    pub dylibs: [Dylib; MAX_DYLIBS],
    pub ndylibs: usize,
    pub rpaths: [Str; MAX_RPATHS],
    pub nrpaths: usize,
    /// `LC_ID_DYLIB` install name (empty for executables).
    pub id: Str,
    pub dyld: DyldRanges,
    pub inits: [InitSection; MAX_INIT_SECTIONS],
    pub ninits: usize,
}

impl Info {
    pub fn segments(&self) -> &[Segment] {
        &self.segments[..self.nsegments]
    }
    pub fn dylib_list(&self) -> &[Dylib] {
        &self.dylibs[..self.ndylibs]
    }
    pub fn rpath_list(&self) -> &[Str] {
        &self.rpaths[..self.nrpaths]
    }
    pub fn init_list(&self) -> &[InitSection] {
        &self.inits[..self.ninits]
    }
    /// Needs the dynamic loader: depends on libraries or carries fixup information.  Anything else is a phase 1 image
    /// that is mapped at its linked address and started as it is.
    pub fn is_dynamic(&self) -> bool {
        self.ndylibs > 0 || self.dyld.classic || self.dyld.chained.size > 0 || self.filetype == MH_DYLIB
    }
    /// Segment index and offset of a vm address, if it lies in a mapped segment.
    pub fn segment_at(&self, addr: u64) -> Option<usize> {
        self.segments().iter().position(|s| s.mapped && addr >= s.vmaddr && addr - s.vmaddr < s.vmsize)
    }
    /// The segment that maps file offset 0 (`__TEXT`): the image base is its address.
    pub fn text(&self) -> Option<&Segment> {
        self.segments().iter().find(|s| s.mapped && s.fileoff == 0 && s.filesize > 0)
    }
}

/// Total bytes (header + load commands) to read at the start of the slice, after validating the 32-byte header.
pub fn commands_len(hdr: &[u8], slice_size: u64) -> Result<usize, MachoError> {
    check_header(hdr).map(|(_, sizeofcmds, _)| MACH_HEADER_SIZE + sizeofcmds).and_then(|n| {
        if n as u64 > slice_size { Err(MachoError::Truncated) } else { Ok(n) }
    })
}

/// Returns (ncmds, sizeofcmds, filetype).  Executables and dylibs pass; the caller decides which it wants.
fn check_header(hdr: &[u8]) -> Result<(u32, usize, u32), MachoError> {
    if hdr.len() < MACH_HEADER_SIZE {
        return Err(MachoError::Truncated);
    }
    match u32le(hdr, 0) {
        Some(MH_MAGIC_64) => {}
        _ => return Err(MachoError::NotMacho),
    }
    if u32le(hdr, 4) != Some(CPU_TYPE_X86_64) {
        return Err(MachoError::WrongCpu);
    }
    let filetype = u32le(hdr, 12).ok_or(MachoError::Truncated)?;
    if filetype != MH_EXECUTE && filetype != MH_DYLIB {
        return Err(MachoError::NotExecutable);
    }
    let ncmds = u32le(hdr, 16).ok_or(MachoError::Truncated)?;
    let sizeofcmds = u32le(hdr, 20).ok_or(MachoError::Truncated)? as usize;
    if ncmds == 0 || ncmds > MAX_LOAD_COMMANDS || sizeofcmds > MAX_CMDS_SIZE || sizeofcmds < ncmds as usize * 8 {
        return Err(MachoError::BadHeader);
    }
    Ok((ncmds, sizeofcmds, filetype))
}

/// A NUL-terminated string at `off` (relative to the command at `cmd`) inside a command of `size` bytes.
fn cmd_string(img: &[u8], cmd: usize, size: usize, name_off: u32) -> Result<Str, MachoError> {
    let name_off = name_off as usize;
    if name_off < 8 || name_off >= size {
        return Err(MachoError::BadDyld);
    }
    let bytes = img.get(cmd + name_off..cmd + size).ok_or(MachoError::BadDyld)?;
    let len = bytes.iter().position(|&b| b == 0).ok_or(MachoError::BadDyld)?;
    if len == 0 || len > MAX_PATH_LEN {
        return Err(MachoError::BadDyld);
    }
    Ok(Str { off: (cmd + name_off) as u32, len: len as u32 })
}

fn range_of(img: &[u8], at: usize, slice_size: u64) -> Result<Range, MachoError> {
    let off = u32le(img, at).ok_or(MachoError::BadDyld)?;
    let size = u32le(img, at + 4).ok_or(MachoError::BadDyld)?;
    if size != 0 && (off as u64 + size as u64 > slice_size || size as usize > MAX_FIXUP_BLOB) {
        return Err(MachoError::BadDyld);
    }
    Ok(Range { off, size })
}

/// Largest dyld-info stream or chained-fixups blob accepted.
pub const MAX_FIXUP_BLOB: usize = 4 << 20;

/// Parse and validate a thin x86_64 executable (`want_dylib` false) or dylib.  `img` holds at least the header and
/// load commands ([`commands_len`] bytes); `slice_size` is the size of the slice in the file.  Strings in the result
/// ([`Str`]) index into `img`.
pub fn parse(img: &[u8], slice_size: u64, want_dylib: bool) -> Result<Info, MachoError> {
    let (ncmds, sizeofcmds, filetype) = check_header(img)?;
    if (filetype == MH_DYLIB) != want_dylib {
        return Err(MachoError::NotExecutable);
    }
    let flags = u32le(img, 24).ok_or(MachoError::Truncated)?;
    let cmds_end = MACH_HEADER_SIZE + sizeofcmds;
    if cmds_end > img.len() || cmds_end as u64 > slice_size {
        return Err(MachoError::Truncated);
    }
    let mut info = Info {
        segments: [Segment::default(); MAX_SEGMENTS],
        nsegments: 0,
        entry: Entry::Main(0),
        entry_addr: 0,
        filetype,
        flags,
        dylibs: [Dylib::default(); MAX_DYLIBS],
        ndylibs: 0,
        rpaths: [Str::default(); MAX_RPATHS],
        nrpaths: 0,
        id: Str::default(),
        dyld: DyldRanges::default(),
        inits: [InitSection::default(); MAX_INIT_SECTIONS],
        ninits: 0,
    };
    let mut entry: Option<Entry> = None;
    let mut off = MACH_HEADER_SIZE;
    for _ in 0..ncmds {
        let cmd = u32le(img, off).ok_or(MachoError::BadLoadCommand)?;
        let size = u32le(img, off + 4).ok_or(MachoError::BadLoadCommand)? as usize;
        if size < 8 || size % 8 != 0 || off.checked_add(size).is_none_or(|e| e > cmds_end) {
            return Err(MachoError::BadLoadCommand);
        }
        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB | LC_LAZY_LOAD_DYLIB => {
                if size < 24 {
                    return Err(MachoError::BadDyld);
                }
                if info.ndylibs == MAX_DYLIBS {
                    return Err(MachoError::TooManyDylibs);
                }
                let name = cmd_string(img, off, size, u32le(img, off + 8).ok_or(MachoError::BadDyld)?)?;
                let kind = match cmd {
                    LC_LOAD_WEAK_DYLIB => DylibKind::Weak,
                    LC_REEXPORT_DYLIB => DylibKind::Reexport,
                    LC_LOAD_UPWARD_DYLIB => DylibKind::Upward,
                    _ => DylibKind::Normal,
                };
                info.dylibs[info.ndylibs] = Dylib { name, kind };
                info.ndylibs += 1;
            }
            LC_ID_DYLIB => {
                if size < 24 || info.id.len != 0 {
                    return Err(MachoError::BadDyld);
                }
                info.id = cmd_string(img, off, size, u32le(img, off + 8).ok_or(MachoError::BadDyld)?)?;
            }
            LC_RPATH => {
                if info.nrpaths == MAX_RPATHS {
                    return Err(MachoError::TooManyDylibs);
                }
                info.rpaths[info.nrpaths] = cmd_string(img, off, size, u32le(img, off + 8).ok_or(MachoError::BadDyld)?)?;
                info.nrpaths += 1;
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                if size < 48 || info.dyld.classic {
                    return Err(MachoError::BadDyld);
                }
                info.dyld.classic = true;
                info.dyld.rebase = range_of(img, off + 8, slice_size)?;
                info.dyld.bind = range_of(img, off + 16, slice_size)?;
                if range_of(img, off + 24, slice_size)?.size != 0 {
                    return Err(MachoError::WeakBinding);
                }
                info.dyld.lazy_bind = range_of(img, off + 32, slice_size)?;
                info.dyld.export = range_of(img, off + 40, slice_size)?;
            }
            LC_DYLD_EXPORTS_TRIE => {
                if size < 16 || info.dyld.export.size != 0 {
                    return Err(MachoError::BadDyld);
                }
                info.dyld.export = range_of(img, off + 8, slice_size)?;
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if size < 16 || info.dyld.chained.size != 0 {
                    return Err(MachoError::BadDyld);
                }
                info.dyld.chained = range_of(img, off + 8, slice_size)?;
            }
            LC_SEGMENT_64 => {
                if size < SEGMENT_CMD_SIZE {
                    return Err(MachoError::BadSegment);
                }
                let vmaddr = u64le(img, off + 24).ok_or(MachoError::BadSegment)?;
                let vmsize = u64le(img, off + 32).ok_or(MachoError::BadSegment)?;
                let fileoff = u64le(img, off + 40).ok_or(MachoError::BadSegment)?;
                let filesize = u64le(img, off + 48).ok_or(MachoError::BadSegment)?;
                let initprot = u32le(img, off + 60).ok_or(MachoError::BadSegment)?;
                let nsects = u32le(img, off + 64).ok_or(MachoError::BadSegment)? as usize;
                let segflags = u32le(img, off + 68).ok_or(MachoError::BadSegment)?;
                let sect_bytes = nsects.checked_mul(SECTION_SIZE).ok_or(MachoError::BadSegment)?;
                if SEGMENT_CMD_SIZE.checked_add(sect_bytes).is_none_or(|n| n > size) {
                    return Err(MachoError::BadSegment);
                }
                if initprot & !7 != 0 {
                    return Err(MachoError::BadSegment);
                }
                if info.nsegments == MAX_SEGMENTS {
                    return Err(MachoError::TooManySegments);
                }
                // __PAGEZERO and other no-access reservations are never mapped: touching them faults.  They still occupy a
                // segment index.
                if initprot == 0 || vmsize == 0 {
                    info.segments[info.nsegments] = Segment { vmaddr, vmsize, flags: segflags, ..Segment::default() };
                    info.nsegments += 1;
                    off += size;
                    continue;
                }
                if initprot & 2 != 0 && initprot & 4 != 0 {
                    return Err(MachoError::WriteExec);
                }
                if vmaddr % PAGE != 0 || fileoff % PAGE != 0 || filesize > vmsize {
                    return Err(MachoError::BadSegment);
                }
                let vm_end = vmaddr.checked_add(vmsize).ok_or(MachoError::BadSegment)?;
                vm_end.checked_add(PAGE - 1).ok_or(MachoError::BadSegment)?;
                if fileoff.checked_add(filesize).is_none_or(|e| e > slice_size) {
                    return Err(MachoError::BadSegment);
                }
                let seg = Segment { vmaddr, vmsize, fileoff, filesize, prot: initprot as u8, flags: segflags, mapped: true };
                for o in info.segments().iter().filter(|o| o.mapped) {
                    if seg.vmaddr < o.mem_end() && o.vmaddr < round_up(vm_end) {
                        return Err(MachoError::OverlappingSegments);
                    }
                }
                // Initialiser sections.
                for i in 0..nsects {
                    let s = off + SEGMENT_CMD_SIZE + i * SECTION_SIZE;
                    let sflags = u32le(img, s + 64).ok_or(MachoError::BadSegment)?;
                    let kind = sflags & 0xff;
                    if kind != S_MOD_INIT_FUNC_POINTERS && kind != S_INIT_FUNC_OFFSETS {
                        continue;
                    }
                    let addr = u64le(img, s + 32).ok_or(MachoError::BadSegment)?;
                    let sz = u64le(img, s + 40).ok_or(MachoError::BadSegment)?;
                    let unit = if kind == S_MOD_INIT_FUNC_POINTERS { 8 } else { 4 };
                    let end = addr.checked_add(sz).ok_or(MachoError::BadSegment)?;
                    if addr < vmaddr || end > vm_end || sz % unit != 0 || addr % unit != 0 {
                        return Err(MachoError::BadSegment);
                    }
                    if info.ninits == MAX_INIT_SECTIONS {
                        return Err(MachoError::TooManySegments);
                    }
                    info.inits[info.ninits] = InitSection { addr, size: sz, offsets: kind == S_INIT_FUNC_OFFSETS };
                    info.ninits += 1;
                }
                info.segments[info.nsegments] = seg;
                info.nsegments += 1;
            }
            LC_UNIXTHREAD | LC_THREAD => {
                if entry.is_some() {
                    return Err(MachoError::BadLoadCommand);
                }
                let flavor = u32le(img, off + 8).ok_or(MachoError::BadLoadCommand)?;
                let count = u32le(img, off + 12).ok_or(MachoError::BadLoadCommand)?;
                if flavor != X86_THREAD_STATE64 || count != X86_THREAD_STATE64_COUNT || size < 16 + count as usize * 4 {
                    return Err(MachoError::BadLoadCommand);
                }
                let rip = u64le(img, off + 16 + THREAD_STATE_RIP_INDEX * 8).ok_or(MachoError::BadLoadCommand)?;
                entry = Some(Entry::Thread(rip));
            }
            LC_MAIN => {
                if entry.is_some() || size < 24 {
                    return Err(MachoError::BadLoadCommand);
                }
                entry = Some(Entry::Main(u64le(img, off + 8).ok_or(MachoError::BadLoadCommand)?));
            }
            _ => {} // LC_LOAD_DYLINKER (we are the dyld), symbol tables, UUID, build versions, code signature, ...
        }
        off += size;
    }
    if !info.segments().iter().any(|s| s.mapped) {
        return Err(MachoError::NoEntry);
    }
    if filetype == MH_DYLIB {
        if entry.is_some() {
            return Err(MachoError::DylibHasEntry);
        }
        if info.text().is_none() {
            return Err(MachoError::BadSegment);
        }
        return Ok(info);
    }
    if info.dyld.chained.size != 0 && info.dyld.classic {
        return Err(MachoError::BadDyld); // both fixup formats at once
    }
    info.entry = entry.ok_or(MachoError::NoEntry)?;
    info.entry_addr = match info.entry {
        Entry::Thread(a) => a,
        // __TEXT is the segment that maps file offset 0.
        Entry::Main(o) => {
            let text = info.text().ok_or(MachoError::BadEntry)?;
            text.vmaddr.checked_add(o).ok_or(MachoError::BadEntry)?
        }
    };
    let ok = info.segments().iter().any(|s| s.mapped && s.prot & 4 != 0 && info.entry_addr >= s.vmaddr && info.entry_addr - s.vmaddr < s.filesize.min(s.vmsize));
    if !ok {
        return Err(MachoError::BadEntry);
    }
    Ok(info)
}

fn round_up(x: u64) -> u64 {
    (x + (PAGE - 1)) & !(PAGE - 1)
}
