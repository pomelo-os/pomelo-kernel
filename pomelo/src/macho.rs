// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Mach-O loader for x86_64 macOS executables (docs/MACHO.md).  Phase 1: statically linked images using raw Darwin
//! system calls.  Phase 2: a kernel-assisted dyld for dynamically linked images: the dependent libraries
//! (`LC_LOAD_DYLIB`, our own libSystem) are mapped, the rebase/bind/chained fixups are applied through
//! `macho_fixup` while the pages are writable and the segments are then protected, and the initialisers run in user
//! space from a small start stub the kernel writes (docs/MACHO.md says why this design).  Header parsing is in
//! `macho_parse` and the fixup engine in `macho_fixup` (both host-testable).  Original code from the public format
//! description.
//!
//! Segments are mapped from the page cache like the ELF loader does.  A segment is never writable and executable:
//! executable segments are mapped read+write only while fixups are applied (and refuse them: text relocations are an
//! error), then protected.

use crate::arch::trap::{self, TrapFrame};
use crate::errno::{ENOEXEC, ENOMEM, Errno};
use crate::fs::ramfs::{self, Inode, Kind};
use crate::macho_fixup::{self as fx, FixError};
use crate::macho_parse::{self as mp, Entry, MachoError};
use crate::mm::paging::{PAGE_SIZE, page_down, page_up};
use crate::mm::vm::{AddressSpace, Backing, Prot, USER_MAX, USER_MIN};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const STACK_SIZE: u64 = 8 << 20;
/// Segments must end below this, clear of the randomised mmap area and the stack.
const SEGMENT_LIMIT: u64 = 0x7000_0000_0000;

pub struct Loaded {
    pub frame: TrapFrame,
    /// End of the highest segment (page aligned): the initial program break.
    pub end: u64,
}

/// Whether the file starts like a Mach-O or universal binary.
pub fn looks_like(head: &[u8]) -> bool {
    mp::is_macho_magic(head)
}

fn read_exact(inode: &Inode, pos: u64, len: usize) -> Option<Vec<u8>> {
    let Kind::File(data) = &inode.kind else { return None };
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).ok()?;
    buf.resize(len, 0);
    (data.lock().read_at(&mut buf, pos).ok()? == len).then_some(buf)
}

fn refuse(name: &str, e: MachoError) -> Errno {
    println!("pomelo: exec {}: Mach-O: {}", name, e.message());
    ENOEXEC
}


const MAX_IMAGES: usize = 32;
const MAX_DEPTH: usize = 16;
/// Export tries kept for symbol lookup, per process.
const MAX_TRIE_TOTAL: usize = 16 << 20;
const MAX_INITS: u64 = 4096;
/// Unresolved lazy symbols get a code slot each: a diagnostic and abort when (and only if) the program calls them.
const THUNK_SLOT: usize = 64;
const THUNK_SLOTS: usize = 16;
const THUNK_MSGS: usize = THUNK_SLOT * THUNK_SLOTS;
/// Machine-dependent calls (class 3) that are Pomelo's dlopen / dlsym / dlerror, see `syscall/darwin.rs`.
pub const MD_DLOPEN: u32 = 0x100;
pub const MD_DLSYM: u32 = 0x101;
pub const MD_DLERROR: u32 = 0x102;

#[derive(Clone)]
struct Dep {
    idx: Option<usize>,
    kind: mp::DylibKind,
}

#[derive(Clone)]
struct Image {
    path: String,
    base: u64,
    slide: u64,
    trie: Vec<u8>,
    deps: Vec<Dep>,
    /// `LC_RPATH` entries with `@executable_path` / `@loader_path` already expanded.
    rpaths: Vec<String>,
    /// Run-time ranges of executable segments (initialiser pointers must point into them).
    exec: Vec<(u64, u64)>,
    inits: Vec<mp::InitSection>,
}

/// Per-process dyld state, kept in the address space so `dlopen` / `dlsym` can use it later.
#[derive(Clone, Default)]
pub struct DyldState {
    images: Vec<Image>,
    /// Images in initialiser order (dependencies first).
    order: Vec<usize>,
    error: String,
    trie_bytes: usize,
}

fn dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => ".",
    }
}

/// Expand `@executable_path` / `@loader_path` prefixes.
fn expand(name: &str, loader_dir: &str, main_dir: &str) -> String {
    if let Some(rest) = name.strip_prefix("@executable_path") {
        let mut s = String::from(main_dir);
        s.push_str(rest);
        s
    } else if let Some(rest) = name.strip_prefix("@loader_path") {
        let mut s = String::from(loader_dir);
        s.push_str(rest);
        s
    } else {
        String::from(name)
    }
}

/// Paths to try for a dependency name, in order.
fn candidates(name: &str, loader_dir: &str, main_dir: &str, rpaths: &[String]) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(rest) = name.strip_prefix("@rpath/") {
        for rp in rpaths.iter().take(64) {
            let mut s = rp.clone();
            s.push('/');
            s.push_str(rest);
            v.push(s);
        }
    } else if name.starts_with("@executable_path/") || name.starts_with("@loader_path/") {
        v.push(expand(name, loader_dir, main_dir));
    } else if name == "/usr/lib/libSystem.dylib" {
        v.push(String::from("/usr/lib/libSystem.B.dylib"));
    } else if name.starts_with('/') {
        v.push(String::from(name));
    } else if !name.contains('/') {
        let mut s = String::from("/usr/lib/");
        s.push_str(name);
        v.push(s);
    } else {
        v.push(String::from(name));
    }
    v
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl DyldState {
    fn lookup_in(&self, idx: usize, name: &[u8], depth: usize) -> Result<Option<u64>, FixError> {
        if depth > 8 {
            return Ok(None);
        }
        let Some(im) = self.images.get(idx) else { return Ok(None) };
        match fx::lookup_export(&im.trie, name)? {
            Some(fx::Export::Addr { value, absolute }) => {
                return Ok(Some(if absolute { value } else { im.base.checked_add(value).ok_or(FixError::Overflow)? }));
            }
            Some(fx::Export::Reexport { ordinal, name: n }) => {
                let dep = ordinal.checked_sub(1).and_then(|o| im.deps.get(o as usize)).and_then(|d| d.idx);
                return match dep {
                    Some(d) => self.lookup_in(d, if n.is_empty() { name } else { n }, depth + 1),
                    None => Ok(None),
                };
            }
            None => {}
        }
        for d in im.deps.iter().filter(|d| d.kind == mp::DylibKind::Reexport) {
            if let Some(i) = d.idx {
                if let Some(a) = self.lookup_in(i, name, depth + 1)? {
                    return Ok(Some(a));
                }
            }
        }
        Ok(None)
    }

    fn lookup(&self, cur: usize, ordinal: i32, name: &[u8]) -> Result<Option<u64>, FixError> {
        match ordinal {
            0 => self.lookup_in(cur, name, 0),
            -1 => self.lookup_in(0, name, 0),
            -3 | -2 => {
                for i in 0..self.images.len() {
                    if let Some(a) = self.lookup_in(i, name, 0)? {
                        return Ok(Some(a));
                    }
                }
                Ok(None)
            }
            n if n >= 1 => {
                let im = self.images.get(cur).ok_or(FixError::BadOpcode)?;
                match im.deps.get(n as usize - 1) {
                    None => Err(FixError::Unsupported("bind names a library ordinal that does not exist")),
                    Some(Dep { idx: None, .. }) => Ok(None), // a weak library that is not installed
                    Some(Dep { idx: Some(d), .. }) => self.lookup_in(*d, name, 0),
                }
            }
            _ => Err(FixError::Unsupported("unsupported special library ordinal")),
        }
    }
}

/// Code for unresolved lazy symbols (see THUNK_SLOT).
struct Thunks {
    base: u64,
    names: Vec<Vec<u8>>,
}

impl Thunks {
    fn slot_for(&mut self, name: &[u8]) -> Result<u64, FixError> {
        if let Some(i) = self.names.iter().position(|n| n == name) {
            return Ok(self.base + (i * THUNK_SLOT) as u64);
        }
        let used: usize = self.names.iter().map(|n| n.len() + 32).sum();
        if self.base == 0 || self.names.len() >= THUNK_SLOTS || THUNK_MSGS + used + name.len() + 32 > PAGE_SIZE as usize {
            return Err(FixError::Unsupported("too many unresolved lazy symbols"));
        }
        self.names.push(name.to_vec());
        Ok(self.base + ((self.names.len() - 1) * THUNK_SLOT) as u64)
    }

    /// Write the code and the messages, then make the page read+execute.
    fn finish(&self, mm: &mut AddressSpace) -> Result<(), Errno> {
        if self.names.is_empty() {
            if self.base != 0 {
                mm.unmap(self.base, PAGE_SIZE)?;
            }
            return Ok(());
        }
        let mut page = alloc::vec![0u8; PAGE_SIZE as usize];
        let mut moff = THUNK_MSGS;
        for (i, name) in self.names.iter().enumerate() {
            let mut msg: Vec<u8> = b"dyld: lazy symbol not found: ".to_vec();
            msg.extend(name.iter().map(|&c| if c.is_ascii_graphic() { c } else { b'?' }));
            msg.push(b'\n');
            let at = i * THUNK_SLOT;
            let rel = (moff as i64 - (at as i64 + 12)) as i32;
            let mut c: Vec<u8> = Vec::new();
            c.extend_from_slice(&[0xbf, 2, 0, 0, 0]); // mov edi,2
            c.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi,[rip+msg]
            c.extend_from_slice(&rel.to_le_bytes());
            c.push(0xba); // mov edx,len
            c.extend_from_slice(&(msg.len() as u32).to_le_bytes());
            c.extend_from_slice(&[0xb8, 4, 0, 0, 2, 0x0f, 0x05]); // write(2, msg, len)
            c.extend_from_slice(&[0xb8, 0x14, 0, 0, 2, 0x0f, 0x05]); // getpid()
            c.extend_from_slice(&[0x89, 0xc7, 0xbe, 6, 0, 0, 0]); // mov edi,eax; mov esi,SIGABRT
            c.extend_from_slice(&[0xb8, 0x25, 0, 0, 2, 0x0f, 0x05]); // kill(pid, SIGABRT)
            c.extend_from_slice(&[0xbf, 0x86, 0, 0, 0, 0xb8, 1, 0, 0, 2, 0x0f, 0x05, 0x0f, 0x0b]); // exit(134)
            page[at..at + c.len()].copy_from_slice(&c);
            page[moff..moff + msg.len()].copy_from_slice(&msg);
            moff += msg.len();
        }
        mm.copy_out(self.base, &page)?;
        mm.protect(self.base, PAGE_SIZE, Prot::from_linux(5)?)
    }
}

struct UMem<'a>(&'a mut AddressSpace);

impl fx::Mem for UMem<'_> {
    fn read_u64(&mut self, addr: u64) -> Result<u64, FixError> {
        let mut b = [0u8; 8];
        self.0.copy_in(addr, &mut b).map_err(|_| FixError::Memory)?;
        Ok(u64::from_le_bytes(b))
    }
    fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), FixError> {
        self.0.copy_out(addr, &val.to_le_bytes()).map_err(|_| FixError::Memory)
    }
}

struct KRes<'a> {
    st: &'a DyldState,
    cur: usize,
    thunks: &'a mut Thunks,
}

impl fx::Resolver for KRes<'_> {
    fn resolve(&mut self, req: &fx::BindReq) -> Result<u64, FixError> {
        match self.st.lookup(self.cur, req.ordinal, req.name)? {
            Some(a) => Ok(a),
            None if req.weak_import => Ok(0),
            None if req.lazy => self.thunks.slot_for(req.name),
            None => {
                let from = self.st.images.get(self.cur).map(|i| i.path.as_str()).unwrap_or("?");
                println!("pomelo: dyld: symbol not found: {} (referenced from {}, library ordinal {})", lossy(req.name), from, req.ordinal);
                Err(FixError::Unresolved)
            }
        }
    }
}

fn fix_fail(path: &str, what: &str, e: FixError) -> Errno {
    println!("pomelo: dyld: {}: {}: {}", path, what, e.message());
    ENOEXEC
}

fn read_range(inode: &Inode, slice: mp::Slice, r: mp::Range) -> Result<Vec<u8>, Errno> {
    if r.size == 0 {
        return Ok(Vec::new());
    }
    let off = slice.offset.checked_add(r.off as u64).ok_or(ENOEXEC)?;
    read_exact(inode, off, r.size as usize).ok_or(ENOEXEC)
}

/// Pick the load address of a dylib (inside the randomised mmap area) or check the slid range of the executable.
fn place(mm: &AddressSpace, info: &mp::Info, fixed: Option<u64>) -> Result<u64, Errno> {
    let mapped = || info.segments().iter().filter(|s| s.mapped);
    let lo = mapped().map(|s| s.vmaddr).min().ok_or(ENOEXEC)?;
    let hi = mapped().map(|s| s.mem_end()).max().ok_or(ENOEXEC)?;
    let slide = match fixed {
        Some(s) => s,
        None => mm.find_free(hi - lo).ok_or(ENOMEM)?.checked_sub(lo).ok_or(ENOEXEC)?,
    };
    for s in mapped() {
        let start = s.vmaddr.checked_add(slide).ok_or(ENOEXEC)?;
        let end = s.mem_end().checked_add(slide).ok_or(ENOEXEC)?;
        let limit = if fixed.is_some() { SEGMENT_LIMIT } else { USER_MAX };
        if start < USER_MIN || end > USER_MAX || end > limit || !mm.range_is_free(start, end) {
            return Err(ENOMEM);
        }
    }
    Ok(slide)
}

struct LoadEnv<'a> {
    mm: &'a mut AddressSpace,
    st: &'a mut DyldState,
    /// Ranges mapped by this operation, unmapped again if it fails (dlopen).
    mapped: Vec<(u64, u64)>,
    main_dir: String,
}

/// Map, fix up and protect one image and (first) its dependencies.  Returns its index in `st.images`.
#[allow(clippy::too_many_arguments)]
fn load_image(env: &mut LoadEnv, inode: &Arc<Inode>, path: &str, chain: &[String], fixed_slide: Option<u64>, is_main: bool, depth: usize) -> Result<usize, Errno> {
    if depth > MAX_DEPTH || env.st.images.len() >= MAX_IMAGES {
        println!("pomelo: dyld: {}: too many or too deeply nested libraries", path);
        return Err(ENOEXEC);
    }
    let file_size = inode.size();
    let head_len = file_size.min(8 + mp::MAX_FAT_ARCHS as u64 * 20) as usize;
    let head = read_exact(inode, 0, head_len).ok_or_else(|| refuse(path, MachoError::Truncated))?;
    let slice = mp::select_slice(&head, file_size).map_err(|e| refuse(path, e))?;
    if slice.offset % PAGE_SIZE != 0 {
        return Err(refuse(path, MachoError::BadFat));
    }
    let hdr = read_exact(inode, slice.offset, mp::MACH_HEADER_SIZE.min(slice.size as usize)).ok_or_else(|| refuse(path, MachoError::Truncated))?;
    let cmds_len = mp::commands_len(&hdr, slice.size).map_err(|e| refuse(path, e))?;
    let img = read_exact(inode, slice.offset, cmds_len).ok_or_else(|| refuse(path, MachoError::Truncated))?;
    let info = mp::parse(&img, slice.size, !is_main).map_err(|e| refuse(path, e))?;
    let text = *info.text().ok_or_else(|| refuse(path, MachoError::BadSegment))?;

    // ---- place and map (read+write, never executable, for the fixups) ----
    let slide = place(env.mm, &info, fixed_slide).map_err(|e| {
        println!("pomelo: dyld: {}: segment address range not available", path);
        e
    })?;
    let fname: Arc<str> = path.into();
    for seg in info.segments().iter().filter(|s| s.mapped) {
        let start = seg.vmaddr + slide;
        let file_end = start + seg.filesize;
        let file_map_end = if seg.filesize > 0 { page_up(file_end).ok_or(ENOEXEC)? } else { start };
        let mem_end = seg.mem_end() + slide;
        let prot = Prot::from_linux((seg.prot as u64 | 2) & !4)?;
        if file_map_end > start {
            let off = slice.offset.checked_add(seg.fileoff).ok_or(ENOEXEC)?;
            let backing = Backing::File { inode: inode.clone(), offset: page_down(off), shared: false, name: fname.clone(), wmap: None };
            env.mm.map(start, file_map_end - start, prot, backing)?;
            env.mapped.push((start, file_map_end - start));
            if seg.vmsize > seg.filesize && file_end < file_map_end {
                env.mm.zero_forced(file_end, file_map_end - file_end)?;
            }
        }
        if mem_end > file_map_end {
            env.mm.map_fixed(file_map_end, mem_end - file_map_end, prot)?;
            env.mapped.push((file_map_end, mem_end - file_map_end));
        }
    }

    // ---- register, then load the dependencies ----
    let trie = read_range(inode, slice, info.dyld.export).map_err(|_| refuse(path, MachoError::Truncated))?;
    env.st.trie_bytes = env.st.trie_bytes.saturating_add(trie.len());
    if env.st.trie_bytes > MAX_TRIE_TOTAL {
        return Err(ENOMEM);
    }
    let base = text.vmaddr + slide;
    let loader_dir = String::from(dir_of(path));
    let mut own_rpaths: Vec<String> = Vec::new();
    for rp in info.rpath_list() {
        let s = lossy(rp.get(&img));
        own_rpaths.push(expand(&s, &loader_dir, &env.main_dir));
    }
    let idx = env.st.images.len();
    let exec: Vec<(u64, u64)> = info.segments().iter().filter(|s| s.mapped && s.prot & 4 != 0).map(|s| (s.vmaddr + slide, s.mem_end() + slide)).collect();
    env.st.images.push(Image { path: String::from(path), base, slide, trie, deps: Vec::new(), rpaths: own_rpaths.clone(), exec, inits: info.init_list().to_vec() });
    let mut chain_here: Vec<String> = own_rpaths;
    chain_here.extend(chain.iter().cloned());
    for d in info.dylib_list() {
        let name = lossy(d.name.get(&img));
        let mut found: Option<(Arc<Inode>, String)> = None;
        for cand in candidates(&name, &loader_dir, &env.main_dir, &chain_here) {
            if let Ok(r) = ramfs::lookup("/", &cand, true) {
                if matches!(r.inode.kind, Kind::File(_)) && ramfs::permission(&r.inode, ramfs::MAY_READ).is_ok() && crate::fs::mount::flags_of(r.inode.dev) & crate::fs::mount::MS_NOEXEC == 0 {
                    found = Some((r.inode, r.path));
                    break;
                }
            }
        }
        let dep_idx = match found {
            Some((dinode, dpath)) => match env.st.images.iter().position(|i| i.path == dpath) {
                Some(i) => Some(i),
                None => Some(load_image(env, &dinode, &dpath, &chain_here, None, false, depth + 1)?),
            },
            None if d.kind == mp::DylibKind::Weak => None,
            None => {
                println!("pomelo: dyld: {}: library not loaded: {} (referenced from {})", path, name, path);
                return Err(ENOEXEC);
            }
        };
        env.st.images[idx].deps.push(Dep { idx: dep_idx, kind: d.kind });
    }

    // ---- fixups ----
    let segs: Vec<fx::Seg> = info.segments().iter().map(|s| fx::Seg { vmaddr: s.vmaddr, vmsize: s.vmsize, mapped: s.mapped, writable: s.mapped && s.prot & 2 != 0 }).collect();
    let ctx = fx::Ctx { segs: &segs, slide, base: text.vmaddr };
    let mut thunks = Thunks { base: 0, names: Vec::new() };
    if info.dyld.lazy_bind.size > 0 {
        let a = env.mm.find_free(PAGE_SIZE).ok_or(ENOMEM)?;
        env.mm.map_fixed(a, PAGE_SIZE, Prot::RW)?;
        env.mapped.push((a, PAGE_SIZE));
        thunks.base = a;
    }
    {
        let mut mem = UMem(&mut *env.mm);
        let mut res = KRes { st: &*env.st, cur: idx, thunks: &mut thunks };
        if info.dyld.chained.size > 0 {
            let blob = read_range(inode, slice, info.dyld.chained)?;
            fx::chained(&ctx, &blob, &mut mem, &mut res).map_err(|e| fix_fail(path, "chained fixups", e))?;
        } else if info.dyld.classic {
            let rb = read_range(inode, slice, info.dyld.rebase)?;
            fx::rebase(&ctx, &rb, &mut mem).map_err(|e| fix_fail(path, "rebase", e))?;
            let bd = read_range(inode, slice, info.dyld.bind)?;
            fx::bind(&ctx, &bd, false, &mut mem, &mut res).map_err(|e| fix_fail(path, "bind", e))?;
            let lz = read_range(inode, slice, info.dyld.lazy_bind)?;
            fx::bind(&ctx, &lz, true, &mut mem, &mut res).map_err(|e| fix_fail(path, "lazy bind", e))?;
        }
    }
    thunks.finish(env.mm)?;

    // ---- final protections: the fixups are done, W^X holds again ----
    for seg in info.segments().iter().filter(|s| s.mapped) {
        let start = seg.vmaddr + slide;
        let len = seg.mem_end() + slide - start;
        env.mm.protect(start, len, Prot::from_linux(seg.final_prot() as u64)?)?;
    }
    env.st.order.push(idx);
    Ok(idx)
}

/// Initialiser addresses of images `order[from..]`, read after all fixups.
fn collect_inits(mm: &mut AddressSpace, st: &DyldState, from: usize) -> Result<Vec<u64>, Errno> {
    let mut out = Vec::new();
    for &i in &st.order[from..] {
        let im = &st.images[i];
        for sec in &im.inits {
            let unit = if sec.offsets { 4 } else { 8 };
            let n = sec.size / unit;
            if out.len() as u64 + n > MAX_INITS {
                println!("pomelo: dyld: {}: too many initialisers", im.path);
                return Err(ENOEXEC);
            }
            let mut buf = alloc::vec![0u8; (n * unit) as usize];
            let at = sec.addr.checked_add(im.slide).ok_or(ENOEXEC)?;
            mm.copy_in(at, &mut buf)?;
            for k in 0..n as usize {
                let a = if sec.offsets {
                    im.base.checked_add(u32::from_le_bytes(buf[k * 4..k * 4 + 4].try_into().unwrap_or([0; 4])) as u64)
                } else {
                    Some(u64::from_le_bytes(buf[k * 8..k * 8 + 8].try_into().unwrap_or([0; 8])))
                };
                let a = a.ok_or(ENOEXEC)?;
                if !im.exec.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                    println!("pomelo: dyld: {}: initialiser {:#x} is not in an executable segment", im.path, a);
                    return Err(ENOEXEC);
                }
                out.push(a);
            }
        }
    }
    Ok(out)
}

/// The start stub: runs the initialisers (`mod_init_func` entries, dependencies first) with `(argc, argv, envp, apple)`
/// like dyld does, then starts the program.  `LC_MAIN` programs get `main(argc, argv, envp, apple)` and `exit(result)`;
/// `LC_UNIXTHREAD` programs are jumped to with the stack as it was.
fn start_stub(inits: &[u64], entry: u64, main_style: bool, exit_fn: Option<u64>) -> Vec<u8> {
    let mut c: Vec<u8> = Vec::new();
    c.extend_from_slice(&[0x4c, 0x8b, 0x24, 0x24]); // mov r12,[rsp]        argc
    c.extend_from_slice(&[0x4c, 0x8d, 0x6c, 0x24, 0x08]); // lea r13,[rsp+8]      argv
    c.extend_from_slice(&[0x4f, 0x8d, 0x74, 0xe5, 0x08]); // lea r14,[r13+r12*8+8] envp
    c.extend_from_slice(&[0x4d, 0x89, 0xf7]); // mov r15,r14
    c.extend_from_slice(&[0x49, 0x83, 0xc7, 0x08, 0x49, 0x83, 0x7f, 0xf8, 0x00, 0x75, 0xf5]); // skip envp: r15 = apple
    let call = |c: &mut Vec<u8>, target: u64| {
        c.extend_from_slice(&[0x4c, 0x89, 0xe7, 0x4c, 0x89, 0xee, 0x4c, 0x89, 0xf2, 0x4c, 0x89, 0xf9]); // rdi..rcx
        c.extend_from_slice(&[0x48, 0xb8]);
        c.extend_from_slice(&target.to_le_bytes());
        c.extend_from_slice(&[0xff, 0xd0]); // call rax
    };
    for &i in inits {
        call(&mut c, i);
    }
    if main_style {
        call(&mut c, entry);
        c.extend_from_slice(&[0x89, 0xc7]); // mov edi,eax
        match exit_fn {
            Some(f) => {
                c.extend_from_slice(&[0x48, 0xb8]);
                c.extend_from_slice(&f.to_le_bytes());
                c.extend_from_slice(&[0xff, 0xd0]);
            }
            None => {}
        }
        c.extend_from_slice(&[0xb8, 1, 0, 0, 2, 0x0f, 0x05, 0x0f, 0x0b]); // exit(edi)
    } else {
        c.extend_from_slice(&[0x48, 0xb8]);
        c.extend_from_slice(&entry.to_le_bytes());
        c.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    }
    c
}

/// Darwin initial stack: argc, argv[], NULL, envp[], NULL, apple[], NULL, then the strings.  Returns `%rsp`.
fn build_stack(mm: &mut AddressSpace, stack_top: u64, argv: &[Vec<u8>], envp: &[Vec<u8>], name: &str) -> Result<u64, Errno> {
    mm.map_fixed(stack_top - STACK_SIZE, STACK_SIZE, Prot::RW)?;
    mm.set_stack(stack_top - STACK_SIZE, stack_top);
    let mut apple: Vec<u8> = b"executable_path=".to_vec();
    apple.extend_from_slice(name.as_bytes());
    let mut blob: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for s in argv.iter().chain(envp.iter()).chain(core::iter::once(&apple)) {
        offsets.push(blob.len());
        blob.extend_from_slice(s);
        blob.push(0);
    }
    let blob_base = (stack_top - blob.len() as u64) & !15;
    let at = |off: usize| blob_base + off as u64;
    let (na, ne) = (argv.len(), envp.len());
    let mut words: Vec<u64> = Vec::new();
    words.push(na as u64);
    words.extend(offsets[..na].iter().map(|&o| at(o)));
    words.push(0);
    words.extend(offsets[na..na + ne].iter().map(|&o| at(o)));
    words.push(0);
    words.push(at(offsets[na + ne]));
    words.push(0);
    let sp = (blob_base - (words.len() * 8) as u64) & !15;
    let mut bytes: Vec<u8> = Vec::with_capacity(words.len() * 8);
    for w in &words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mm.copy_out(blob_base, &blob)?;
    mm.copy_out(sp, &bytes)?;
    Ok(sp)
}

/// Write `code` into a fresh page and make it read+execute.
fn code_page(mm: &mut AddressSpace, code: &[u8]) -> Result<u64, Errno> {
    if code.len() as u64 > PAGE_SIZE {
        return Err(ENOEXEC);
    }
    let page = mm.find_free(PAGE_SIZE).ok_or(ENOMEM)?;
    mm.map_fixed(page, PAGE_SIZE, Prot::RW)?;
    mm.copy_out(page, code)?;
    mm.protect(page, PAGE_SIZE, Prot::from_linux(5)?)?; // R+X
    Ok(page)
}

/// Map the Mach-O executable `inode` into `mm` and build its initial stack (top at `stack_top`).
pub fn load(
    mm: &mut AddressSpace,
    inode: &Arc<Inode>,
    name: &str,
    stack_top: u64,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
) -> Result<Loaded, Errno> {
    let file_size = inode.size();
    let head_len = file_size.min(8 + mp::MAX_FAT_ARCHS as u64 * 20) as usize;
    let head = read_exact(inode, 0, head_len).ok_or_else(|| refuse(name, MachoError::Truncated))?;
    let slice = mp::select_slice(&head, file_size).map_err(|e| refuse(name, e))?;
    if slice.offset % PAGE_SIZE != 0 {
        return Err(refuse(name, MachoError::BadFat));
    }
    let hdr = read_exact(inode, slice.offset, mp::MACH_HEADER_SIZE.min(slice.size as usize)).ok_or_else(|| refuse(name, MachoError::Truncated))?;
    let cmds_len = mp::commands_len(&hdr, slice.size).map_err(|e| refuse(name, e))?;
    let img = read_exact(inode, slice.offset, cmds_len).ok_or_else(|| refuse(name, MachoError::Truncated))?;
    let info = mp::parse(&img, slice.size, false).map_err(|e| refuse(name, e))?;
    drop(img);

    if info.is_dynamic() {
        return load_dynamic(mm, inode, name, stack_top, argv, envp, &info);
    }

    let fname: Arc<str> = name.into();
    // Validate every range before mapping anything.
    for seg in info.segments().iter().filter(|s| s.mapped) {
        let end = page_up(seg.vmaddr + seg.vmsize).ok_or(ENOEXEC)?;
        if seg.vmaddr < USER_MIN || end > USER_MAX || end > SEGMENT_LIMIT || !mm.range_is_free(seg.vmaddr, end) {
            println!("pomelo: exec {}: Mach-O: segment address range not available", name);
            return Err(ENOEXEC);
        }
    }
    let mut high = 0u64;
    for seg in info.segments().iter().filter(|s| s.mapped) {
        let prot = Prot::from_linux(seg.prot as u64).map_err(|_| refuse(name, MachoError::WriteExec))?;
        let map_start = seg.vmaddr;
        let file_end = seg.vmaddr + seg.filesize;
        let file_map_end = if seg.filesize > 0 { page_up(file_end).ok_or(ENOEXEC)? } else { map_start };
        let mem_end = page_up(seg.vmaddr + seg.vmsize).ok_or(ENOEXEC)?;
        if file_map_end > map_start {
            let off = slice.offset.checked_add(seg.fileoff).ok_or(ENOEXEC)?;
            let backing = Backing::File { inode: inode.clone(), offset: page_down(off), shared: false, name: fname.clone(), wmap: None };
            mm.map(map_start, file_map_end - map_start, prot, backing)?;
            if seg.vmsize > seg.filesize && file_end < file_map_end {
                mm.zero_forced(file_end, file_map_end - file_end)?;
            }
        }
        if mem_end > file_map_end {
            mm.map_fixed(file_map_end, mem_end - file_map_end, prot)?;
        }
        high = high.max(mem_end);
    }

    let sp = build_stack(mm, stack_top, argv, envp, name)?;
    let (na, ne) = (argv.len() as u64, envp.len() as u64);
    let frame = match info.entry {
        Entry::Thread(rip) => trap::user_frame(rip, sp),
        Entry::Main(_) => {
            // `main(argc, argv, envp, apple)` is a function: give it a return address that exits with its result.
            // mov %eax,%edi; mov $0x2000001,%eax; syscall; ud2
            const STUB: [u8; 11] = [0x89, 0xc7, 0xb8, 0x01, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x0b];
            let stub = code_page(mm, &STUB)?;
            let rsp = sp - 8;
            mm.copy_out(rsp, &stub.to_le_bytes())?;
            let mut f = trap::user_frame(info.entry_addr, rsp);
            f.rdi = na;
            f.rsi = sp + 8;
            f.rdx = sp + 8 + (na + 1) * 8;
            f.rcx = sp + 8 + (na + 1) * 8 + (ne + 1) * 8;
            f
        }
    };
    Ok(Loaded { frame, end: high })
}

/// A dynamically linked executable: the kernel-assisted dyld.
fn load_dynamic(mm: &mut AddressSpace, inode: &Arc<Inode>, name: &str, stack_top: u64, argv: &[Vec<u8>], envp: &[Vec<u8>], info: &mp::Info) -> Result<Loaded, Errno> {
    // MH_PIE images slide by a random number of pages (up to 1 TiB); others load where they were linked.
    let slide = if info.flags & mp::MH_PIE != 0 {
        let mut s = None;
        for _ in 0..16 {
            let cand = (crate::rng::next_u64() & 0xfff_ffff) * PAGE_SIZE;
            if place(mm, info, Some(cand)).is_ok() {
                s = Some(cand);
                break;
            }
        }
        s.ok_or_else(|| {
            println!("pomelo: exec {}: Mach-O: no free address range to slide the image to", name);
            ENOMEM
        })?
    } else {
        0
    };
    let mut st = Box::new(DyldState::default());
    let mut env = LoadEnv { mm, st: &mut st, mapped: Vec::new(), main_dir: String::from(dir_of(name)) };
    load_image(&mut env, inode, name, &[], Some(slide), true, 0)?;
    let inits = collect_inits(mm, &st, 0)?;
    let high = info.segments().iter().filter(|s| s.mapped).map(|s| s.mem_end() + slide).max().unwrap_or(0);

    let sp = build_stack(mm, stack_top, argv, envp, name)?;
    let entry = info.entry_addr.checked_add(slide).ok_or(ENOEXEC)?;
    let main_style = matches!(info.entry, Entry::Main(_));
    let frame = if !main_style && inits.is_empty() {
        trap::user_frame(entry, sp)
    } else {
        let exit_fn = st.lookup(0, -2, b"_exit").ok().flatten();
        let code = start_stub(&inits, entry, main_style, exit_fn);
        let stub = code_page(mm, &code)?;
        trap::user_frame(stub, sp)
    };
    mm.dyld = Some(st);
    Ok(Loaded { frame, end: high })
}

fn dl_inner(mm: &mut AddressSpace, st: &mut DyldState, path: &str, inits: &mut Vec<u64>) -> Result<u64, String> {
    if st.images.is_empty() {
        return Err(String::from("no dyld state"));
    }
    let main_dir = String::from(dir_of(&st.images[0].path));
    let chain = st.images[0].rpaths.clone();
    let mut found: Option<(Arc<Inode>, String)> = None;
    for cand in candidates(path, &main_dir, &main_dir, &chain) {
        if let Ok(r) = ramfs::lookup("/", &cand, true) {
            if matches!(r.inode.kind, Kind::File(_)) && ramfs::permission(&r.inode, ramfs::MAY_READ).is_ok() && crate::fs::mount::flags_of(r.inode.dev) & crate::fs::mount::MS_NOEXEC == 0 {
                found = Some((r.inode, r.path));
                break;
            }
        }
    }
    let Some((inode, rpath)) = found else {
        return Err(alloc::format!("dlopen({}): image not found", path));
    };
    if let Some(i) = st.images.iter().position(|i| i.path == rpath) {
        return Ok(st.images[i].base);
    }
    let (n_images, n_order, trie_bytes) = (st.images.len(), st.order.len(), st.trie_bytes);
    let mut env = LoadEnv { mm, st, mapped: Vec::new(), main_dir };
    let r = load_image(&mut env, &inode, &rpath, &chain, None, false, 1);
    let mapped = core::mem::take(&mut env.mapped);
    let r = r.map_err(|_| ());
    let out = match r {
        Ok(idx) => collect_inits(mm, st, n_order).map(|v| (idx, v)).map_err(|_| ()),
        Err(()) => Err(()),
    };
    match out {
        Ok((idx, v)) => {
            inits.extend(v);
            Ok(st.images[idx].base)
        }
        Err(()) => {
            for (a, l) in mapped {
                let _ = mm.unmap(a, l);
            }
            st.images.truncate(n_images);
            st.order.truncate(n_order);
            st.trie_bytes = trie_bytes;
            Err(alloc::format!("dlopen({}): cannot load image (see the kernel console)", path))
        }
    }
}

/// `dlopen`: load `path` (`None`: the main program) and return its handle (the load address of its Mach header).  The
/// initialisers of newly loaded images are appended to `inits` for user space to run.
pub fn dl_open(mm: &mut AddressSpace, path: Option<&str>, inits: &mut Vec<u64>) -> Result<u64, ()> {
    let Some(mut st) = mm.dyld.take() else { return Err(()) };
    let r = match path {
        None => st.images.first().map(|i| i.base).ok_or_else(|| String::from("no main image")),
        Some(p) => dl_inner(mm, &mut st, p, inits),
    };
    let out = match r {
        Ok(h) => Ok(h),
        Err(m) => {
            st.error = m;
            Err(())
        }
    };
    mm.dyld = Some(st);
    out
}

fn closure_lookup(st: &DyldState, idx: usize, name: &[u8], seen: &mut u64) -> Result<Option<u64>, FixError> {
    if idx >= 64 || *seen & (1 << idx) != 0 {
        return Ok(None);
    }
    *seen |= 1 << idx;
    if let Some(a) = st.lookup_in(idx, name, 0)? {
        return Ok(Some(a));
    }
    for d in &st.images[idx].deps {
        if let Some(i) = d.idx {
            if let Some(a) = closure_lookup(st, i, name, seen)? {
                return Ok(Some(a));
            }
        }
    }
    Ok(None)
}

/// `dlsym` of the Mach-O symbol `name` (with its leading underscore).  Special handles (Darwin values): -2
/// `RTLD_DEFAULT` searches every image, -5 `RTLD_MAIN_ONLY` the main program; `RTLD_NEXT` / `RTLD_SELF` are refused.
pub fn dl_sym(mm: &mut AddressSpace, handle: u64, name: &[u8]) -> Result<u64, ()> {
    let Some(st) = mm.dyld.as_mut() else { return Err(()) };
    let r: Result<Option<u64>, FixError> = match handle as i64 {
        -2 => st.lookup(0, -2, name),
        -5 => st.lookup_in(0, name, 0),
        -1 | -3 => {
            st.error = String::from("dlsym: RTLD_NEXT / RTLD_SELF are not supported");
            return Err(());
        }
        _ => match st.images.iter().position(|i| i.base == handle) {
            Some(i) => closure_lookup(st, i, name, &mut 0),
            None => {
                st.error = String::from("dlsym: invalid handle");
                return Err(());
            }
        },
    };
    match r {
        Ok(Some(a)) => Ok(a),
        Ok(None) => {
            st.error = alloc::format!("dlsym: symbol not found: {}", lossy(name));
            Err(())
        }
        Err(e) => {
            st.error = alloc::format!("dlsym: {}", e.message());
            Err(())
        }
    }
}

/// The last `dl*` error message (cleared by reading it).
pub fn dl_error(mm: &mut AddressSpace) -> Vec<u8> {
    match mm.dyld.as_mut() {
        Some(st) => core::mem::take(&mut st.error).into_bytes(),
        None => Vec::new(),
    }
}
