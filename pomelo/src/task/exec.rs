// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Program loading: `execve` and the initial process.

use crate::arch::cpu;
use crate::arch::pic;
use crate::arch::trap::{self, TrapFrame};
use crate::elf;
use crate::macho;
use crate::errno::*;
use crate::fs::procfs;
use crate::fs::ramfs::{self, Kind};
use crate::mm::paging::PAGE_SIZE;
use crate::elf::Placement;
use crate::mm::vm::{AddressSpace, Prot};
use crate::rng;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const STACK_SIZE: u64 = 8 << 20;
/// Limit on the combined size of argv + envp strings.
pub const MAX_ARG_BYTES: usize = 256 * 1024;
pub const MAX_ARG_COUNT: usize = 4096;
const MAX_SHEBANG_DEPTH: u32 = 4;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

/// A program image ready to run: its address space and initial registers.
pub struct Image {
    pub mm: AddressSpace,
    pub frame: TrapFrame,
    /// Canonical path of the executable (`/proc/<pid>/exe`).
    pub exe: String,
    /// The name it was run as (`/proc/<pid>/comm`), at most 15 bytes.
    pub comm: String,
    /// The argument vector, NUL-separated (`/proc/<pid>/cmdline`).
    pub cmdline: Vec<u8>,
    /// Effective user and group id the program runs with (the caller's, or the file owner's after a set-uid / set-gid exec).
    pub euid: u32,
    pub egid: u32,
    /// The ids differ from the real ones (AT_SECURE): the loader must ignore LD_* style environment variables.
    pub secure: bool,
    /// System-call personality of the new program (`task::PERS_*`).
    pub personality: u8,
}

/// Address-space layout randomisation for a new program.
struct Layout {
    stack_top: u64,
    mmap_base: u64,
    pie_base: u64,
    brk_gap: u64,
}

impl Layout {
    fn random() -> Self {
        let r = rng::next_u64();
        Layout {
            // 22 bits of stack entropy, 28 bits each for mmap and PIE (as Linux on x86_64).
            stack_top: 0x7fff_ffff_f000 - (r & 0x3f_ffff) * PAGE_SIZE,
            mmap_base: 0x7f00_0000_0000 - ((r >> 22) & 0xfff_ffff) * PAGE_SIZE,
            pie_base: 0x5555_5555_4000 + (rng::next_u64() & 0xfff_ffff) * PAGE_SIZE,
            brk_gap: ((r >> 50) & 0x1fff) * PAGE_SIZE,
        }
    }
}

/// Build the initial stack (argc, argv, envp, auxv) and return the initial `%rsp`.
fn build_stack(
    mm: &mut AddressSpace,
    layout: &Layout,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    image: &elf::LoadedElf,
    interp_base: u64,
    ids: (u32, u32, bool),
) -> Result<u64, Errno> {
    let top = layout.stack_top;
    mm.map_fixed(top - STACK_SIZE, STACK_SIZE, Prot::RW)?;
    mm.set_stack(top - STACK_SIZE, top);

    // Strings (and AT_RANDOM bytes) at the very top of the stack.
    let mut blob: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for s in argv.iter().chain(envp.iter()) {
        offsets.push(blob.len());
        blob.extend_from_slice(s);
        blob.push(0);
    }
    let platform_off = blob.len();
    blob.extend_from_slice(b"x86_64\0");
    let random_off = blob.len();
    let mut random = [0u8; 16];
    rng::fill(&mut random);
    blob.extend_from_slice(&random);
    let blob_base = (top - blob.len() as u64) & !15;
    let at = |off: usize| blob_base + off as u64;
    let execfn = offsets.first().map_or(0, |&o| at(o));
    let (_, _, _, hwcap) = cpu::cpuid(1, 0);
    let cred = crate::task::fs_cred().unwrap_or(crate::task::Cred::root());

    let mut words: Vec<u64> = Vec::new();
    words.push(argv.len() as u64);
    words.extend(offsets[..argv.len()].iter().map(|&o| at(o)));
    words.push(0);
    words.extend(offsets[argv.len()..].iter().map(|&o| at(o)));
    words.push(0);
    #[rustfmt::skip]
    words.extend_from_slice(&[
        AT_PHDR, image.phdr,
        AT_PHENT, 56,
        AT_PHNUM, image.phnum,
        AT_PAGESZ, PAGE_SIZE,
        AT_BASE, interp_base,
        AT_FLAGS, 0,
        AT_ENTRY, image.entry,
        AT_UID, cred.ruid as u64,
        AT_EUID, ids.0 as u64,
        AT_GID, cred.rgid as u64,
        AT_EGID, ids.1 as u64,
        AT_PLATFORM, at(platform_off),
        AT_HWCAP, hwcap as u64,
        AT_CLKTCK, pic::HZ,
        AT_SECURE, ids.2 as u64,
        AT_RANDOM, at(random_off),
        AT_EXECFN, execfn,
        AT_NULL, 0,
    ]);
    // The ABI requires %rsp to be 16-byte aligned at process entry.
    let sp = (blob_base - (words.len() * 8) as u64) & !15;
    let mut bytes: Vec<u8> = Vec::with_capacity(words.len() * 8);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mm.copy_out(blob_base, &blob)?;
    mm.copy_out(sp, &bytes)?;
    Ok(sp)
}

/// Parse a `#!interpreter [arg]` line.
fn shebang(data: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let line = data.strip_prefix(b"#!")?;
    let line = &line[..line.iter().position(|&b| b == b'\n').unwrap_or(line.len()).min(255)];
    let mut parts = line.split(|&b| b == b' ' || b == b'\t').filter(|p| !p.is_empty());
    let interp = parts.next()?.to_vec();
    let arg = parts.next().map(|a| a.to_vec());
    Some((interp, arg))
}

/// Load the program at `path` (resolved against `cwd`) into a fresh address space.
pub fn load(path: &str, cwd: &str, argv: &[Vec<u8>], envp: &[Vec<u8>]) -> Result<Image, Errno> {
    load_depth(path, cwd, argv, envp, 0)
}

fn load_depth(path: &str, cwd: &str, argv: &[Vec<u8>], envp: &[Vec<u8>], depth: u32) -> Result<Image, Errno> {
    // `/proc/self/exe` and friends are links into the real file system.
    let redirected = procfs::follow(&procfs::canonical(&crate::fs::normalize(cwd, path)));
    let file = ramfs::lookup(cwd, redirected.as_deref().unwrap_or(path), true)?;
    let Kind::File(data) = &file.inode.kind else { return Err(EACCES) };
    ramfs::permission(&file.inode, ramfs::MAY_EXEC)?;
    if crate::fs::mount::flags_of(file.inode.dev) & crate::fs::mount::MS_NOEXEC != 0 {
        return Err(EACCES);
    }
    let mut head = [0u8; 256];
    let head_len = data.lock().read_at(&mut head, 0)?;
    if let Some((interp, arg)) = shebang(&head[..head_len]) {
        if depth >= MAX_SHEBANG_DEPTH {
            return Err(ELOOP);
        }
        // argv becomes: interpreter [arg] script-path original-args...
        let mut new_argv: Vec<Vec<u8>> = Vec::new();
        new_argv.push(interp.clone());
        new_argv.extend(arg);
        new_argv.push(path.as_bytes().to_vec());
        new_argv.extend(argv.iter().skip(1).cloned());
        let interp = String::from(core::str::from_utf8(&interp).map_err(|_| ENOENT)?);
        return load_depth(&interp, cwd, &new_argv, envp, depth + 1);
    }

    // Set-uid / set-gid execution (execve(2)): only for a program file itself, never through `#!` (a script's bit is ignored, like on the BSDs:
    // the interpreter would open the script a second time), not on a nosuid mount and not under no_new_privs.  The set-gid bit counts only
    // together with group execute (without it the bit means mandatory locking on Linux).  Real ids stay; effective and saved become the file's.
    let cred = crate::task::fs_cred().unwrap_or(crate::task::Cred::root());
    let (mut euid, mut egid) = (cred.euid, cred.egid);
    if depth == 0 {
        let perm = file.inode.perm.load(Ordering::Relaxed);
        let nosuid = crate::fs::mount::flags_of(file.inode.dev) & crate::fs::mount::MS_NOSUID != 0;
        let nnp = crate::task::current_no_new_privs();
        if perm & 0o6000 != 0 && !nosuid && !nnp {
            if perm & 0o4000 != 0 {
                euid = file.inode.uid.load(Ordering::Relaxed);
            }
            if perm & 0o2000 != 0 && perm & 0o010 != 0 {
                egid = file.inode.gid.load(Ordering::Relaxed);
            }
        }
    }
    let secure = euid != cred.ruid || egid != cred.rgid;
    let layout = Layout::random();
    let mut mm = AddressSpace::new(layout.mmap_base)?;
    if macho::looks_like(&head[..head_len]) {
        // A Mach-O (macOS) executable: raw Darwin system calls, no dyld (docs/MACHO.md).
        let m = macho::load(&mut mm, &file.inode, &file.path, layout.stack_top, argv, envp)?;
        mm.set_brk_start(m.end.checked_add(layout.brk_gap).ok_or(ENOMEM)?);
        let (cmdline, comm) = names(path, argv);
        return Ok(Image { mm, frame: m.frame, exe: file.path, comm, cmdline, euid, egid, secure, personality: crate::task::PERS_DARWIN });
    }
    let program = elf::load(&mut mm, &file.inode, &file.path, Placement::At(layout.pie_base))?;
    mm.set_brk_start(program.end.checked_add(layout.brk_gap).ok_or(ENOMEM)?);

    // A dynamically linked program starts in its interpreter (ld.so), which
    // finds the program itself through the auxiliary vector.
    let (entry, interp_base) = match &program.interp {
        None => (program.entry, 0),
        Some(interp_path) => {
            let interp = ramfs::lookup("/", interp_path, true)?;
            if !matches!(interp.inode.kind, Kind::File(_)) {
                return Err(EACCES);
            }
            let loaded = elf::load(&mut mm, &interp.inode, &interp.path, Placement::Anywhere)?;
            if loaded.interp.is_some() {
                return Err(ENOEXEC); // an interpreter must be self-contained
            }
            (loaded.entry, loaded.base)
        }
    };
    let sp = build_stack(&mut mm, &layout, argv, envp, &program, interp_base, (euid, egid, secure))?;
    let (cmdline, comm) = names(path, argv);
    Ok(Image { mm, frame: trap::user_frame(entry, sp), exe: file.path, comm, cmdline, euid, egid, secure, personality: crate::task::PERS_LINUX })
}

/// `/proc/<pid>/cmdline` and `comm` for a new program.
fn names(path: &str, argv: &[Vec<u8>]) -> (Vec<u8>, String) {
    let mut cmdline = Vec::new();
    for arg in argv.iter().take(64) {
        if cmdline.len() + arg.len() + 1 > 4096 {
            break;
        }
        cmdline.extend_from_slice(arg);
        cmdline.push(0);
    }
    let comm = path.rsplit('/').next().unwrap_or("").chars().take(15).collect();
    (cmdline, comm)
}

/// `execve(2)` for the calling process.  On success the old program is gone
/// and `tf` describes the entry state of the new one.
pub fn execve(path: &str, argv: &[Vec<u8>], envp: &[Vec<u8>], tf: &mut TrapFrame) -> Result<(), Errno> {
    let thread = super::current_thread();
    let me = &thread.proc;
    let cwd = me.cwd.lock().clone();
    let mut image = load(path, &cwd, argv, envp)?;
    // The JIT opt-in (prctl PR_POMELO_ALLOW_WX) survives exec, like Linux's MDWE.
    image.mm.allow_wx = me.mm.lock().as_ref().is_some_and(|m| m.allow_wx);

    // Point of no return.  The other threads go first: they still run on the old image.
    super::become_single_threaded();
    crate::mm::tlb::load_root(image.mm.root());
    let old = me.set_address_space(image.mm);
    me.fold_mm_usage(old.as_ref());
    drop(old);
    // Credentials of the new program: effective ids from the file (set-uid / set-gid) or unchanged; the saved ids always follow the
    // effective ones after an exec.  A program that gained privilege is not dumpable.
    {
        let mut cred = me.cred.lock();
        cred.euid = image.euid;
        cred.suid = image.euid;
        cred.egid = image.egid;
        cred.sgid = image.egid;
    }
    me.dumpable.store(!image.secure as u8, Ordering::Relaxed);
    me.personality.store(image.personality, Ordering::Relaxed);
    *me.exe.lock() = image.exe;
    *me.comm.lock() = image.comm;
    *me.cmdline.lock() = image.cmdline;
    let closed = me.files.lock().take_cloexec();
    drop(closed);
    me.sig.lock().reset_for_exec();
    crate::syscall::seccomp::activate_pending(me); // filters armed with PR_POMELO_SECCOMP_EXEC take effect now
    thread.fs_base.store(0, Ordering::Relaxed);
    thread.gs_base.store(0, Ordering::Relaxed);
    thread.clear_child_tid.store(0, Ordering::Relaxed);
    for t in &thread.tls32 {
        t.store(0, Ordering::Relaxed);
    }
    crate::arch::gdt::set_tls([0; crate::arch::gdt::TLS_COUNT]);
    unsafe {
        cpu::wrmsr(cpu::MSR_FS_BASE, 0);
        cpu::wrmsr(cpu::MSR_KERNEL_GS_BASE, 0);
    }
    crate::arch::xsave::reset();
    *tf = image.frame;
    Ok(())
}
