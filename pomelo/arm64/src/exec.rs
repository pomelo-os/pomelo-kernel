// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! execve: ELF64 aarch64 loader for static executables (ET_EXEC), static-PIE and other ET_DYN objects, with
//! PT_INTERP support (a dynamic loader is mapped next to the program), `#!` scripts, the System V initial
//! stack (argc, argv, envp, auxv) and the usual process state reset.  The program is mapped lazily from the
//! file's page cache; the bss is the zero tail of the last file-backed page and anonymous pages after it.

use crate::errno::*;
use crate::fs::{self, InodeBacking, Kind};
use crate::mm::uvm::*;
use crate::sched;
use crate::task::{self, ST_RUN};
use crate::trap::TrapFrame;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// Where ET_DYN programs and the interpreter go.
const PIE_BASE: u64 = 0x0000_5555_5555_0000;
// The dynamic loader goes 16 MiB (plus a random amount) below the address space's mmap top: hardening::aslr_interp_base
// (without ASLR that is 0x7fff_ef00_0000, as the old fixed INTERP_BASE was).

struct Loaded {
    entry: u64,
    phdr: u64,
    phnum: u64,
    phent: u64,
    end: u64,
    interp: Option<String>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Does the PT_GNU_PROPERTY note (NT_GNU_PROPERTY_TYPE_0, GNU_PROPERTY_AARCH64_FEATURE_1_AND) say "every object is BTI compatible"?
fn gnu_property_bti(note: &[u8]) -> bool {
    if note.len() < 16 || u32_at(note, 0) != 4 || u32_at(note, 8) != 5 || &note[12..16] != b"GNU\0" {
        return false;
    }
    let desc = &note[16..note.len().min(16 + u32_at(note, 4) as usize)];
    let mut o = 0usize;
    while o + 8 <= desc.len() {
        let (ty, sz) = (u32_at(desc, o), u32_at(desc, o + 4) as usize);
        if ty == 0xc000_0000 && sz >= 4 && o + 8 + 4 <= desc.len() {
            return u32_at(desc, o + 8) & 1 != 0;
        }
        o = match o.checked_add(8).and_then(|x| x.checked_add((sz + 7) & !7)) {
            Some(n) => n,
            None => return false,
        };
    }
    false
}

fn load_elf(mm: &Arc<Mm>, inode: &Arc<fs::Inode>, path: &str, bias_hint: u64, is_interp: bool) -> Result<Loaded, Errno> {
    let mut eh = [0u8; 64];
    if inode.read_at(0, &mut eh)? < 64 || &eh[0..4] != b"\x7fELF" {
        return Err(ENOEXEC);
    }
    if eh[4] != 2 || eh[5] != 1 || u16_at(&eh, 18) != EM_AARCH64 {
        return Err(ENOEXEC);
    }
    let etype = u16_at(&eh, 16);
    if etype != ET_EXEC && etype != ET_DYN {
        return Err(ENOEXEC);
    }
    let (phoff, phent, phnum) = (u64_at(&eh, 32), u16_at(&eh, 54) as usize, u16_at(&eh, 56) as usize);
    if phent < 56 || phnum == 0 || phnum > 128 {
        return Err(ENOEXEC);
    }
    let mut ph = alloc::vec![0u8; phent * phnum];
    if inode.read_at(phoff, &mut ph)? < ph.len() {
        return Err(ENOEXEC);
    }
    let bias = if etype == ET_DYN { bias_hint } else { 0 };
    // BTI: an object whose GNU property note says it is BTI clean gets its executable segments mapped guarded.
    let mut elf_bti = false;
    if crate::hardening::bti_supported() {
        for i in 0..phnum {
            let p = &ph[i * phent..];
            if u32_at(p, 0) == PT_GNU_PROPERTY && u64_at(p, 32) >= 16 && u64_at(p, 32) <= 256 {
                let mut b = [0u8; 256];
                let n = u64_at(p, 32) as usize;
                if inode.read_at(u64_at(p, 8), &mut b[..n]).is_ok_and(|r| r == n) {
                    elf_bti = gnu_property_bti(&b[..n]);
                }
            }
        }
    }
    let backing: Arc<dyn Backing> = Arc::new(InodeBacking { inode: inode.clone(), path: String::from(path) });
    let mut end = 0u64;
    let mut phdr_va = 0u64;
    let mut interp = None;
    let mut first_load_off_va: Option<(u64, u64)> = None;
    for i in 0..phnum {
        let p = &ph[i * phent..];
        let (ty, flags, off, vaddr, filesz, memsz) = (u32_at(p, 0), u32_at(p, 4), u64_at(p, 8), u64_at(p, 16), u64_at(p, 32), u64_at(p, 40));
        match ty {
            PT_INTERP if !is_interp => {
                let mut b = alloc::vec![0u8; filesz.min(255) as usize];
                inode.read_at(off, &mut b)?;
                let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                interp = Some(String::from_utf8(b[..n].to_vec()).map_err(|_| ENOEXEC)?);
            }
            PT_PHDR => phdr_va = bias.checked_add(vaddr).ok_or(ENOEXEC)?,
            PT_LOAD => {
                // The file is untrusted: every sum below is checked (an overflow panic would let any user crash the kernel
                // with a crafted executable).
                if memsz < filesz || filesz > inode.size() || off > inode.size() || off.checked_add(filesz).is_none_or(|e| e > inode.size()) {
                    return Err(ENOEXEC);
                }
                if memsz == 0 {
                    continue;
                }
                if flags & PF_W != 0 && flags & PF_X != 0 {
                    return Err(EACCES); // W^X
                }
                let prot = (if flags & PF_R != 0 { PROT_READ } else { 0 })
                    | (if flags & PF_W != 0 { PROT_WRITE } else { 0 })
                    | (if flags & PF_X != 0 { PROT_EXEC | if elf_bti { crate::hardening::PROT_BTI } else { 0 } } else { 0 });
                let seg = bias.checked_add(vaddr).ok_or(ENOEXEC)?;
                let seg_end = seg.checked_add(memsz).ok_or(ENOEXEC)?;
                let lo = seg & !0xfff;
                let skew = seg & 0xfff;
                let hi = seg_end.checked_add(0xfff).ok_or(ENOEXEC)? & !0xfff;
                if hi > MMAP_TOP || lo < MMAP_MIN || off < skew {
                    return Err(ENOEXEC);
                }
                mm.map_fixed(Vma {
                    start: lo,
                    end: hi,
                    prot,
                    shared: false,
                    file: Some(backing.clone()),
                    tag: crate::mm::uvm::WxTag::none(),
                    off: off - skew,
                    file_len: skew.checked_add(filesz).ok_or(ENOEXEC)?,
                    name: "",
                })?;
                if first_load_off_va.is_none() {
                    first_load_off_va = Some((off, seg));
                }
                // Phdr table inside this segment?
                if phoff >= off && phoff.saturating_add((phent * phnum) as u64) <= off + filesz && phdr_va == 0 {
                    phdr_va = seg + (phoff - off);
                }
                end = end.max(seg_end);
            }
            _ => {}
        }
    }
    if first_load_off_va.is_none() {
        return Err(ENOEXEC);
    }
    let entry = bias.checked_add(u64_at(&eh, 24)).ok_or(ENOEXEC)?;
    Ok(Loaded { entry, phdr: phdr_va, phnum: phnum as u64, phent: phent as u64, end, interp })
}

pub fn execve(frame: &mut TrapFrame, path: &str, argv: &[String], envp: &[String]) -> Result<(), Errno> {
    let me = sched::current();
    let proc = me.proc.clone();
    let cwd = proc.with_fs(|g| g.cwd.clone());
    // Scripts: up to 4 levels of `#!`.
    let mut path = String::from(path);
    let mut args: Vec<String> = argv.to_vec();
    let mut resolved = fs::resolve(&cwd, &path, true)?;
    let mut via_script = false;
    for _ in 0..5 {
        fs::check_access(&resolved.inode, 1)?;
        crate::mntflags::check_exec(&resolved.path)?; // MS_NOEXEC
        let mut head = [0u8; 256];
        let n = match &resolved.inode.kind {
            Kind::File(_) => resolved.inode.read_at(0, &mut head)?,
            Kind::Dir(_) => return Err(EACCES),
            _ => return Err(EACCES),
        };
        if n >= 2 && &head[..2] == b"#!" {
            let line_end = head[..n].iter().position(|&c| c == b'\n').unwrap_or(n);
            let line = core::str::from_utf8(&head[2..line_end]).map_err(|_| ENOEXEC)?.trim();
            let (interp, arg) = match line.split_once(|c: char| c == ' ' || c == '\t') {
                Some((i, a)) => (i, Some(a.trim())),
                None => (line, None),
            };
            if interp.is_empty() {
                return Err(ENOEXEC);
            }
            let mut na = alloc::vec![String::from(interp)];
            if let Some(a) = arg.filter(|a| !a.is_empty()) {
                na.push(String::from(a));
            }
            via_script = true; // setuid bits of scripts are ignored; the interpreter's own bits apply to the interpreter only
            na.push(path.clone());
            na.extend(args.into_iter().skip(1));
            args = na;
            path = String::from(interp);
            resolved = fs::resolve(&cwd, &path, true)?;
            continue;
        }
        break;
    }
    // credentials of the new image (setuid / setgid files, MS_NOSUID, no_new_privs): applied at the point of no return
    let plan = crate::cred::exec_plan(&proc, &resolved.inode, crate::mntflags::flags_of(&resolved.path) & crate::mntflags::MS_NOSUID != 0, via_script);
    let new_mm = Mm::new()?;
    let main = load_elf(&new_mm, &resolved.inode, &resolved.path, crate::hardening::aslr_pie_base(PIE_BASE), false)?;
    let mut base = 0;
    let mut entry = main.entry;
    let mut brk_end = main.end;
    if let Some(ip) = &main.interp {
        let ir = fs::resolve(&cwd, ip, true)?;
        let interp_base = crate::hardening::aslr_interp_base(new_mm.mmap_top());
        let l = load_elf(&new_mm, &ir.inode, &ir.path, interp_base, true)?;
        base = interp_base;
        entry = l.entry;
        brk_end = brk_end.max(0);
    }
    new_mm.init_brk(brk_end.saturating_add(crate::hardening::aslr_brk_slide()));
    // Stack (the top is randomised per address space).
    let stack_top = new_mm.stack_top();
    new_mm.map_fixed(Vma {
        start: stack_top - STACK_SIZE,
        end: stack_top,
        prot: PROT_READ | PROT_WRITE,
        shared: false,
        file: None,
        tag: crate::mm::uvm::WxTag::none(),
        off: 0,
        file_len: 0,
        name: "[stack]",
    })?;
    let sp = build_stack(&new_mm, &main, base, &args, envp, &resolved.path, &plan)?;

    // ---- point of no return ---------------------------------------------------------------------------------
    task::kill_other_threads()?;
    crate::cred::exec_commit(&proc, &plan);
    {
        let mut m = proc.mm.lock();
        *m = new_mm.clone();
    }
    me.ttbr0.store(new_mm.ttbr0(), Ordering::Release);
    sched::set_ttbr0(new_mm.ttbr0());
    crate::hardening::pac_switch(&proc); // fresh pointer authentication keys for the new image
    proc.files().close_cloexec();
    if let Some(f) = proc.seccomp_exec.lock().take() {
        proc.seccomp.lock().push(f);
        proc.seccomp_on.store(true, Ordering::Release);
    }
    {
        // Handlers go back to the default, ignored signals stay ignored.
        let sh = Arc::new(proc.sighand().duplicate());
        for a in sh.actions.lock().iter_mut() {
            if a.handler != crate::signal::SIG_IGN {
                *a = Default::default();
            }
        }
        *proc.sighand.lock() = sh;
    }
    *me.altstack.lock() = (0, 0, 2);
    me.clear_child_tid.store(0, Ordering::Relaxed);
    me.robust_list.store(0, Ordering::Relaxed);
    *me.fp_state() = task::FpState { v: [0; 32], fpsr: 0, fpcr: 0 };
    me.load_user_state_fp();
    me.tpidr.store(0, Ordering::Relaxed);
    crate::sysreg_write!("tpidr_el0", 0);
    let name = resolved.path.rsplit('/').next().unwrap_or("");
    *proc.comm.lock() = String::from(&name[..name.len().min(15)]);
    let mut cl = Vec::new();
    for a in &args {
        cl.extend_from_slice(a.as_bytes());
        cl.push(0);
    }
    *proc.cmdline.lock() = cl;
    *proc.exe.lock() = fs::user_path(&resolved.path);
    frame.regs = [0; 31];
    frame.sp = sp;
    frame.elr = entry;
    frame.spsr = 0;
    me.state.store(ST_RUN, Ordering::Relaxed);
    task::vfork_release(&proc);
    Ok(())
}

fn build_stack(mm: &Arc<Mm>, main: &Loaded, interp_base: u64, argv: &[String], envp: &[String], execfn: &str, plan: &crate::cred::ExecPlan) -> Result<u64, Errno> {
    let proc = sched::current().proc.clone();
    let mut top = mm.stack_top();
    let mut push_bytes = |top: &mut u64, b: &[u8]| -> Result<u64, Errno> {
        *top -= b.len() as u64;
        mm.write(*top, b)?;
        Ok(*top)
    };
    let mut cstr = |top: &mut u64, s: &str| -> Result<u64, Errno> {
        let mut v = Vec::from(s.as_bytes());
        v.push(0);
        push_bytes(top, &v)
    };
    let exec_p = cstr(&mut top, execfn)?;
    let mut env_p = Vec::new();
    for e in envp.iter().rev() {
        env_p.push(cstr(&mut top, e)?);
    }
    env_p.reverse();
    let mut arg_p = Vec::new();
    for a in argv.iter().rev() {
        arg_p.push(cstr(&mut top, a)?);
    }
    arg_p.reverse();
    let plat = cstr(&mut top, "aarch64")?;
    let mut rnd = [0u8; 16];
    crate::rng::fill(&mut rnd);
    let rnd_p = push_bytes(&mut top, &rnd)?;
    top &= !15;
    top -= crate::hardening::aslr_sp_slide(); // the initial sp is not a fixed distance below the strings either
    let (hw, hw2) = crate::cpu::hwcap();
    let mut aux: Vec<(u64, u64)> = alloc::vec![
        (3, main.phdr),
        (4, main.phent),
        (5, main.phnum),
        (6, 4096),
        (7, interp_base),
        (8, 0),
        (9, main.entry),
        (11, proc.uid.load(Ordering::Relaxed) as u64),
        (12, plan.euid as u64),
        (13, proc.gid.load(Ordering::Relaxed) as u64),
        (14, plan.egid as u64),
        (15, plat),
        (16, hw),
        (17, 100),
        (23, plan.secure as u64), // AT_SECURE
        (25, rnd_p),
        (26, hw2),
        (31, exec_p),
        (51, 4096 * 2),
        (0, 0),
    ];
    let words = 1 + argv.len() + 1 + envp.len() + 1 + aux.len() * 2;
    top -= (words * 8) as u64;
    top &= !15;
    let sp = top;
    let mut v: Vec<u64> = Vec::with_capacity(words);
    v.push(argv.len() as u64);
    v.extend(arg_p);
    v.push(0);
    v.extend(env_p);
    v.push(0);
    for (k, val) in aux.drain(..) {
        v.push(k);
        v.push(val);
    }
    let mut bytes = Vec::with_capacity(v.len() * 8);
    for w in v {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mm.write(sp, &bytes)?;
    Ok(sp)
}
