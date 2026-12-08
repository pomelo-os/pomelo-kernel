// SPDX-License-Identifier: GPL-2.0-only
//! VFS-lite: /dev/{console,null,zero,random,audit}, /pipe/NAME (named pipes) and a flat RAM file system for every other
//! path (max 8 files x 512 bytes).  Permissions use cred-core's `perm::class_bits` / `dac_extra` with the caller's credentials.
use crate::errno::*;
use crate::ipc;
use crate::sec::{self, Ev};
use crate::sync::Spinlock;
use crate::task::{Cred, Fd, NFD, Task};
use alloc::vec::Vec;
use cred_core::caps::Cap;
use cred_core::perm;

pub const NFILES: usize = 8;
pub const FILE_MAX: usize = 512;
const FILES_PER_UID: usize = 4;

struct File {
    used: bool,
    name: [u8; 16],
    uid: u32,
    gid: u32,
    mode: u32,
    data: Vec<u8>,
}
const F0: File = File { used: false, name: [0; 16], uid: 0, gid: 0, mode: 0, data: Vec::new() };
static FS: Spinlock<[File; NFILES]> = Spinlock::new([F0; NFILES]);

/// Console input ring, filled from the timer tick (no UART interrupts in this port yet).
struct Rx {
    buf: [u8; 64],
    head: usize,
    len: usize,
}
static RX: Spinlock<Rx> = Spinlock::new(Rx { buf: [0; 64], head: 0, len: 0 });
static RX_WQ: crate::sched::WaitQueue = crate::sched::WaitQueue::new();
pub fn poll_console() {
    let mut any = false;
    while let Some(c) = crate::chip::console_getc() {
        let mut r = RX.lock();
        if r.len < 64 {
            let i = (r.head + r.len) % 64;
            r.buf[i] = c;
            r.len += 1;
            any = true;
        }
    }
    if any {
        RX_WQ.wake_all();
    }
}

/// May `c` access an object with this owner/mode?  `want`: 4 read, 2 write.
fn allowed(c: &Cred, fuid: u32, fgid: u32, mode: u32, want: u32) -> bool {
    let cls = perm::class_bits(mode, c.uid, c.gid, || false, fuid, fgid);
    let extra = perm::dac_extra(mode & 0o7777, c.caps.has(Cap::DacOverride), c.caps.has(Cap::DacReadSearch));
    (cls | extra) & want == want
}

fn alloc_fd(t: &mut Task, fd: Fd) -> Result<usize, Errno> {
    let i = t.fds.iter().position(|f| *f == Fd::None).ok_or(EMFILE)?;
    t.fds[i] = fd;
    Ok(i)
}

pub fn open(t: &mut Task, path: &[u8], flags: usize) -> Result<usize, Errno> {
    use crate::abi::*;
    let acc = flags & 3;
    if acc > 2 {
        return Err(EINVAL);
    }
    let want = match acc {
        O_RDONLY => 4,
        O_WRONLY => 2,
        _ => 6,
    };
    let cred = t.cred;
    // ---- storage (BEGIN) ----
    if let Some(r) = crate::storage::open(t, path, flags) {
        let fd = r?;
        return alloc_fd(t, fd).inspect_err(|_| {
            if let Fd::Stor(s) = fd {
                crate::storage::close(s)
            }
        });
    }
    // ---- storage (END) ----
    let denied = |t: &Task| {
        sec::audit(Ev::Denied, t.pid, 1, 0);
        EACCES
    };
    if let Some(dev) = path.strip_prefix(b"/dev/") {
        let (fd, mode, ouid) = match dev {
            b"console" => (Fd::Console, 0o666, 0),
            b"null" => (Fd::Null, 0o666, 0),
            b"zero" => (Fd::Zero, 0o666, 0),
            b"random" => (Fd::Random, 0o444, 0),
            b"audit" => (Fd::Audit, 0o400, 0),
            _ => return Err(ENOENT),
        };
        if !allowed(&cred, ouid, 0, mode, want) {
            return Err(denied(t));
        }
        return alloc_fd(t, fd);
    }
    if let Some(name) = path.strip_prefix(b"/pipe/") {
        if name.is_empty() || name.len() > 16 {
            return Err(EINVAL);
        }
        if acc == O_RDWR {
            return Err(EINVAL);
        }
        let w = acc == O_WRONLY;
        let slot = ipc::pipe_open(Some(name), w)?;
        return alloc_fd(t, if w { Fd::PipeW(slot) } else { Fd::PipeR(slot) }).inspect_err(|_| ipc::pipe_close(slot, w));
    }
    // RAM fs
    let name = path.strip_prefix(b"/").unwrap_or(path);
    if name.is_empty() || name.len() > 16 || name.contains(&b'/') {
        return Err(EINVAL);
    }
    let mut fs = FS.lock();
    let ino = match fs.iter().position(|f| f.used && f.name[..name.len()] == *name && f.name[name.len()..].iter().all(|&c| c == 0)) {
        Some(i) => {
            if !allowed(&cred, fs[i].uid, fs[i].gid, fs[i].mode, want) {
                drop(fs);
                return Err(denied(t));
            }
            if flags & O_TRUNC != 0 && want & 2 != 0 {
                fs[i].data.clear();
            }
            i
        }
        None => {
            if flags & O_CREAT == 0 {
                return Err(ENOENT);
            }
            let mine = fs.iter().filter(|f| f.used && f.uid == cred.uid).count();
            if mine >= FILES_PER_UID && cred.uid != 0 {
                sec::audit(Ev::Limit, t.pid, 4, cred.uid);
                return Err(ENOSPC);
            }
            let i = fs.iter().position(|f| !f.used).ok_or(ENOSPC)?;
            fs[i] = File { used: true, name: [0; 16], uid: cred.uid, gid: cred.gid, mode: 0o644, data: Vec::new() };
            fs[i].name[..name.len()].copy_from_slice(name);
            i
        }
    };
    drop(fs);
    alloc_fd(t, Fd::File { ino: ino as u8, pos: 0, flags: flags as u8 })
}

pub fn unlink(t: &Task, path: &[u8]) -> Result<(), Errno> {
    // ---- storage (BEGIN) ----
    if let Some(r) = crate::storage::unlink(t, path) {
        return r;
    }
    // ---- storage (END) ----
    let name = path.strip_prefix(b"/").unwrap_or(path);
    let mut fs = FS.lock();
    let i = fs.iter().position(|f| f.used && f.name[..name.len().min(16)] == name[..name.len().min(16)] && f.name[name.len().min(16)..].iter().all(|&c| c == 0)).ok_or(ENOENT)?;
    if fs[i].uid != t.cred.uid && !t.cred.caps.has(Cap::Fowner) {
        sec::audit(Ev::Denied, t.pid, 2, 0);
        return Err(EPERM);
    }
    fs[i] = F0;
    Ok(())
}

pub fn pipe_pair(t: &mut Task) -> Result<(usize, usize), Errno> {
    let r = ipc::pipe_open(None, false)?;
    // second end of the same slot
    let g = crate::csr::irq_save();
    let w = {
        // reopen as writer: anonymous slots have no name, bump the writer count through the named path is impossible; use close/open pairing
        ipc::pipe_attach(r, true)
    };
    crate::csr::irq_restore(g);
    let a = alloc_fd(t, Fd::PipeR(r));
    let b = alloc_fd(t, Fd::PipeW(w));
    match (a, b) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        (a, b) => {
            if let Ok(a) = a {
                t.fds[a] = Fd::None;
            }
            if let Ok(b) = b {
                t.fds[b] = Fd::None;
            }
            ipc::pipe_close(r, false);
            ipc::pipe_close(r, true);
            Err(EMFILE)
        }
    }
}

pub fn close_fd(fd: &mut Fd) {
    match core::mem::replace(fd, Fd::None) {
        Fd::PipeR(i) => ipc::pipe_close(i, false),
        Fd::PipeW(i) => ipc::pipe_close(i, true),
        // ---- storage (BEGIN) ----
        Fd::Stor(i) => crate::storage::close(i),
        // ---- storage (END) ----
        _ => {}
    }
}

pub fn close(t: &mut Task, n: usize) -> Result<(), Errno> {
    if n >= NFD || t.fds[n] == Fd::None {
        return Err(EBADF);
    }
    close_fd(&mut t.fds[n]);
    Ok(())
}

const CHUNK: usize = 64;

pub fn write(t: &mut Task, n: usize, buf: usize, len: usize) -> Result<usize, Errno> {
    if n >= NFD {
        return Err(EBADF);
    }
    let fd = t.fds[n];
    let mut done = 0;
    let mut tmp = [0u8; CHUNK];
    crate::uaccess::check(t, buf, len, crate::pmp::R)?;
    // ---- storage (BEGIN) ----
    if let Fd::Stor(s) = fd {
        return crate::storage::write(t, s, buf, len);
    }
    // ---- storage (END) ----
    while done < len {
        let c = (len - done).min(CHUNK);
        crate::uaccess::copy_from_user(t, &mut tmp[..c], buf + done)?;
        let k = match fd {
            Fd::Console => {
                crate::console::write_bytes(&tmp[..c]);
                c
            }
            Fd::Null | Fd::Zero | Fd::Random => c,
            Fd::PipeW(i) => ipc::pipe_write(i, &tmp[..c])?,
            Fd::File { ino, pos, flags } => {
                if flags as usize & 3 == 0 {
                    return Err(EBADF);
                }
                let mut fs = FS.lock();
                let f = &mut fs[ino as usize];
                let p = if flags as usize & crate::abi::O_APPEND != 0 { f.data.len() } else { pos as usize };
                if p + c > FILE_MAX {
                    if done > 0 {
                        break;
                    }
                    return Err(EFBIG);
                }
                if f.data.len() < p + c {
                    f.data.try_reserve(p + c - f.data.len()).map_err(|_| ENOMEM)?;
                    f.data.resize(p + c, 0);
                }
                f.data[p..p + c].copy_from_slice(&tmp[..c]);
                drop(fs);
                t.fds[n] = Fd::File { ino, pos: (p + c) as u16, flags };
                c
            }
            _ => return Err(EBADF),
        };
        done += k;
        if k < c {
            break;
        }
    }
    Ok(done)
}

pub fn read(t: &mut Task, n: usize, buf: usize, len: usize) -> Result<usize, Errno> {
    if n >= NFD {
        return Err(EBADF);
    }
    crate::uaccess::check(t, buf, len, crate::pmp::W)?;
    let fd = t.fds[n];
    let mut tmp = [0u8; CHUNK];
    match fd {
        // ---- storage (BEGIN) ----
        Fd::Stor(s) => crate::storage::read(t, s, buf, len),
        // ---- storage (END) ----
        Fd::Audit => {
            let mut text: Vec<u8> = Vec::new();
            text.try_reserve(3072).map_err(|_| ENOMEM)?;
            text.resize(3072, 0);
            let k = sec::audit_text(&mut text);
            let k = k.min(len);
            crate::uaccess::copy_to_user(t, buf, &text[..k])?;
            Ok(k)
        }
        Fd::Null => Ok(0),
        Fd::Console => {
            if len == 0 {
                return Ok(0);
            }
            let c = len.min(CHUNK);
            let k = RX_WQ.wait_until(None, || {
                let mut r = RX.lock();
                if r.len == 0 {
                    return None;
                }
                let k = c.min(r.len);
                for i in 0..k {
                    tmp[i] = r.buf[(r.head + i) % 64];
                }
                r.head = (r.head + k) % 64;
                r.len -= k;
                Some(k)
            })?;
            crate::uaccess::copy_to_user(t, buf, &tmp[..k])?;
            Ok(k)
        }
        Fd::Zero | Fd::Random => {
            let mut done = 0;
            while done < len {
                let c = (len - done).min(CHUNK);
                if fd == Fd::Zero { tmp[..c].fill(0) } else { sec::rng::fill(&mut tmp[..c]) }
                crate::uaccess::copy_to_user(t, buf + done, &tmp[..c])?;
                done += c;
            }
            Ok(done)
        }
        Fd::PipeR(i) => {
            let c = len.min(CHUNK);
            if c == 0 {
                return Ok(0);
            }
            let k = ipc::pipe_read(i, &mut tmp[..c])?;
            crate::uaccess::copy_to_user(t, buf, &tmp[..k])?;
            Ok(k)
        }
        Fd::File { ino, pos, flags } => {
            if flags as usize & 3 == 1 {
                return Err(EBADF);
            }
            let mut done = 0;
            let mut p = pos as usize;
            while done < len {
                let k = {
                    let fs = FS.lock();
                    let d = &fs[ino as usize].data;
                    if p >= d.len() {
                        0
                    } else {
                        let k = (len - done).min(CHUNK).min(d.len() - p);
                        tmp[..k].copy_from_slice(&d[p..p + k]);
                        k
                    }
                };
                if k == 0 {
                    break;
                }
                crate::uaccess::copy_to_user(t, buf + done, &tmp[..k])?;
                done += k;
                p += k;
            }
            t.fds[n] = Fd::File { ino, pos: p as u16, flags };
            Ok(done)
        }
        _ => Err(EBADF),
    }
}
