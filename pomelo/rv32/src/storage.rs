// SPDX-License-Identifier: GPL-2.0-only
//! Storage glue of the rv32 kernel: block device registry (root only), the mounts `/flash` (NOR) and `/sd` (SD card), an open-file
//! table behind `Fd::Stor`, and the hooks `vfs.rs` calls.  The engines live in the `pomelo-stor` crate (docs/RV32-STORAGE.md).
//!
//! Permission model (cred-core, as the RAM fs in vfs.rs):
//!  * `/dev/blk0..3` raw block devices: root only (`allowed()` on a 0600 root object; non-root gets EACCES and a `Denied` audit
//!    record, code 20).  Raw writes to a device that a file system is mounted on: EBUSY; to a write-protected device: EROFS.
//!  * `/flash/NAME`, `/sd/NAME`: files carry owner/group/mode (created 0644 by the creator).  Creating a file needs write permission on
//!    the mount "directory" (`/flash` is 0755 root: only root creates; `/sd` is 0777: everybody, at most 4 files per non-root uid, code 21
//!    on denial).  unlink/rename need ownership or CAP_FOWNER (EPERM, code 22).
//! Locking: one `Spinlock` (interrupts masked) around all storage state.  Consequence on the single-hart kernel: a storage call is not
//! preemptible; worst case latency = one NOR sector erase (45 ms typical, up to 400 ms) or one SD block write (up to 250 ms by spec).
//! Writes are buffered per open file (one PFS record, 512 B) and become durable at `fsync`, when the buffer fills, or at close
//! (best effort: a failing flush at close is not reported).  A power cut loses the unflushed tail, never corrupts older data.
use crate::abi::*;
use crate::errno::*;
use crate::sec::{self, Ev};
use crate::sync::Spinlock;
use crate::task::{Cred, Fd, Task};
use alloc::boxed::Box;
use alloc::vec::Vec;
use cred_core::caps::Cap;
use cred_core::perm;
use pomelo_stor::blk::{BlkError, BlockDev, Registry};
use pomelo_stor::nor_blk::DynNor;
use pomelo_stor::pfs::{self, Pfs};

pub const NOPEN: usize = 8;
const FILES_PER_UID: usize = 4;
const CHUNK: usize = 64;

pub fn blk_errno(e: BlkError) -> Errno {
    match e {
        BlkError::Io | BlkError::Crc | BlkError::Corrupt => EIO,
        BlkError::Timeout => ETIMEDOUT,
        BlkError::NoMedia => ENODEV,
        BlkError::WriteProtected => EROFS,
        BlkError::OutOfRange | BlkError::Unaligned => EINVAL,
        BlkError::Unsupported => EOPNOTSUPP,
        BlkError::NoSpace | BlkError::Full => ENOSPC,
        BlkError::Busy => EBUSY,
    }
}
pub fn nor_errno(e: nor_core::Error) -> Errno {
    use nor_core::Error as E;
    match e {
        E::NoSpace => ENOSPC,
        E::NotFound => ENOENT,
        E::Busy => EEXIST,
        E::InvalidArg | E::OutOfBounds | E::Unaligned => EINVAL,
        E::WriteProtected => EROFS,
        E::Timeout => ETIMEDOUT,
        E::NoDevice | E::PowerLoss => ENODEV,
        E::Unsupported => EOPNOTSUPP,
        E::Overflow => EFBIG,
        _ => EIO,
    }
}

pub struct Mount {
    pub fs: Pfs<DynNor>,
    pub dir_uid: u32,
    pub dir_gid: u32,
    pub dir_mode: u32,
    /// Files a non-root uid may own here (0 = unlimited).
    pub per_uid: usize,
    /// Registry index of the device the fs lives on (raw writes are refused while mounted).
    pub dev: Option<usize>,
}

enum Slot {
    Free,
    File { mount: u8, id: u32, pos: u32, flags: u8, wstart: u32, wbuf: Vec<u8>, stale: bool },
    Raw { dev: u8, pos: u64, write: bool },
}

// SAFETY: Storage holds non-Send trait objects (Rc handles to the flash models); it is only reached through the STOR spinlock
// (interrupts masked, one hart in this kernel; the handles are never given to another context).
unsafe impl Send for Storage {}
pub struct Storage {
    pub reg: Registry,
    pub mounts: [Option<Mount>; 2],
    slots: [Slot; NOPEN],
    pub stack_max: usize,
}

pub static STOR: Spinlock<Option<Storage>> = Spinlock::new(None);
static INIT_FAILED: Spinlock<bool> = Spinlock::new(false);

const SLOT0: Slot = Slot::Free;

impl Storage {
    pub fn new(reg: Registry, mounts: [Option<Mount>; 2]) -> Storage {
        Storage { reg, mounts, slots: [SLOT0; NOPEN], stack_max: 0 }
    }
    fn free_slot(&self) -> Option<usize> {
        self.slots.iter().position(|s| matches!(s, Slot::Free))
    }
    fn flush_slot(&mut self, i: usize) -> Result<(), Errno> {
        let Slot::File { mount, id, wstart, wbuf, stale, .. } = &mut self.slots[i] else { return Ok(()) };
        if wbuf.is_empty() {
            return Ok(());
        }
        let data = core::mem::take(wbuf);
        if *stale {
            return Err(EBADF);
        }
        let (mi, id, off) = (*mount as usize, *id, *wstart);
        let m = self.mounts[mi].as_mut().ok_or(ENODEV)?;
        let r = m.fs.write(id, off, &data);
        let n = data.len();
        // give the (emptied) allocation back to the slot: no per-flush heap churn
        if let Slot::File { wbuf, wstart, .. } = &mut self.slots[i] {
            let mut d = data;
            d.clear();
            *wbuf = d;
            match &r {
                Ok(k) => *wstart = off + *k as u32,
                Err(_) => {}
            }
        }
        match r {
            Ok(k) if k == n => Ok(()),
            Ok(_) => Err(ENOSPC),
            Err(e) => Err(nor_errno(e)),
        }
    }
    /// Flush every open file of (mount, id) so a reader sees what writers wrote.
    fn flush_file(&mut self, mount: u8, id: u32) {
        for i in 0..NOPEN {
            if matches!(&self.slots[i], Slot::File { mount: m, id: f, .. } if *m == mount && *f == id) {
                let _ = self.flush_slot(i);
            }
        }
    }
    fn mark_stale(&mut self, mount: u8, id: u32) {
        for s in self.slots.iter_mut() {
            if let Slot::File { mount: m, id: f, stale, .. } = s {
                if *m == mount && *f == id {
                    *stale = true;
                }
            }
        }
    }
}

fn allowed(c: &Cred, fuid: u32, fgid: u32, mode: u32, want: u32) -> bool {
    let cls = perm::class_bits(mode, c.uid, c.gid, || false, fuid, fgid);
    let extra = perm::dac_extra(mode & 0o7777, c.caps.has(Cap::DacOverride), c.caps.has(Cap::DacReadSearch));
    (cls | extra) & want == want
}

// ------------------------------------------------------------------------------------------------ boot-time setup

/// Kernel-stack high-water probe (3 KiB stacks): paints the unused part of the caller's kstack at syscall entry, and on exit records
/// the deepest byte touched.  Reported through INFO_STOR_STACK_MAX; the QEMU tests assert it stays well below KSTACK.
static STACK_MAX: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// Per operation (open, read, write, unlink, rename, ctl): INFO_STOR_STACK_OP + index.
static STACK_OP: [core::sync::atomic::AtomicUsize; 6] = [const { core::sync::atomic::AtomicUsize::new(0) }; 6];
struct Probe {
    base: usize,
    lo: usize,
    op: usize,
}
impl Probe {
    fn new(t: &Task, op: usize) -> Probe {
        let here = 0u32;
        let sp = core::ptr::addr_of!(here) as usize & !3;
        let base = t.kstack + 4; // word 0 is the overflow canary
        let lo = sp.saturating_sub(96); // keep clear of our own frame
        if t.kstack == 0 || lo <= base || lo > t.kstack + crate::task::KSTACK {
            return Probe { base: 0, lo: 0, op };
        }
        let mut a = base;
        while a < lo {
            // SAFETY: [kstack+4, sp-96) is the unused part of this task's own kernel stack (idle's boot stack has kstack != this range
            // and is excluded by the bound check above only when out of range; the boot stack is also plain RAM).
            unsafe { (a as *mut u32).write_volatile(0xA5A5_A5A5) };
            a += 4;
        }
        Probe { base, lo, op }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if self.lo == 0 {
            return;
        }
        let mut a = self.base;
        // SAFETY: same range as in new().
        while a < self.lo && unsafe { (a as *const u32).read_volatile() } == 0xA5A5_A5A5 {
            a += 4;
        }
        let used = (self.base - 4 + crate::task::KSTACK).saturating_sub(a);
        if used > STACK_MAX.load(core::sync::atomic::Ordering::Relaxed) {
            STACK_MAX.store(used, core::sync::atomic::Ordering::Relaxed);
        }
        if used > STACK_OP[self.op].load(core::sync::atomic::Ordering::Relaxed) {
            STACK_OP[self.op].store(used, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Install the storage (a board's `init` calls this once with its devices and mounts).
pub fn install(s: Storage) {
    *STOR.lock() = Some(s);
}

#[cfg(feature = "chip-qemu-virt")]
mod qemu_board {
    //! The QEMU "board": a 1 MiB NOR model in unused QEMU RAM (stand-in for what PSRAM would be), the 4 MiB ESP partition table the
    //! host tests use, and a 32 KiB mock SD card.  Provisioned on first use (QEMU RAM is zero at boot, a flash is not).
    use super::*;
    use nor_part::table::{Entry, SUB_APP_OTA_MIN, SUB_DATA_OTA, TYPE_APP, TYPE_DATA, Table};
    use pomelo_stor::blk::{Cached, Policy, SharedBlk};
    use pomelo_stor::mock::MockSd;
    use pomelo_stor::nor_blk::{BlkNor, NorSystem};
    use pomelo_stor::pfs::Config;
    use pomelo_stor::ramnor::RamNor;
    use pomelo_stor::sd::SdBlk;

    pub const WINDOW: usize = 0x8010_0000;
    pub const WINDOW_LEN: usize = 1 << 20;
    pub struct Window(&'static mut [u8]);
    impl AsRef<[u8]> for Window {
        fn as_ref(&self) -> &[u8] {
            self.0
        }
    }
    impl AsMut<[u8]> for Window {
        fn as_mut(&mut self) -> &mut [u8] {
            self.0
        }
    }
    pub type QNor = RamNor<Window>;

    pub fn table() -> Table {
        let mut t = Table::new();
        let _ = t.push(Entry::new("otadata", TYPE_DATA, SUB_DATA_OTA, 0xd000, 0x2000, 0));
        let _ = t.push(Entry::new("ota_0", TYPE_APP, SUB_APP_OTA_MIN, 0x10000, 0x20000, 0));
        let _ = t.push(Entry::new("ota_1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0x30000, 0x20000, 0));
        let _ = t.push(Entry::new("pomelo", TYPE_DATA, 0x40, 0x50000, 0x40000, 0));
        let _ = t.push(Entry::new("nvs", TYPE_DATA, 2, 0x90000, 0x10000, 0));
        t
    }

    /// A blank chip with the partition table flashed (what an esptool run would have done).
    pub fn provision() -> Result<QNor, Errno> {
        // SAFETY: WINDOW..WINDOW+1 MiB is plain RAM of the QEMU machine (-m 8M: 0x80000000..0x80800000) above the linked image
        // (ends 0x80040000, heap included) and below the end of RAM; nothing else in this kernel uses it.
        let mem = unsafe { core::slice::from_raw_parts_mut(WINDOW as *mut u8, WINDOW_LEN) };
        let mut n = RamNor::new(Window(mem), 4096);
        n.blank();
        let mut raw = [0u8; nor_part::table::TABLE_LEN];
        table().to_bytes(&mut raw);
        use nor_core::NorFlash;
        n.program(nor_part::table::TABLE_OFFSET, &raw).map_err(nor_errno)?;
        Ok(n)
    }

    pub fn build() -> Result<Storage, Errno> {
        let sys = NorSystem::open(provision()?, false).map_err(|_| EIO)?;
        let mut reg = Registry::new();
        let pomelo = sys.block_dev("pomelo", true).map_err(|_| EIO)?;
        let d0 = reg.register("pomelo", Box::new(pomelo)).map_err(blk_errno)?;
        for n in ["ota_0", "ota_1"] {
            let d = sys.block_dev(n, false).map_err(|_| EIO)?;
            reg.register(n, Box::new(d)).map_err(blk_errno)?;
        }
        let card = MockSd::sdsc(32 * 1024);
        let sd = SdBlk::init(card).map_err(|_| ENODEV)?;
        let shared = SharedBlk::new(Box::new(Cached::new(sd, 4, Policy::WriteThrough)));
        let d3 = reg.register("sd0", Box::new(shared.clone())).map_err(blk_errno)?;
        let fcfg = Config { base: 0, sectors: 64, max_files: 16, max_extents: 512, page: 512 };
        let region = sys.region("pomelo", true).map_err(|_| EIO)?;
        let flash_fs = Pfs::mount(DynNor(Box::new(region)), fcfg).map_err(nor_errno)?;
        let scfg = Config { base: 0, sectors: 8, max_files: 8, max_extents: 128, page: 512 };
        let mut bn = BlkNor::new(shared, 4096).map_err(blk_errno)?;
        Pfs::format(&mut bn, scfg).map_err(nor_errno)?; // test card: provision a file system (never done on a real card)
        let sd_fs = Pfs::mount(DynNor(Box::new(bn)), scfg).map_err(nor_errno)?;
        Ok(Storage::new(
            reg,
            [
                Some(Mount { fs: flash_fs, dir_uid: 0, dir_gid: 0, dir_mode: 0o755, per_uid: 0, dev: Some(d0) }),
                Some(Mount { fs: sd_fs, dir_uid: 0, dir_gid: 0, dir_mode: 0o777, per_uid: FILES_PER_UID, dev: Some(d3) }),
            ],
        ))
    }
}


/// Bring-up (partition table, two mounts with recovery scan) is far deeper than a 3 KiB kernel stack (the same code measured 20+ KiB in
/// the host/QEMU self tests), so it runs on a temporary heap block.  Callers hold the STOR spinlock = interrupts are masked, so no trap
/// can arrive while sp points outside the task's own kernel stack.  Steady-state syscalls never use this (see `Probe`).
fn on_big_stack<F: FnOnce() -> R, R>(f: F) -> R {
    const BIG: usize = 48 * 1024;
    struct Job<F, R> {
        f: Option<F>,
        r: Option<R>,
    }
    extern "C" fn tramp<F: FnOnce() -> R, R>(p: *mut Job<F, R>) {
        // SAFETY: `p` is the live Job on the caller's frame, passed by on_big_stack below.
        let j = unsafe { &mut *p };
        if let Some(f) = j.f.take() {
            j.r = Some(f());
        }
    }
    let mut stack: Vec<u8> = Vec::new();
    stack.try_reserve_exact(BIG).expect("storage bring-up stack");
    let top = (stack.as_mut_ptr() as usize + BIG) & !15;
    let mut job = Job { f: Some(f), r: None };
    let entry = tramp::<F, R> as extern "C" fn(*mut Job<F, R>) as usize;
    // SAFETY: top is the end of a live BIG-byte heap block; the callee returns normally; old sp is kept on the new stack and restored;
    // all caller-saved registers are declared clobbered.
    unsafe {
        core::arch::asm!(
            "mv t0, sp", "mv sp, {top}", "addi sp, sp, -16", "sw t0, 0(sp)", "jalr {e}", "lw sp, 0(sp)",
            top = in(reg) top, e = in(reg) entry, in("a0") &mut job as *mut Job<F, R>, out("t0") _, clobber_abi("C"),
        );
    }
    drop(stack);
    job.r.expect("bring-up ran")
}

/// Lazy bring-up: the first storage path that is used builds the board's devices (QEMU: the model board).  Other chips: none.
fn ensure(g: &mut Option<Storage>) -> Result<&mut Storage, Errno> {
    if g.is_none() {
        #[cfg(feature = "chip-qemu-virt")]
        {
            if *INIT_FAILED.lock() {
                return Err(ENODEV);
            }
            match on_big_stack(qemu_board::build) {
                Ok(s) => *g = Some(s),
                Err(e) => {
                    *INIT_FAILED.lock() = true;
                    return Err(e);
                }
            }
        }
        #[cfg(not(feature = "chip-qemu-virt"))]
        return Err(ENODEV);
    }
    g.as_mut().ok_or(ENODEV)
}

// ------------------------------------------------------------------------------------------------ vfs hooks

enum Route<'a> {
    File(usize, &'a [u8]),
    Dir,
    Raw(usize),
}

fn route(path: &[u8]) -> Option<Route<'_>> {
    if path == b"/flash" || path == b"/sd" {
        return Some(Route::Dir);
    }
    if let Some(n) = path.strip_prefix(b"/flash/") {
        return Some(Route::File(0, n));
    }
    if let Some(n) = path.strip_prefix(b"/sd/") {
        return Some(Route::File(1, n));
    }
    if let Some(n) = path.strip_prefix(b"/dev/blk") {
        if n.len() == 1 && n[0].is_ascii_digit() {
            return Some(Route::Raw((n[0] - b'0') as usize));
        }
    }
    None
}

fn denied(t: &Task, code: u32) -> Errno {
    sec::audit(Ev::Denied, t.pid, code, 0);
    EACCES
}

/// `open(2)` for paths that belong to storage.  `None` = not ours.
#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn open(t: &Task, path: &[u8], flags: usize) -> Option<Result<Fd, Errno>> {
    let _probe = Probe::new(t, 0);
    let r = route(path)?;
    Some(open_inner(t, r, flags))
}

#[inline(never)]
fn open_inner(t: &Task, r: Route<'_>, flags: usize) -> Result<Fd, Errno> {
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
    let mut g = STOR.lock();
    // raw devices are decided before anything is built: a non-root caller never triggers device bring-up
    if let Route::Raw(d) = r {
        if !allowed(&cred, 0, 0, 0o600, want) {
            return Err(denied(t, 20));
        }
        let st = ensure(&mut g)?;
        let info = st.reg.info(d).ok_or(ENODEV)?;
        if want & 2 != 0 {
            if info.write_protected {
                return Err(EROFS);
            }
            if st.mounts.iter().flatten().any(|m| m.dev == Some(d)) {
                return Err(EBUSY);
            }
        }
        let i = st.free_slot().ok_or(EMFILE)?;
        st.slots[i] = Slot::Raw { dev: d as u8, pos: 0, write: want & 2 != 0 };
        return Ok(Fd::Stor(i as u8));
    }
    let Route::File(mi, name) = r else { return Err(EISDIR) };
    let st = ensure(&mut g)?;
    let i = st.free_slot().ok_or(EMFILE)?;
    let m = st.mounts[mi].as_mut().ok_or(ENODEV)?;
    if name.is_empty() || name.len() > pfs::NAME_MAX || !pfs::valid_name(name) {
        return Err(if name.len() > pfs::NAME_MAX { ENAMETOOLONG } else { EINVAL });
    }
    let wp = m.fs.read_only() || m.dev.and_then(|d| st.reg.info(d)).is_some_and(|i| i.write_protected);
    let m = st.mounts[mi].as_mut().ok_or(ENODEV)?;
    let id = match m.fs.lookup(name) {
        Some(fi) => {
            if !allowed(&cred, fi.uid, fi.gid, fi.mode as u32, want) {
                return Err(denied(t, 23));
            }
            if want & 2 != 0 && wp {
                return Err(EROFS);
            }
            if flags & O_TRUNC != 0 && want & 2 != 0 {
                m.fs.truncate(fi.id).map_err(nor_errno)?;
            }
            fi.id
        }
        None => {
            if flags & O_CREAT == 0 {
                return Err(ENOENT);
            }
            if !allowed(&cred, m.dir_uid, m.dir_gid, m.dir_mode, 2) {
                return Err(denied(t, 21));
            }
            if wp {
                return Err(EROFS);
            }
            if m.per_uid != 0 && cred.uid != 0 {
                let mut mine = 0;
                m.fs.list(|f| mine += (f.uid == cred.uid) as usize);
                if mine >= m.per_uid {
                    sec::audit(Ev::Limit, t.pid, 6, cred.uid);
                    return Err(ENOSPC);
                }
            }
            m.fs.create(name, cred.uid, cred.gid, 0o644).map_err(nor_errno)?
        }
    };
    st.slots[i] = Slot::File { mount: mi as u8, id, pos: 0, flags: flags as u8, wstart: 0, wbuf: Vec::new(), stale: false };
    Ok(Fd::Stor(i as u8))
}

/// Close hook (`vfs::close_fd`): flushes pending writes (best effort) and frees the slot.
#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn close(slot: u8) {
    let mut g = STOR.lock();
    let Some(st) = g.as_mut() else { return };
    let i = slot as usize;
    if i >= NOPEN {
        return;
    }
    let _ = st.flush_slot(i);
    st.slots[i] = Slot::Free;
}

#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn write(t: &mut Task, slot: u8, buf: usize, len: usize) -> Result<usize, Errno> {
    let _probe = Probe::new(t, 2);
    let mut g = STOR.lock();
    let st = g.as_mut().ok_or(EBADF)?;
    let i = slot as usize;
    if i >= NOPEN {
        return Err(EBADF);
    }
    let mut tmp = [0u8; CHUNK];
    let mut done = 0;
    match &st.slots[i] {
        Slot::File { .. } => {
            while done < len {
                let c = (len - done).min(CHUNK);
                crate::uaccess::copy_from_user(t, &mut tmp[..c], buf + done)?;
                let (mount, id, page) = {
                    let Slot::File { mount, id, flags, stale, .. } = &st.slots[i] else { return Err(EBADF) };
                    if *flags as usize & 3 == O_RDONLY || *stale {
                        return Err(EBADF);
                    }
                    let m = st.mounts[*mount as usize].as_ref().ok_or(ENODEV)?;
                    (*mount, *id, m.fs.config().page as usize)
                };
                let size = st.mounts[mount as usize].as_ref().and_then(|m| m.fs.info_id(id)).map(|f| f.size).ok_or(EBADF)?;
                // a write that does not continue the buffered run makes the buffer go out first
                let discontinuous = {
                    let Slot::File { pos, flags, wstart, wbuf, .. } = &st.slots[i] else { return Err(EBADF) };
                    let pend = *wstart + wbuf.len() as u32;
                    let p = if *flags as usize & O_APPEND != 0 { size.max(pend) } else { *pos };
                    !wbuf.is_empty() && p != pend
                };
                if discontinuous {
                    if let Err(e) = st.flush_slot(i) {
                        return if done > 0 { Ok(done) } else { Err(e) };
                    }
                }
                let Slot::File { pos, flags, wstart, wbuf, .. } = &mut st.slots[i] else { return Err(EBADF) };
                let p = if *flags as usize & O_APPEND != 0 { size.max(*wstart + wbuf.len() as u32) } else { *pos };
                if wbuf.is_empty() {
                    *wstart = p;
                    wbuf.try_reserve(page).map_err(|_| ENOMEM)?;
                }
                wbuf.extend_from_slice(&tmp[..c]);
                *pos = p + c as u32;
                let full = wbuf.len() >= page;
                done += c;
                if full {
                    if let Err(e) = st.flush_slot(i) {
                        return if done > c { Ok(done - c) } else { Err(e) };
                    }
                }
            }
            Ok(done)
        }
        Slot::Raw { dev, pos, write } => {
            if !*write {
                return Err(EBADF);
            }
            let (dev, mut pos) = (*dev as usize, *pos);
            let info = st.reg.info(dev).ok_or(ENODEV)?;
            let ss = info.sector_size as usize;
            if pos % ss as u64 != 0 || len % ss != 0 {
                return Err(EINVAL);
            }
            let mut sec: Vec<u8> = Vec::new();
            sec.try_reserve_exact(ss).map_err(|_| ENOMEM)?;
            sec.resize(ss, 0);
            while done < len {
                let mut k = 0;
                while k < ss {
                    let c = (ss - k).min(CHUNK);
                    crate::uaccess::copy_from_user(t, &mut sec[k..k + c], buf + done + k)?;
                    k += c;
                }
                if let Err(e) = st.reg.write(dev, pos / ss as u64, &sec) {
                    return if done > 0 { Ok(done) } else { Err(blk_errno(e)) };
                }
                done += ss;
                pos += ss as u64;
                if let Slot::Raw { pos: p, .. } = &mut st.slots[i] {
                    *p = pos;
                }
            }
            Ok(done)
        }
        Slot::Free => Err(EBADF),
    }
}

#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn read(t: &mut Task, slot: u8, buf: usize, len: usize) -> Result<usize, Errno> {
    let _probe = Probe::new(t, 1);
    let mut g = STOR.lock();
    let st = g.as_mut().ok_or(EBADF)?;
    let i = slot as usize;
    if i >= NOPEN {
        return Err(EBADF);
    }
    let mut tmp = [0u8; CHUNK];
    let mut done = 0;
    match &st.slots[i] {
        Slot::File { mount, id, flags, stale, .. } => {
            if *flags as usize & 3 == O_WRONLY || *stale {
                return Err(EBADF);
            }
            let (mount, id) = (*mount, *id);
            st.flush_file(mount, id);
            while done < len {
                let Slot::File { pos, .. } = &st.slots[i] else { return Err(EBADF) };
                let p = *pos;
                let m = st.mounts[mount as usize].as_mut().ok_or(ENODEV)?;
                let k = match m.fs.read(id, p, &mut tmp[..(len - done).min(CHUNK)]) {
                    Ok(k) => k,
                    Err(e) => return if done > 0 { Ok(done) } else { Err(nor_errno(e)) },
                };
                if k == 0 {
                    break;
                }
                crate::uaccess::copy_to_user(t, buf + done, &tmp[..k])?;
                done += k;
                if let Slot::File { pos, .. } = &mut st.slots[i] {
                    *pos = p + k as u32;
                }
            }
            Ok(done)
        }
        Slot::Raw { dev, pos, .. } => {
            let (dev, mut pos) = (*dev as usize, *pos);
            let info = st.reg.info(dev).ok_or(ENODEV)?;
            let ss = info.sector_size as usize;
            let total = info.sectors * ss as u64;
            let mut sec: Vec<u8> = Vec::new();
            sec.try_reserve_exact(ss).map_err(|_| ENOMEM)?;
            sec.resize(ss, 0);
            while done < len && pos < total {
                let (s, o) = (pos / ss as u64, (pos % ss as u64) as usize);
                if let Err(e) = st.reg.read(dev, s, &mut sec) {
                    return if done > 0 { Ok(done) } else { Err(blk_errno(e)) };
                }
                let n = (ss - o).min(len - done);
                let mut k = 0;
                while k < n {
                    let c = (n - k).min(CHUNK);
                    crate::uaccess::copy_to_user(t, buf + done + k, &sec[o + k..o + k + c])?;
                    k += c;
                }
                done += n;
                pos += n as u64;
            }
            if let Slot::Raw { pos: p, .. } = &mut st.slots[i] {
                *p = pos;
            }
            Ok(done)
        }
        Slot::Free => Err(EBADF),
    }
}

#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn unlink(t: &Task, path: &[u8]) -> Option<Result<(), Errno>> {
    let _probe = Probe::new(t, 3);
    let Route::File(mi, name) = route(path)? else { return Some(Err(EPERM)) };
    Some((|| {
        let mut g = STOR.lock();
        let st = ensure(&mut g)?;
        let m = st.mounts[mi].as_mut().ok_or(ENODEV)?;
        let fi = m.fs.lookup(name).ok_or(ENOENT)?;
        if fi.uid != t.cred.uid && !t.cred.caps.has(Cap::Fowner) {
            sec::audit(Ev::Denied, t.pid, 22, 0);
            return Err(EPERM);
        }
        m.fs.unlink(name).map_err(nor_errno)?;
        st.mark_stale(mi as u8, fi.id);
        Ok(())
    })())
}

#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn rename(t: &Task, old: &[u8], new: &[u8]) -> Result<usize, Errno> {
    let _probe = Probe::new(t, 4);
    let (a, b) = (route(old), route(new));
    let any_file = matches!(a, Some(Route::File(..))) || matches!(b, Some(Route::File(..)));
    let (Some(Route::File(ma, na)), Some(Route::File(mb, nb))) = (a, b) else {
        return Err(if any_file { EXDEV } else { ENOENT });
    };
    if ma != mb {
        return Err(EXDEV);
    }
    let mut g = STOR.lock();
    let st = ensure(&mut g)?;
    let m = st.mounts[ma].as_mut().ok_or(ENODEV)?;
    let src = m.fs.lookup(na).ok_or(ENOENT)?;
    let fowner = t.cred.caps.has(Cap::Fowner);
    if src.uid != t.cred.uid && !fowner {
        sec::audit(Ev::Denied, t.pid, 22, 1);
        return Err(EPERM);
    }
    let target = m.fs.lookup(nb);
    if let Some(tf) = &target {
        if tf.uid != t.cred.uid && !fowner {
            sec::audit(Ev::Denied, t.pid, 22, 2);
            return Err(EPERM);
        }
    }
    st.flush_file(ma as u8, src.id);
    let m = st.mounts[ma].as_mut().ok_or(ENODEV)?;
    m.fs.rename(na, nb).map_err(nor_errno)?;
    if let Some(tf) = target {
        if tf.id != src.id {
            st.mark_stale(ma as u8, tf.id);
        }
    }
    Ok(0)
}

/// `SYS_STORCTL(fd, cmd, arg)`.
#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn ctl(_t: &Task, slot: usize, cmd: usize, arg: usize) -> Result<usize, Errno> {
    let _probe = Probe::new(_t, 5);
    let mut g = STOR.lock();
    let st = g.as_mut().ok_or(EBADF)?;
    if slot >= NOPEN {
        return Err(EBADF);
    }
    match cmd {
        STOR_FSYNC => {
            st.flush_slot(slot)?;
            if let Slot::Raw { dev, .. } = &st.slots[slot] {
                let d = *dev as usize;
                st.reg.flush(d).map_err(blk_errno)?;
            }
            Ok(0)
        }
        STOR_SEEK => {
            st.flush_slot(slot)?;
            match &mut st.slots[slot] {
                Slot::File { pos, wstart, wbuf, stale, .. } => {
                    if *stale {
                        return Err(EBADF);
                    }
                    *pos = arg as u32;
                    let _ = (wstart, wbuf);
                    Ok(arg)
                }
                Slot::Raw { pos, .. } => {
                    *pos = arg as u64;
                    Ok(arg)
                }
                Slot::Free => Err(EBADF),
            }
        }
        STOR_ERASE | STOR_SECTOR_SIZE | STOR_SECTORS | STOR_WP | STOR_WEAR_MAX | STOR_WEAR_MIN => {
            let Slot::Raw { dev, pos, write } = &st.slots[slot] else { return Err(EINVAL) };
            let (d, pos, write) = (*dev as usize, *pos, *write);
            let info = st.reg.info(d).ok_or(ENODEV)?;
            match cmd {
                STOR_SECTOR_SIZE => Ok(info.sector_size as usize),
                STOR_SECTORS => Ok(info.sectors.min(usize::MAX as u64) as usize),
                STOR_WP => Ok(info.write_protected as usize),
                STOR_WEAR_MAX | STOR_WEAR_MIN => {
                    let w = st.reg.dev(d).and_then(|x| x.wear()).ok_or(EOPNOTSUPP)?;
                    Ok(if cmd == STOR_WEAR_MAX { w.max_erases } else { w.min_erases } as usize)
                }
                _ => {
                    if !write {
                        return Err(EBADF);
                    }
                    let ss = info.sector_size as u64;
                    if pos % ss != 0 {
                        return Err(EINVAL);
                    }
                    let d2 = st.reg.dev(d).ok_or(ENODEV)?;
                    d2.erase(pos / ss, arg as u64).map_err(blk_errno)?;
                    Ok(0)
                }
            }
        }
        _ => Err(EINVAL),
    }
}

/// `SYS_INFO` values `INFO_STOR_*`.
#[inline(never)] // keeps the storage frames out of the shared syscall paths (3 KiB kernel stacks)
pub fn info(what: usize) -> Result<usize, Errno> {
    let mut g = STOR.lock();
    let st = ensure(&mut g)?;
    let m = |i: usize| st.mounts[i].as_ref();
    Ok(match what {
        INFO_STOR_FLASH_FILES => m(0).map_or(0, |m| m.fs.file_count()),
        INFO_STOR_FLASH_FREE => m(0).map_or(0, |m| m.fs.stats().free_bytes as usize),
        INFO_STOR_FLASH_ERASES => m(0).map_or(0, |m| m.fs.stats().ec_total as usize),
        INFO_STOR_SD_FILES => m(1).map_or(0, |m| m.fs.file_count()),
        INFO_STOR_SD_FREE => m(1).map_or(0, |m| m.fs.stats().free_bytes as usize),
        INFO_STOR_DEVS => st.reg.count(),
        x if (INFO_STOR_STACK_OP..INFO_STOR_STACK_OP + 6).contains(&x) => STACK_OP[x - INFO_STOR_STACK_OP].load(core::sync::atomic::Ordering::Relaxed),
        INFO_STOR_STACK_MAX => STACK_MAX.load(core::sync::atomic::Ordering::Relaxed).max(st.stack_max),
        _ => return Err(EINVAL),
    })
}
