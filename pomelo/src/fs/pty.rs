// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Unix98 pseudo-terminals: `/dev/ptmx`, `/dev/pts/N`.
//!
//! Opening the multiplexer allocates a master/slave pair and publishes the
//! slave as `/dev/pts/N` (char 136:N) for as long as the master is open.  The
//! slave side is a terminal like the console: bytes written to the master go
//! through the line discipline in `ldisc.rs` into the slave's input queue,
//! bytes the slave writes get output post-processing and wait in a bounded
//! queue for the master to read.  Both queues are 4 KiB, so a fast producer
//! blocks (or gets EAGAIN) instead of growing the heap.
//!
//! There is one devpts instance: the nodes live in the ordinary directory
//! `/dev/pts` created at boot, so mounting devpts there only has to accept
//! the options.  Behaviour follows Linux's drivers/tty/pty.c, tty_io.c,
//! tty_jobctrl.c and fs/devpts (GPL-2.0).

use super::ldisc::{self, Effects, Ldisc, Termios};
use super::ramfs::{self, Dev, Inode, Kind};
use super::{File, FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, notify};
use crate::arch::pic;
use crate::errno::*;
use crate::sync::Spinlock;
use crate::syscall::{uread, uwrite};
use crate::task::{self, Process, WaitQueue, signal};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use alloc::collections::VecDeque;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering};

/// Most ptys that exist at once (the index space of /dev/pts).
pub const MAX_PTYS: usize = 256;
/// Bytes the slave may have queued for the master.
const OUT_CAP: usize = 4096;
/// Group "tty" owns the slave nodes.
const TTY_GID: u32 = 5;

const SIGHUP: i32 = 1;
const SIGCONT: i32 = 18;
const SIGTTOU: i32 = 22;
const SIGWINCH: i32 = 28;
const O_NOCTTY: u32 = 0o400;
const O_CLOEXEC: u32 = 0o2000000;

// ioctl requests
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TCSBRK: u64 = 0x5409;
const TCXONC: u64 = 0x540a;
const TCFLSH: u64 = 0x540b;
const TIOCEXCL: u64 = 0x540c;
const TIOCNXCL: u64 = 0x540d;
const TIOCSCTTY: u64 = 0x540e;
const TIOCGPGRP: u64 = 0x540f;
const TIOCSPGRP: u64 = 0x5410;
const TIOCOUTQ: u64 = 0x5411;
const TIOCSTI: u64 = 0x5412;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCINQ: u64 = 0x541b;
const TIOCPKT: u64 = 0x5420;
const TIOCNOTTY: u64 = 0x5422;
const TIOCSETD: u64 = 0x5423;
const TIOCGETD: u64 = 0x5424;
const TCSBRKP: u64 = 0x5425;
const TIOCSBRK: u64 = 0x5427;
const TIOCCBRK: u64 = 0x5428;
const TIOCGSID: u64 = 0x5429;
const TCGETS2: u64 = 0x802c_542a;
const TCSETS2: u64 = 0x402c_542b;
const TCSETSW2: u64 = 0x402c_542c;
const TCSETSF2: u64 = 0x402c_542d;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCSIG: u64 = 0x4004_5436;
const TIOCVHANGUP: u64 = 0x5437;
const TIOCGPKT: u64 = 0x8004_5438;
const TIOCGPTLCK: u64 = 0x8004_5439;
const TIOCGEXCL: u64 = 0x8004_5440;
const TIOCGPTPEER: u64 = 0x5441;

// Packet mode status bits (first byte of a master read).
const PKT_FLUSHREAD: u8 = 1;
const PKT_FLUSHWRITE: u8 = 2;
const PKT_STOP: u8 = 4;
const PKT_START: u8 = 8;
const PKT_NOSTOP: u8 = 16;
const PKT_DOSTOP: u8 = 32;

/// Defaults a devpts mount can change (`mode=`, `gid=`, `ptmxmode=`).
static NODE_MODE: AtomicU32 = AtomicU32::new(0o620);
static NODE_GID: AtomicU32 = AtomicU32::new(TTY_GID);
static PTMX_MODE: AtomicU32 = AtomicU32::new(0o666);

struct State {
    ld: Ldisc,
    /// What the master sees as its own termios; Linux keeps it apart from the slave's.
    master_termios: Termios,
    /// Slave output waiting for the master.
    to_master: VecDeque<u8>,
    winsz: [u16; 4],
    /// Session and foreground group of the slave as a controlling terminal (0 = none).
    session: u32,
    pgrp: u32,
    master_open: bool,
    /// Open file descriptions of the slave.
    slave_count: u32,
    /// The last slave descriptor was closed (cleared when one is opened).
    other_closed: bool,
    locked: bool,
    exclusive: bool,
    pkt: bool,
    pkt_status: u8,
}

pub struct Pty {
    index: u16,
    st: Spinlock<State>,
    wq: WaitQueue,
}

static TABLE: Spinlock<Vec<Option<Arc<Pty>>>> = Spinlock::new(Vec::new());

fn node_name(index: u16) -> String {
    alloc::format!("{index}")
}

impl Pty {
    /// Wake everything that may wait for a change of this pty.
    fn changed(&self) {
        self.wq.wake_all();
        notify();
    }
}

/// Free the table slot once neither side is open any more.
fn release_if_dead(pty: &Arc<Pty>) {
    let dead = {
        let st = pty.st.lock();
        !st.master_open && st.slave_count == 0
    };
    if dead {
        let mut table = TABLE.lock();
        if let Some(slot) = table.get_mut(pty.index as usize)
            && slot.as_ref().is_some_and(|p| Arc::ptr_eq(p, pty))
        {
            let old = slot.take();
            drop(table);
            if let Some(p) = old {
                p.st.lock().ld.release();
            }
        }
    }
}

fn find(index: u16) -> Option<Arc<Pty>> {
    TABLE.lock().get(index as usize).and_then(|s| s.clone())
}

/// All live ptys (a snapshot; the caller drops the references outside any lock).
fn all() -> Vec<Arc<Pty>> {
    TABLE.lock().iter().flatten().cloned().collect()
}

/// Free everything (shutdown leak check).
pub fn reset() {
    let old = core::mem::take(&mut *TABLE.lock());
    *HUNG_UP.lock() = Vec::new();
    for p in old.into_iter().flatten() {
        p.wq.reset();
        p.st.lock().ld.release();
    }
}

/// `mount -t devpts` options: only the ones that change what a new pty looks like.
pub fn configure(options: &str) {
    for opt in options.split(',') {
        let num = |v: &str, radix| u32::from_str_radix(v, radix).ok();
        if let Some(v) = opt.strip_prefix("mode=").and_then(|v| num(v, 8)) {
            NODE_MODE.store(v & 0o777, Ordering::Relaxed);
        } else if let Some(v) = opt.strip_prefix("gid=").and_then(|v| num(v, 10)) {
            NODE_GID.store(v, Ordering::Relaxed);
        } else if let Some(v) = opt.strip_prefix("ptmxmode=").and_then(|v| num(v, 8)) {
            PTMX_MODE.store(v & 0o777, Ordering::Relaxed);
            if let Ok(r) = ramfs::lookup_global("/", "/dev/pts/ptmx", true) {
                r.inode.perm.store(v & 0o777, Ordering::Relaxed);
            }
        }
    }
}

pub fn ptmx_mode() -> u32 {
    PTMX_MODE.load(Ordering::Relaxed)
}

/// Directory holding the slave nodes.
fn pts_dir() -> Option<Arc<Inode>> {
    let r = ramfs::lookup_global("/", "/dev/pts", true).ok()?;
    r.inode.is_dir().then_some(r.inode)
}

fn new_state() -> State {
    State {
        ld: Ldisc::new(),
        master_termios: Termios { iflag: 0, oflag: 0, cflag: 0xf | 0x30 | 0x80, lflag: 0, line: 0, cc: [0; ldisc::NCCS], ispeed: 38400, ospeed: 38400 },
        to_master: VecDeque::new(),
        winsz: [0; 4],
        session: 0,
        pgrp: 0,
        master_open: true,
        slave_count: 0,
        other_closed: false,
        locked: true,
        exclusive: false,
        pkt: false,
        pkt_status: 0,
    }
}

// ---------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------

/// `open("/dev/ptmx")`: a new pair; the caller becomes the owner of the slave node.
pub fn open_master(flags: u32, path: String) -> Result<Arc<File>, Errno> {
    let pty = {
        let mut table = TABLE.lock();
        if table.is_empty() {
            table.try_reserve(MAX_PTYS).map_err(|_| ENOMEM)?;
            table.resize(MAX_PTYS, None);
        }
        let index = table.iter().position(|s| s.is_none()).ok_or(ENOSPC)?;
        let pty = Arc::new(Pty { index: index as u16, st: Spinlock::new(new_state()), wq: WaitQueue::new() });
        table[index] = Some(pty.clone());
        pty
    };
    // From here on the file's drop (`on_close`) releases the slot, whatever fails below.
    let file = File::object_at(Arc::new(PtyMaster { pty: pty.clone() }), flags, path);
    // Publish /dev/pts/N (no permission check: the directory is root's, the opener owns the node).
    if let Some(dir) = pts_dir() {
        let cred = task::fs_cred();
        let node = Inode::new_on(Kind::Dev(Dev::Pts(pty.index)), NODE_MODE.load(Ordering::Relaxed), dir.dev)?;
        node.uid.store(cred.as_ref().map_or(0, |c| c.euid), Ordering::Relaxed);
        node.gid.store(NODE_GID.load(Ordering::Relaxed), Ordering::Relaxed);
        ramfs::attach(&dir, &node_name(pty.index), node)?;
    }
    Ok(file)
}

/// Count a new open description of the slave and, for a session leader without a
/// controlling terminal, make this the controlling terminal.
fn new_slave_file(pty: &Arc<Pty>, flags: u32, path: String, acquire: bool) -> Result<Arc<File>, Errno> {
    let me = task::current();
    let root = me.cred.lock().euid == 0;
    let steal = {
        let mut st = pty.st.lock();
        if !st.master_open {
            return Err(EIO);
        }
        if st.locked {
            return Err(EIO);
        }
        if st.exclusive && !root {
            return Err(EBUSY);
        }
        st.slave_count += 1;
        st.other_closed = false;
        acquire && flags & O_NOCTTY == 0 && st.session == 0 && me.sid.load(Ordering::Relaxed) == me.pid
    };
    if steal && !has_ctty(me.pid) {
        let mut st = pty.st.lock();
        if st.session == 0 {
            st.session = me.pid;
            st.pgrp = me.pgid.load(Ordering::Relaxed);
        }
    }
    Ok(File::object_at(Arc::new(PtySlave { pty: pty.clone() }), flags, path))
}

/// `open("/dev/pts/N")`.
pub fn open_slave(index: u16, flags: u32, path: String) -> Result<Arc<File>, Errno> {
    let pty = find(index).ok_or(EIO)?;
    new_slave_file(&pty, flags, path, true)
}

/// `open("/dev/tty")`: the caller's controlling pty, if it has one.
pub fn open_ctty(flags: u32, path: String) -> Result<Option<Arc<File>>, Errno> {
    let sid = task::current().sid.load(Ordering::Relaxed);
    match ctty_of(sid) {
        Some(pty) => new_slave_file(&pty, flags, path, false).map(Some),
        None => Ok(None),
    }
}

/// The pty that is the controlling terminal of session `sid`.
fn ctty_of(sid: u32) -> Option<Arc<Pty>> {
    all().into_iter().find(|p| {
        let st = p.st.lock();
        st.session == sid && st.master_open
    })
}

/// For /proc/PID/stat (fields tty_nr and tpgid): the controlling terminal of session `sid` as (device number, foreground process group):
/// a pty is char 136:N; the system console is 4:64 (ttyS0).  `None` when the session has no controlling terminal.
pub fn ctty_stat(sid: u32) -> Option<(u32, u32)> {
    // (no pty at all: skip the scan, which copies the table)
    if TABLE.lock().iter().any(|p| p.is_some()) {
        if let Some(p) = ctty_of(sid) {
            return Some(((136 << 8) | p.index as u32, p.st.lock().pgrp));
        }
    }
    super::tty::foreground(sid).ok().map(|g| ((4 << 8) | 64, g))
}

fn has_ctty(sid: u32) -> bool {
    ctty_of(sid).is_some() || super::tty::foreground(sid).is_ok()
}

/// Foreground groups whose terminal hung up while their session leader was still alive:
/// they get SIGHUP when the leader exits (Linux keeps this as `tty_old_pgrp`).  Bounded.
static HUNG_UP: Spinlock<Vec<(u32, u32)>> = Spinlock::new(Vec::new());
const MAX_HUNG_UP: usize = 256;

fn hang_up_group(pgrp: u32) {
    task::signal_group(pgrp, SIGHUP);
    task::signal_group(pgrp, SIGCONT);
}

/// The session leader `pid` is gone: its controlling pty hangs up on the foreground group.
pub fn session_leader_exited(pid: u32) {
    let mut groups: Vec<u32> = Vec::new();
    {
        let mut hung = HUNG_UP.lock();
        hung.retain(|&(session, pgrp)| {
            if session == pid {
                groups.push(pgrp);
            }
            session != pid
        });
    }
    for pty in all() {
        let target = {
            let mut st = pty.st.lock();
            if st.session != pid {
                continue;
            }
            let pgrp = st.pgrp;
            st.session = 0;
            st.pgrp = 0;
            pgrp
        };
        groups.push(target);
    }
    for g in groups {
        if g != 0 {
            hang_up_group(g);
        }
    }
}

/// The terminal went away (master closed, vhangup): the session leader gets SIGHUP and SIGCONT now;
/// the rest of the foreground group follows when the leader exits.
fn hangup_session(pgrp: u32, session: u32) {
    if session == 0 {
        return;
    }
    if let Some(leader) = task::find_process(session) {
        signal::send(&leader, SIGHUP);
        signal::send(&leader, SIGCONT);
        if pgrp != 0 {
            let mut hung = HUNG_UP.lock();
            if hung.len() >= MAX_HUNG_UP {
                hung.remove(0);
            }
            hung.push((session, pgrp));
        }
    } else if pgrp != 0 {
        hang_up_group(pgrp);
    }
}

// ---------------------------------------------------------------------------
// Job control checks
// ---------------------------------------------------------------------------

/// A background process group touching its controlling terminal gets `sig`
/// (and the call is interrupted); if it ignores or blocks it, `Err(EIO)` for
/// reads and success for writes (`strict` selects reads).
fn background_check(pty: &Pty, sig: i32, strict: bool) -> Result<(), Errno> {
    let me = task::current();
    let (sid, pgid) = (me.sid.load(Ordering::Relaxed), me.pgid.load(Ordering::Relaxed));
    let background = {
        let st = pty.st.lock();
        st.session == sid && st.pgrp != 0 && st.pgrp != pgid
    };
    if !background {
        return Ok(());
    }
    if !signal::stops_on(sig) {
        return if strict { Err(EIO) } else { Ok(()) };
    }
    task::signal_group(pgid, sig);
    Err(EINTR)
}

// ---------------------------------------------------------------------------
// Data paths
// ---------------------------------------------------------------------------

/// Deliver the signals a write to the master generated.
fn deliver(signals: &[(u32, i32)]) {
    for &(pgrp, sig) in signals {
        if pgrp != 0 {
            task::signal_group(pgrp, sig);
        }
    }
}

fn ticks_for_vtime(vtime: u8) -> u64 {
    // VTIME counts tenths of a second.
    (vtime as u64 * pic::HZ).div_ceil(10).max(1)
}

impl Pty {
    fn master_read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            {
                let mut st = self.st.lock();
                if st.pkt && st.pkt_status != 0 {
                    out[0] = st.pkt_status;
                    st.pkt_status = 0;
                    return Ok(1);
                }
                let skip = usize::from(st.pkt);
                if !st.to_master.is_empty() && out.len() > skip {
                    if st.pkt {
                        out[0] = 0; // TIOCPKT_DATA
                    }
                    let n = (out.len() - skip).min(st.to_master.len());
                    for (dst, src) in out[skip..skip + n].iter_mut().zip(st.to_master.drain(..n)) {
                        *dst = src;
                    }
                    drop(st);
                    self.changed();
                    return Ok(n + skip);
                }
                if !st.to_master.is_empty() {
                    // Packet mode with a one-byte buffer: only the header fits.
                    out[0] = 0;
                    return Ok(1);
                }
                if st.other_closed {
                    return Err(EIO);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    fn master_write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let mut done = 0;
        loop {
            let mut signals: Vec<(u32, i32)> = Vec::new();
            {
                let mut st = self.st.lock();
                if !st.master_open {
                    return Err(EIO);
                }
                let st = &mut *st;
                st.ld.echo_limit = OUT_CAP;
                while done < buf.len() {
                    // A raw-mode reader that has not drained the queue holds the writer up;
                    // in canonical mode extra characters are dropped so a newline still gets through.
                    if !st.ld.t_canonical() && st.ld.room() == 0 {
                        break;
                    }
                    if st.ld.t.lflag & ldisc::ECHO != 0 && OUT_CAP - st.to_master.len() < Ldisc::ECHO_MAX {
                        break;
                    }
                    let mut fx = Effects::default();
                    st.ld.input(buf[done], &mut st.to_master, &mut fx);
                    done += 1;
                    if let Some(sig) = fx.signal {
                        signals.push((st.pgrp, sig));
                    }
                    if fx.flushed && st.pkt {
                        st.pkt_status |= PKT_FLUSHREAD;
                    }
                    if let Some(stopped) = fx.flow
                        && st.pkt
                    {
                        st.pkt_status &= !(PKT_STOP | PKT_START);
                        st.pkt_status |= if stopped { PKT_STOP } else { PKT_START };
                    }
                    if signals.len() >= 16 {
                        break;
                    }
                }
            }
            deliver(&signals);
            self.changed();
            if done == buf.len() {
                return Ok(done);
            }
            if signals.len() >= 16 {
                continue;
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if signal::pending() {
                return if done > 0 { Ok(done) } else { Err(EINTR) };
            }
            self.wq.sleep();
        }
    }

    fn slave_read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut deadline: Option<u64> = None;
        let mut seen = 0usize;
        loop {
            background_check(self, signal::SIGTTIN, true)?;
            {
                let mut st = self.st.lock();
                if !st.master_open {
                    return Ok(0); // hung up
                }
                let ready = if st.ld.t_canonical() {
                    st.ld.readable()
                } else {
                    let (vmin, vtime) = (st.ld.t.cc[ldisc::VMIN] as usize, st.ld.t.cc[ldisc::VTIME]);
                    let avail = st.ld.queued();
                    let now = pic::ticks();
                    if vmin > 0 {
                        if avail >= vmin.min(out.len()) {
                            true
                        } else if vtime > 0 && avail > 0 {
                            // Inter-byte timer, restarted by every byte that arrives.
                            if avail != seen || deadline.is_none() {
                                seen = avail;
                                deadline = Some(now + ticks_for_vtime(vtime));
                                false
                            } else {
                                deadline.is_some_and(|d| now >= d)
                            }
                        } else {
                            false
                        }
                    } else if avail > 0 {
                        true
                    } else if vtime == 0 {
                        drop(st);
                        return if nonblock { Err(EAGAIN) } else { Ok(0) };
                    } else {
                        let d = *deadline.get_or_insert(now + ticks_for_vtime(vtime));
                        if now >= d {
                            drop(st);
                            return Ok(0);
                        }
                        false
                    }
                };
                if ready {
                    let n = st.ld.read(out);
                    drop(st);
                    self.changed();
                    // A canonical read can legitimately return 0 (end of file).
                    return Ok(n);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep_until(deadline);
        }
    }

    fn slave_write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let tostop = self.st.lock().ld.t.lflag & ldisc::TOSTOP != 0;
        if tostop {
            background_check(self, SIGTTOU, false)?;
        }
        let mut done = 0;
        loop {
            {
                let mut st = self.st.lock();
                if !st.master_open {
                    return if done > 0 { Ok(done) } else { Err(EIO) };
                }
                let st = &mut *st;
                while done < buf.len() && !st.ld.stopped && OUT_CAP - st.to_master.len() >= 2 {
                    st.ld.output_byte(buf[done], &mut st.to_master);
                    done += 1;
                }
            }
            if done > 0 {
                self.changed();
            }
            if done == buf.len() {
                return Ok(done);
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(EAGAIN) };
            }
            if signal::pending() {
                return if done > 0 { Ok(done) } else { Err(EINTR) };
            }
            self.wq.sleep();
        }
    }

    fn master_poll(&self) -> u32 {
        let st = self.st.lock();
        let mut ev = 0;
        if !st.to_master.is_empty() {
            ev |= POLLIN | 0x40;
        }
        if st.pkt && st.pkt_status != 0 {
            ev |= POLLIN | POLLPRI | 0x40;
        }
        if st.other_closed {
            ev |= POLLHUP;
        }
        if (st.ld.t_canonical() || st.ld.room() > 0) && OUT_CAP - st.to_master.len() >= Ldisc::ECHO_MAX {
            ev |= POLLOUT | 0x100;
        }
        ev
    }

    fn slave_poll(&self) -> u32 {
        let st = self.st.lock();
        if !st.master_open {
            return POLLIN | POLLOUT | POLLERR | POLLHUP | 0x40 | 0x100;
        }
        let mut ev = 0;
        if st.ld.readable() {
            ev |= POLLIN | 0x40;
        }
        if !st.ld.stopped && OUT_CAP - st.to_master.len() >= 2 {
            ev |= POLLOUT | 0x100;
        }
        ev
    }
}

// ---------------------------------------------------------------------------
// ioctl
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Master,
    Slave,
}

fn put_u32(p: &Process, arg: u64, v: u32) -> Result<u64, Errno> {
    uwrite(p, arg, &v.to_le_bytes()).map(|_| 0)
}

fn get_u32(p: &Process, arg: u64) -> Result<u32, Errno> {
    let mut raw = [0u8; 4];
    uread(p, arg, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

impl Pty {
    fn ioctl(self: &Arc<Pty>, side: Side, p: &Process, request: u64, arg: u64) -> Result<u64, Errno> {
        let sid = p.sid.load(Ordering::Relaxed);
        // Job-control queries on the slave only work from its controlling session.
        let need_ctty = |st: &State| if side == Side::Slave && st.session != sid { Err(ENOTTY) } else { Ok(()) };
        match request {
            TCGETS | TCGETS2 => {
                let st = self.st.lock();
                let t = if side == Side::Master { &st.master_termios } else { &st.ld.t };
                if request == TCGETS {
                    uwrite(p, arg, &t.to_bytes())
                } else {
                    uwrite(p, arg, &t.to_bytes2())
                }
                .map(|_| 0)
            }
            TCSETS | TCSETSW | TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 => {
                let wide = matches!(request, TCSETS2 | TCSETSW2 | TCSETSF2);
                let mut raw = [0u8; ldisc::TERMIOS2_SIZE];
                let len = if wide { ldisc::TERMIOS2_SIZE } else { ldisc::TERMIOS_SIZE };
                uread(p, arg, &mut raw[..len])?;
                if side == Side::Slave {
                    background_check(self, SIGTTOU, false)?;
                }
                let flush = matches!(request, TCSETSF | TCSETSF2);
                let mut st = self.st.lock();
                if side == Side::Master {
                    st.master_termios = Termios::from_bytes(&raw[..len], &st.master_termios);
                    return Ok(0);
                }
                let new = Termios::from_bytes(&raw[..len], &st.ld.t);
                let flow = |t: &Termios| t.iflag & ldisc::IXON != 0 && t.cc[ldisc::VSTOP] == 0x13 && t.cc[ldisc::VSTART] == 0x11;
                let (was, is) = (flow(&st.ld.t), flow(&new));
                if flush {
                    st.ld.flush_input();
                }
                st.ld.set_termios(new);
                if st.ld.t.iflag & ldisc::IXON == 0 {
                    st.ld.stopped = false;
                }
                if st.pkt && was != is {
                    st.pkt_status &= !(PKT_NOSTOP | PKT_DOSTOP);
                    st.pkt_status |= if is { PKT_DOSTOP } else { PKT_NOSTOP };
                }
                drop(st);
                self.changed();
                Ok(0)
            }
            TIOCGWINSZ => {
                let st = self.st.lock();
                let mut raw = [0u8; 8];
                for (i, v) in st.winsz.iter().enumerate() {
                    raw[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
                }
                drop(st);
                uwrite(p, arg, &raw).map(|_| 0)
            }
            TIOCSWINSZ => {
                let mut raw = [0u8; 8];
                uread(p, arg, &mut raw)?;
                let mut new = [0u16; 4];
                for (i, v) in new.iter_mut().enumerate() {
                    *v = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                }
                let notify_group = {
                    let mut st = self.st.lock();
                    let changed = st.winsz != new;
                    st.winsz = new;
                    if changed { st.pgrp } else { 0 }
                };
                if notify_group != 0 {
                    task::signal_group(notify_group, SIGWINCH);
                }
                Ok(0)
            }
            TIOCINQ => {
                let st = self.st.lock();
                let n = if side == Side::Master { st.to_master.len() } else { st.ld.inq() };
                drop(st);
                put_u32(p, arg, n as u32)
            }
            TIOCOUTQ => {
                let st = self.st.lock();
                let n = if side == Side::Master { st.ld.queued() } else { st.to_master.len() };
                drop(st);
                put_u32(p, arg, n as u32)
            }
            TCFLSH => {
                let which = arg;
                if which > 2 {
                    return Err(EINVAL);
                }
                let mut st = self.st.lock();
                // Input of the master is what the slave wrote, and vice versa.
                let (flush_slave_in, flush_slave_out) = match side {
                    Side::Slave => (which == 0 || which == 2, which == 1 || which == 2),
                    Side::Master => (which == 1 || which == 2, which == 0 || which == 2),
                };
                if flush_slave_in {
                    st.ld.flush_input();
                    if st.pkt {
                        st.pkt_status |= PKT_FLUSHREAD;
                    }
                }
                if flush_slave_out {
                    st.to_master.clear();
                    if st.pkt {
                        st.pkt_status |= PKT_FLUSHWRITE;
                    }
                }
                drop(st);
                self.changed();
                Ok(0)
            }
            TCSBRK | TCSBRKP | TIOCSBRK | TIOCCBRK => Ok(0), // no line to break or drain
            TCXONC => {
                let mut st = self.st.lock();
                match arg {
                    0 => st.ld.stopped = true,
                    1 => st.ld.stopped = false,
                    2 | 3 => {}
                    _ => return Err(EINVAL),
                }
                drop(st);
                self.changed();
                Ok(0)
            }
            TIOCEXCL => {
                self.st.lock().exclusive = true;
                Ok(0)
            }
            TIOCNXCL => {
                self.st.lock().exclusive = false;
                Ok(0)
            }
            TIOCGEXCL => put_u32(p, arg, u32::from(self.st.lock().exclusive)),
            TIOCGETD => put_u32(p, arg, 0),
            TIOCSETD => {
                if get_u32(p, arg)? != 0 { Err(EINVAL) } else { Ok(0) }
            }
            TIOCGPGRP => {
                let st = self.st.lock();
                need_ctty(&st)?;
                let g = st.pgrp;
                drop(st);
                put_u32(p, arg, g)
            }
            TIOCSPGRP => {
                let new = get_u32(p, arg)? as i32;
                if new < 0 {
                    return Err(EINVAL);
                }
                let new = new as u32;
                {
                    let st = self.st.lock();
                    need_ctty(&st)?;
                }
                if side == Side::Slave {
                    background_check(self, SIGTTOU, false)?;
                }
                // The group has to exist in the caller's session.
                if !task::any_process(|q| q.pgid.load(Ordering::Relaxed) == new && q.sid.load(Ordering::Relaxed) == sid) {
                    return Err(EPERM);
                }
                self.st.lock().pgrp = new;
                Ok(0)
            }
            TIOCGSID => {
                let st = self.st.lock();
                need_ctty(&st)?;
                let s = st.session;
                drop(st);
                put_u32(p, arg, s)
            }
            TIOCSCTTY => {
                if side == Side::Master {
                    return Err(ENOTTY);
                }
                if sid != p.pid {
                    return Err(EPERM);
                }
                let root = p.cred.lock().euid == 0;
                let mut st = self.st.lock();
                if st.session == sid {
                    return Ok(0);
                }
                if st.session != 0 {
                    if !(arg == 1 && root) {
                        return Err(EPERM);
                    }
                    // Taken away from the other session.
                    st.session = 0;
                    st.pgrp = 0;
                }
                drop(st);
                if has_ctty(sid) {
                    return Err(EPERM); // a session has one controlling terminal
                }
                let mut st = self.st.lock();
                if st.session != 0 {
                    return Err(EPERM);
                }
                st.session = sid;
                st.pgrp = p.pgid.load(Ordering::Relaxed);
                Ok(0)
            }
            TIOCNOTTY => {
                if side == Side::Master {
                    return Err(ENOTTY);
                }
                let mut st = self.st.lock();
                if st.session != sid {
                    return Err(ENOTTY);
                }
                let (session, pgrp) = (st.session, st.pgrp);
                st.session = 0;
                st.pgrp = 0;
                drop(st);
                if p.pid == session {
                    hang_up_group(pgrp);
                }
                Ok(0)
            }
            TIOCSTI => {
                // Injecting input is a privileged operation (dev.tty.legacy_tiocsti = 0 on modern kernels).
                let mut b = [0u8; 1];
                uread(p, arg, &mut b)?;
                if p.cred.lock().euid != 0 {
                    return Err(EIO);
                }
                let signals = {
                    let mut st = self.st.lock();
                    let st = &mut *st;
                    let mut fx = Effects::default();
                    st.ld.input(b[0], &mut st.to_master, &mut fx);
                    fx.signal.map(|s| (st.pgrp, s))
                };
                if let Some(s) = signals {
                    deliver(&[s]);
                }
                self.changed();
                Ok(0)
            }
            TIOCVHANGUP => {
                if p.cred.lock().euid != 0 {
                    return Err(EPERM);
                }
                let (pgrp, session) = {
                    let st = self.st.lock();
                    (st.pgrp, st.session)
                };
                hangup_session(pgrp, session);
                Ok(0)
            }
            // Master only from here on.
            TIOCGPTN | TIOCSPTLCK | TIOCGPTLCK | TIOCPKT | TIOCGPKT | TIOCSIG | TIOCGPTPEER if side == Side::Slave => Err(ENOTTY),
            TIOCGPTN => put_u32(p, arg, self.index as u32),
            TIOCSPTLCK => {
                let v = get_u32(p, arg)?;
                self.st.lock().locked = v != 0;
                Ok(0)
            }
            TIOCGPTLCK => put_u32(p, arg, u32::from(self.st.lock().locked)),
            TIOCPKT => {
                let v = get_u32(p, arg)?;
                let mut st = self.st.lock();
                st.pkt = v != 0;
                st.pkt_status = 0;
                Ok(0)
            }
            TIOCGPKT => put_u32(p, arg, u32::from(self.st.lock().pkt)),
            TIOCSIG => {
                let sig = get_u32(p, arg)? as i32;
                if sig <= 0 || sig > signal::NSIG {
                    return Err(EINVAL);
                }
                let pgrp = {
                    let mut st = self.st.lock();
                    if st.ld.t.lflag & ldisc::NOFLSH == 0 {
                        st.ld.flush_input();
                    }
                    st.pgrp
                };
                deliver(&[(pgrp, sig)]);
                self.changed();
                Ok(0)
            }
            TIOCGPTPEER => {
                // A descriptor for the slave without going through /dev/pts.
                let flags = arg as u32;
                let path = alloc::format!("/dev/pts/{}", self.index);
                let file = new_slave_file(self, flags & !O_CLOEXEC, path, false)?;
                let fd = p.files.lock().install(file, flags & O_CLOEXEC != 0, 0)?;
                Ok(fd)
            }
            _ => Err(ENOTTY),
        }
    }
}

// ---------------------------------------------------------------------------
// File objects
// ---------------------------------------------------------------------------

pub struct PtyMaster {
    pty: Arc<Pty>,
}

pub struct PtySlave {
    pty: Arc<Pty>,
}

impl FileObject for PtyMaster {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        self.pty.master_read(out, nonblock)
    }
    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        self.pty.master_write(buf, nonblock)
    }
    fn poll(&self) -> u32 {
        self.pty.master_poll()
    }
    fn mode(&self) -> u32 {
        0o020000 | ptmx_mode()
    }
    fn rdev(&self) -> u64 {
        (5 << 8) | 2
    }
    fn label(&self) -> &'static str {
        "/dev"
    }
    fn stat(&self) -> Option<[u8; 144]> {
        let node = ramfs::lookup_global("/", "/dev/ptmx", true).ok()?;
        Some(super::stat_inode(&node.inode))
    }
    fn readable_bytes(&self) -> Option<usize> {
        Some(self.pty.st.lock().to_master.len())
    }
    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        Some(self.pty.ioctl(Side::Master, p, request, arg))
    }
    fn on_close(&self) {
        let pty = &self.pty;
        let (pgrp, session) = {
            let mut st = pty.st.lock();
            st.master_open = false;
            st.to_master.clear();
            st.ld.flush_input();
            let r = (st.pgrp, st.session);
            st.pgrp = 0;
            st.session = 0;
            r
        };
        // The slave node goes away with the master.
        if let Some(dir) = pts_dir() {
            ramfs::detach(&dir, &node_name(pty.index));
        }
        hangup_session(pgrp, session);
        pty.changed();
        release_if_dead(pty);
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl FileObject for PtySlave {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        self.pty.slave_read(out, nonblock)
    }
    fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, Errno> {
        self.pty.slave_write(buf, nonblock)
    }
    fn poll(&self) -> u32 {
        self.pty.slave_poll()
    }
    fn mode(&self) -> u32 {
        0o020000 | NODE_MODE.load(Ordering::Relaxed)
    }
    fn rdev(&self) -> u64 {
        (136 << 8) | self.pty.index as u64
    }
    fn label(&self) -> &'static str {
        "/dev"
    }
    fn stat(&self) -> Option<[u8; 144]> {
        let node = ramfs::lookup_global("/", &alloc::format!("/dev/pts/{}", self.pty.index), true).ok()?;
        Some(super::stat_inode(&node.inode))
    }
    fn readable_bytes(&self) -> Option<usize> {
        Some(self.pty.st.lock().ld.inq())
    }
    fn ioctl(&self, p: &Process, request: u64, arg: u64) -> Option<Result<u64, Errno>> {
        let st_hung = !self.pty.st.lock().master_open;
        // After the master is gone only the job-control and query requests make sense; the rest fails like on a hung-up tty.
        if st_hung && !matches!(request, TIOCGPGRP | TIOCSPGRP | TIOCGSID | TIOCNOTTY | TIOCGETD) {
            return Some(Err(EIO));
        }
        Some(self.pty.ioctl(Side::Slave, p, request, arg))
    }
    fn on_close(&self) {
        let pty = &self.pty;
        {
            let mut st = pty.st.lock();
            st.slave_count -= 1;
            if st.slave_count == 0 {
                st.other_closed = true;
                st.ld.stopped = false;
            }
        }
        pty.changed();
        release_if_dead(pty);
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

