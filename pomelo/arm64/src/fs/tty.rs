// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Terminals: the line discipline shared by the serial console and the pseudo terminals.
//!
//! `Tty` is one terminal: termios, the canonical line being edited, the characters ready to read, the window size, the
//! session and foreground process group.  The console (PL011) is a static `Tty` fed by the receive FIFO; a pseudo terminal
//! is a `Tty` allocated by opening /dev/ptmx (the master end writes into the line discipline, the slave end reads from it;
//! what the slave writes and what the discipline echoes is queued for the master).  /dev/pts/N is a synthesised directory
//! (what devpts would be).
//!
//! Lock order: wait queue lock -> `st` -> `out`.  Nobody wakes a wait queue or calls `notify()` with `st` or `out` held.

use super::*;
use crate::sched;
use crate::signal;

pub const ISIG: u32 = 1;
pub const ICANON: u32 = 2;
pub const ECHO: u32 = 8;
pub const ECHOE: u32 = 0o20;
pub const ECHOK: u32 = 0o40;
pub const ECHOCTL: u32 = 0o1000;
pub const NOFLSH: u32 = 0o200;
pub const TOSTOP: u32 = 0o400;     // Linux TOSTOP; 0o100000 is IEXTEN (which is on by default: it used to stop every background writer)
pub const IEXTEN: u32 = 0o100000;
pub const IGNCR: u32 = 0o200;
pub const ICRNL: u32 = 0o400;
pub const INLCR: u32 = 0o100;
pub const IUTF8: u32 = 0o40000;
pub const OPOST: u32 = 1;
pub const ONLCR: u32 = 4;
pub const OCRNL: u32 = 0o10;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;

/// Marker in `ready`: end of file after the data before it.
const EOF_MARK: u16 = 0x100;
const PTY_BUF: usize = 65536;
const LINE_MAX: usize = 4095;
const MAX_PTYS: usize = 256;

#[derive(Clone, Copy)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub cc: [u8; 19],
}

const CC_DEFAULT: [u8; 19] = [3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0];

pub struct TtyState {
    pub t: Termios,
    /// Canonical mode: the line being edited, and finished lines (or raw bytes) ready to read.
    line: Vec<u8>,
    ready: VecDeque<u16>,
    pub rows: u16,
    pub cols: u16,
    xpix: u16,
    ypix: u16,
    /// Foreground process group (TIOCSPGRP, TIOCSCTTY); 0 = none, signal characters then have no target.
    pub fg: u32,
    /// The session whose controlling terminal this is (0 = none).
    pub sid: u32,
    /// Pseudo terminal: TIOCSPTLCK, and the master side has been closed.
    locked: bool,
    hup: bool,
    lnext: bool,
}

pub struct Tty {
    pub st: Spinlock<TtyState>,
    pub console: bool,
    /// 1 = console, 2 + n = /dev/pts/n (what `Process::ctty` holds).
    pub id: u32,
    /// Pseudo terminal: bytes for the master to read.
    out: Spinlock<VecDeque<u8>>,
    /// Slave readers wait on `rq`, master readers on `mq`, writers that found a full buffer on `wq`.
    rq: WaitQueue,
    mq: WaitQueue,
    wq: WaitQueue,
    slaves: AtomicU32,
    slave_closed: AtomicBool,
    master_open: AtomicBool,
    owner: (u32, u32),
}

pub static CONSOLE: Tty = Tty {
    st: Spinlock::new(TtyState {
        t: Termios { iflag: ICRNL | 0o2000, oflag: 5, cflag: 0o277, lflag: 0x803b, cc: CC_DEFAULT },
        line: Vec::new(),
        ready: VecDeque::new(),
        rows: 24,
        cols: 80,
        xpix: 0,
        ypix: 0,
        fg: 0,
        sid: 0,
        locked: false,
        hup: false,
        lnext: false,
    }),
    console: true,
    id: 1,
    out: Spinlock::new(VecDeque::new()),
    rq: WaitQueue::new(),
    mq: WaitQueue::new(),
    wq: WaitQueue::new(),
    slaves: AtomicU32::new(0),
    slave_closed: AtomicBool::new(false),
    master_open: AtomicBool::new(true),
    owner: (0, 0),
};

static PTYS: Spinlock<BTreeMap<u32, Arc<Tty>>> = Spinlock::new(BTreeMap::new());

pub fn pty_by_idx(n: u32) -> Option<Arc<Tty>> {
    PTYS.lock().get(&n).cloned()
}

pub fn pty_indices() -> Vec<u32> {
    PTYS.lock().keys().copied().collect()
}

pub fn pty_owner(n: u32) -> (u32, u32) {
    pty_by_idx(n).map_or((0, 0), |t| t.owner)
}

/// The terminal with `id` (a process's controlling terminal).
pub fn by_id(id: u32) -> Option<Arc<Tty>> {
    if id >= 2 { pty_by_idx(id - 2) } else { None }
}

fn new_pty() -> Result<Arc<Tty>, Errno> {
    let mut m = PTYS.lock();
    let n = (0..MAX_PTYS as u32).find(|n| !m.contains_key(n)).ok_or(ENOSPC)?;
    let me = &sched::cur().proc;
    let t = Arc::new(Tty {
        st: Spinlock::new(TtyState {
            t: Termios { iflag: ICRNL | 0o2000 | IUTF8, oflag: OPOST | ONLCR, cflag: 0o277, lflag: 0x8a3b, cc: CC_DEFAULT },
            line: Vec::new(),
            ready: VecDeque::new(),
            rows: 24,
            cols: 80,
            xpix: 0,
            ypix: 0,
            fg: 0,
            sid: 0,
            locked: true,
            hup: false,
            lnext: false,
        }),
        console: false,
        id: 2 + n,
        out: Spinlock::new(VecDeque::new()),
        rq: WaitQueue::new(),
        mq: WaitQueue::new(),
        wq: WaitQueue::new(),
        slaves: AtomicU32::new(0),
        slave_closed: AtomicBool::new(false),
        master_open: AtomicBool::new(true),
        owner: (me.euid.load(Ordering::Relaxed), me.egid.load(Ordering::Relaxed)),
    });
    m.insert(n, t.clone());
    Ok(t)
}

fn release(t: &Tty) {
    if !t.master_open.load(Ordering::Acquire) && t.slaves.load(Ordering::Acquire) == 0 {
        PTYS.lock().remove(&(t.id - 2));
    }
}

fn send_pgrp(pg: u32, sig: u32) {
    for id in crate::task::all_pids() {
        if let Some(p) = crate::task::find_proc(id) {
            if p.pgid.load(Ordering::Relaxed) == pg && id != 0 {
                signal::send_proc(&p, sig, signal::SigInfo { signo: 0, code: signal::SI_KERNEL, pid: 0, uid: 0, addr: 0, status: 0 });
            }
        }
    }
}

impl Tty {
    /// Echo / output from the discipline itself (`st` is locked by the caller).
    fn echo(&self, st: &TtyState, b: &[u8]) {
        if self.console {
            crate::console::write_bytes(b);
        } else {
            let mut o = self.out.lock();
            push_out(&mut o, st.t.oflag, b);
        }
    }

    /// One received character through the input side of the discipline.  Signals to send are added to `sigs`.
    fn input(&self, st: &mut TtyState, mut c: u8, sigs: &mut Vec<u32>) {
        let lflag = st.t.lflag;
        let canon = lflag & ICANON != 0;
        let echo = lflag & ECHO != 0;
        if st.lnext {
            st.lnext = false;
            if canon {
                if st.line.len() < LINE_MAX {
                    st.line.push(c);
                    if echo {
                        self.echo_char(st, c);
                    }
                }
            } else {
                st.ready.push_back(c as u16);
            }
            return;
        }
        if lflag & ISIG != 0 {
            let cc = st.t.cc;
            let sig = if cc[VINTR] != 0 && c == cc[VINTR] {
                signal::SIGINT
            } else if cc[VQUIT] != 0 && c == cc[VQUIT] {
                signal::SIGQUIT
            } else if cc[VSUSP] != 0 && c == cc[VSUSP] {
                20
            } else {
                0
            };
            if sig != 0 {
                if st.fg != 0 {
                    sigs.push(sig);
                }
                if lflag & NOFLSH == 0 {
                    st.line.clear();
                }
                if echo {
                    if self.console {
                        crate::console::write_bytes(match sig { 2 => b"^C\n", 20 => b"^Z\n", _ => b"^\\\n" });
                    } else {
                        self.echo(st, &[b'^', c.wrapping_add(0x40) & 0x7f]);
                    }
                }
                return;
            }
        }
        if st.t.iflag & IGNCR != 0 && c == b'\r' {
            return;
        }
        if st.t.iflag & ICRNL != 0 && c == b'\r' {
            c = b'\n';
        } else if st.t.iflag & INLCR != 0 && c == b'\n' {
            c = b'\r';
        }
        if !canon {
            st.ready.push_back(c as u16);
            if echo {
                self.echo_char(st, c);
            }
            return;
        }
        let cc = st.t.cc;
        if c == 0x7f || c == 8 || (c == cc[VERASE] && c != 0) {
            self.erase_one(st);
        } else if c == cc[VKILL] && c != 0 {
            while !st.line.is_empty() {
                self.erase_one(st);
            }
        } else if c == cc[VWERASE] && c != 0 && lflag & IEXTEN != 0 {
            while st.line.last() == Some(&b' ') {
                self.erase_one(st);
            }
            while st.line.last().is_some_and(|&x| x != b' ') {
                self.erase_one(st);
            }
        } else if c == cc[VLNEXT] && c != 0 && lflag & IEXTEN != 0 {
            st.lnext = true;
        } else if c == cc[VEOF] && c != 0 {
            let l = core::mem::take(&mut st.line);
            st.ready.extend(l.into_iter().map(|b| b as u16));
            st.ready.push_back(EOF_MARK);
        } else {
            if st.line.len() >= LINE_MAX && c != b'\n' {
                return;
            }
            if echo || (c == b'\n' && lflag & 0o100 != 0) {
                self.echo_char(st, c);
            }
            st.line.push(c);
            if c == b'\n' || (cc[VEOL] != 0 && c == cc[VEOL]) {
                let l = core::mem::take(&mut st.line);
                st.ready.extend(l.into_iter().map(|b| b as u16));
            }
        }
    }

    fn echo_char(&self, st: &TtyState, c: u8) {
        if !self.console && st.t.lflag & ECHOCTL != 0 && c < 0x20 && c != b'\n' && c != b'\t' && c != 0x0c {
            self.echo(st, &[b'^', c + 0x40]);
        } else if !self.console && c == 0x7f && st.t.lflag & ECHOCTL != 0 {
            self.echo(st, b"^?");
        } else {
            self.echo(st, &[c]);
        }
    }

    fn erase_one(&self, st: &mut TtyState) {
        let mut n = 0;
        // with IUTF8 the continuation bytes of a character go together with its first byte
        loop {
            let Some(b) = st.line.pop() else { return };
            n += 1;
            if st.t.iflag & IUTF8 == 0 || b & 0xc0 != 0x80 {
                break;
            }
        }
        let _ = n;
        if st.t.lflag & ECHO != 0 {
            if st.t.lflag & ECHOE != 0 || self.console {
                self.echo(st, b"\x08 \x08");
            }
        }
    }

    /// Switching out of canonical mode makes a half-typed line readable.
    fn flush_line_if_raw(&self, st: &mut TtyState) {
        if st.t.lflag & ICANON == 0 && !st.line.is_empty() {
            let l = core::mem::take(&mut st.line);
            st.ready.extend(l.into_iter().map(|b| b as u16));
        }
    }
}

/// Output processing (OPOST: ONLCR, OCRNL) into the master's queue.
fn push_out(o: &mut VecDeque<u8>, oflag: u32, b: &[u8]) {
    if oflag & OPOST == 0 {
        o.extend(b);
        return;
    }
    for &c in b {
        if c == b'\n' && oflag & ONLCR != 0 {
            o.push_back(b'\r');
            o.push_back(b'\n');
        } else if c == b'\r' && oflag & OCRNL != 0 {
            o.push_back(b'\n');
        } else {
            o.push_back(c);
        }
    }
}

// ---- the console ------------------------------------------------------------------------------------------------

/// Move received characters of the PL011 through the line discipline.
pub fn pump() {
    let mut sigs = Vec::new();
    let fg = {
        let mut st = CONSOLE.st.lock();
        while let Some(c) = crate::console::getc() {
            crate::console::first_rx();
            CONSOLE.input(&mut st, c, &mut sigs);
        }
        st.fg
    };
    if fg != 0 {
        for sig in sigs {
            send_pgrp(fg, sig);
        }
    }
}

/// 100 Hz tick on CPU 0 (console::tick): take received bytes through the line discipline even when nobody is
/// reading, so that Ctrl-C / Ctrl-Z reach a foreground job that does not read the terminal.
pub fn tick() {
    if crate::console::rx_ready() {
        pump();
    }
}

// ---- reading and writing ----------------------------------------------------------------------------------------

/// Take what a read of the slave side (or the console) can have now.  None = nothing yet.
fn try_read(st: &mut TtyState, buf: &mut [u8], first: bool) -> Option<usize> {
    let canon = st.t.lflag & ICANON != 0;
    if st.ready.is_empty() {
        if st.hup {
            return Some(0);
        }
        if !canon && st.t.cc[VMIN] == 0 && st.t.cc[VTIME] == 0 && first {
            return Some(0);
        }
        return None;
    }
    if !canon {
        let vmin = st.t.cc[VMIN] as usize;
        if st.ready.len() < vmin.min(buf.len()) && !st.hup {
            return None;
        }
    }
    let mut n = 0;
    while n < buf.len() {
        match st.ready.front() {
            Some(&EOF_MARK) if canon => {
                st.ready.pop_front();
                break;
            }
            Some(&EOF_MARK) => {
                st.ready.pop_front();
            }
            Some(_) => {
                let c = st.ready.pop_front().unwrap() as u8;
                buf[n] = c;
                n += 1;
                if canon && c == b'\n' {
                    break;
                }
            }
            None => break,
        }
    }
    Some(n)
}

/// SIGTTIN / SIGTTOU for a process that is not in the foreground group of its controlling terminal.
fn bg_check(t: &Tty, sig: u32) -> Result<(), Errno> {
    let me = &sched::cur().proc;
    if t.console || me.ctty.load(Ordering::Relaxed) != t.id {
        return Ok(());
    }
    let fg = t.st.lock().fg;
    let pg = me.pgid.load(Ordering::Relaxed);
    if fg == 0 || fg == pg {
        return Ok(());
    }
    let sh = me.sighand();
    let a = sh.get(sig);
    let cur = sched::cur();
    if a.handler == signal::SIG_IGN || cur.sig_blocked.load(Ordering::Relaxed) & (1u64 << (sig - 1)) != 0 {
        return if sig == 22 { Ok(()) } else { Err(EIO) };
    }
    // an orphaned process group (no other group member's parent in the session) gets EIO
    let sid = me.sid.load(Ordering::Relaxed);
    let orphan = !crate::task::all_pids().into_iter().filter_map(crate::task::find_proc).any(|p| {
        p.pgid.load(Ordering::Relaxed) == pg
            && crate::task::find_proc(p.ppid.load(Ordering::Relaxed))
                .is_some_and(|pp| pp.pgid.load(Ordering::Relaxed) != pg && pp.sid.load(Ordering::Relaxed) == sid)
    });
    if orphan {
        return Err(EIO);
    }
    send_pgrp(pg, sig);
    Err(signal::ERESTARTSYS)
}

pub fn slave_read(t: &Tty, f: &File, buf: &mut [u8]) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Ok(0);
    }
    bg_check(t, 21)?;
    let nb = f.nonblock();
    let (canon_off, vmin0, vtime) = {
        let st = t.st.lock();
        (st.t.lflag & ICANON == 0, st.t.cc[VMIN] == 0, st.t.cc[VTIME])
    };
    let deadline = if canon_off && vmin0 && vtime > 0 { Some(crate::timer::now() + sched::ns_to_cnt(vtime as u64 * 100_000_000)) } else { None };
    let n = if t.console {
        loop {
            pump();
            let r = try_read(&mut t.st.lock(), buf, deadline.is_none());
            if let Some(n) = r {
                break n;
            }
            if nb {
                return Err(EAGAIN);
            }
            if deadline.is_some_and(|d| crate::timer::now() >= d) {
                return Ok(0);
            }
            if sched::interrupted() {
                return Err(signal::ERESTARTSYS);
            }
            let _ = sched::sleep_until(crate::timer::now() + sched::ns_to_cnt(5_000_000));
        }
    } else {
        let r = t.rq.wait_until(deadline, || match try_read(&mut t.st.lock(), buf, deadline.is_none()) {
            Some(n) => Some(Ok(n)),
            None if nb => Some(Err(EAGAIN)),
            None => None,
        });
        match r {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(ETIMEDOUT) => return Ok(0),
            Err(_) => return Err(signal::ERESTARTSYS),
        }
    };
    t.wq.wake_all();
    notify();
    Ok(n)
}

pub fn slave_write(t: &Tty, f: &File, data: &[u8]) -> Result<usize, Errno> {
    if t.console {
        crate::console::write_bytes(data);
        return Ok(data.len());
    }
    if t.st.lock().t.lflag & TOSTOP != 0 {
        bg_check(t, 22)?;
    }
    let nb = f.nonblock();
    let mut done = 0;
    while done < data.len() {
        if t.st.lock().hup {
            return if done > 0 { Ok(done) } else { Err(EIO) };
        }
        let chunk = &data[done..(done + 4096).min(data.len())];
        let oflag = t.st.lock().t.oflag;
        let r = t.wq.wait_until(None, || {
            let mut o = t.out.lock();
            if o.len() + chunk.len() * 2 <= PTY_BUF || o.len() < 1024 {
                push_out(&mut o, oflag, chunk);
                return Some(Ok(chunk.len()));
            }
            if nb {
                return Some(Err(EAGAIN));
            }
            None
        });
        match r {
            Ok(Ok(n)) => {
                done += n;
                t.mq.wake_all();
                notify();
            }
            Ok(Err(e)) => return if done > 0 { Ok(done) } else { Err(e) },
            Err(_) => return if done > 0 { Ok(done) } else { Err(signal::ERESTARTSYS) },
        }
    }
    Ok(done)
}

pub fn slave_poll(t: &Tty) -> u32 {
    if t.console {
        pump();
    }
    let st = t.st.lock();
    let mut ev = 0;
    if !st.ready.is_empty() {
        ev |= POLLIN;
    }
    if st.hup {
        ev |= POLLHUP | POLLIN;
    }
    drop(st);
    if t.console || t.out.lock().len() < PTY_BUF {
        ev |= POLLOUT;
    }
    ev
}

pub fn master_read(t: &Tty, f: &File, buf: &mut [u8]) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Ok(0);
    }
    let nb = f.nonblock();
    let r = t.mq.wait_until(None, || {
        let mut o = t.out.lock();
        if !o.is_empty() {
            let n = buf.len().min(o.len());
            for (i, c) in o.drain(..n).enumerate() {
                buf[i] = c;
            }
            return Some(Ok(n));
        }
        drop(o);
        if t.slave_closed.load(Ordering::Acquire) && t.slaves.load(Ordering::Acquire) == 0 {
            return Some(Err(EIO));
        }
        if nb {
            return Some(Err(EAGAIN));
        }
        None
    });
    match r {
        Ok(Ok(n)) => {
            t.wq.wake_all();
            notify();
            Ok(n)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(signal::ERESTARTSYS),
    }
}

pub fn master_write(t: &Tty, f: &File, data: &[u8]) -> Result<usize, Errno> {
    let nb = f.nonblock();
    let mut done = 0;
    while done < data.len() {
        let chunk = &data[done..(done + 512).min(data.len())];
        let mut sigs = Vec::new();
        let mut fg = 0;
        let r = t.wq.wait_until(None, || {
            let mut st = t.st.lock();
            if st.ready.len() >= PTY_BUF {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            for &c in chunk {
                t.input(&mut st, c, &mut sigs);
            }
            fg = st.fg;
            Some(Ok(chunk.len()))
        });
        if fg != 0 {
            for sig in sigs {
                send_pgrp(fg, sig);
            }
        }
        match r {
            Ok(Ok(n)) => {
                done += n;
                t.rq.wake_all();
                t.mq.wake_all();
                notify();
            }
            Ok(Err(e)) => return if done > 0 { Ok(done) } else { Err(e) },
            Err(_) => return if done > 0 { Ok(done) } else { Err(signal::ERESTARTSYS) },
        }
    }
    Ok(done)
}

pub fn master_poll(t: &Tty) -> u32 {
    let mut ev = 0;
    if !t.out.lock().is_empty() {
        ev |= POLLIN;
    } else if t.slave_closed.load(Ordering::Acquire) && t.slaves.load(Ordering::Acquire) == 0 {
        ev |= POLLHUP;
    }
    if t.st.lock().ready.len() < PTY_BUF {
        ev |= POLLOUT;
    }
    ev
}

// ---- ioctl ------------------------------------------------------------------------------------------------------

fn winch(fg: u32) {
    if fg != 0 {
        send_pgrp(fg, 28);
    }
}

fn hangup_session(t: &Tty) {
    let fg = {
        let mut st = t.st.lock();
        let fg = st.fg;
        st.sid = 0;
        st.fg = 0;
        fg
    };
    if fg != 0 {
        send_pgrp(fg, signal::SIGHUP);
        send_pgrp(fg, signal::SIGCONT);
    }
}

/// A session leader exits: its controlling terminal's foreground group gets SIGHUP.
pub fn session_leader_exit(me: &crate::task::Process) {
    let id = me.ctty.swap(0, Ordering::Relaxed);
    if me.sid.load(Ordering::Relaxed) != me.pid {
        return;
    }
    if let Some(t) = by_id(id) {
        if t.st.lock().sid == me.pid {
            hangup_session(&t);
        }
    }
}

pub fn ioctl(t: &Tty, master: bool, req: u64, arg: u64) -> Result<u64, Errno> {
    let cur = sched::cur();
    let mm = cur.proc.mm();
    let me = &cur.proc;
    match req {
        0x5401 | 0x5402 | 0x5403 | 0x5404 => {
            // TCGETS / TCSETS / TCSETSW / TCSETSF (struct termios: 4 x u32, c_line, c_cc[19])
            if req == 0x5401 {
                let st = t.st.lock();
                let mut b = [0u8; 36];
                b[0..4].copy_from_slice(&st.t.iflag.to_le_bytes());
                b[4..8].copy_from_slice(&st.t.oflag.to_le_bytes());
                b[8..12].copy_from_slice(&st.t.cflag.to_le_bytes());
                b[12..16].copy_from_slice(&st.t.lflag.to_le_bytes());
                b[17..36].copy_from_slice(&st.t.cc);
                drop(st);
                mm.write(arg, &b)?;
            } else {
                let mut b = [0u8; 36];
                mm.read(arg, &mut b)?;
                if !master {
                    bg_check(t, 22)?;
                }
                {
                    let mut st = t.st.lock();
                    st.t.iflag = u32::from_le_bytes(b[0..4].try_into().unwrap());
                    st.t.oflag = u32::from_le_bytes(b[4..8].try_into().unwrap());
                    st.t.cflag = u32::from_le_bytes(b[8..12].try_into().unwrap());
                    st.t.lflag = u32::from_le_bytes(b[12..16].try_into().unwrap());
                    st.t.cc.copy_from_slice(&b[17..36]);
                    if req == 0x5404 {
                        st.line.clear();
                        st.ready.clear();
                    }
                    t.flush_line_if_raw(&mut st);
                }
                t.rq.wake_all();
                notify();
            }
            Ok(0)
        }
        0x5413 => {
            let st = t.st.lock();
            let mut b = [0u8; 8];
            b[0..2].copy_from_slice(&st.rows.to_le_bytes());
            b[2..4].copy_from_slice(&st.cols.to_le_bytes());
            b[4..6].copy_from_slice(&st.xpix.to_le_bytes());
            b[6..8].copy_from_slice(&st.ypix.to_le_bytes());
            drop(st);
            mm.write(arg, &b)?;
            Ok(0)
        }
        0x5414 => {
            let mut b = [0u8; 8];
            mm.read(arg, &mut b)?;
            let fg = {
                let mut st = t.st.lock();
                let new = (u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]]));
                let changed = new != (st.rows, st.cols);
                st.rows = new.0;
                st.cols = new.1;
                st.xpix = u16::from_le_bytes([b[4], b[5]]);
                st.ypix = u16::from_le_bytes([b[6], b[7]]);
                if changed { st.fg } else { 0 }
            };
            winch(fg);
            Ok(0)
        }
        0x540f => {
            // TIOCGPGRP: the foreground group (the caller's own while none was set)
            let fg = t.st.lock().fg;
            let v = if fg != 0 { fg } else { me.pgid.load(Ordering::Relaxed) };
            mm.write(arg, &v.to_le_bytes())?;
            Ok(0)
        }
        0x5410 => {
            // TIOCSPGRP
            let mut b = [0u8; 4];
            mm.read(arg, &mut b)?;
            let pg = u32::from_le_bytes(b);
            if pg == 0 || pg > i32::MAX as u32 {
                return Err(EINVAL);
            }
            if !t.console && !master {
                if me.ctty.load(Ordering::Relaxed) != t.id {
                    return Err(ENOTTY);
                }
                let sid = me.sid.load(Ordering::Relaxed);
                let ok = crate::task::all_pids().into_iter().filter_map(crate::task::find_proc).any(|p| p.pgid.load(Ordering::Relaxed) == pg && p.sid.load(Ordering::Relaxed) == sid);
                if !ok {
                    return Err(EPERM);
                }
            }
            t.st.lock().fg = pg;
            Ok(0)
        }
        0x540e => {
            // TIOCSCTTY: the caller's session takes the terminal
            if master {
                return Err(ENOTTY);
            }
            if t.console {
                t.st.lock().fg = me.pgid.load(Ordering::Relaxed);
                me.ctty.store(t.id, Ordering::Relaxed);
                return Ok(0);
            }
            let pid = me.pid;
            if me.sid.load(Ordering::Relaxed) != pid {
                return Err(EPERM);
            }
            let mut st = t.st.lock();
            if me.ctty.load(Ordering::Relaxed) == t.id && st.sid == pid {
                return Ok(0);
            }
            if me.ctty.load(Ordering::Relaxed) > 1 {
                return Err(EPERM);
            }
            if st.sid != 0 && st.sid != pid && !(arg == 1 && crate::cred::capable(crate::cred::Cap::SysAdmin)) {
                return Err(EPERM);
            }
            st.sid = pid;
            st.fg = me.pgid.load(Ordering::Relaxed);
            drop(st);
            me.ctty.store(t.id, Ordering::Relaxed);
            Ok(0)
        }
        0x5422 => {
            // TIOCNOTTY
            if me.ctty.load(Ordering::Relaxed) != t.id {
                return Err(ENOTTY);
            }
            if me.sid.load(Ordering::Relaxed) == me.pid && !t.console {
                hangup_session(t);
            }
            me.ctty.store(0, Ordering::Relaxed);
            Ok(0)
        }
        0x5429 => {
            // TIOCGSID
            let s = t.st.lock().sid;
            mm.write(arg, &(if s != 0 { s } else { me.sid.load(Ordering::Relaxed) }).to_le_bytes())?;
            Ok(0)
        }
        0x540b => {
            // TCFLSH: 0 input, 1 output, 2 both
            if arg == 0 || arg == 2 {
                let mut st = t.st.lock();
                st.line.clear();
                st.ready.clear();
            }
            if (arg == 1 || arg == 2) && !t.console {
                t.out.lock().clear();
            }
            t.wq.wake_all();
            notify();
            Ok(0)
        }
        0x5409 | 0x540a | 0x5425 | 0x5427 | 0x5428 | 0x540c | 0x540d => Ok(0), // TCSBRK TCXONC TIOCSBRK/CBRK TIOCEXCL/NXCL
        0x5424 => {
            // TIOCGETD: N_TTY
            mm.write(arg, &0u32.to_le_bytes())?;
            Ok(0)
        }
        0x5423 => Ok(0), // TIOCSETD
        0x541b => {
            if t.console {
                pump();
            }
            let n = if master { t.out.lock().len() } else { t.st.lock().ready.iter().filter(|&&c| c != EOF_MARK).count() } as u32;
            mm.write(arg, &n.to_le_bytes())?;
            Ok(0)
        }
        0x5411 => {
            // TIOCOUTQ
            let n = if master { 0 } else { t.out.lock().len() } as u32;
            mm.write(arg, &n.to_le_bytes())?;
            Ok(0)
        }
        0x8004_5430 if !t.console => {
            // TIOCGPTN
            mm.write(arg, &(t.id - 2).to_le_bytes())?;
            Ok(0)
        }
        0x4004_5431 if master => {
            // TIOCSPTLCK
            let mut b = [0u8; 4];
            mm.read(arg, &mut b)?;
            t.st.lock().locked = u32::from_le_bytes(b) != 0;
            Ok(0)
        }
        0x8004_5439 if master => {
            // TIOCGPTLCK
            let l = t.st.lock().locked as u32;
            mm.write(arg, &l.to_le_bytes())?;
            Ok(0)
        }
        0x4004_5436 if master => {
            // TIOCSIG: the master delivers a signal to the foreground group
            let sig = arg as u32;
            let fg = t.st.lock().fg;
            if fg != 0 && sig != 0 && sig < 32 {
                send_pgrp(fg, sig);
            }
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

// ---- the file operations ----------------------------------------------------------------------------------------

/// /dev/ptmx opened: a new pair.
pub struct PtyMaster {
    pub t: Arc<Tty>,
}

pub fn open_master() -> Result<Box<dyn FileOps>, Errno> {
    Ok(Box::new(PtyMaster { t: new_pty()? }))
}

impl Drop for PtyMaster {
    fn drop(&mut self) {
        let t = &self.t;
        t.master_open.store(false, Ordering::Release);
        let fg = {
            let mut st = t.st.lock();
            st.hup = true;
            st.fg
        };
        if fg != 0 {
            send_pgrp(fg, signal::SIGHUP);
            send_pgrp(fg, signal::SIGCONT);
        }
        t.rq.wake_all();
        t.wq.wake_all();
        notify();
        release(t);
    }
}

impl FileOps for PtyMaster {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        master_read(&self.t, f, buf)
    }
    fn write(&self, f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        master_write(&self.t, f, buf)
    }
    fn poll(&self, _f: &File) -> u32 {
        master_poll(&self.t)
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        ioctl(&self.t, true, req, arg)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o666, nlink: 1, rdev: 5 << 8 | 2, blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "ptmx"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub struct PtySlave {
    pub t: Arc<Tty>,
}

pub fn open_slave(n: u32) -> Result<Box<dyn FileOps>, Errno> {
    let t = pty_by_idx(n).ok_or(ENXIO)?;
    if t.st.lock().locked || !t.master_open.load(Ordering::Acquire) {
        return Err(EIO);
    }
    t.slaves.fetch_add(1, Ordering::AcqRel);
    t.slave_closed.store(false, Ordering::Release);
    Ok(Box::new(PtySlave { t }))
}

/// open() of a terminal without O_NOCTTY: a session leader without a controlling terminal acquires it.
pub fn open_ctty(f: &File) {
    let Some(s) = f.ops.as_any().downcast_ref::<PtySlave>() else { return };
    let me = &sched::cur().proc;
    if me.sid.load(Ordering::Relaxed) == me.pid && me.ctty.load(Ordering::Relaxed) == 0 {
        let mut st = s.t.st.lock();
        if st.sid == 0 {
            st.sid = me.pid;
            st.fg = me.pgid.load(Ordering::Relaxed);
            drop(st);
            me.ctty.store(s.t.id, Ordering::Relaxed);
        }
    }
}

impl Drop for PtySlave {
    fn drop(&mut self) {
        let t = &self.t;
        if t.slaves.fetch_sub(1, Ordering::AcqRel) == 1 {
            t.slave_closed.store(true, Ordering::Release);
            t.mq.wake_all();
            notify();
            release(t);
        }
    }
}

impl FileOps for PtySlave {
    fn read(&self, f: &File, buf: &mut [u8], _off: u64) -> Result<usize, Errno> {
        slave_read(&self.t, f, buf)
    }
    fn write(&self, f: &File, buf: &[u8], _off: u64) -> Result<usize, Errno> {
        slave_write(&self.t, f, buf)
    }
    fn poll(&self, _f: &File) -> u32 {
        slave_poll(&self.t)
    }
    fn ioctl(&self, _f: &File, req: u64, arg: u64) -> Result<u64, Errno> {
        ioctl(&self.t, false, req, arg)
    }
    fn stat(&self, _f: &File) -> Stat {
        Stat { dev: 5, mode: S_IFCHR | 0o620, nlink: 1, uid: self.t.owner.0, gid: self.t.owner.1, rdev: 136 << 8 | (self.t.id - 2) as u64, blksize: 1024, ..Stat::default() }
    }
    fn label(&self) -> &'static str {
        "pts"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /dev/pts
pub struct PtsDir;

impl DynDir for PtsDir {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>> {
        let n: u32 = name.parse().ok()?;
        if alloc::format!("{n}") != name {
            return None;
        }
        let t = pty_by_idx(n)?;
        let i = Inode::new(Kind::Char(dev::CharDev::Pts(n as u16)), S_IFCHR | 0o620, 5);
        i.uid.store(t.owner.0, Ordering::Relaxed);
        i.gid.store(t.owner.1, Ordering::Relaxed);
        Some(i)
    }
    fn list(&self) -> Vec<(String, u32)> {
        pty_indices().into_iter().map(|n| (alloc::format!("{n}"), 2)).collect()
    }
}
