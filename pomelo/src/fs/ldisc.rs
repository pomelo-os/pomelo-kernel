// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A terminal line discipline (the N_TTY subset real programs rely on),
//! independent of what is behind the terminal.  Pseudo-terminals use it; the
//! console keeps its own, older discipline in `tty.rs` whose behaviour the
//! existing tests pin down byte for byte.
//!
//! The semantics follow Linux's n_tty (drivers/tty/n_tty.c, GPL-2.0): the
//! field layout of `struct termios`, the input flags (ISTRIP, INLCR, IGNCR,
//! ICRNL, IXON), the canonical editing keys (ERASE, KILL, WERASE, LNEXT, EOF,
//! EOL), the echo flags (ECHOE, ECHOK, ECHOKE, ECHOCTL, ECHONL) and the output
//! post-processing (ONLCR, OCRNL, ONOCR, ONLRET, XTABS) are the same, so
//! `stty`, readline and curses behave as on Linux.  Not implemented: XCASE,
//! IUCLC, ECHOPRT, PARMRK/INPCK, IXOFF/IMAXBEL, software flow control on
//! the producer side beyond stopping slave output with ^S.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

// c_iflag
pub const ISTRIP: u32 = 0x20;
pub const INLCR: u32 = 0x40;
pub const IGNCR: u32 = 0x80;
pub const ICRNL: u32 = 0x100;
pub const IXON: u32 = 0x400;
pub const IXANY: u32 = 0x800;
pub const IUTF8: u32 = 0x4000;
// c_oflag
pub const OPOST: u32 = 0x1;
pub const OLCUC: u32 = 0x2;
pub const ONLCR: u32 = 0x4;
pub const OCRNL: u32 = 0x8;
pub const ONOCR: u32 = 0x10;
pub const ONLRET: u32 = 0x20;
pub const TABDLY: u32 = 0x1800;
pub const XTABS: u32 = 0x1800;
// c_lflag
pub const ISIG: u32 = 0x1;
pub const ICANON: u32 = 0x2;
pub const ECHO: u32 = 0x8;
pub const ECHOE: u32 = 0x10;
pub const ECHOK: u32 = 0x20;
pub const ECHONL: u32 = 0x40;
pub const NOFLSH: u32 = 0x80;
pub const TOSTOP: u32 = 0x100;
pub const ECHOCTL: u32 = 0x200;
pub const ECHOKE: u32 = 0x800;
pub const IEXTEN: u32 = 0x8000;

// c_cc indices
pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VERASE: usize = 2;
pub const VKILL: usize = 3;
pub const VEOF: usize = 4;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const VSTART: usize = 8;
pub const VSTOP: usize = 9;
pub const VSUSP: usize = 10;
pub const VEOL: usize = 11;
pub const VREPRINT: usize = 12;
pub const VWERASE: usize = 14;
pub const VLNEXT: usize = 15;
pub const VEOL2: usize = 16;

pub const NCCS: usize = 19;
/// `struct termios` as the kernel ABI lays it out.
pub const TERMIOS_SIZE: usize = 36;
/// `struct termios2`: termios plus the two speeds.
pub const TERMIOS2_SIZE: usize = 44;

/// Capacity of the input queue, as N_TTY_BUF_SIZE.
pub const INPUT_CAP: usize = 4096;

/// Queue entry flags: the byte ends a line (and is delivered), or an end-of-file mark (not delivered).
const TERM: u16 = 0x100;
const EOF_MARK: u16 = 0x200;

#[derive(Clone)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub line: u8,
    pub cc: [u8; NCCS],
    pub ispeed: u32,
    pub ospeed: u32,
}

impl Termios {
    /// Linux's `tty_std_termios`: what a freshly opened pty slave starts with.
    pub const fn standard() -> Termios {
        Termios {
            iflag: ICRNL | IXON,
            oflag: OPOST | ONLCR,
            cflag: 0xf | 0x30 | 0x80 | 0x400, // B38400 | CS8 | CREAD | HUPCL
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            line: 0,
            cc: [3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0],
            ispeed: 38400,
            ospeed: 38400,
        }
    }

    pub fn to_bytes(&self) -> [u8; TERMIOS_SIZE] {
        let mut out = [0u8; TERMIOS_SIZE];
        out[0..4].copy_from_slice(&self.iflag.to_le_bytes());
        out[4..8].copy_from_slice(&self.oflag.to_le_bytes());
        out[8..12].copy_from_slice(&self.cflag.to_le_bytes());
        out[12..16].copy_from_slice(&self.lflag.to_le_bytes());
        out[16] = self.line;
        out[17..36].copy_from_slice(&self.cc);
        out
    }

    pub fn to_bytes2(&self) -> [u8; TERMIOS2_SIZE] {
        let mut out = [0u8; TERMIOS2_SIZE];
        out[..TERMIOS_SIZE].copy_from_slice(&self.to_bytes());
        out[36..40].copy_from_slice(&self.ispeed.to_le_bytes());
        out[40..44].copy_from_slice(&self.ospeed.to_le_bytes());
        out
    }

    /// Parse the first 36 bytes of a user `termios` (a `termios2` also carries speeds).
    /// The line-discipline number is not taken from the caller: only N_TTY exists.
    pub fn from_bytes(raw: &[u8], old: &Termios) -> Termios {
        let u32_at = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
        let mut t = old.clone();
        t.iflag = u32_at(0);
        t.oflag = u32_at(4);
        t.cflag = u32_at(8);
        t.lflag = u32_at(12);
        t.cc.copy_from_slice(&raw[17..36]);
        if raw.len() >= TERMIOS2_SIZE {
            t.ispeed = u32_at(36);
            t.ospeed = u32_at(40);
        } else {
            // Old-style interfaces carry the speed as the CBAUD bits of c_cflag.
            let speed = baud_of(t.cflag & 0o10017);
            if speed != 0 {
                t.ispeed = speed;
                t.ospeed = speed;
            }
        }
        t
    }
}

/// Bits per second for a `Bxxx` code (0 = unknown / hang up).
fn baud_of(code: u32) -> u32 {
    const LOW: [u32; 16] = [0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400];
    const HIGH: [u32; 16] = [
        0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000,
        4000000,
    ];
    if code & 0o10000 != 0 { HIGH[(code & 0xf) as usize] } else { LOW[(code & 0xf) as usize] }
}

/// What processing a byte caused besides queueing data.
#[derive(Default)]
pub struct Effects {
    /// A terminal-generated signal for the foreground group.
    pub signal: Option<i32>,
    /// ^S / ^Q seen: (changed, stopped).
    pub flow: Option<bool>,
    /// The input queue was flushed (a packet-mode reader is told).
    pub flushed: bool,
    /// Something became readable.
    pub wake: bool,
}

pub struct Ldisc {
    pub t: Termios,
    /// Characters waiting for `read`; see `TERM` / `EOF_MARK`.
    ready: VecDeque<u16>,
    /// Number of line ends in `ready`.
    lines: usize,
    /// The line being edited (canonical mode).
    line: Vec<u8>,
    /// Column where the line being edited starts, for erasing tabs.
    line_col: u32,
    /// The next input character is taken literally (VLNEXT).
    lnext: bool,
    /// Output column, shared by echo and slave output as in Linux.
    pub column: u32,
    /// Output is stopped by ^S.
    pub stopped: bool,
    /// Echo is dropped once the output queue holds this many bytes (a long line erased with ECHOKE
    /// would otherwise produce far more echo than the queue is meant to hold).
    pub echo_limit: usize,
}

fn is_ctl(c: u8) -> bool {
    c < 0x20 || c == 0x7f
}

impl Ldisc {
    pub const fn new() -> Ldisc {
        Ldisc {
            t: Termios::standard(),
            ready: VecDeque::new(),
            lines: 0,
            line: Vec::new(),
            line_col: 0,
            lnext: false,
            column: 0,
            stopped: false,
            echo_limit: usize::MAX,
        }
    }

    /// Free everything (the queue memory is the only thing that is not bounded by the struct).
    pub fn release(&mut self) {
        self.ready = VecDeque::new();
        self.line = Vec::new();
    }

    fn canonical(&self) -> bool {
        self.t.lflag & ICANON != 0
    }

    /// Bytes the queue can still take (editing buffer included).
    pub fn room(&self) -> usize {
        (INPUT_CAP - 1).saturating_sub(self.ready.len() + self.line.len())
    }

    pub fn t_canonical(&self) -> bool {
        self.canonical()
    }

    /// Data bytes in the queue (not counting the line being edited).
    pub fn queued(&self) -> usize {
        self.ready.iter().filter(|&&e| e & EOF_MARK == 0).count()
    }

    /// Bytes a read could return right now (`FIONREAD`): in canonical mode only finished lines count.
    pub fn inq(&self) -> usize {
        if !self.canonical() {
            return self.queued();
        }
        let end = self.ready.iter().rposition(|&e| e & (TERM | EOF_MARK) != 0).map_or(0, |i| i + 1);
        self.ready.iter().take(end).filter(|&&e| e & EOF_MARK == 0).count()
    }

    /// Would a read return without waiting?
    pub fn readable(&self) -> bool {
        if self.canonical() {
            self.lines > 0
        } else {
            let min = self.t.cc[VMIN] as usize;
            // With VMIN = 0 and VTIME > 0 the read returns as soon as one byte is there.
            self.ready.len() >= min.max(1) || (min == 0 && self.t.cc[VTIME] == 0)
        }
    }

    pub fn flush_input(&mut self) {
        self.ready.clear();
        self.line.clear();
        self.lines = 0;
        self.lnext = false;
    }

    /// Take data for a reader; canonical reads return at most one line.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        if self.canonical() {
            while n < out.len() {
                let Some(e) = self.ready.pop_front() else { break };
                if e & EOF_MARK != 0 {
                    self.lines -= 1;
                    break;
                }
                out[n] = e as u8;
                n += 1;
                if e & TERM != 0 {
                    self.lines -= 1;
                    break;
                }
            }
            // A line that exactly filled the buffer: its end-of-file mark goes with it, or the
            // next read would report an end of file nobody typed.
            if n == out.len() && self.ready.front().is_some_and(|&e| e & EOF_MARK != 0) {
                self.ready.pop_front();
                self.lines -= 1;
            }
        } else {
            while n < out.len() {
                let Some(e) = self.ready.pop_front() else { break };
                if e & EOF_MARK == 0 {
                    out[n] = e as u8;
                    n += 1;
                }
            }
        }
        n
    }

    /// Install new terminal settings, keeping the queues consistent across a canonical/raw switch.
    pub fn set_termios(&mut self, new: Termios) -> bool {
        let was = self.canonical();
        self.t = new;
        let now = self.canonical();
        if was != now {
            self.lnext = false;
            if !now {
                // Leaving canonical mode: what was typed so far becomes readable data.
                let line = core::mem::take(&mut self.line);
                self.ready.extend(line.into_iter().map(u16::from));
                self.ready.retain(|&e| e & EOF_MARK == 0);
                for e in self.ready.iter_mut() {
                    *e &= 0xff;
                }
                self.lines = 0;
            } else if let Some(last) = self.ready.back_mut() {
                // Entering it with data queued: the data forms one finished line.
                *last |= TERM;
                self.lines = 1;
            }
        }
        was != now
    }

    // ---- output side ------------------------------------------------------

    /// Output post-processing of one byte into `out`.  `room` bytes must be available (2 suffice).
    pub fn output_byte(&mut self, c: u8, out: &mut VecDeque<u8>) {
        let t = &self.t;
        if t.oflag & OPOST == 0 {
            out.push_back(c);
            return;
        }
        let mut c = c;
        match c {
            b'\n' => {
                if t.oflag & ONLRET != 0 {
                    self.column = 0;
                }
                if t.oflag & ONLCR != 0 {
                    out.push_back(b'\r');
                    self.column = 0;
                }
            }
            b'\r' => {
                if t.oflag & ONOCR != 0 && self.column == 0 {
                    return;
                }
                if t.oflag & OCRNL != 0 {
                    c = b'\n';
                    if t.oflag & ONLRET != 0 {
                        self.column = 0;
                    }
                } else {
                    self.column = 0;
                }
            }
            b'\t' => {
                let spaces = 8 - (self.column & 7);
                if t.oflag & TABDLY == XTABS {
                    self.column += spaces;
                    for _ in 0..spaces {
                        out.push_back(b' ');
                    }
                    return;
                }
                self.column += spaces;
            }
            8 => self.column = self.column.saturating_sub(1),
            _ => {
                if t.oflag & OLCUC != 0 {
                    c = c.to_ascii_uppercase();
                }
                if !is_ctl(c) {
                    self.column += 1;
                }
            }
        }
        out.push_back(c);
    }

    /// Worst-case bytes the echo of one input byte can produce.
    pub const ECHO_MAX: usize = 24;

    fn echo_raw(&mut self, bytes: &[u8], out: &mut VecDeque<u8>) {
        if out.len() >= self.echo_limit {
            return;
        }
        for &b in bytes {
            self.output_byte(b, out);
        }
    }

    /// Echo a typed character, control characters as ^X when ECHOCTL is set.
    fn echo_char(&mut self, c: u8, out: &mut VecDeque<u8>) {
        if self.t.lflag & ECHO == 0 {
            return;
        }
        if is_ctl(c) && c != b'\n' && c != b'\t' && self.t.lflag & ECHOCTL != 0 {
            self.echo_raw(&[b'^', c ^ 0x40], out);
        } else {
            self.echo_raw(&[c], out);
        }
    }

    /// Display columns the bytes of the line occupy, starting at `col`.
    fn columns(&self, bytes: &[u8], mut col: u32) -> u32 {
        let utf8 = self.t.iflag & IUTF8 != 0;
        for &c in bytes {
            match c {
                b'\t' => col = (col | 7) + 1,
                8 => col = col.saturating_sub(1),
                _ if utf8 && c & 0xc0 == 0x80 => {}
                _ if is_ctl(c) => {
                    if self.t.lflag & ECHOCTL != 0 {
                        col += 2
                    }
                }
                _ => col += 1,
            }
        }
        col
    }

    /// Remove the last character of the edited line and erase it on the display.
    fn erase_one(&mut self, out: &mut VecDeque<u8>) {
        let Some(mut c) = self.line.pop() else { return };
        if self.t.iflag & IUTF8 != 0 {
            while c & 0xc0 == 0x80 {
                match self.line.pop() {
                    Some(prev) => c = prev,
                    None => break,
                }
            }
        }
        if self.t.lflag & ECHO == 0 {
            return;
        }
        if self.t.lflag & ECHOE == 0 {
            // No visual erase: show the erase character instead (done by the caller for the first one).
            return;
        }
        let cells = if c == b'\t' {
            let before = self.columns(&self.line, self.line_col);
            ((before | 7) + 1 - before) as usize
        } else if is_ctl(c) {
            if self.t.lflag & ECHOCTL != 0 { 2 } else { 0 }
        } else {
            1
        };
        for _ in 0..cells {
            self.echo_raw(b"\x08 \x08", out);
        }
    }

    /// Move the edited line to the readers, ending it with `last` (a data byte or the EOF mark).
    fn commit(&mut self, last: Option<u8>, fx: &mut Effects) {
        let line = core::mem::take(&mut self.line);
        self.ready.extend(line.into_iter().map(u16::from));
        match last {
            Some(b) => self.ready.push_back(u16::from(b) | TERM),
            None => self.ready.push_back(EOF_MARK),
        }
        self.lines += 1;
        fx.wake = true;
    }

    /// Run one received byte through the discipline; echo goes to `out`.
    pub fn input(&mut self, mut c: u8, out: &mut VecDeque<u8>, fx: &mut Effects) {
        let (i, l) = (self.t.iflag, self.t.lflag);
        if i & ISTRIP != 0 {
            c &= 0x7f;
        }
        if self.lnext {
            self.lnext = false;
            self.insert(c, out, fx);
            return;
        }
        if c == b'\r' {
            if i & IGNCR != 0 {
                return;
            }
            if i & ICRNL != 0 {
                c = b'\n';
            }
        } else if c == b'\n' && i & INLCR != 0 {
            c = b'\r';
        }
        let cc = self.t.cc;
        let is = |idx: usize| cc[idx] != 0 && cc[idx] == c;
        if i & IXON != 0 {
            if is(VSTOP) {
                self.stopped = true;
                fx.flow = Some(true);
                return;
            }
            if is(VSTART) {
                self.stopped = false;
                fx.flow = Some(false);
                return;
            }
            if self.stopped && i & IXANY != 0 {
                self.stopped = false; // any character restarts output; it is processed normally
                fx.flow = Some(false);
            }
        }
        if l & ISIG != 0 {
            let sig = if is(VINTR) {
                Some(2) // SIGINT
            } else if is(VQUIT) {
                Some(3) // SIGQUIT
            } else if is(VSUSP) {
                Some(20) // SIGTSTP
            } else {
                None
            };
            if let Some(sig) = sig {
                if l & NOFLSH == 0 {
                    self.flush_input();
                    fx.flushed = true;
                }
                self.echo_char(c, out);
                fx.signal = Some(sig);
                fx.wake = true;
                return;
            }
        }
        if l & ICANON == 0 {
            if self.room() > 0 {
                self.ready.push_back(u16::from(c));
                self.echo_char(c, out);
                fx.wake = true;
            }
            return;
        }
        let ext = l & IEXTEN != 0;
        if is(VERASE) {
            if self.line.is_empty() {
                return;
            }
            if l & ECHO != 0 && l & ECHOE == 0 {
                self.echo_char(c, out);
            }
            self.erase_one(out);
            return;
        }
        if is(VKILL) {
            if l & ECHO != 0 {
                if l & ECHOKE != 0 && l & ECHOE != 0 {
                    while !self.line.is_empty() {
                        self.erase_one(out);
                    }
                } else {
                    self.echo_char(c, out);
                    if l & ECHOK != 0 {
                        self.echo_raw(b"\n", out);
                    }
                }
            }
            self.line.clear();
            return;
        }
        if ext && is(VWERASE) {
            while matches!(self.line.last(), Some(b' ' | b'\t')) {
                self.erase_one(out);
            }
            let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
            match self.line.last() {
                Some(&b) if word(b) => {
                    while self.line.last().is_some_and(|&b| word(b)) {
                        self.erase_one(out);
                    }
                }
                Some(_) => self.erase_one(out),
                None => {}
            }
            return;
        }
        if ext && is(VLNEXT) {
            self.lnext = true;
            if l & ECHO != 0 && l & ECHOCTL != 0 {
                self.echo_raw(b"^\x08", out);
            }
            return;
        }
        if ext && is(VREPRINT) {
            if l & ECHO != 0 {
                self.echo_char(c, out);
                self.echo_raw(b"\n", out);
                let line = self.line.clone();
                self.line_col = 0;
                for b in line {
                    self.echo_char(b, out);
                }
            }
            return;
        }
        if c == b'\n' || is(VEOL) || (ext && is(VEOL2)) {
            if l & (ECHO | ECHONL) != 0 && c == b'\n' {
                self.echo_raw(b"\n", out);
            } else if l & ECHO != 0 {
                self.echo_char(c, out);
            }
            self.commit(Some(c), fx);
            return;
        }
        if is(VEOF) {
            self.commit(None, fx);
            return;
        }
        self.insert(c, out, fx);
    }

    /// Add an ordinary (or literal) character to the line being edited / the raw queue.
    fn insert(&mut self, c: u8, out: &mut VecDeque<u8>, fx: &mut Effects) {
        if self.room() == 0 {
            return; // buffer full: dropped, as Linux does (it rings the bell)
        }
        if !self.canonical() {
            self.ready.push_back(u16::from(c));
            fx.wake = true;
        } else {
            if self.line.is_empty() {
                self.line_col = self.column;
            }
            self.line.push(c);
        }
        self.echo_char(c, out);
    }
}
