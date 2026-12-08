// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The console terminal: line discipline on top of the serial port.
//!
//! Input is polled from the UART on every timer tick (interrupt-driven input
//! arrives with the real serial driver).  Supports canonical mode with echo
//! and erase, raw mode, ^C / ^D, and the termios ioctls shells need.

use crate::arch::serial;
use crate::console;
use crate::errno::*;
use crate::sync::Spinlock;
use crate::task::{self, WaitQueue, signal};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const ICRNL: u32 = 0x100;
const ISIG: u32 = 0x1;
const ICANON: u32 = 0x2;
const ECHO: u32 = 0x8;
const MAX_LINE: usize = 4096;

pub const TERMIOS_SIZE: usize = 36;

struct Tty {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    cc: [u8; 19],
    /// Line being edited (canonical mode).
    line: Vec<u8>,
    /// Bytes ready for `read`.
    ready: VecDeque<u8>,
    /// Pending end-of-file indications (^D on an empty line).
    eof: u32,
    /// Foreground process group (target of ^C).
    pgrp: u32,
    /// Session this terminal is the controlling terminal of.
    session: u32,
}

const DEFAULT_CC: [u8; 19] = [3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0];

static TTY: Spinlock<Tty> = Spinlock::new(Tty {
    iflag: ICRNL | 0x400,
    oflag: 0x5,
    cflag: 0xbf,
    lflag: ISIG | ICANON | ECHO | 0x10 | 0x20 | 0x8000,
    cc: DEFAULT_CC,
    line: Vec::new(),
    ready: VecDeque::new(),
    eof: 0,
    pgrp: 0,
    session: 0,
});
static READERS: WaitQueue = WaitQueue::new();

/// Run one received byte through the line discipline.
fn receive(t: &mut Tty, mut b: u8, interrupt: &mut Option<(u32, i32)>, wake: &mut bool) {
    if b == b'\r' && t.iflag & ICRNL != 0 {
        b = b'\n';
    }
    let echo = t.lflag & ECHO != 0;
    if t.lflag & ISIG != 0 {
        // VINTR, VQUIT, VSUSP: signal the foreground process group.
        let hit = [(0, signal::SIGINT, "^C\n"), (1, signal::SIGQUIT, "^\\\n"), (10, signal::SIGTSTP, "^Z\n")]
            .into_iter()
            .find(|(index, ..)| t.cc[*index] != 0 && b == t.cc[*index]);
        if let Some((_, sig, text)) = hit {
            t.line.clear();
            console::write_bytes(text.as_bytes());
            *interrupt = Some((t.pgrp, sig));
            *wake = true;
            return;
        }
    }
    if t.lflag & ICANON == 0 {
        if t.ready.len() < MAX_LINE {
            t.ready.push_back(b);
            *wake = true;
        }
        if echo {
            console::write_bytes(&[b]);
        }
        return;
    }
    match b {
        0x7f | 0x08 => {
            if t.line.pop().is_some() && echo {
                console::write_bytes(b"\x08 \x08");
            }
        }
        4 => {
            // ^D: flush the line; on an empty line, signal end of file.
            if t.line.is_empty() {
                t.eof += 1;
            } else {
                let line = core::mem::take(&mut t.line);
                t.ready.extend(line);
            }
            *wake = true;
        }
        b'\n' => {
            let line = core::mem::take(&mut t.line);
            t.ready.extend(line);
            t.ready.push_back(b'\n');
            if echo {
                console::write_bytes(b"\n");
            }
            *wake = true;
        }
        _ => {
            if t.line.len() < MAX_LINE {
                t.line.push(b);
                if echo {
                    console::write_bytes(&[b]);
                }
            }
        }
    }
}

/// Called from the timer tick: collect input from the serial port and the
/// keyboard and run it through the line discipline.
/// Interrupt handler of ISA IRQ 1 (PS/2 keyboard) and IRQ 12 (PS/2 mouse): storm check, then the usual drain.
pub fn irq1_input() {
    crate::drivers::ps2::irq_check(1);
    poll_input();
}

pub fn irq12_input() {
    crate::drivers::ps2::irq_check(12);
    poll_input();
}

pub fn poll_input() {
    crate::drivers::ps2::storm_kick();
    crate::drivers::usb::poll(); // hot-plug and HID reports; typed bytes are collected below
    crate::drivers::ps2::service(); // evdev events; console characters go through feed_input
    let mut interrupt = None;
    let mut wake = false;
    {
        let mut t = TTY.lock();
        // Bounded: this runs in the timer tick and in interrupt handlers with the big kernel lock held, so no input source may
        // keep it for longer than a burst (a floating COM1 port once looked like an endless stream of 0xff bytes).
        for _ in 0..256 {
            let Some(b) = serial::read_byte() else { break };
            receive(&mut t, b, &mut interrupt, &mut wake);
        }
        crate::drivers::usb::drain_console(|b| receive(&mut t, b, &mut interrupt, &mut wake));
    }
    if let Some((pgrp, sig)) = interrupt
        && pgrp != 0
    {
        task::signal_group(pgrp, sig);
    }
    if wake {
        READERS.wake_all();
        super::notify();
    }
}

/// Input that did not come from the serial port or the PS/2 keyboard
/// (virtio-input, USB): through the line discipline like typed characters.
pub fn feed_input(bytes: &[u8]) {
    let mut interrupt = None;
    let mut wake = false;
    {
        let mut t = TTY.lock();
        for &b in bytes {
            receive(&mut t, b, &mut interrupt, &mut wake);
        }
    }
    if let Some((pgrp, sig)) = interrupt
        && pgrp != 0
    {
        task::signal_group(pgrp, sig);
    }
    if wake {
        READERS.wake_all();
        super::notify();
    }
}

pub fn read(out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
    if out.is_empty() {
        return Ok(0);
    }
    loop {
        // Job control: only the foreground process group may read the terminal.
        // A background reader is stopped with SIGTTIN (and retries once it is
        // brought to the foreground); if it ignores the signal the read fails.
        let background = {
            let me = task::current();
            let t = TTY.lock();
            let (sid, pgid) = (me.sid.load(Ordering::Relaxed), me.pgid.load(Ordering::Relaxed));
            (t.session == sid && t.pgrp != 0 && t.pgrp != pgid).then_some(pgid)
        };
        if let Some(pgid) = background {
            if !signal::stops_on(signal::SIGTTIN) {
                return Err(EIO);
            }
            task::signal_group(pgid, signal::SIGTTIN);
            return Err(EINTR);
        }
        {
            let mut t = TTY.lock();
            if !t.ready.is_empty() {
                let canonical = t.lflag & ICANON != 0;
                let mut n = 0;
                while n < out.len() {
                    let Some(b) = t.ready.pop_front() else { break };
                    out[n] = b;
                    n += 1;
                    if canonical && b == b'\n' {
                        break;
                    }
                }
                return Ok(n);
            }
            if t.eof > 0 {
                t.eof -= 1;
                return Ok(0);
            }
        }
        if nonblock {
            return Err(EAGAIN);
        }
        if signal::pending() {
            return Err(EINTR);
        }
        READERS.sleep();
    }
}

/// Would `read` return without blocking?
pub fn readable() -> bool {
    let t = TTY.lock();
    !t.ready.is_empty() || t.eof > 0
}

pub fn get_termios() -> [u8; TERMIOS_SIZE] {
    let t = TTY.lock();
    let mut out = [0u8; TERMIOS_SIZE];
    out[0..4].copy_from_slice(&t.iflag.to_le_bytes());
    out[4..8].copy_from_slice(&t.oflag.to_le_bytes());
    out[8..12].copy_from_slice(&t.cflag.to_le_bytes());
    out[12..16].copy_from_slice(&t.lflag.to_le_bytes());
    out[17..36].copy_from_slice(&t.cc);
    out
}

pub fn set_termios(raw: &[u8; TERMIOS_SIZE]) {
    let mut t = TTY.lock();
    t.iflag = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    t.oflag = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    t.cflag = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    t.lflag = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    t.cc.copy_from_slice(&raw[17..36]);
    if t.lflag & ICANON == 0 && !t.line.is_empty() {
        // Leaving canonical mode: whatever was typed becomes readable.
        let line = core::mem::take(&mut t.line);
        t.ready.extend(line);
        drop(t);
        READERS.wake_all();
    }
}

/// Make the terminal the controlling terminal of `session`, with `pgrp` in the foreground.
pub fn set_session(session: u32, pgrp: u32) {
    let mut t = TTY.lock();
    t.session = session;
    t.pgrp = pgrp;
}

/// Foreground process group, as seen by a process in `session`.
/// Processes outside the terminal's session have no controlling terminal.
pub fn foreground(session: u32) -> Result<u32, Errno> {
    let t = TTY.lock();
    if t.session == session { Ok(t.pgrp) } else { Err(ENOTTY) }
}

pub fn set_foreground(session: u32, pgrp: u32) -> Result<(), Errno> {
    let mut t = TTY.lock();
    if t.session != session {
        return Err(ENOTTY);
    }
    t.pgrp = pgrp;
    Ok(())
}

/// Free buffers (shutdown leak check).
pub fn reset() {
    let mut t = TTY.lock();
    t.line = Vec::new();
    t.ready = VecDeque::new();
    drop(t);
    READERS.reset();
    super::pty::reset();
}

/// Terminal size as (rows, columns).
pub fn window_size() -> (u16, u16) {
    crate::fbcon::size().unwrap_or((24, 80))
}
