// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Software models for the I2C stack: a DesignWare register file with real FIFO limits, an I2C bus
//! with an EEPROM, a HID-over-I2C touchpad and a hostile device, plus a fuzzer for the HID
//! descriptor parser and the report decoders.
//!
//! `i2c.selftest=1` (after the drivers started):
//!  * registers the model adapter ("i2c-model") whose slaves are an EEPROM at 0x50, the
//!    touchpad at 0x2c and a hostile device at 0x2d;
//!  * runs the DesignWare driver, the SMBus emulation, PEC and the HID descriptor/report checks
//!    against it, printing `i2c-selftest: ok/FAIL` lines;
//!  * leaves the touchpad bound, so the user-space test (user/t_i2c.c) can open its evdev node:
//!    the model sends a fixed script of reports as soon as somebody reads them.

use super::dw::{self, DesignWare, Regs};
use super::hid::{self, HidDescriptor};
use super::hidparse as hp;
use super::*;
use crate::drivers::input;
use crate::sync::Spinlock;
use alloc::boxed::Box;

// ---------------------------------------------------------------------------
// Slaves
// ---------------------------------------------------------------------------

trait Slave: Send {
    fn addr(&self) -> u16;
    /// A write segment ended (a restart, a stop or a direction change followed).
    fn write(&mut self, data: &[u8]);
    /// A read segment starts.
    fn start_read(&mut self);
    fn read_byte(&mut self) -> u8;
}

/// 24C02-style EEPROM: one address byte, then data (auto-increment), optional SMBus PEC on reads.
struct Eeprom {
    addr: u16,
    mem: [u8; 256],
    ptr: u8,
    /// A write of this many bytes after the address (n+1 in total) carries a PEC byte to check.
    pec_reads: usize,
    out_pos: usize,
    last_cmd_pec: u8,
    pec_bad: u32,
}

impl Slave for Eeprom {
    fn addr(&self) -> u16 {
        self.addr
    }
    fn write(&mut self, data: &[u8]) {
        let Some((&p, rest)) = data.split_first() else { return };
        self.ptr = p;
        for &b in rest {
            self.mem[self.ptr as usize] = b;
            self.ptr = self.ptr.wrapping_add(1);
        }
        self.last_cmd_pec = pec_over(&[(self.addr as u8) << 1], 0);
        self.last_cmd_pec = pec_over(&[p], self.last_cmd_pec);
        self.out_pos = 0;
    }
    fn start_read(&mut self) {
        self.out_pos = 0;
    }
    fn read_byte(&mut self) -> u8 {
        if self.pec_reads > 0 && self.out_pos == self.pec_reads {
            // PEC over: addr/W, command, addr/R, data bytes.
            let mut crc = pec_over(&[((self.addr as u8) << 1) | 1], self.last_cmd_pec);
            let start = self.ptr.wrapping_sub(self.pec_reads as u8) as usize;
            for i in 0..self.pec_reads {
                crc = pec_over(&[self.mem[(start + i) & 0xff]], crc);
            }
            self.out_pos += 1;
            return crc;
        }
        let b = self.mem[self.ptr as usize];
        self.ptr = self.ptr.wrapping_add(1);
        self.out_pos += 1;
        b
    }
}

#[rustfmt::skip]
pub const TOUCHPAD_REPORT_DESC: &[u8] = &[
    0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01,                 // Digitizer / Touch Pad, Application
    0x85, 0x01,                                         //   Report ID 1
    // three fingers
    0x09, 0x22, 0xa1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02,
    0x95, 0x06, 0x81, 0x03, 0x75, 0x04, 0x95, 0x01, 0x25, 0x0f, 0x09, 0x51, 0x81, 0x02, 0x81, 0x03,
    0x05, 0x01, 0x65, 0x11, 0x55, 0x0f, 0x35, 0x00, 0x26, 0xb8, 0x0b, 0x46, 0x64, 0x00, 0x75, 0x10, 0x95, 0x01, 0x09, 0x30, 0x81, 0x02,
    0x26, 0xd0, 0x07, 0x46, 0x46, 0x00, 0x09, 0x31, 0x81, 0x02, 0xc0,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02,
    0x95, 0x06, 0x81, 0x03, 0x75, 0x04, 0x95, 0x01, 0x25, 0x0f, 0x09, 0x51, 0x81, 0x02, 0x81, 0x03,
    0x05, 0x01, 0x65, 0x11, 0x55, 0x0f, 0x35, 0x00, 0x26, 0xb8, 0x0b, 0x46, 0x64, 0x00, 0x75, 0x10, 0x95, 0x01, 0x09, 0x30, 0x81, 0x02,
    0x26, 0xd0, 0x07, 0x46, 0x46, 0x00, 0x09, 0x31, 0x81, 0x02, 0xc0,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02,
    0x95, 0x06, 0x81, 0x03, 0x75, 0x04, 0x95, 0x01, 0x25, 0x0f, 0x09, 0x51, 0x81, 0x02, 0x81, 0x03,
    0x05, 0x01, 0x65, 0x11, 0x55, 0x0f, 0x35, 0x00, 0x26, 0xb8, 0x0b, 0x46, 0x64, 0x00, 0x75, 0x10, 0x95, 0x01, 0x09, 0x30, 0x81, 0x02,
    0x26, 0xd0, 0x07, 0x46, 0x46, 0x00, 0x09, 0x31, 0x81, 0x02, 0xc0,
    // scan time, contact count, button 1
    0x05, 0x0d, 0x09, 0x56, 0x15, 0x00, 0x27, 0xff, 0xff, 0x00, 0x00, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x54, 0x25, 0x05, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
    0x05, 0x09, 0x09, 0x01, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03,
    // feature: contact count maximum
    0x85, 0x02, 0x05, 0x0d, 0x09, 0x55, 0x25, 0x05, 0x75, 0x08, 0x95, 0x01, 0xb1, 0x02,
    0xc0,
];

pub const TP_ADDR: u16 = 0x2c;
pub const TP_HID_REG: u16 = 0x0020;
const REG_REPORT_DESC: u16 = 0x0021;
const REG_INPUT: u16 = 0x0022;
const REG_COMMAND: u16 = 0x0023;
const TP_MAX_INPUT: u16 = 32;

/// One contact in a model report: (contact id, x, y).
type Finger = (u8, u16, u16);

fn tp_report(fingers: &[Finger], count: u8, scan: u16, button: bool) -> Vec<u8> {
    let mut r = alloc::vec![1u8];
    for i in 0..3 {
        match fingers.get(i) {
            Some(&(id, x, y)) => {
                r.push(0x03); // confidence + tip
                r.push(id & 0xf);
                r.extend_from_slice(&x.to_le_bytes());
                r.extend_from_slice(&y.to_le_bytes());
            }
            None => r.extend_from_slice(&[0, 0, 0, 0, 0, 0]),
        }
    }
    r.extend_from_slice(&scan.to_le_bytes());
    r.push(count);
    r.push(button as u8);
    r
}

/// The reports of the script `user/t_i2c.c` expects, in order.
fn tp_script() -> Vec<Vec<u8>> {
    let mut s = Vec::new();
    let mut t = 0u16;
    let mut push = |s: &mut Vec<Vec<u8>>, f: &[Finger], c: u8, b: bool| {
        t += 100;
        s.push(tp_report(f, c, t, b));
    };
    push(&mut s, &[(1, 1000, 800)], 1, false); // F1
    push(&mut s, &[(1, 1100, 820)], 1, false); // F2
    push(&mut s, &[(1, 1100, 820), (2, 2000, 1500)], 2, false); // F3
    push(&mut s, &[(1, 1200, 830), (2, 2000, 1500)], 2, true); // F4: click
    push(&mut s, &[(2, 2000, 1500)], 1, false); // F5: first finger lifts, click released
    push(&mut s, &[], 0, false); // F6: all up
    push(&mut s, &[(1, 500, 500), (2, 600, 600), (3, 700, 700)], 4, false); // F7: four contacts in two reports
    push(&mut s, &[(4, 800, 800)], 0, false);
    push(&mut s, &[], 0, false); // F8: all up
    // Hostile reports: a length that exceeds the buffer, a length of 1, a report id the descriptor has not.
    s.push(alloc::vec![0xff]); // (marker: raw, see TouchSlave)
    s.push(alloc::vec![0xfe]);
    s.push(alloc::vec![0xfd]);
    push(&mut s, &[(1, 300, 300)], 1, false); // F10
    s
}

struct TouchSlave {
    pending_reg: Option<u16>,
    out: Vec<u8>,
    pos: usize,
    script: Vec<Vec<u8>>,
    next: usize,
    reset_ack: bool,
    hid_desc: [u8; 30],
    power_on: bool,
}

impl TouchSlave {
    fn new() -> TouchSlave {
        let mut d = [0u8; 30];
        let w = |d: &mut [u8; 30], i: usize, v: u16| d[i..i + 2].copy_from_slice(&v.to_le_bytes());
        w(&mut d, 0, 30);
        w(&mut d, 2, 0x0100);
        w(&mut d, 4, TOUCHPAD_REPORT_DESC.len() as u16);
        w(&mut d, 6, REG_REPORT_DESC);
        w(&mut d, 8, REG_INPUT);
        w(&mut d, 10, TP_MAX_INPUT);
        w(&mut d, 16, REG_COMMAND);
        w(&mut d, 18, 0x0024);
        w(&mut d, 20, 0x1234);
        w(&mut d, 22, 0x5678);
        w(&mut d, 24, 0x0001);
        TouchSlave { pending_reg: None, out: Vec::new(), pos: 0, script: tp_script(), next: 0, reset_ack: false, hid_desc: d, power_on: false }
    }
}

impl Slave for TouchSlave {
    fn addr(&self) -> u16 {
        TP_ADDR
    }
    fn write(&mut self, data: &[u8]) {
        match data.len() {
            2 => self.pending_reg = Some(u16::from_le_bytes([data[0], data[1]])),
            4 if u16::from_le_bytes([data[0], data[1]]) == REG_COMMAND => match data[3] {
                0x01 => {
                    self.reset_ack = true; // RESET: answer with an empty input report
                    if let Some(c) = crate::drivers::gpio::soft::global() {
                        c.drive(7, false);
                    }
                }
                0x08 => self.power_on = data[2] == 0,
                _ => {}
            },
            _ => {}
        }
    }
    fn start_read(&mut self) {
        let reg = self.pending_reg.take().unwrap_or(REG_INPUT);
        self.pos = 0;
        self.out = match reg {
            TP_HID_REG => self.hid_desc.to_vec(),
            REG_REPORT_DESC => TOUCHPAD_REPORT_DESC.to_vec(),
            REG_INPUT => {
                if self.reset_ack {
                    self.reset_ack = false;
                    alloc::vec![0, 0]
                } else if self.next < self.script.len() {
                    let r = self.script[self.next].clone();
                    self.next += 1;
                    match r[0] {
                        // Marker reports: lies about the length, ...
                        0xff => {
                            let mut v = alloc::vec![0xf0, 0xff];
                            v.extend_from_slice(&[0xaa; 8]);
                            v
                        }
                        // ... a length shorter than the header, ...
                        0xfe => alloc::vec![0x01, 0x00, 0x55],
                        // ... and a report with an id the descriptor does not define.
                        0xfd => alloc::vec![0x05, 0x00, 0x7f, 0x11, 0x22],
                        _ => {
                            let mut v = ((r.len() + 2) as u16).to_le_bytes().to_vec();
                            v.extend_from_slice(&r);
                            v
                        }
                    }
                } else {
                    alloc::vec![0, 0]
                }
            }
            _ => Vec::new(),
        };
        // The interrupt line (GpioInt in the SSDT): asserted while a report waits.
        if reg == REG_INPUT {
            if let Some(c) = crate::drivers::gpio::soft::global() {
                c.drive(7, self.next >= self.script.len());
            }
        }
    }
    fn read_byte(&mut self) -> u8 {
        let b = self.out.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
}

/// A device that answers everything with noise.
struct Evil {
    state: u64,
}

impl Slave for Evil {
    fn addr(&self) -> u16 {
        0x2d
    }
    fn write(&mut self, _: &[u8]) {}
    fn start_read(&mut self) {}
    fn read_byte(&mut self) -> u8 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state as u8
    }
}

// ---------------------------------------------------------------------------
// DesignWare register model
// ---------------------------------------------------------------------------

const TX_DEPTH: usize = 8;
const RX_DEPTH: usize = 8;

struct ModelState {
    slaves: Vec<Box<dyn Slave>>,
    tar: u16,
    enabled: bool,
    tx: Vec<u32>,
    rx: Vec<u8>,
    abort: u32,
    raw: u32,
    wr_buf: Vec<u8>,
    /// Direction of the current segment: None = idle.
    reading: bool,
    seg_open: bool,
    /// Rules the driver broke: FIFO overflow, writing while disabled, ...
    violations: u32,
    /// Transaction counters for the test.
    stops: u32,
    reads: u32,
}

pub struct ModelRegs {
    st: Spinlock<ModelState>,
}

impl ModelState {
    fn flush_write(&mut self) {
        if !self.wr_buf.is_empty() {
            let data = core::mem::take(&mut self.wr_buf);
            if let Some(s) = self.slaves.iter_mut().find(|s| s.addr() == self.tar) {
                s.write(&data);
            }
        }
    }

    /// Process one queued command.
    fn step(&mut self) {
        if self.tx.is_empty() || !self.enabled || self.abort != 0 {
            return;
        }
        let cmd = self.tx.remove(0);
        let present = self.slaves.iter().any(|s| s.addr() == self.tar);
        if !present {
            // Nobody acknowledges the address: abort and flush, like the real block.
            self.abort = dw::ABRT_7B_ADDR_NOACK;
            self.raw |= dw::INTR_TX_ABRT;
            self.tx.clear();
            return;
        }
        let read = cmd & dw::DATA_CMD_READ != 0;
        if cmd & dw::DATA_CMD_RESTART != 0 || self.reading != read {
            self.flush_write();
            self.seg_open = false;
        }
        if read {
            if !self.seg_open {
                self.flush_write();
                let tar = self.tar;
                if let Some(s) = self.slaves.iter_mut().find(|s| s.addr() == tar) {
                    s.start_read();
                }
                self.seg_open = true;
            }
            let tar = self.tar;
            let b = self.slaves.iter_mut().find(|s| s.addr() == tar).map_or(0xff, |s| s.read_byte());
            if self.rx.len() >= RX_DEPTH {
                self.violations += 1; // RX FIFO overrun: the driver asked for more than it drained
            } else {
                self.rx.push(b);
            }
            self.reads += 1;
        } else {
            self.wr_buf.push(cmd as u8);
            self.seg_open = true;
        }
        self.reading = read;
        if cmd & dw::DATA_CMD_STOP != 0 {
            self.flush_write();
            self.seg_open = false;
            self.reading = false;
            self.stops += 1;
        }
    }
}

impl Regs for ModelRegs {
    fn read(&self, off: u32) -> u32 {
        let mut st = self.st.lock();
        // The hardware works while the driver polls: one command per register access.
        st.step();
        match off {
            dw::IC_COMP_TYPE => dw::COMP_TYPE_DW,
            dw::IC_COMP_PARAM_1 => ((TX_DEPTH as u32 - 1) << 16) | ((RX_DEPTH as u32 - 1) << 8),
            dw::IC_FS_SCL_HCNT | dw::IC_FS_SCL_LCNT => 0x20,
            dw::IC_ENABLE_STATUS => st.enabled as u32,
            dw::IC_TXFLR => st.tx.len() as u32,
            dw::IC_RXFLR => st.rx.len() as u32,
            dw::IC_STATUS => {
                (if st.tx.is_empty() { dw::STATUS_TFE } else { dw::STATUS_ACTIVITY }) | if st.rx.is_empty() { 0 } else { dw::STATUS_RFNE }
            }
            dw::IC_RAW_INTR_STAT => st.raw,
            dw::IC_TX_ABRT_SOURCE => st.abort,
            dw::IC_CLR_TX_ABRT => {
                st.abort = 0;
                st.tx.clear();
                st.raw &= !dw::INTR_TX_ABRT;
                0
            }
            dw::IC_CLR_INTR => {
                st.raw = 0;
                0
            }
            dw::IC_DATA_CMD => {
                if st.rx.is_empty() {
                    st.violations += 1; // read of an empty RX FIFO
                    0
                } else {
                    st.rx.remove(0) as u32
                }
            }
            _ => 0,
        }
    }

    fn write(&self, off: u32, v: u32) {
        let mut st = self.st.lock();
        match off {
            dw::IC_ENABLE => {
                st.enabled = v & 1 != 0;
                if !st.enabled {
                    st.tx.clear();
                    st.rx.clear();
                    st.wr_buf.clear();
                    st.reading = false;
                    st.seg_open = false;
                }
            }
            dw::IC_TAR => {
                if st.enabled {
                    st.violations += 1; // the target may only change while disabled
                }
                st.tar = v as u16 & 0x7f;
            }
            dw::IC_DATA_CMD => {
                if st.abort != 0 {
                    // the aborted block drops commands until the abort is cleared
                } else if !st.enabled || st.tx.len() >= TX_DEPTH {
                    st.violations += 1; // TX FIFO overrun, or data written to a disabled block
                } else {
                    st.tx.push(v);
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

struct Checker {
    fail: u32,
}

impl Checker {
    fn check(&mut self, ok: bool, what: &str) {
        println!("i2c-selftest: {} {}", if ok { "ok  " } else { "FAIL" }, what);
        if !ok {
            self.fail += 1;
        }
    }
}

fn rng(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Descriptor bytes biased towards valid-looking items so the fuzzer gets past the first byte.
fn random_descriptor(state: &mut u64) -> Vec<u8> {
    const ITEMS: [u8; 28] = [
        0x05, 0x09, 0x15, 0x25, 0x35, 0x45, 0x55, 0x65, 0x75, 0x85, 0x95, 0xa1, 0xc0, 0x81, 0x91, 0xb1, 0x19, 0x29, 0x26, 0x46, 0x16, 0xa4, 0xb4, 0x0b, 0x1b, 0x2b, 0x07, 0xfe,
    ];
    let n = (rng(state) % 200) as usize;
    let mut v = Vec::new();
    while v.len() < n {
        let r = rng(state);
        v.push(ITEMS[(r % ITEMS.len() as u64) as usize]);
        for i in 0..(r >> 8) % 3 {
            v.push((rng(state) >> (i * 5)) as u8);
        }
    }
    v
}

pub fn run(arg: &str) {
    let mut c = Checker { fail: 0 };
    // ---- the model bus
    let mut mem = [0u8; 256];
    for (i, b) in mem.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let regs = Arc::new(ModelRegs {
        st: Spinlock::new(ModelState {
            slaves: alloc::vec![
                Box::new(Eeprom { addr: 0x50, mem, ptr: 0, pec_reads: 0, out_pos: 0, last_cmd_pec: 0, pec_bad: 0 }),
                Box::new(TouchSlave::new()),
                Box::new(Evil { state: 0x1234_5678_9abc_def1 }),
            ],
            tar: 0,
            enabled: false,
            tx: Vec::new(),
            rx: Vec::new(),
            abort: 0,
            raw: 0,
            wr_buf: Vec::new(),
            reading: false,
            seg_open: false,
            violations: 0,
            stops: 0,
            reads: 0,
        }),
    });
    let dwc = match DesignWare::new(regs.clone(), "i2c-model (DesignWare register model)", "/devices/platform/i2c-model") {
        Ok(d) => d,
        Err(_) => {
            println!("i2c-selftest: FAIL model controller not recognised");
            return;
        }
    };
    let bus = add_adapter(Arc::new(dwc));
    let viol = || regs.st.lock().violations;
    println!("i2c-selftest: model adapter is i2c-{}", bus.nr);

    // ---- DesignWare engine
    let mut m = [Msg::write(0x50, &[0x10]), Msg::read(0x50, 4)];
    c.check(bus.transfer(&mut m, 0) == Ok(2) && m[1].buf == [0x10u8.wrapping_mul(7).wrapping_add(3), 0x11u8.wrapping_mul(7).wrapping_add(3), 0x12u8.wrapping_mul(7).wrapping_add(3), 0x13u8.wrapping_mul(7).wrapping_add(3)], "write register pointer, read 4 bytes (restart between)");
    let mut m = [Msg::write(0x50, &[0x00]), Msg::read(0x50, 100)];
    let r = bus.transfer(&mut m, 0);
    let ok = r == Ok(2) && m[1].buf.iter().enumerate().all(|(i, &b)| b == (i as u8).wrapping_mul(7).wrapping_add(3));
    c.check(ok && viol() == 0, "100-byte read through 8-entry FIFOs without overrun");
    let data: Vec<u8> = (0..40u8).collect();
    let mut w = alloc::vec![0x80u8];
    w.extend_from_slice(&data);
    let mut m = [Msg::write(0x50, &w)];
    c.check(bus.transfer(&mut m, 0) == Ok(1) && viol() == 0, "41-byte write through an 8-entry TX FIFO");
    let mut m = [Msg::write(0x50, &[0x80]), Msg::read(0x50, 40)];
    c.check(bus.transfer(&mut m, 0) == Ok(2) && m[1].buf == data, "written bytes read back");
    let mut m = [Msg::write(0x51, &[0]), Msg::read(0x51, 1)];
    c.check(bus.transfer(&mut m, 0) == Err(ENXIO), "no device at 0x51: ENXIO, not a hang");
    let mut m = [Msg::write(0x50, &[0x01]), Msg::read(0x50, 2)];
    let r = bus.transfer(&mut m, 0);
    { let st = regs.st.lock(); println!("i2c-selftest: after abort: {:?} tx {:x?} rx {} en {} abort {:#x} raw {:#x} tar {:#x} viol {}", r, st.tx, st.rx.len(), st.enabled, st.abort, st.raw, st.tar, st.violations); }
    c.check(r == Ok(2), "the controller works again after an abort");
    let mut m = [Msg::write(0x50, &[])];
    c.check(bus.transfer(&mut m, 0) == Err(EOPNOTSUPP), "zero-length messages are refused (hardware cannot send them)");
    let mut m = [Msg { addr: 0x80, flags: 0, buf: alloc::vec![1] }];
    c.check(bus.transfer(&mut m, 0) == Err(EINVAL), "address above 0x7f is refused");
    let mut m: [Msg; 0] = [];
    c.check(bus.transfer(&mut m, 0) == Err(EINVAL), "no messages is refused");
    let mut m = [Msg { addr: 0x50, flags: I2C_M_RD | I2C_M_RECV_LEN, buf: alloc::vec![0] }];
    c.check(bus.transfer(&mut m, 0) == Err(EOPNOTSUPP), "RECV_LEN needs protocol mangling: refused");

    // ---- SMBus emulation on a plain I2C controller
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x50, 0, false, 0x20, SMBUS_BYTE_DATA, &mut d, 0).is_ok() && d.byte() == 0x20u8.wrapping_mul(7).wrapping_add(3), "SMBus read byte data (emulated)");
    d.block[0] = 0xa5;
    c.check(bus.smbus(0x50, 0, true, 0x30, SMBUS_BYTE_DATA, &mut d, 0).is_ok(), "SMBus write byte data");
    let mut d = SmbusData::new();
    bus.smbus(0x50, 0, false, 0x30, SMBUS_BYTE_DATA, &mut d, 0).ok();
    c.check(d.byte() == 0xa5, "write byte data round trip");
    let mut d = SmbusData::new();
    d.set_word(0xbeef);
    c.check(bus.smbus(0x50, 0, true, 0x40, SMBUS_WORD_DATA, &mut d, 0).is_ok(), "SMBus write word data");
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x50, 0, false, 0x40, SMBUS_WORD_DATA, &mut d, 0).is_ok() && d.word() == 0xbeef, "word data round trip (little endian)");
    let mut d = SmbusData::new();
    d.block[0] = 5;
    d.block[1..6].copy_from_slice(&[9, 8, 7, 6, 5]);
    c.check(bus.smbus(0x50, 0, true, 0x50, SMBUS_I2C_BLOCK_DATA, &mut d, 0).is_ok(), "I2C block write");
    let mut d = SmbusData::new();
    d.block[0] = 5;
    c.check(bus.smbus(0x50, 0, false, 0x50, SMBUS_I2C_BLOCK_DATA, &mut d, 0).is_ok() && d.block[1..6] == [9, 8, 7, 6, 5], "I2C block read");
    let mut d = SmbusData::new();
    d.block[0] = 40;
    c.check(bus.smbus(0x50, 0, true, 0x50, SMBUS_I2C_BLOCK_DATA, &mut d, 0) == Err(EINVAL), "block length 40 is refused");
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x50, 0, false, 0, SMBUS_BLOCK_DATA, &mut d, 0) == Err(EOPNOTSUPP), "SMBus block read needs RECV_LEN: refused");
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x22, 0, false, 0, SMBUS_BYTE_DATA, &mut d, 0) == Err(ENXIO), "SMBus to an absent device: ENXIO");
    c.check(pec_over(b"123456789", 0) == 0xf4, "SMBus CRC-8 check value (0xF4 for \"123456789\")");
    // PEC on a read: the model EEPROM appends a correct CRC after 1 data byte.
    regs.st.lock().slaves[0] = Box::new(Eeprom { addr: 0x50, mem, ptr: 0, pec_reads: 1, out_pos: 0, last_cmd_pec: 0, pec_bad: 0 });
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x50, I2C_CLIENT_PEC, false, 0x20, SMBUS_BYTE_DATA, &mut d, 0).is_ok() && d.byte() == 0x20u8.wrapping_mul(7).wrapping_add(3), "PEC read: valid CRC accepted");
    regs.st.lock().slaves[0] = Box::new(Eeprom { addr: 0x50, mem, ptr: 0, pec_reads: 2, out_pos: 0, last_cmd_pec: 0, pec_bad: 0 });
    let mut d = SmbusData::new();
    c.check(bus.smbus(0x50, I2C_CLIENT_PEC, false, 0x20, SMBUS_BYTE_DATA, &mut d, 0) == Err(EBADMSG), "PEC read: wrong CRC is EBADMSG");
    regs.st.lock().slaves[0] = Box::new(Eeprom { addr: 0x50, mem, ptr: 0, pec_reads: 0, out_pos: 0, last_cmd_pec: 0, pec_bad: 0 });

    // ---- HID descriptor checks (pure)
    let hd = {
        let mut s = TouchSlave::new();
        s.pending_reg = Some(TP_HID_REG);
        s.start_read();
        s.out.clone()
    };
    c.check(HidDescriptor::parse(&hd).is_ok(), "HID descriptor of the model parses");
    let mut bad = hd.clone();
    bad[2] = 0x01;
    c.check(HidDescriptor::parse(&bad).is_err(), "wrong bcdVersion refused");
    let mut bad = hd.clone();
    bad[0] = 31;
    c.check(HidDescriptor::parse(&bad).is_err(), "wrong wHIDDescLength refused");
    let mut bad = hd.clone();
    bad[4] = 0;
    bad[5] = 0;
    c.check(HidDescriptor::parse(&bad).is_err(), "empty report descriptor refused");
    let mut bad = hd.clone();
    bad[10] = 1;
    bad[11] = 0;
    c.check(HidDescriptor::parse(&bad).is_err(), "wMaxInputLength below 2 refused");
    c.check(HidDescriptor::parse(&hd[..29]).is_err(), "short HID descriptor refused");
    let rd = hp::parse(TOUCHPAD_REPORT_DESC);
    let ok = rd.as_ref().is_some_and(|d| d.has_ids && d.bits(hp::INPUT, 1) == 3 * 48 + 16 + 8 + 8 && d.bits(hp::FEATURE, 2) == 8 && d.collections.len() == 4);
    c.check(ok, "touchpad report descriptor: 22 payload bytes in report 1, one feature report, 4 collections");

    // ---- hostile devices
    let evil = hid::bind_for_test(bus.clone(), 0x2d, 0x0020);
    c.check(evil.is_err(), "a device that answers with noise is not bound");
    let mut m = [Msg::write(0x2c, &[0x20, 0x00]), Msg::read(0x2c, 30)];
    c.check(bus.transfer(&mut m, 0) == Ok(2) && m[1].buf.len() == 30, "HID descriptor fetch over the model bus");
    c.check(viol() == 0, "no FIFO or register rule broken by the driver so far");

    // ---- fuzz the descriptor parser and the decoders
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let (mut parsed, mut classified) = (0u32, 0u32);
    for round in 0..6000 {
        let d = if round % 3 == 0 {
            // A mutated real descriptor: flip, delete or insert bytes, or truncate.
            let mut v = TOUCHPAD_REPORT_DESC.to_vec();
            for _ in 0..1 + rng(&mut state) % 4 {
                if v.is_empty() {
                    break;
                }
                let at = (rng(&mut state) % v.len() as u64) as usize;
                match rng(&mut state) % 4 {
                    0 => v[at] ^= 1 << (rng(&mut state) % 8),
                    1 => {
                        v.remove(at);
                    }
                    2 => v.insert(at, rng(&mut state) as u8),
                    _ => v.truncate(at),
                }
            }
            v
        } else {
            random_descriptor(&mut state)
        };
        if let Some(rep) = hp::parse(&d) {
            parsed += 1;
            let desc = HidDescriptor { report_desc_len: d.len() as u16, report_desc_reg: 0, input_reg: 0, max_input_len: 64, output_reg: 0, max_output_len: 0, command_reg: 0, data_reg: 0, vendor: 1, product: 2, version: 3 };
            if let Ok((info, dec, _)) = hid::classify_for_test(&rep, &desc) {
                classified += 1;
                // Drive the decoder with random reports through a scratch device.
                if classified <= 24 && let Ok(h) = input::register_device(info) {
                    let mut dec = dec;
                    for _ in 0..8 {
                        let n = (rng(&mut state) % 40) as usize;
                        let r: Vec<u8> = (0..n).map(|_| rng(&mut state) as u8).collect();
                        let ids = rep.has_ids;
                        if n > ids as usize {
                            let (id, data) = if ids { (r[0], &r[1..]) } else { (0, &r[..]) };
                            if data.len() >= rep.bits(hp::INPUT, id).div_ceil(8) as usize && rep.bits(hp::INPUT, id) > 0 {
                                hid::decode_for_test(&mut dec, &rep, id, data, &h);
                            }
                        }
                    }
                }
            }
        }
    }
    println!("i2c-selftest: fuzz: 6000 descriptors, {} parsed, {} usable as devices", parsed, classified);
    c.check(true, "fuzzing the HID descriptor parser and decoders: no panic, no hang");
    // Extremes the generator rarely hits.
    c.check(hp::parse(&[0xa1, 0x01]).is_none() && hp::parse(&[0xc0]).is_none() && hp::parse(&[0x05]).is_none() && hp::parse(&[0xb4]).is_none(), "unbalanced collections, truncated items, pop without push are refused");
    let deep: Vec<u8> = (0..40).flat_map(|_| [0xa1u8, 0x01]).collect();
    c.check(hp::parse(&deep).is_none(), "collection nesting is bounded");
    let big = [0x75u8, 0x20, 0x96, 0xff, 0xff, 0x81, 0x02];
    c.check(hp::parse(&big).is_none() || hp::parse(&big).is_some_and(|d| d.fields.is_empty()), "a 2 Gbit report is not accepted");
    c.check(hp::get_bits(&[1, 2, 3], 20, 8).is_none() && hp::get_bits(&[0xff, 0xff, 0xff, 0xff], 0, 32) == Some(u32::MAX) && hp::get_bits(&[0xab, 0xcd], 4, 8) == Some(0xda), "bit extraction is bounds-checked and exact");

    // ---- fuzz the _CRS resource decoder (I2C/SPI/GPIO/UART serial bus descriptors and friends)
    {
        use crate::acpi::aml::resource;
        let mut st = 0x1234_5678_9abc_def0u64;
        let (mut decoded, mut serial) = (0u32, 0u32);
        for round in 0..40_000 {
            let n = (rng(&mut st) % 80) as usize;
            let mut b: Vec<u8> = (0..n).map(|_| rng(&mut st) as u8).collect();
            if round % 2 == 0 && n > 24 {
                // A plausible large descriptor: right tag, consistent length, a type from the supported set.
                b[0] = [0x8c, 0x8e, 0x89, 0x87, 0x88, 0x8a, 0x8b, 0x85, 0x86][(rng(&mut st) % 9) as usize];
                let body = (n - 3) as u16;
                b[1] = body as u8;
                b[2] = (body >> 8) as u8;
                if b[0] == 0x8e {
                    b[5] = 1 + (rng(&mut st) % 3) as u8;
                    b[10] = (rng(&mut st) % 24) as u8;
                    b[11] = 0;
                }
                if b[0] == 0x8c {
                    // pin table / source offsets inside, outside and overlapping the descriptor
                    b[14] = (rng(&mut st) % 90) as u8;
                    b[15] = 0;
                    b[17] = (rng(&mut st) % 90) as u8;
                    b[18] = 0;
                }
            }
            let r = resource::parse(&b);
            decoded += r.len() as u32;
            serial += r.iter().filter(|x| matches!(x, resource::Resource::I2c { .. } | resource::Resource::Spi { .. } | resource::Resource::Gpio { .. })).count() as u32;
        }
        println!("i2c-selftest: resource fuzz: 40000 buffers, {decoded} descriptors, {serial} serial bus/GPIO ones");
        c.check(true, "fuzzing the _CRS decoder (I2C, SPI, GPIO, UART, address spaces): no panic, no hang");
        c.check([&[0x8e, 0xff, 0xff][..], &[0x8c, 0x00, 0x00], &[0x8e]].iter().all(|b| resource::parse(b).iter().all(|x| matches!(x, resource::Resource::Vendor(_)))), "truncated or oversized serial bus descriptors are dropped");
    }

    // ---- AMD SMBus register model and SPD write protection
    // The checks need protection on whatever the kernel command line says.
    let allow = ALLOW_SPD_WRITES.swap(false, Ordering::Relaxed);
    piix4::selftest(&mut |ok, what| c.check(ok, what));
    // SPD protection on the plain-I2C path: a second view of the model controller flagged as a host controller.
    struct Guarded(DesignWare);
    impl Adapter for Guarded {
        fn name(&self) -> String {
            "i2c-model (SPD guard)".into()
        }
        fn funcs(&self) -> u32 {
            self.0.funcs()
        }
        fn protect_spd(&self) -> bool {
            true
        }
        fn master_xfer(&self, m: &mut [Msg]) -> Result<usize, Errno> {
            self.0.master_xfer(m)
        }
    }
    if let Ok(d2) = DesignWare::new(regs.clone(), "guard", "/devices/platform/i2c-model") {
        let g = add_adapter(Arc::new(Guarded(d2)));
        let mut w = [Msg::write(0x50, &[0x10, 0x11])];
        c.check(g.transfer(&mut w, 0) == Err(EPERM), "spd: raw I2C write to 0x50 refused on a host controller");
        let mut r = [Msg::write(0x50, &[0x10]), Msg::read(0x50, 2)];
        c.check(g.transfer(&mut r, 0) == Ok(2), "spd: pointer write + read is allowed");
        let mut w = [Msg::write(0x2c, &[0x00])];
        let _ = g.transfer(&mut w, 0);
        ALLOW_SPD_WRITES.store(true, Ordering::Relaxed);
        let mut w = [Msg::write(0x50, &[0x10, 0x11])];
        c.check(g.transfer(&mut w, 0) == Ok(1), "spd: i2c.allow_spd_writes=1 lifts the protection");
    }
    ALLOW_SPD_WRITES.store(allow, Ordering::Relaxed);

    // ---- bind the touchpad for the user-space test
    if arg == "acpi" {
        // The touchpad is bound the way a laptop does it: the SSDT of tools/acpi/i2cgpio.asl names
        // `\_SB.I2CM` as the controller and gives the HID register through `_DSM`.
        c.check(acpi::note_path(bus.nr, "\\_SB.I2CM"), "ACPI device \\_SB.I2CM exists (inject tools/acpi/i2cgpio.aml)");
        acpi::enumerate_clients();
        c.check(bus.is_bound(TP_ADDR), "touchpad bound from ACPI (PNP0C50, _DSM descriptor address, I2cSerialBusV2)");
        c.check(!bus.is_bound(0x2e), "device with a wrong _DSM answer is not bound");
    } else {
        let tp = hid::bind_for_test(bus.clone(), TP_ADDR, TP_HID_REG);
        match &tp {
            Ok(d) => println!("i2c-selftest: touchpad bound as event{}", d.event_index()),
            Err(e) => println!("i2c-selftest: touchpad bind failed errno {}", e.0),
        }
        c.check(tp.is_ok(), "model touchpad bound over the DesignWare model (descriptor, power, reset, report descriptor)");
    }
    c.check(viol() == 0, "no FIFO or register rule broken by the whole run");
    println!("i2c-selftest: {} ({} stops, {} reads on the model bus)", if c.fail == 0 { "PASSED" } else { "FAILED" }, { let st = regs.st.lock(); st.stops }, { let st = regs.st.lock(); st.reads });
}
