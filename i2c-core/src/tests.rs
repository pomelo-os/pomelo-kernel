// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
extern crate std;
use super::*;
use alloc::vec::Vec;
use crate::smbus::*;

// ---------- mock environment: the clock moves only when something waits ----------
#[derive(Default)]
struct MockEnv {
    t: u64,
    waits: u32,
}
impl Env for MockEnv {
    fn now_us(&mut self) -> u64 {
        self.t
    }
    fn wait(&mut self, us: u32) {
        self.t += us as u64;
        self.waits += 1;
    }
}

// ---------- BSC register file simulator ----------
#[derive(Default)]
struct BscSim {
    slave: Option<u16>,
    /// bytes the slave returns for reads
    reply: Vec<u8>,
    /// accepted writes: (addr, bytes)
    log: Vec<(u16, Vec<u8>)>,
    nack_after: Option<usize>,
    stuck: bool,
    clkt: bool,
    // regs
    a: u32,
    dlen: u32,
    c: u32,
    s: u32,
    fifo: Vec<u8>,
    rx: Vec<u8>,
    sent: usize,
    div: u32,
    cur: Vec<u8>,
    starts: u32,
}
impl BscSim {
    fn advance(&mut self) {
        if self.c & bsc::C_ST != 0 && self.s & bsc::S_TA == 0 && self.s & (bsc::S_DONE | bsc::S_ERR) == 0 {
            self.s |= bsc::S_TA;
            self.starts += 1;
            self.cur.clear();
            self.sent = 0;
        }
        if self.s & bsc::S_TA == 0 {
            return;
        }
        if self.clkt {
            self.s |= bsc::S_CLKT | bsc::S_DONE;
            self.s &= !bsc::S_TA;
            return;
        }
        if self.stuck {
            return;
        }
        if self.slave != Some(self.a as u16) {
            self.s |= bsc::S_ERR | bsc::S_DONE;
            self.s &= !bsc::S_TA;
            return;
        }
        if self.c & bsc::C_READ == 0 {
            self.cur.extend(self.fifo.drain(..));
            if let Some(n) = self.nack_after {
                if self.cur.len() > n {
                    self.s |= bsc::S_ERR | bsc::S_DONE;
                    self.s &= !bsc::S_TA;
                    return;
                }
            }
            if self.cur.len() as u32 >= self.dlen {
                self.log.push((self.a as u16, self.cur.clone()));
                self.s |= bsc::S_DONE;
                self.s &= !bsc::S_TA;
            }
        } else {
            while self.rx.len() < 16 && (self.sent as u32) < self.dlen {
                let b = self.reply.get(self.sent).copied().unwrap_or(0xff);
                self.rx.push(b);
                self.sent += 1;
            }
            if self.sent as u32 >= self.dlen && self.rx.is_empty() {
                self.s |= bsc::S_DONE;
                self.s &= !bsc::S_TA;
                self.reply.drain(..(self.dlen as usize).min(self.reply.len()));
            }
        }
    }
}
struct BscRegs(std::sync::Arc<std::sync::Mutex<BscSim>>);
// the traits need Send for I2cBus; the tests are single threaded
impl Regs for BscRegs {
    fn rd(&mut self, off: u32) -> u32 {
        let mut s = self.0.lock().unwrap();
        match off {
            bsc::S => {
                s.advance();
                let mut v = s.s;
                if s.c & bsc::C_READ == 0 && s.fifo.len() < 16 {
                    v |= bsc::S_TXD;
                }
                if s.fifo.is_empty() {
                    v |= bsc::S_TXE;
                }
                if !s.rx.is_empty() {
                    v |= bsc::S_RXD;
                }
                v
            }
            bsc::FIFO => {
                if s.rx.is_empty() { 0 } else { s.rx.remove(0) as u32 }
            }
            bsc::C => s.c,
            _ => 0,
        }
    }
    fn wr(&mut self, off: u32, v: u32) {
        let mut s = self.0.lock().unwrap();
        match off {
            bsc::C => {
                if v & bsc::C_CLEAR != 0 {
                    s.fifo.clear();
                    s.rx.clear();
                }
                s.c = v & !bsc::C_CLEAR;
            }
            bsc::S => {
                s.s &= !(v & (bsc::S_DONE | bsc::S_ERR | bsc::S_CLKT));
            }
            bsc::DLEN => s.dlen = v,
            bsc::A => s.a = v,
            bsc::DIV => s.div = v,
            bsc::FIFO => {
                if s.fifo.len() < 16 && s.s & bsc::S_ERR == 0 {
                    s.fifo.push(v as u8)
                }
            }
            _ => {}
        }
    }
}

fn bsc_bus(sim: BscSim) -> (bsc::Bsc<BscRegs, MockEnv>, std::sync::Arc<std::sync::Mutex<BscSim>>) {
    let rc = std::sync::Arc::new(std::sync::Mutex::new(sim));
    (bsc::Bsc::new(BscRegs(rc.clone()), MockEnv::default(), 150_000_000, 100_000), rc)
}

#[test]
fn bsc_write_read_and_divider() {
    let (mut b, rc) = bsc_bus(BscSim { slave: Some(0x5d), reply: (1..=40).collect(), ..Default::default() });
    assert_eq!(rc.lock().unwrap().div, 1500);
    let w: Vec<u8> = (0..40).map(|i| 0xa0 + i).collect(); // longer than the 16 byte FIFO
    assert_eq!(b.transfer(&mut [Msg::write(0x5d, &w)]), Ok(()));
    assert_eq!(rc.lock().unwrap().log, std::vec![(0x5d, w.clone())]);
    let mut r = [0u8; 40];
    assert_eq!(b.write_read(0x5d, &[1, 2], &mut r), Ok(()));
    assert_eq!(r.to_vec(), (1..=40).collect::<Vec<u8>>());
    assert_eq!(rc.lock().unwrap().log.len(), 2);
    assert_eq!(rc.lock().unwrap().log[1].1, std::vec![1, 2]);
}

#[test]
fn bsc_errors() {
    let (mut b, _) = bsc_bus(BscSim { slave: Some(0x38), ..Default::default() });
    assert_eq!(b.transfer(&mut [Msg::write(0x10, &[1])]), Err(I2cError::AddrNack));
    let (mut b, _) = bsc_bus(BscSim { slave: Some(0x38), nack_after: Some(1), ..Default::default() });
    assert_eq!(b.transfer(&mut [Msg::write(0x38, &[1, 2, 3])]), Err(I2cError::DataNack));
    let (mut b, _) = bsc_bus(BscSim { slave: Some(0x38), clkt: true, ..Default::default() });
    assert_eq!(b.transfer(&mut [Msg::write(0x38, &[1])]), Err(I2cError::Timeout));
    // controller never answers: bounded timeout, the mock clock advanced by waiting only
    let (mut b, _) = bsc_bus(BscSim { slave: Some(0x38), stuck: true, ..Default::default() });
    assert_eq!(b.transfer(&mut [Msg::write(0x38, &[1])]), Err(I2cError::Timeout));
    assert!(b.env.t >= 100_000 && b.env.t < 101_000);
    // unsupported / invalid
    let mut m = Msg::write(0x38, &[1]);
    m.ten = true;
    assert_eq!(b.transfer(&mut [m]), Err(I2cError::Invalid));
    assert_eq!(b.transfer(&mut [Msg::write(0x38, &[])]), Err(I2cError::Invalid));
    assert_eq!(b.transfer(&mut []), Err(I2cError::Invalid));
    // a failed transfer leaves the controller usable
    let (mut b, rc) = bsc_bus(BscSim { slave: Some(0x38), ..Default::default() });
    assert!(b.transfer(&mut [Msg::write(0x39, &[1])]).is_err());
    assert_eq!(b.transfer(&mut [Msg::write(0x38, &[7])]), Ok(()));
    assert_eq!(rc.lock().unwrap().log.len(), 1);
}

// ---------- DesignWare simulator ----------
const READ_BIT: u32 = 1 << 8;
#[derive(Default)]
struct DwSim {
    slave: Option<(u16, bool)>,
    reply: Vec<u8>,
    nack_data_at: Option<usize>,
    /// every DATA_CMD word written
    cmds: Vec<u32>,
    en: u32,
    tar: u32,
    con: u32,
    rx: Vec<u8>,
    abort: u32,
    nbytes: usize,
    hcnt: u32,
    lcnt: u32,
    stuck: bool,
    comp: u32,
}
struct DwRegs(std::sync::Arc<std::sync::Mutex<DwSim>>);
impl Regs for DwRegs {
    fn rd(&mut self, off: u32) -> u32 {
        let mut s = self.0.lock().unwrap();
        match off {
            dw::ENABLE_STATUS => s.en & 1,
            dw::RAW_INTR_STAT => if s.abort != 0 { 1 << 6 } else { 0 },
            dw::TX_ABRT_SOURCE => s.abort,
            dw::CLR_TX_ABRT => {
                s.abort = 0;
                0
            }
            dw::TXFLR => if s.stuck { 8 } else { 0 },
            dw::RXFLR => s.rx.len() as u32,
            dw::STATUS => if s.stuck { 1 } else { 4 },
            dw::COMP_PARAM_1 => s.comp,
            dw::DATA_CMD => if s.rx.is_empty() { 0 } else { s.rx.remove(0) as u32 },
            _ => 0,
        }
    }
    fn wr(&mut self, off: u32, v: u32) {
        let mut s = self.0.lock().unwrap();
        match off {
            dw::ENABLE => s.en = v,
            dw::TAR => s.tar = v,
            dw::CON => s.con = v,
            dw::FS_HCNT | dw::SS_HCNT => s.hcnt = v,
            dw::FS_LCNT | dw::SS_LCNT => s.lcnt = v,
            dw::DATA_CMD => {
                if s.en & 1 == 0 || s.abort != 0 {
                    return;
                }
                s.cmds.push(v);
                let addr = (s.tar & 0x3ff) as u16;
                let ten = s.tar & (1 << 12) != 0;
                match s.slave {
                    Some(sl) if sl == (addr, ten) => {
                        if let Some(n) = s.nack_data_at {
                            if v & READ_BIT == 0 && s.nbytes == n {
                                s.abort = 1 << 3;
                            }
                        }
                        s.nbytes += 1;
                        if v & READ_BIT != 0 {
                            let b = if s.reply.is_empty() { 0xff } else { s.reply.remove(0) };
                            s.rx.push(b);
                        }
                    }
                    _ => s.abort = if ten { 1 << 1 } else { 1 },
                }
            }
            _ => {}
        }
    }
}

fn dw_bus(sim: DwSim, speed: u32) -> (dw::DesignWare<DwRegs, MockEnv>, std::sync::Arc<std::sync::Mutex<DwSim>>) {
    let rc = std::sync::Arc::new(std::sync::Mutex::new(sim));
    (dw::DesignWare::new(DwRegs(rc.clone()), MockEnv::default(), 100_000_000, speed), rc)
}

#[test]
fn dw_repeated_start_and_stop_bits() {
    let (mut b, rc) = dw_bus(DwSim { slave: Some((0x50, false)), reply: std::vec![0x11, 0x22, 0x33], ..Default::default() }, 400_000);
    let mut r = [0u8; 3];
    assert_eq!(b.write_read(0x50, &[0x00, 0x10], &mut r), Ok(()));
    assert_eq!(r, [0x11, 0x22, 0x33]);
    let c = rc.lock().unwrap().cmds.clone();
    // write 00, write 10, RESTART|READ, READ, STOP|READ
    assert_eq!(c, std::vec![0x00, 0x10, (1 << 10) | READ_BIT, READ_BIT, (1 << 9) | READ_BIT]);
    assert_eq!(rc.lock().unwrap().tar, 0x50);
    // fast mode: 100 MHz / 400 kHz = 250 cycles per bit, half 125
    let (h, l) = { let g = rc.lock().unwrap(); (g.hcnt, g.lcnt) };
    assert_eq!((h, l), (122, 124));
    assert_eq!(rc.lock().unwrap().en, 0, "controller disabled again after the transfer");
}

#[test]
fn dw_errors_and_ten_bit() {
    let (mut b, _) = dw_bus(DwSim { slave: Some((0x50, false)), ..Default::default() }, 100_000);
    assert_eq!(b.transfer(&mut [Msg::write(0x51, &[1])]), Err(I2cError::AddrNack));
    let (mut b, _) = dw_bus(DwSim { slave: Some((0x50, false)), nack_data_at: Some(1), ..Default::default() }, 100_000);
    assert_eq!(b.transfer(&mut [Msg::write(0x50, &[1, 2, 3])]), Err(I2cError::DataNack));
    let (mut b, rc) = dw_bus(DwSim { slave: Some((0x2aa, true)), ..Default::default() }, 100_000);
    let mut m = Msg::write(0x2aa, &[5]);
    m.ten = true;
    assert_eq!(b.transfer(&mut [m]), Ok(()));
    assert_eq!(rc.lock().unwrap().tar, 0x2aa | (1 << 12));
    assert_eq!(rc.lock().unwrap().con & (1 << 4), 1 << 4);
    let mut m = Msg::write(0x2aa, &[5]);
    m.ten = false; // 0x2aa is no 7-bit address
    assert_eq!(b.transfer(&mut [m]), Err(I2cError::Invalid));
    // hung controller: bounded
    let (mut b, _) = dw_bus(DwSim { slave: Some((0x50, false)), stuck: true, ..Default::default() }, 100_000);
    assert_eq!(b.transfer(&mut [Msg::write(0x50, &[1])]), Err(I2cError::Timeout));
    assert!(b.env.t < 102_000);
    assert_eq!(dw::classify_abort(1 << 12), I2cError::ArbLost);
    assert_eq!(dw::classify_abort(1 << 5), I2cError::Bus);
    assert_eq!(dw::classify_abort(1 << 1), I2cError::AddrNack);
}

#[test]
fn dw_different_addresses_are_separate_transactions() {
    let (mut b, rc) = dw_bus(DwSim { slave: Some((0x50, false)), ..Default::default() }, 100_000);
    // second message goes to a device that is not there: first transaction ran (STOP), second NACKs
    let r = b.transfer(&mut [Msg::write(0x50, &[1]), Msg::write(0x60, &[2])]);
    assert_eq!(r, Err(I2cError::AddrNack));
    assert_eq!(rc.lock().unwrap().cmds, std::vec![1 | (1 << 9), 2 | (1 << 9)]);
}

#[test]
fn dw_fifo_depth_from_comp_param() {
    // depth 4 for both FIFOs: COMP_PARAM_1 TX depth-1 in 23:16, RX depth-1 in 15:8
    let (mut b, _) = dw_bus(DwSim { slave: Some((0x50, false)), comp: (3 << 16) | (3 << 8), reply: (0..20).collect(), ..Default::default() }, 100_000);
    let mut r = [0u8; 20];
    assert_eq!(b.transfer(&mut [Msg::read(0x50, &mut r)]), Ok(()));
    assert_eq!(r.to_vec(), (0..20).collect::<Vec<u8>>());
}

// ---------- a scripted plain bus for validation / SMBus / error mapping ----------
#[derive(Default)]
struct Rec {
    msgs: Vec<(u16, bool, bool, Vec<u8>)>, // addr, ten, read, data written
    reply: Vec<u8>,
    fail: Option<I2cError>,
}
impl I2cBus for Rec {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        if let Some(e) = self.fail {
            return Err(e);
        }
        for m in msgs.iter_mut() {
            let (a, t) = (m.addr, m.ten);
            match &mut m.op {
                Op::Write(d) => self.msgs.push((a, t, false, d.to_vec())),
                Op::Read(b) => {
                    self.msgs.push((a, t, true, Vec::new()));
                    for x in b.iter_mut() {
                        *x = if self.reply.is_empty() { 0 } else { self.reply.remove(0) };
                    }
                }
            }
        }
        Ok(())
    }
    fn speed_hz(&self) -> u32 {
        100_000
    }
    fn name(&self) -> &str {
        "rec"
    }
}

#[test]
fn validation() {
    assert_eq!(validate(&[]), Err(I2cError::Invalid));
    let d = [0u8; 4];
    let many: Vec<Msg> = (0..43).map(|_| Msg::write(0x10, &d)).collect();
    assert_eq!(validate(&many), Err(I2cError::Invalid));
    let ok: Vec<Msg> = (0..42).map(|_| Msg::write(0x10, &d)).collect();
    assert_eq!(validate(&ok), Ok(()));
    assert_eq!(validate(&[Msg::write(0x80, &d)]), Err(I2cError::Invalid));
    let mut t = Msg::write(0x3ff, &d);
    t.ten = true;
    assert_eq!(validate(&[t]), Ok(()));
    let mut t = Msg::write(0x400, &d);
    t.ten = true;
    assert_eq!(validate(&[t]), Err(I2cError::Invalid));
    assert_eq!(validate(&[Msg::read(0x10, &mut [])]), Err(I2cError::Invalid));
    assert_eq!(validate(&[Msg::write(0x10, &[])]), Ok(()));
    let big = std::vec![0u8; 65536];
    assert_eq!(validate(&[Msg::write(0x10, &big)]), Err(I2cError::Invalid));
}

#[test]
fn errno_and_speed() {
    assert_eq!(I2cError::AddrNack.errno(), 6);
    assert_eq!(I2cError::DataNack.errno(), 121);
    assert_eq!(I2cError::ArbLost.errno(), 11);
    assert_eq!(I2cError::Timeout.errno(), 110);
    assert_eq!(I2cError::Bus.errno(), 5);
    assert_eq!(I2cError::Invalid.errno(), 22);
    assert!(I2cError::Timeout.transient() && !I2cError::AddrNack.transient());
    assert_eq!(bus_speed(0), 100_000);
    assert_eq!(bus_speed(400_000), 400_000);
    assert_eq!(bus_speed(5_000_000), 1_000_000);
    assert_eq!(bus_speed(10), 1_000);
}

#[test]
fn smbus_mapping() {
    let mut b = Rec::default();
    let mut d = [0u8; 34];
    d[0] = 0x5a;
    smbus_xfer(&mut b, 0x20, false, 0, 0x07, BYTE_DATA, &mut d).unwrap();
    assert_eq!(b.msgs, std::vec![(0x20, false, false, std::vec![0x07, 0x5a])]);
    b.msgs.clear();
    b.reply = std::vec![0xbe, 0xef];
    smbus_xfer(&mut b, 0x20, false, 1, 0x10, WORD_DATA, &mut d).unwrap();
    assert_eq!(b.msgs, std::vec![(0x20, false, false, std::vec![0x10]), (0x20, false, true, Vec::new())]);
    assert_eq!(&d[..2], &[0xbe, 0xef]);
    // write word
    b.msgs.clear();
    d[0] = 1;
    d[1] = 2;
    smbus_xfer(&mut b, 0x20, false, 0, 0x11, WORD_DATA, &mut d).unwrap();
    assert_eq!(b.msgs[0].3, std::vec![0x11, 1, 2]);
    // byte read/write
    b.msgs.clear();
    b.reply = std::vec![0x42];
    smbus_xfer(&mut b, 0x20, false, 1, 0, BYTE, &mut d).unwrap();
    assert_eq!(d[0], 0x42);
    assert_eq!(b.msgs, std::vec![(0x20, false, true, Vec::new())]);
    b.msgs.clear();
    smbus_xfer(&mut b, 0x20, false, 0, 0x99, BYTE, &mut d).unwrap();
    assert_eq!(b.msgs[0].3, std::vec![0x99]);
    // quick write
    b.msgs.clear();
    smbus_xfer(&mut b, 0x20, false, 0, 0, QUICK, &mut d).unwrap();
    assert_eq!(b.msgs, std::vec![(0x20, false, false, Vec::new())]);
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 1, 0, QUICK, &mut d), Err(I2cError::Invalid));
    // block write
    b.msgs.clear();
    d[0] = 3;
    d[1..4].copy_from_slice(&[9, 8, 7]);
    smbus_xfer(&mut b, 0x20, false, 0, 0x30, BLOCK_DATA, &mut d).unwrap();
    assert_eq!(b.msgs[0].3, std::vec![0x30, 3, 9, 8, 7]);
    d[0] = 33;
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 0, 0x30, BLOCK_DATA, &mut d), Err(I2cError::Invalid));
    d[0] = 0;
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 0, 0x30, BLOCK_DATA, &mut d), Err(I2cError::Invalid));
    // block read: the first byte read is the count
    b.msgs.clear();
    b.reply = std::vec![2, 0xaa, 0xbb];
    smbus_xfer(&mut b, 0x20, false, 1, 0x30, BLOCK_DATA, &mut d).unwrap();
    assert_eq!(&d[..3], &[2, 0xaa, 0xbb]);
    // a device that answers with an absurd count
    b.reply = std::vec![200];
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 1, 0x30, BLOCK_DATA, &mut d), Err(I2cError::Bus));
    // I2C block read of 4
    b.reply = std::vec![1, 2, 3, 4];
    d[0] = 4;
    smbus_xfer(&mut b, 0x20, false, 1, 0x40, I2C_BLOCK_DATA, &mut d).unwrap();
    assert_eq!(&d[1..5], &[1, 2, 3, 4]);
    // process call
    b.msgs.clear();
    b.reply = std::vec![0x12, 0x34];
    d[0] = 0xcd;
    d[1] = 0xab;
    smbus_xfer(&mut b, 0x20, false, 0, 0x50, PROC_CALL, &mut d).unwrap();
    assert_eq!(b.msgs[0].3, std::vec![0x50, 0xcd, 0xab]);
    assert_eq!(&d[..2], &[0x12, 0x34]);
    // unknown size, bus error propagates
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 1, 0, 7, &mut d), Err(I2cError::Invalid));
    b.fail = Some(I2cError::AddrNack);
    assert_eq!(smbus_xfer(&mut b, 0x20, false, 1, 0, BYTE, &mut d), Err(I2cError::AddrNack));
}

// ---------- bus recovery ----------
struct Stuck {
    slave_bits_left: u32,
    scl: bool,
    sda_master: bool,
    pulses: u32,
    events: Vec<&'static str>,
}
impl Pins for Stuck {
    fn set_scl(&mut self, h: bool) {
        if h && !self.scl {
            self.pulses += 1;
            if self.slave_bits_left > 0 {
                self.slave_bits_left -= 1;
            }
        }
        self.scl = h;
    }
    fn set_sda(&mut self, h: bool) {
        self.sda_master = h;
        self.events.push(if h { "sda1" } else { "sda0" });
    }
    fn sda(&mut self) -> bool {
        self.slave_bits_left == 0 && self.sda_master
    }
    fn delay_us(&mut self, _: u32) {}
}

#[test]
fn recovery_pulses() {
    let mut p = Stuck { slave_bits_left: 5, scl: true, sda_master: true, pulses: 0, events: Vec::new() };
    assert_eq!(recover_bus(&mut p, 5), Ok(()));
    assert_eq!(p.pulses, 5 + 1, "5 clocks until the slave let go, plus the rising edge of the STOP");
    let mut p = Stuck { slave_bits_left: 50, scl: true, sda_master: true, pulses: 0, events: Vec::new() };
    assert_eq!(recover_bus(&mut p, 5), Err(I2cError::Bus));
    assert_eq!(p.pulses, 9, "never more than 9 pulses");
    let mut p = Stuck { slave_bits_left: 0, scl: true, sda_master: true, pulses: 0, events: Vec::new() };
    assert_eq!(recover_bus(&mut p, 5), Ok(()));
    assert_eq!(p.pulses, 1);
}
