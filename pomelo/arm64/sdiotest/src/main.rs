// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Runs the kernel's SDIO function layer (`arm64/src/drivers/sdio.rs`, compiled unchanged) against a software model of an SDIO card:
//! CMD0/5/3/7/52/53 state machine, CCCR, two function FBRs, CIS, 64 KiB of function memory (incrementing and FIFO addressing), R5 error
//! flags, command time-outs, interrupt-pending bits.  The model is written from the SDIO 3.0 simplified specification, NOT from a real chip,
//! so a pass proves the protocol code is self-consistent with the specification, not that a real CYW43455 accepts it.
//!
//! usage: pomelo-arm64-sdiotest        (exit status 0: every case passed)

#[path = "../../../src/errno.rs"]
mod errno;
#[path = "../../src/drivers/sdio.rs"]
mod sdio;

use errno::*;
use sdio::*;

#[derive(PartialEq, Clone, Copy, Debug)]
enum State {
    Idle,
    Ready,
    Standby,
    Transfer,
}

struct Model {
    state: State,
    present: bool,
    funcs: u8,
    memory: bool,
    ready_after: u32, // number of CMD5-with-window answers before the ready bit
    cmd5_calls: u32,
    cccr: [u8; 256],
    fbr_blk: [u16; 8],
    io_ready_after: u32,
    io_ready_polls: u32,
    mem: Vec<u8>,
    fifo: Vec<u8>,
    irq_func1: bool,
    width4_requested: bool,
    clock: u32,
    cccr_rev: u8,
    high_speed: bool,
    // fault injection
    crc_error_on: Option<u32>,   // command index
    illegal_func: bool,
    log_block_cmds: u32,
    log_byte_cmds: u32,
    delay_total: u32,
}

impl Model {
    fn new() -> Self {
        let mut m = Model {
            state: State::Idle, present: true, funcs: 2, memory: false, ready_after: 3, cmd5_calls: 0, cccr: [0; 256], fbr_blk: [0; 8],
            io_ready_after: 2, io_ready_polls: 0, mem: vec![0; 0x2_0000], fifo: Vec::new(), irq_func1: false, width4_requested: false, clock: 400_000,
            cccr_rev: 3, high_speed: true, crc_error_on: None, illegal_func: false, log_block_cmds: 0, log_byte_cmds: 0, delay_total: 0,
        };
        m.cccr[0] = 0x43; // SDIO rev 4.0 (4), CCCR rev 3.00 (3)
        m.cccr[8] = 0x0f | 0x10; // SDC SMB SRW SBS S4MI
        m.cccr[0x13] = 1; // SHS
        m
    }
    fn cis(&self, a: usize) -> u8 {
        // CIS at 0x1000: FUNCID (0x21, len 2, 0x0c 0x00), MANFID (0x20, len 4, Broadcom 0x02d0, 0x4345), END
        const CIS: [u8; 12] = [0x21, 2, 0x0c, 0, 0x20, 4, 0xd0, 0x02, 0x45, 0x43, 0xff, 0];
        CIS.get(a - 0x1000).copied().unwrap_or(0xff)
    }
    fn reg_read(&mut self, func: u32, addr: u32) -> Result<u8, u32> {
        let a = addr as usize;
        if func == 0 {
            if (0x1000..0x1100).contains(&a) {
                return Ok(self.cis(a));
            }
            if a < 0x100 {
                if a == 3 {
                    // I/O ready lags the enable by `io_ready_after` polls
                    self.io_ready_polls += 1;
                    return Ok(if self.io_ready_polls > self.io_ready_after { self.cccr[2] } else { 0 });
                }
                if a == 5 {
                    let master = self.cccr[4] & 1 != 0;
                    return Ok(if master && self.irq_func1 && self.cccr[4] & 2 != 0 { 2 } else { 0 });
                }
                return Ok(self.cccr[a]);
            }
            // FBR n at n*0x100
            let f = a >> 8;
            return match a & 0xff {
                0x00 => Ok(if f <= self.funcs as usize { 0x07 } else { 0 }),
                0x09 => Ok(0x00),
                0x0a => Ok(0x10),
                0x0b => Ok(0x00),
                0x10 => Ok(self.fbr_blk[f] as u8),
                0x11 => Ok((self.fbr_blk[f] >> 8) as u8),
                _ => Ok(0),
            };
        }
        if func as u8 > self.funcs {
            return Err(1 << 9);
        }
        Ok(self.mem[a & 0x1_ffff])
    }
    fn reg_write(&mut self, func: u32, addr: u32, v: u8) -> Result<(), u32> {
        let a = addr as usize;
        if func == 0 {
            if a < 0x100 {
                match a {
                    0 | 3 | 5 | 9..=0x0c => {} // read-only
                    7 => {
                        self.cccr[7] = v & 3;
                        self.width4_requested = v & 3 == 2;
                    }
                    2 => {
                        self.cccr[2] = v & 0x06;
                        self.io_ready_polls = 0;
                    }
                    0x13 => self.cccr[0x13] = 1 | (v & 2),
                    _ => self.cccr[a] = v,
                }
                return Ok(());
            }
            let f = a >> 8;
            if f > self.funcs as usize {
                return Err(1 << 9);
            }
            match a & 0xff {
                0x10 => self.fbr_blk[f] = self.fbr_blk[f] & 0xff00 | v as u16,
                0x11 => self.fbr_blk[f] = self.fbr_blk[f] & 0x00ff | (v as u16) << 8,
                _ => {}
            }
            return Ok(());
        }
        if func as u8 > self.funcs {
            return Err(1 << 9);
        }
        self.mem[a & 0x1_ffff] = v;
        Ok(())
    }
    fn r5(&self, flags: u32, data: u8) -> u32 {
        flags | 0x1000 | data as u32 // IO_CURRENT_STATE = 1 (CMD)
    }
}

impl Transport for Model {
    fn command(&mut self, index: u32, arg: u32, resp: Resp) -> Result<u32, Errno> {
        if !self.present {
            return Err(ETIMEDOUT);
        }
        match index {
            0 => {
                self.state = State::Idle;
                self.cccr[2] = 0;
                self.cccr[7] = 0;
                Ok(0)
            }
            5 => {
                assert_eq!(resp, Resp::R3, "CMD5 must be requested with the no-CRC/no-index response");
                if self.funcs == 0 && !self.memory {
                    return Err(ETIMEDOUT);
                }
                self.cmd5_calls += 1;
                let mut r = (self.funcs as u32) << 28 | (self.memory as u32) << 27 | 0x00ff_8000;
                if arg != 0 {
                    self.state = State::Ready;
                    if self.cmd5_calls > self.ready_after {
                        r |= 1 << 31;
                    }
                }
                Ok(r)
            }
            3 => {
                if self.state != State::Ready || self.cmd5_calls <= self.ready_after {
                    return Err(ETIMEDOUT);
                }
                self.state = State::Standby;
                Ok(0xaaaa << 16 | 0x0500)
            }
            7 => {
                assert_eq!(resp, Resp::R1b);
                if self.state != State::Standby || arg >> 16 != 0xaaaa {
                    return Err(ETIMEDOUT);
                }
                self.state = State::Transfer;
                Ok(0x0700)
            }
            52 => {
                if self.state != State::Transfer {
                    return Err(ETIMEDOUT);
                }
                if self.crc_error_on == Some(52) {
                    return Ok(self.r5(1 << 15, 0));
                }
                let write = arg >> 31 != 0;
                let func = arg >> 28 & 7;
                let raw = arg >> 27 & 1 != 0;
                let addr = arg >> 9 & 0x1_ffff;
                let data = arg as u8;
                if self.illegal_func && func == 2 {
                    return Ok(self.r5(1 << 9, 0));
                }
                let r = if write {
                    match self.reg_write(func, addr, data) {
                        Ok(()) => {
                            if raw { self.reg_read(func, addr).unwrap_or(0) } else { 0 }
                        }
                        Err(f) => return Ok(self.r5(f, 0)),
                    }
                } else {
                    match self.reg_read(func, addr) {
                        Ok(v) => v,
                        Err(f) => return Ok(self.r5(f, 0)),
                    }
                };
                Ok(self.r5(0, r))
            }
            _ => Err(ETIMEDOUT),
        }
    }

    fn data_command(&mut self, index: u32, arg: u32, blksz: usize, blocks: usize, write: bool, buf: &mut [u8]) -> Result<u32, Errno> {
        assert_eq!(index, 53);
        if self.state != State::Transfer {
            return Err(ETIMEDOUT);
        }
        assert_eq!(arg >> 31 != 0, write);
        let func = arg >> 28 & 7;
        let block_mode = arg >> 27 & 1 != 0;
        let incr = arg >> 26 & 1 != 0;
        let mut addr = arg >> 9 & 0x1_ffff;
        let count = (arg & 0x1ff) as usize;
        if block_mode {
            assert_eq!(blocks, count, "block count in the argument and in the controller must agree");
            assert!(blocks >= 1 && blocks <= 511);
            assert_eq!(blksz, self.fbr_blk[func as usize] as usize, "controller block size must equal the function's FBR block size");
            assert_eq!(buf.len(), blocks * blksz);
            self.log_block_cmds += 1;
        } else {
            assert_eq!(blocks, 0);
            let n = if count == 0 { 512 } else { count };
            assert_eq!(buf.len(), n, "byte-mode count");
            assert!(n <= 512);
            self.log_byte_cmds += 1;
        }
        if func == 0 || func > self.funcs as u32 {
            return Ok(self.r5(1 << 9, 0));
        }
        if addr as usize + buf.len() > 0x2_0000 && incr {
            return Ok(self.r5(1 << 8, 0));
        }
        for b in buf.iter_mut() {
            if write {
                if incr {
                    self.mem[addr as usize] = *b;
                    addr += 1;
                } else {
                    self.fifo.push(*b);
                }
            } else if incr {
                *b = self.mem[addr as usize];
                addr += 1;
            } else {
                *b = if self.fifo.is_empty() { 0xee } else { self.fifo.remove(0) };
            }
        }
        Ok(self.r5(0, 0))
    }

    fn set_bus_width(&mut self, four_bit: bool) {
        assert!(self.width4_requested || !four_bit, "controller switched to 4 bit before the card was told");
        assert!(four_bit, "no switch back");
    }
    fn set_clock(&mut self, hz: u32) -> Result<(), Errno> {
        self.clock = hz;
        Ok(())
    }
    fn delay_ms(&mut self, ms: u32) {
        self.delay_total += ms;
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

static mut PASSED: u32 = 0;
fn ok(name: &str, cond: bool) {
    if !cond {
        println!("FAIL {name}");
        std::process::exit(1);
    }
    unsafe { PASSED += 1 };
    println!("ok   {name}");
}

fn main() {
    // --- argument encodings (spec: SDIO simplified spec, CMD52 / CMD53 tables)
    ok("cmd52 argument: write func1 addr 0x1234 data 0xa5 RAW", cmd52_arg(true, 1, true, 0x1234, 0xa5) == 0x8000_0000 | 1 << 28 | 1 << 27 | 0x1234 << 9 | 0xa5);
    ok("cmd53 argument: read func2 block incr addr 0x7ffff&0x1ffff count 3", cmd53_arg(false, 2, true, true, 0x1_ffff, 3) == 2 << 28 | 1 << 27 | 1 << 26 | 0x1_ffff << 9 | 3);
    ok("R4 decode: ready, 2 functions, no memory", parse_r4(0x8000_0000 | 2 << 28 | 0x00ff_8000) == Ocr { ready: true, functions: 2, memory: false, voltage: 0x00ff_8000 });
    ok("R5 flags: CRC -> EIO, illegal -> EINVAL, function number -> EINVAL, out of range -> EINVAL, error -> EIO, clean -> data",
        check_r5(1 << 15) == Err(EIO) && check_r5(1 << 14) == Err(EINVAL) && check_r5(1 << 9) == Err(EINVAL) && check_r5(1 << 8) == Err(EINVAL) && check_r5(1 << 11) == Err(EIO) && check_r5(0x1042) == Ok(0x42));

    // --- bring-up
    let s = Sdio::probe(Model::new()).expect("probe");
    ok("probe: 2 functions, rca 0xaaaa, selected (transfer state)", s.functions == 2 && s.rca == 0xaaaa && s.t.state == State::Transfer);
    ok("probe: CCCR rev 3, SDIO rev 4", s.cccr_rev == 3 && s.sdio_rev == 4);
    ok("probe: polled CMD5 until the ready bit (4 CMD5, 3 waits of 10 ms)", s.t.cmd5_calls == 4 && s.t.delay_total == 30);
    ok("probe: 4-bit bus negotiated in the CCCR before the controller switched", s.four_bit && s.t.cccr[7] & 3 == 2);
    ok("probe: high speed enabled in the CCCR, clock 50 MHz", s.t.cccr[0x13] & 2 != 0 && s.t.clock == 50_000_000);
    let mut m = Model::new();
    m.cccr_rev = 1;
    m.cccr[0] = 0x41;
    m.cccr[0x13] = 0;
    let s2 = Sdio::probe(m).expect("probe old card");
    ok("probe: CCCR 1.10 card without high speed stays at 25 MHz", s2.t.clock == 25_000_000 && s2.t.cccr[0x13] & 2 == 0);

    let mut m = Model::new();
    m.present = false;
    ok("probe: nothing answers CMD5 -> ENODEV", matches!(Sdio::probe(m), Err(e) if e == ENODEV));
    let mut m = Model::new();
    m.funcs = 0;
    m.memory = true;
    ok("probe: memory-only card (CMD5 answered with 0 I/O functions) -> ENODEV", matches!(Sdio::probe(m), Err(e) if e == ENODEV));
    let mut m = Model::new();
    m.ready_after = 100_000;
    ok("probe: card never ready -> ETIMEDOUT after 100 polls (1 s)", matches!(Sdio::probe(m), Err(e) if e == ETIMEDOUT));

    // --- CIS identity
    let mut s = Sdio::probe(Model::new()).unwrap();
    ok("CIS: CISTPL_MANFID of function 1 = Broadcom 0x02d0 / 0x4345", s.cis_manfid(1) == Ok(CardId { vendor: 0x02d0, device: 0x4345 }));

    // --- function enable, block size, error paths
    ok("enable_func(1): waits for IORx", s.enable_func(1).is_ok() && s.t.cccr[2] & 2 != 0);
    ok("enable_func(3) with 2 functions -> EINVAL", s.enable_func(3) == Err(EINVAL));
    ok("enable_func(0) -> EINVAL", s.enable_func(0) == Err(EINVAL));
    s.t.io_ready_after = 1000;
    ok("enable_func(2): function never ready -> ETIMEDOUT", s.enable_func(2) == Err(ETIMEDOUT));
    s.t.io_ready_after = 0;
    ok("disable_func(2) clears IOE2", s.disable_func(2).is_ok() && s.t.cccr[2] & 4 == 0);
    ok("set_block_size(1, 64): FBR 0x110/0x111", s.set_block_size(1, 64).is_ok() && s.t.fbr_blk[1] == 64);
    ok("set_block_size(1, 0) / 4096 / func 8 -> EINVAL", s.set_block_size(1, 0) == Err(EINVAL) && s.set_block_size(1, 4096) == Err(EINVAL) && s.set_block_size(8, 64) == Err(EINVAL));

    // --- CMD52 / RAW / illegal function
    ok("cmd52 write then read func1 mem", s.writeb(1, 0x100, 0x5a).is_ok() && s.readb(1, 0x100) == Ok(0x5a));
    ok("cmd52 write RAW returns the stored value", s.write_raw(1, 0x101, 0x77) == Ok(0x77));
    ok("cmd52 to function 3 (does not exist): R5 flag -> EINVAL", s.readb(3, 0) == Err(EINVAL));
    s.t.illegal_func = true;
    ok("cmd52 illegal-function R5 flag -> EINVAL", s.readb(2, 0) == Err(EINVAL));
    s.t.illegal_func = false;
    s.t.crc_error_on = Some(52);
    ok("cmd52 COM_CRC_ERROR in R5 -> EIO", s.readb(1, 0) == Err(EIO));
    s.t.crc_error_on = None;

    // --- CMD53 byte / block / FIFO
    s.set_block_size(1, 64).unwrap();
    let data: Vec<u8> = (0..4096u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut w = data.clone();
    s.t.log_block_cmds = 0;
    s.t.log_byte_cmds = 0;
    ok("cmd53 write 4096 bytes at 0x2000 (block size 64): 1 block command, 0 byte commands", s.rw_extended(true, 1, 0x2000, true, &mut w).is_ok() && s.t.log_block_cmds == 1 && s.t.log_byte_cmds == 0 && s.t.mem[0x2000..0x3000] == data[..]);
    let mut r = vec![0u8; 4096];
    ok("cmd53 read back 4096 bytes", s.rw_extended(false, 1, 0x2000, true, &mut r).is_ok() && r == data);
    s.t.log_block_cmds = 0;
    s.t.log_byte_cmds = 0;
    let mut w = data[..100].to_vec();
    ok("cmd53 write 100 bytes (64 + 36): 1 block + 1 byte command", s.rw_extended(true, 1, 0x4000, true, &mut w).is_ok() && s.t.log_block_cmds == 1 && s.t.log_byte_cmds == 1 && s.t.mem[0x4000..0x4064] == data[..100]);
    let mut one = [0xc3u8];
    ok("cmd53 1 byte, byte mode", s.rw_extended(true, 1, 0x5000, true, &mut one).is_ok() && s.t.mem[0x5000] == 0xc3);
    let mut fresh = Sdio::probe(Model::new()).unwrap();
    let mut big = vec![0x11u8; 1300];
    ok("cmd53 1300 bytes without a block size: 3 byte-mode commands (512 + 512 + 276)", fresh.rw_extended(true, 1, 0x6000, true, &mut big).is_ok() && fresh.t.log_byte_cmds == 3 && fresh.t.mem[0x6000..0x6000 + 1300].iter().all(|&b| b == 0x11));
    s.set_block_size(1, 64).unwrap();
    let mut huge = vec![0x22u8; 64 * 600];
    s.t.log_block_cmds = 0;
    ok("cmd53 600 blocks of 64 bytes: split at 511 blocks per command (2 block commands)", s.rw_extended(true, 1, 0x0, true, &mut huge).is_ok() && s.t.log_block_cmds == 2 && s.t.mem[..64 * 600].iter().all(|&b| b == 0x22));
    let mut fifo_w = [1u8, 2, 3, 4, 5];
    ok("cmd53 FIFO (fixed address) write then read: order kept", s.rw_extended(true, 1, 0x10, false, &mut fifo_w).is_ok() && { let mut o = [0u8; 5]; s.rw_extended(false, 1, 0x10, false, &mut o).is_ok() && o == fifo_w });
    let mut x = [0u8; 8];
    ok("cmd53 to a missing function -> EINVAL", s.rw_extended(false, 3, 0, true, &mut x) == Err(EINVAL));
    let mut x = vec![0u8; 512];
    ok("cmd53 beyond the 17-bit address space: out-of-range R5 -> EINVAL", fresh.rw_extended(true, 1, 0x1_ff00, true, &mut x) == Err(EINVAL));

    // --- interrupts
    ok("irq: nothing pending, master off", s.irq_pending() == Ok(0));
    s.irq_enable(1 << 1).unwrap();
    s.t.irq_func1 = true;
    ok("irq: function 1 pending after enable (CCCR INT pending bit 1)", s.irq_pending() == Ok(1 << 1));
    s.irq_enable(0).unwrap();
    ok("irq: disabled again -> nothing pending", s.irq_pending() == Ok(0));

    // --- randomised transfers against a reference copy
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut reference = vec![0u8; 0x2_0000];
    let mut s = Sdio::probe(Model::new()).unwrap();
    let mut bad = 0;
    for _ in 0..20_000 {
        let bs = [16usize, 32, 64, 128, 512][rng.below(5)];
        s.set_block_size(1, bs as u32).unwrap();
        let len = 1 + rng.below(3000);
        let addr = rng.below(0x2_0000 - len);
        if rng.below(2) == 0 {
            let mut d: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if s.rw_extended(true, 1, addr as u32, true, &mut d).is_err() { bad += 1; continue; }
            reference[addr..addr + len].copy_from_slice(&d);
        } else {
            let mut d = vec![0u8; len];
            if s.rw_extended(false, 1, addr as u32, true, &mut d).is_err() || d != reference[addr..addr + len] { bad += 1; }
        }
    }
    ok("20000 random read/write transfers (random block size, length, address) match the reference copy", bad == 0 && s.t.mem == reference);

    println!("sdiotest: {} checks passed", unsafe { PASSED });
}
