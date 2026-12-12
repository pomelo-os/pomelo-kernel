// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Flashing through the ESP ROM bootloader's serial protocol (SLIP framed), written from the documented protocol of
//! Espressif's esptool.  NOT verified against a real chip: see docs/FLASH-UNVERIFIED.md.  The tests run against a
//! simulated ROM written from the same description, so they prove the framing/sequence logic is self-consistent, not
//! that a real ESP32-P4 accepts it.
use crate::md5::md5;
use crate::sha256::hex;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

pub const OP_FLASH_BEGIN: u8 = 0x02;
pub const OP_FLASH_DATA: u8 = 0x03;
pub const OP_FLASH_END: u8 = 0x04;
pub const OP_SYNC: u8 = 0x08;
pub const OP_SPI_SET_PARAMS: u8 = 0x0b;
pub const OP_SPI_ATTACH: u8 = 0x0d;
pub const OP_CHANGE_BAUD: u8 = 0x0f;
pub const OP_SPI_FLASH_MD5: u8 = 0x13;
pub const BLOCK: usize = 0x400;
pub const SECTOR: u32 = 0x1000;

/// A serial line.  `read` returns Ok(0) when nothing arrived within the port's read timeout.
pub trait Port: Read + Write {
    fn set_baud(&mut self, _baud: u32) -> io::Result<()> { Ok(()) }
    fn reset(&mut self, _mode: Reset) -> io::Result<()> { Ok(()) }
    fn flush_input(&mut self) {}
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Reset { Classic, UsbJtag, None }

pub fn slip(data: &[u8]) -> Vec<u8> {
    let mut o = vec![0xc0];
    for &b in data { match b { 0xc0 => o.extend_from_slice(&[0xdb, 0xdc]), 0xdb => o.extend_from_slice(&[0xdb, 0xdd]), _ => o.push(b) } }
    o.push(0xc0);
    o
}

pub fn checksum(data: &[u8]) -> u32 { data.iter().fold(0xefu32, |c, &b| c ^ b as u32) }

pub struct Esp<P: Port> { pub port: P, status_len: usize }

#[derive(Debug)]
pub enum EspError { Io(io::Error), Timeout(&'static str), Rom { op: u8, status: u8, code: u8 }, Proto(String), Verify(String) }
impl std::fmt::Display for EspError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            EspError::Io(e) => write!(f, "serial I/O error: {e}"),
            EspError::Timeout(w) => write!(f, "timed out waiting for {w}"),
            EspError::Rom { op, status, code } => write!(f, "ROM rejected command {op:#04x}: status {status}, error {code:#04x}"),
            EspError::Proto(s) => write!(f, "protocol error: {s}"),
            EspError::Verify(s) => write!(f, "verification failed: {s}"),
        }
    }
}
impl From<io::Error> for EspError { fn from(e: io::Error) -> Self { EspError::Io(e) } }

impl<P: Port> Esp<P> {
    pub fn new(port: P) -> Self { Esp { port, status_len: 2 } }

    fn send(&mut self, op: u8, data: &[u8], chk: u32) -> Result<(), EspError> {
        let mut p = vec![0u8, op];
        p.extend_from_slice(&(data.len() as u16).to_le_bytes());
        p.extend_from_slice(&chk.to_le_bytes());
        p.extend_from_slice(data);
        self.port.write_all(&slip(&p))?;
        self.port.flush()?;
        Ok(())
    }

    /// Reads one SLIP frame, skipping anything outside frames (the ROM prints boot text).
    fn frame(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, EspError> {
        let mut cur: Vec<u8> = Vec::new();
        let (mut inframe, mut esc) = (false, false);
        let mut b = [0u8; 1];
        loop {
            if Instant::now() > deadline { return Ok(None); }
            if self.port.read(&mut b)? == 0 { continue; }
            match (b[0], inframe, esc) {
                (0xc0, false, _) => { inframe = true; cur.clear(); }
                (0xc0, true, _) => { if cur.is_empty() { continue; } return Ok(Some(cur)); }
                (0xdb, true, false) => esc = true,
                (0xdc, true, true) => { cur.push(0xc0); esc = false; }
                (0xdd, true, true) => { cur.push(0xdb); esc = false; }
                (_, true, true) => return Err(EspError::Proto("bad SLIP escape".into())),
                (x, true, false) => cur.push(x),
                _ => {}
            }
        }
    }

    /// Sends a command and waits for its response; returns (value, data without the status bytes).
    pub fn command(&mut self, op: u8, data: &[u8], chk: u32, timeout: Duration) -> Result<(u32, Vec<u8>), EspError> {
        self.send(op, data, chk)?;
        let deadline = Instant::now() + timeout;
        loop {
            let Some(f) = self.frame(deadline)? else { return Err(EspError::Timeout("a response")) };
            if f.len() < 8 || f[0] != 1 || f[1] != op { continue; }
            let size = u16::from_le_bytes([f[2], f[3]]) as usize;
            let val = u32::from_le_bytes([f[4], f[5], f[6], f[7]]);
            let body = &f[8..];
            if body.len() != size { return Err(EspError::Proto(format!("response size {} but {} bytes of data", size, body.len()))); }
            if body.len() < self.status_len { return Err(EspError::Proto("response shorter than its status bytes".into())); }
            let (d, st) = body.split_at(body.len() - self.status_len);
            if st[0] != 0 { return Err(EspError::Rom { op, status: st[0], code: st[1] }); }
            return Ok((val, d.to_vec()));
        }
    }

    pub fn sync(&mut self, tries: u32) -> Result<(), EspError> {
        let mut data = vec![0x07, 0x07, 0x12, 0x20];
        data.extend_from_slice(&[0x55; 32]);
        for _ in 0..tries {
            self.port.flush_input();
            if self.command(OP_SYNC, &data, 0, Duration::from_millis(300)).is_ok() {
                // The ROM answers a SYNC several times; drain the extras.
                let until = Instant::now() + Duration::from_millis(200);
                while self.frame(until)?.is_some() {}
                self.port.flush_input();
                return Ok(());
            }
        }
        Err(EspError::Timeout("the ROM bootloader to answer SYNC (is the board in download mode?)"))
    }

    pub fn attach_and_params(&mut self, flash_bytes: u32) -> Result<(), EspError> {
        let t = Duration::from_secs(3);
        self.command(OP_SPI_ATTACH, &[0u8; 8], 0, t)?;
        let mut p = Vec::new();
        for v in [0u32, flash_bytes, 0x10000, SECTOR, 0x100, 0xffff] { p.extend_from_slice(&v.to_le_bytes()); }
        self.command(OP_SPI_SET_PARAMS, &p, 0, t)?;
        Ok(())
    }

    pub fn change_baud(&mut self, baud: u32) -> Result<(), EspError> {
        let mut d = baud.to_le_bytes().to_vec(); d.extend_from_slice(&0u32.to_le_bytes());
        self.command(OP_CHANGE_BAUD, &d, 0, Duration::from_secs(3))?;
        self.port.set_baud(baud)?;
        std::thread::sleep(Duration::from_millis(50));
        self.port.flush_input();
        Ok(())
    }

    /// Writes `data` at flash offset `addr` (must be sector aligned) and verifies it with the ROM's MD5.
    pub fn write_flash(&mut self, addr: u32, data: &[u8], progress: &mut dyn FnMut(usize, usize)) -> Result<(), EspError> {
        if addr % SECTOR != 0 { return Err(EspError::Proto(format!("flash address {addr:#x} is not 4 KiB aligned"))); }
        let blocks = data.len().div_ceil(BLOCK) as u32;
        let mb = (data.len() as u64).div_ceil(1 << 20).max(1);
        let mut b = Vec::new();
        // erase size, block count, block size, offset, then the encryption flag word that non-stub ROMs expect on ESP32 family chips
        for v in [data.len() as u32, blocks, BLOCK as u32, addr, 0] { b.extend_from_slice(&v.to_le_bytes()); }
        self.command(OP_FLASH_BEGIN, &b, 0, Duration::from_secs((3 * mb).max(5)))?;
        for (seq, chunk) in data.chunks(BLOCK).enumerate() {
            let mut blk = chunk.to_vec(); blk.resize(BLOCK, 0xff);
            let mut p = Vec::new();
            for v in [BLOCK as u32, seq as u32, 0, 0] { p.extend_from_slice(&v.to_le_bytes()); }
            p.extend_from_slice(&blk);
            self.command(OP_FLASH_DATA, &p, checksum(&blk), Duration::from_secs(3))?;
            progress((seq + 1) * BLOCK.min(data.len()), data.len());
        }
        // Verify with the ROM's own MD5 over the written range.
        let mut q = Vec::new();
        for v in [addr, data.len() as u32, 0, 0] { q.extend_from_slice(&v.to_le_bytes()); }
        let (_, d) = self.command(OP_SPI_FLASH_MD5, &q, 0, Duration::from_secs((3 * mb).max(5)))?;
        let got = match d.len() { 32 => String::from_utf8_lossy(&d).to_string(), 16 => hex(&d), n => return Err(EspError::Proto(format!("MD5 response has {n} bytes"))) };
        let want = hex(&md5(data));
        if got != want { return Err(EspError::Verify(format!("flash MD5 at {addr:#x}: wrote {want}, chip computed {got}"))); }
        Ok(())
    }

    pub fn finish(&mut self, reboot: bool) -> Result<(), EspError> {
        let d = (if reboot { 0u32 } else { 1u32 }).to_le_bytes();
        self.command(OP_FLASH_END, &d, 0, Duration::from_secs(3))?;
        Ok(())
    }
}

#[cfg(test)]
pub mod sim {
    use super::*;
    use std::collections::VecDeque;

    /// A ROM bootloader simulated from the protocol description.
    pub struct SimRom { pub flash: Vec<u8>, rx: Vec<u8>, tx: VecDeque<u8>, begin: Option<(u32, u32, u32)>, next_seq: u32, pub flip_at: Option<usize>, pub noise: bool, pub synced: bool, pub log: Vec<u8> }
    impl SimRom {
        pub fn new(size: usize) -> Self { SimRom { flash: vec![0xff; size], rx: Vec::new(), tx: VecDeque::new(), begin: None, next_seq: 0, flip_at: None, noise: true, synced: false, log: Vec::new() } }
        fn reply(&mut self, op: u8, val: u32, data: &[u8], err: Option<u8>) {
            let mut body = data.to_vec();
            body.extend_from_slice(&[if err.is_some() { 1 } else { 0 }, err.unwrap_or(0)]);
            let mut p = vec![1u8, op]; p.extend_from_slice(&(body.len() as u16).to_le_bytes()); p.extend_from_slice(&val.to_le_bytes()); p.extend_from_slice(&body);
            self.tx.extend(slip(&p));
        }
        fn handle(&mut self, f: &[u8]) {
            if f.len() < 8 || f[0] != 0 { return; }
            let op = f[1]; let size = u16::from_le_bytes([f[2], f[3]]) as usize; let chk = u32::from_le_bytes([f[4], f[5], f[6], f[7]]); let d = &f[8..];
            if d.len() != size { self.reply(op, 0, &[], Some(0x05)); return; }
            self.log.push(op);
            let u32at = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
            match op {
                OP_SYNC => { if d.len() == 36 && d[..4] == [7, 7, 0x12, 0x20] { self.synced = true; for _ in 0..4 { self.reply(op, 0, &[], None); } } }
                _ if !self.synced => self.reply(op, 0, &[], Some(0x07)),
                OP_SPI_ATTACH if d.len() == 8 => self.reply(op, 0, &[], None),
                OP_SPI_SET_PARAMS if d.len() == 24 => self.reply(op, 0, &[], None),
                OP_FLASH_BEGIN if d.len() == 20 => {
                    let (size, blocks, bs, off) = (u32at(0), u32at(4), u32at(8), u32at(12));
                    if bs as usize != BLOCK || blocks != size.div_ceil(bs) || off % SECTOR != 0 || off as usize + size as usize > self.flash.len() { self.reply(op, 0, &[], Some(0x06)); return; }
                    let (a, e) = (off as usize, off as usize + (size as usize).div_ceil(SECTOR as usize) * SECTOR as usize);
                    let e = e.min(self.flash.len()); for b in &mut self.flash[a..e] { *b = 0xff; }
                    self.begin = Some((off, blocks, bs)); self.next_seq = 0; self.reply(op, 0, &[], None);
                }
                OP_FLASH_DATA if d.len() >= 16 => {
                    let Some((off, blocks, bs)) = self.begin else { self.reply(op, 0, &[], Some(0x05)); return };
                    let (len, seq) = (u32at(0), u32at(4));
                    let payload = &d[16..];
                    if len != bs || payload.len() != bs as usize { self.reply(op, 0, &[], Some(0x05)); return; }
                    if checksum(payload) != chk { self.reply(op, 0, &[], Some(0x07)); return; }
                    if seq != self.next_seq || seq >= blocks { self.reply(op, 0, &[], Some(0x08)); return; }
                    let a = off as usize + seq as usize * bs as usize;
                    let end = (a + bs as usize).min(self.flash.len());
                    self.flash[a..end].copy_from_slice(&payload[..end - a]);
                    if let Some(i) = self.flip_at { if i >= a && i < end { self.flash[i] ^= 1; } }
                    self.next_seq += 1; self.reply(op, 0, &[], None);
                }
                OP_FLASH_END if d.len() == 4 => self.reply(op, 0, &[], None),
                OP_CHANGE_BAUD if d.len() == 8 => self.reply(op, 0, &[], None),
                OP_SPI_FLASH_MD5 if d.len() == 16 => {
                    let (a, n) = (u32at(0) as usize, u32at(4) as usize);
                    if a + n > self.flash.len() { self.reply(op, 0, &[], Some(0x05)); return; }
                    let h = hex(&md5(&self.flash[a..a + n]));
                    self.reply(op, 0, h.as_bytes(), None);
                }
                _ => self.reply(op, 0, &[], Some(0x05)),
            }
        }
    }
    impl Write for SimRom {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.rx.extend_from_slice(b);
            // Parse complete frames.
            loop {
                let Some(s) = self.rx.iter().position(|&x| x == 0xc0) else { break };
                let Some(e) = self.rx[s + 1..].iter().position(|&x| x == 0xc0).map(|e| e + s + 1) else { break };
                let raw: Vec<u8> = self.rx[s + 1..e].to_vec();
                self.rx.drain(..e + 1);
                if raw.is_empty() { continue; }
                let mut f = Vec::new(); let mut esc = false;
                for x in raw { if esc { f.push(if x == 0xdc { 0xc0 } else { 0xdb }); esc = false; } else if x == 0xdb { esc = true; } else { f.push(x); } }
                if self.noise && !self.synced { self.tx.extend(b"ESP-ROM:esp32p4-eco0\r\nrst:0x1 (POWERON),boot:0x1c\r\nwaiting for download\r\n".iter()); }
                self.handle(&f);
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    impl Read for SimRom { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { match self.tx.pop_front() { Some(x) => { b[0] = x; Ok(1) } None => { std::thread::sleep(Duration::from_millis(1)); Ok(0) } } } }
    impl Port for SimRom { fn flush_input(&mut self) { self.tx.clear(); } }
}

#[cfg(test)]
mod tests {
    use super::sim::SimRom;
    use super::*;
    fn image(n: usize, seed: u8) -> Vec<u8> { (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8).collect() }
    #[test] fn slip_roundtrip() { assert_eq!(slip(&[1, 0xc0, 2, 0xdb, 3]), vec![0xc0, 1, 0xdb, 0xdc, 2, 0xdb, 0xdd, 3, 0xc0]); }
    #[test] fn checksum_seed() { assert_eq!(checksum(&[]), 0xef); assert_eq!(checksum(&[0xef]), 0); }
    #[test] fn flashes_three_regions_and_md5_matches() {
        let mut e = Esp::new(SimRom::new(4 << 20));
        e.sync(5).unwrap(); e.attach_and_params(4 << 20).unwrap(); e.change_baud(921600).unwrap();
        let regs = [(0x2000u32, image(10_000, 1)), (0x8000, image(3072, 2)), (0x10000, image(200_001, 3))];
        for (a, d) in &regs { e.write_flash(*a, d, &mut |_, _| {}).unwrap(); }
        e.finish(true).unwrap();
        for (a, d) in &regs { assert_eq!(&e.port.flash[*a as usize..*a as usize + d.len()], &d[..]); }
        // unwritten flash stays erased
        assert!(e.port.flash[0..0x2000].iter().all(|&b| b == 0xff));
    }
    #[test] fn flipped_bit_in_flash_is_caught_by_md5() {
        let mut rom = SimRom::new(1 << 20); rom.flip_at = Some(0x10000 + 5000);
        let mut e = Esp::new(rom);
        e.sync(3).unwrap(); e.attach_and_params(1 << 20).unwrap();
        let r = e.write_flash(0x10000, &image(20_000, 9), &mut |_, _| {});
        assert!(matches!(r, Err(EspError::Verify(_))), "{r:?}");
    }
    #[test] fn unaligned_and_commands_before_sync_are_rejected() {
        let mut e = Esp::new(SimRom::new(1 << 20));
        assert!(matches!(e.attach_and_params(1 << 20), Err(EspError::Rom { .. })));
        e.sync(3).unwrap();
        assert!(matches!(e.write_flash(0x1234, &[1, 2, 3], &mut |_, _| {}), Err(EspError::Proto(_))));
        assert!(matches!(e.write_flash(0xff000, &image(8192, 1), &mut |_, _| {}), Err(EspError::Rom { .. }))); // past the end
    }
    #[test] fn no_answer_times_out() {
        struct Dead; impl Read for Dead { fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { std::thread::sleep(Duration::from_millis(1)); Ok(0) } } impl Write for Dead { fn write(&mut self, b: &[u8]) -> io::Result<usize> { Ok(b.len()) } fn flush(&mut self) -> io::Result<()> { Ok(()) } } impl Port for Dead {}
        let mut e = Esp::new(Dead);
        assert!(matches!(e.sync(2), Err(EspError::Timeout(_))));
    }
}
