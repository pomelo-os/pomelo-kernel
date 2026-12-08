// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Chip bring-up over SDIO: the [`Sdio`] / [`Backplane`] traits, backplane window addressing (SBSDIO_FUNC1_SBADDR*), chip id from
//! chipcommon, ARM core halt/reset, firmware / NVRAM download (NVRAM length-token footer), clock requests.  Register numbers are those of the
//! Linux brcmfmac driver as remembered by the author; core addresses for the CYW43455 are hard-coded (a real driver walks the EROM).  UNVERIFIED
//! on hardware.
use crate::{Error, le32};
use alloc::vec::Vec;

/// What the host's SDIO controller layer must provide (the kernel adapts `drivers/sdio.rs` to this).
pub trait Sdio {
    /// CMD52 read of one register of function `func`.
    fn read8(&mut self, func: u8, addr: u32) -> Result<u8, Error>;
    fn write8(&mut self, func: u8, addr: u32, v: u8) -> Result<(), Error>;
    /// CMD53: `incr` = incrementing address (false: fixed address, FIFO).
    fn read(&mut self, func: u8, addr: u32, incr: bool, buf: &mut [u8]) -> Result<(), Error>;
    fn write(&mut self, func: u8, addr: u32, incr: bool, buf: &[u8]) -> Result<(), Error>;
    fn delay_ms(&mut self, ms: u32);
    /// Enable function `func` (CCCR IO enable) and wait until it is ready; set its block size to 64.
    fn enable_func(&mut self, func: u8) -> Result<(), Error>;
    /// A monotonic millisecond clock.
    fn now_ms(&self) -> u64;
}

/// 32-bit access to the chip's internal bus (the "backplane").
pub trait Backplane {
    fn read32(&mut self, addr: u32) -> Result<u32, Error>;
    fn write32(&mut self, addr: u32, v: u32) -> Result<(), Error>;
    fn write_mem(&mut self, addr: u32, data: &[u8]) -> Result<(), Error>;
    fn read_mem(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Error>;
    fn delay_ms(&mut self, ms: u32);
}

pub const FUNC1: u8 = 1;
pub const FUNC2: u8 = 2;
pub const SBSDIO_FUNC1_SBADDRLOW: u32 = 0x1000a;
pub const SBSDIO_FUNC1_SBADDRMID: u32 = 0x1000b;
pub const SBSDIO_FUNC1_SBADDRHIGH: u32 = 0x1000c;
pub const SBSDIO_FUNC1_CHIPCLKCSR: u32 = 0x1000e;
pub const SBSDIO_SB_OFT_ADDR_MASK: u32 = 0x7fff;
pub const SBSDIO_SB_ACCESS_2_4B_FLAG: u32 = 0x8000;
pub const SBSDIO_ALP_AVAIL_REQ: u8 = 0x08;
pub const SBSDIO_HT_AVAIL_REQ: u8 = 0x10;
pub const SBSDIO_ALP_AVAIL: u8 = 0x40;
pub const SBSDIO_HT_AVAIL: u8 = 0x80;
/// Backplane window: 32 KiB.
pub const WINDOW: u32 = 0x8000;
pub const CHIPCOMMON_BASE: u32 = 0x1800_0000;
/// SDIO device core: interrupt status (frame indication) used to learn that function 2 has a frame.
pub const SDIO_CORE_BASE: u32 = 0x1800_2000;
pub const SDIO_INTSTATUS: u32 = SDIO_CORE_BASE + 0x20;
pub const I_HMB_FRAME_IND: u32 = 1 << 6;
/// Most bytes per CMD53 transfer of memory.
pub const CHUNK: usize = 2048;

pub const CHIP_43455: u32 = 0xa9bf;
const WRAP_IOCTL: u32 = 0x408;
const WRAP_RESETCTL: u32 = 0x800;
const WRAP_RESETSTATUS: u32 = 0x804;
pub const SICF_CLOCK_EN: u32 = 0x1;
pub const SICF_FGC: u32 = 0x2;
pub const SICF_CPUHALT: u32 = 0x20;
const BCMA_RESET_CTL_RESET: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipInfo {
    pub id: u32,
    pub rev: u32,
    /// ARM CR4 core registers, its agent wrapper, RAM.
    pub arm_core: u32,
    pub arm_wrap: u32,
    pub rambase: u32,
    pub ramsize: u32,
}

/// Window-managing backplane on top of an [`Sdio`].
pub struct Bp<S: Sdio> {
    pub s: S,
    window: Option<u32>,
}

impl<S: Sdio> Bp<S> {
    pub fn new(s: S) -> Self {
        Bp { s, window: None }
    }

    /// Point the 32 KiB window at the one containing `addr` (3 CMD52 writes, skipped when it is already there).
    pub fn set_window(&mut self, addr: u32) -> Result<(), Error> {
        let w = addr & !SBSDIO_SB_OFT_ADDR_MASK;
        if self.window == Some(w) {
            return Ok(());
        }
        self.window = None;
        self.s.write8(FUNC1, SBSDIO_FUNC1_SBADDRLOW, (w >> 8) as u8 & 0x80)?;
        self.s.write8(FUNC1, SBSDIO_FUNC1_SBADDRMID, (w >> 16) as u8)?;
        self.s.write8(FUNC1, SBSDIO_FUNC1_SBADDRHIGH, (w >> 24) as u8)?;
        self.window = Some(w);
        Ok(())
    }

    /// Forget the cached window (after a chip reset).
    pub fn invalidate(&mut self) {
        self.window = None;
    }

    pub fn request_clock(&mut self, req: u8, avail: u8, timeout_ms: u32) -> Result<(), Error> {
        self.s.write8(FUNC1, SBSDIO_FUNC1_CHIPCLKCSR, req)?;
        let mut waited = 0;
        loop {
            if self.s.read8(FUNC1, SBSDIO_FUNC1_CHIPCLKCSR)? & avail != 0 {
                return Ok(());
            }
            if waited >= timeout_ms {
                return Err(Error::Timeout);
            }
            self.s.delay_ms(1);
            waited += 1;
        }
    }
}

impl<S: Sdio> Backplane for Bp<S> {
    fn read32(&mut self, addr: u32) -> Result<u32, Error> {
        if addr & 3 != 0 {
            return Err(Error::Invalid);
        }
        self.set_window(addr)?;
        let mut b = [0u8; 4];
        self.s.read(FUNC1, addr & SBSDIO_SB_OFT_ADDR_MASK | SBSDIO_SB_ACCESS_2_4B_FLAG, true, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn write32(&mut self, addr: u32, v: u32) -> Result<(), Error> {
        if addr & 3 != 0 {
            return Err(Error::Invalid);
        }
        self.set_window(addr)?;
        self.s.write(FUNC1, addr & SBSDIO_SB_OFT_ADDR_MASK | SBSDIO_SB_ACCESS_2_4B_FLAG, true, &v.to_le_bytes())
    }

    fn write_mem(&mut self, addr: u32, data: &[u8]) -> Result<(), Error> {
        let mut a = addr;
        let mut rest = data;
        while !rest.is_empty() {
            self.set_window(a)?;
            let room = (WINDOW - (a & SBSDIO_SB_OFT_ADDR_MASK)) as usize;
            let n = rest.len().min(room).min(CHUNK);
            self.s.write(FUNC1, a & SBSDIO_SB_OFT_ADDR_MASK | SBSDIO_SB_ACCESS_2_4B_FLAG, true, &rest[..n])?;
            a = a.checked_add(n as u32).ok_or(Error::Invalid)?;
            rest = &rest[n..];
        }
        Ok(())
    }

    fn read_mem(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Error> {
        let mut a = addr;
        let mut off = 0;
        while off < buf.len() {
            self.set_window(a)?;
            let room = (WINDOW - (a & SBSDIO_SB_OFT_ADDR_MASK)) as usize;
            let n = (buf.len() - off).min(room).min(CHUNK);
            self.s.read(FUNC1, a & SBSDIO_SB_OFT_ADDR_MASK | SBSDIO_SB_ACCESS_2_4B_FLAG, true, &mut buf[off..off + n])?;
            a = a.checked_add(n as u32).ok_or(Error::Invalid)?;
            off += n;
        }
        Ok(())
    }

    fn delay_ms(&mut self, ms: u32) {
        self.s.delay_ms(ms)
    }
}

/// Read the chip id from chipcommon and map it to what this driver knows.
pub fn identify<B: Backplane>(bp: &mut B) -> Result<ChipInfo, Error> {
    let v = bp.read32(CHIPCOMMON_BASE)?;
    let id = v & 0xffff;
    let rev = v >> 16 & 0xf;
    match id {
        CHIP_43455 => Ok(ChipInfo { id, rev, arm_core: 0x1800_2000, arm_wrap: 0x1810_2000, rambase: 0x19_8000, ramsize: 0xc_8000 }),
        _ => Err(Error::UnsupportedChip(id)),
    }
}

/// Put a core in reset (agent wrapper at `wrap`), leaving `ioctl` set in its control register.
pub fn disable_core<B: Backplane>(bp: &mut B, wrap: u32, prereset: u32, reset: u32) -> Result<(), Error> {
    if bp.read32(wrap + WRAP_RESETCTL)? & BCMA_RESET_CTL_RESET != 0 {
        bp.write32(wrap + WRAP_IOCTL, reset)?;
        bp.read32(wrap + WRAP_IOCTL)?;
        return Ok(());
    }
    bp.write32(wrap + WRAP_IOCTL, prereset)?;
    bp.read32(wrap + WRAP_IOCTL)?;
    bp.write32(wrap + WRAP_RESETCTL, BCMA_RESET_CTL_RESET)?;
    bp.delay_ms(1);
    for _ in 0..300 {
        if bp.read32(wrap + WRAP_RESETCTL)? & BCMA_RESET_CTL_RESET != 0 {
            bp.write32(wrap + WRAP_IOCTL, reset)?;
            bp.read32(wrap + WRAP_IOCTL)?;
            return Ok(());
        }
        bp.delay_ms(1);
    }
    Err(Error::Timeout)
}

/// Reset a core and bring it out of reset with `postreset` in its control register.
pub fn reset_core<B: Backplane>(bp: &mut B, wrap: u32, prereset: u32, reset: u32, postreset: u32) -> Result<(), Error> {
    disable_core(bp, wrap, prereset, reset)?;
    bp.write32(wrap + WRAP_IOCTL, SICF_FGC | SICF_CLOCK_EN | prereset)?;
    bp.read32(wrap + WRAP_IOCTL)?;
    for _ in 0..100 {
        if bp.read32(wrap + WRAP_RESETCTL)? & BCMA_RESET_CTL_RESET == 0 {
            break;
        }
        bp.write32(wrap + WRAP_RESETCTL, 0)?;
        bp.delay_ms(1);
    }
    if bp.read32(wrap + WRAP_RESETCTL)? & BCMA_RESET_CTL_RESET != 0 {
        return Err(Error::Timeout);
    }
    let _ = WRAP_RESETSTATUS;
    bp.write32(wrap + WRAP_IOCTL, SICF_CLOCK_EN | postreset)?;
    bp.read32(wrap + WRAP_IOCTL)?;
    Ok(())
}

/// Stop the ARM core so RAM can be loaded.
pub fn halt_arm<B: Backplane>(bp: &mut B, c: &ChipInfo) -> Result<(), Error> {
    reset_core(bp, c.arm_wrap, SICF_CPUHALT, SICF_CPUHALT, SICF_CPUHALT)
}

/// Let the ARM core run (the reset vector is the first word of the image, written at address 0).
pub fn start_arm<B: Backplane>(bp: &mut B, c: &ChipInfo, fw: &[u8]) -> Result<(), Error> {
    bp.write32(0, le32(fw, 0).ok_or(Error::BadFirmware)?)?;
    reset_core(bp, c.arm_wrap, 0, 0, 0)
}

/// NVRAM text -> the blob the chip wants: comments and blank lines removed, one `key=value` per line, lines NUL-terminated, a final extra NUL,
/// padded with NULs to a multiple of 4.
pub fn prepare_nvram(txt: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(txt.len() + 8);
    for line in txt.split(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = line.iter().position(|&c| !matches!(c, b' ' | b'\t')).map_or(&line[..0], |p| &line[p..]);
        if line.is_empty() || line[0] == b'#' || !line.contains(&b'=') || line.contains(&0) {
            continue;
        }
        let end = line.iter().rposition(|&c| !matches!(c, b' ' | b'\t')).map_or(0, |p| p + 1);
        out.extend_from_slice(&line[..end]);
        out.push(0);
    }
    if out.is_empty() {
        return Err(Error::BadFirmware);
    }
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(out)
}

/// The length token the chip finds in the last word of RAM: low 16 bits = length in words, high 16 bits = its complement.
pub fn nvram_token(padded_len: usize) -> Result<u32, Error> {
    let words = padded_len / 4;
    if padded_len % 4 != 0 || words == 0 || words > 0xffff {
        return Err(Error::BadFirmware);
    }
    Ok(!(words as u32) << 16 | words as u32)
}

/// Download the image and the NVRAM (with its footer token) into RAM.  The ARM must be halted.
pub fn download<B: Backplane>(bp: &mut B, c: &ChipInfo, fw: &[u8], nvram_padded: &[u8]) -> Result<(), Error> {
    let tok = nvram_token(nvram_padded.len())?;
    let nv_at = (c.ramsize as usize).checked_sub(4 + nvram_padded.len()).ok_or(Error::BadFirmware)?;
    if fw.len() < 4 || fw.len() > nv_at {
        return Err(Error::BadFirmware);
    }
    bp.write_mem(c.rambase, fw)?;
    bp.write_mem(c.rambase + nv_at as u32, nvram_padded)?;
    bp.write32(c.rambase + c.ramsize - 4, tok)?;
    Ok(())
}

/// One CLM download chunk for the "clmload" iovar: `flag u16, type u16, len u32, crc u32, data`.
pub fn clm_chunk(first: bool, last: bool, data: &[u8]) -> Vec<u8> {
    const DL_BEGIN: u16 = 0x0002;
    const DL_END: u16 = 0x0004;
    const DL_VER: u16 = 1 << 12;
    const DL_TYPE_CLM: u16 = 2;
    let mut v = Vec::with_capacity(12 + data.len());
    let flag = DL_VER | if first { DL_BEGIN } else { 0 } | if last { DL_END } else { 0 };
    v.extend_from_slice(&flag.to_le_bytes());
    v.extend_from_slice(&DL_TYPE_CLM.to_le_bytes());
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(data);
    v
}

pub const CLM_CHUNK: usize = 1400;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvram_prepare() {
        let t = b"# comment\n\nmanfid=0x2d0\r\n  boardtype = 0x6e4  \nbad line\nsromrev=11";
        let n = prepare_nvram(t).unwrap();
        assert_eq!(n, b"manfid=0x2d0\0boardtype = 0x6e4\0sromrev=11\0\0\0".to_vec());
        assert_eq!(n.len() % 4, 0);
        assert_eq!(&n[n.len() - 2..], &[0, 0]);
        assert_eq!(prepare_nvram(b"# nothing\n"), Err(Error::BadFirmware));
    }

    #[test]
    fn token() {
        assert_eq!(nvram_token(8), Ok(0xfffd_0002));
        assert_eq!(nvram_token(0), Err(Error::BadFirmware));
        assert_eq!(nvram_token(6), Err(Error::BadFirmware));
        assert_eq!(nvram_token(0x4_0000), Err(Error::BadFirmware));
        let t = nvram_token(100).unwrap();
        assert_eq!(t & 0xffff, !(t >> 16) & 0xffff);
    }

    #[test]
    fn clm_header() {
        let c = clm_chunk(true, false, b"abcd");
        assert_eq!(c[..2], [0x02, 0x10]);
        assert_eq!(c[2..4], [2, 0]);
        assert_eq!(c[4..8], [4, 0, 0, 0]);
        assert_eq!(&c[12..], b"abcd");
        assert_eq!(clm_chunk(false, true, b"x")[..2], [0x04, 0x10]);
    }
}
