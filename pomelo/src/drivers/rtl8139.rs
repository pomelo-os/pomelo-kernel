// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Realtek RTL8139 (Fast Ethernet): a polled NIC, registers through the
//! memory BAR (BAR1) so no port I/O is needed.
//!
//! Receive: one 8 KiB ring the chip fills with `[status:u16][length:u16][frame
//! + CRC]` records, each padded to 4 bytes.  RCR.WRAP is set: a record that
//! starts inside the 8 KiB but crosses its end is written on past it, into
//! spare room behind the ring (instead of being split), so every record is
//! contiguous.  Only the *start* offsets wrap (modulo 8192).
//! Transmit: four descriptor slots used round-robin, each with its own buffer.
//!
//! The chip only addresses 32 bits: buffers above 4 GiB are refused.
//! Tested: QEMU `rtl8139` (10ec:8139); no real hardware.

use super::mmio::Mmio;
use super::net::{self, MAX_FRAME, Nic, NicStats};
use super::pci::{self, Bar};
use super::virtio::Dma;
use super::{Deadline, EIO};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const REALTEK: u16 = 0x10ec;
const DEVICE: u16 = 0x8139;

const IDR0: u64 = 0x00;
const MAR0: u64 = 0x08;
const TSD0: u64 = 0x10;
const TSAD0: u64 = 0x20;
const RBSTART: u64 = 0x30;
const CR: u64 = 0x37;
const CAPR: u64 = 0x38;
const IMR: u64 = 0x3c;
const ISR: u64 = 0x3e;
const TCR: u64 = 0x40;
const RCR: u64 = 0x44;
const MPC: u64 = 0x4c;
const MSR: u64 = 0x58;
const REGS_LEN: u64 = 0x60;

const CR_BUFE: u8 = 1 << 0;
const CR_TE: u8 = 1 << 2;
const CR_RE: u8 = 1 << 3;
const CR_RST: u8 = 1 << 4;
const MSR_LINKB: u8 = 1 << 2; // set = NO link

const TSD_SIZE_MASK: u32 = 0x1fff;
const TSD_OWN: u32 = 1 << 13;
const TSD_TOK: u32 = 1 << 15;
const RX_ROK: u16 = 1;
/// A record whose length field still reads this is being written by the chip.
const RX_INCOMPLETE: usize = 0xfff0;

/// WRAP (no splitting), accept broadcast and frames to our address; FIFO threshold none, DMA burst unlimited.
const RCR_VALUE: u32 = 1 << 7 | 1 << 3 | 1 << 1 | 7 << 13 | 7 << 8;
/// Interframe gap 96 ns-bits, DMA burst 1024, 8 retries.
const TCR_VALUE: u32 = 3 << 24 | 6 << 8 | 8 << 4;
/// Start sending once 256 bytes are in the chip (a smaller threshold risks underruns).
const TSD_ETH_256: u32 = 8 << 16;

const RX_RING: usize = 8192;
/// 8 KiB ring + 16 + room for one maximal record past the end (WRAP mode).
const RX_PAGES: usize = 3;
const TX_SLOTS: usize = 4;
const TX_BUF: usize = 2048; // the chip takes at most 1792
const MAX_RECORD: usize = MAX_FRAME + 4; // frame + CRC

struct Inner {
    pci: pci::Device,
    regs: Mmio,
    rx: Dma,
    tx: Dma,
    /// Read position in the ring (multiple of 4, below 8192).
    rx_off: usize,
    tx_next: usize,
    /// Slot handed to the chip and not yet seen finished.
    tx_busy: [bool; TX_SLOTS],
    stats: NicStats,
    dead: bool,
}

pub struct Rtl8139 {
    name: String,
    mac: [u8; 6],
    inner: Spinlock<Inner>,
}

fn wait_until(ms: u64, mut f: impl FnMut() -> bool) -> bool {
    let mut d = Deadline::after_ms(ms);
    loop {
        if f() {
            return true;
        }
        if d.expired() {
            return false;
        }
        core::hint::spin_loop();
    }
}

impl Inner {
    /// Software reset (clears the transmit/receive state, keeps the MAC).
    fn reset(&mut self) -> bool {
        self.regs.write16(IMR, 0);
        self.regs.write8(CR, CR_RST);
        // All ones: device gone, no DMA possible either.
        wait_until(100, || {
            let c = self.regs.read8(CR);
            c == 0xff || c & CR_RST == 0
        })
    }

    /// (Re)program the receive and transmit machinery from a reset state.
    fn start(&mut self) {
        let r = &self.regs;
        r.write32(RBSTART, self.rx.phys() as u32);
        for n in 0..TX_SLOTS {
            r.write32(TSAD0 + n as u64 * 4, (self.tx.phys() + (n * TX_BUF) as u64) as u32);
        }
        r.write8(CR, CR_RE | CR_TE);
        r.write32(TCR, TCR_VALUE);
        r.write32(RCR, RCR_VALUE);
        // No multicast hash bits set.
        r.write32(MAR0, 0);
        r.write32(MAR0 + 4, 0);
        r.write32(RBSTART, self.rx.phys() as u32);
        r.write16(IMR, 0);
        r.write16(ISR, 0xffff);
        self.rx_off = 0;
        r.write16(CAPR, 0xfff0); // read pointer minus 16: the chip's quirk
        self.tx_next = 0;
        self.tx_busy = [false; TX_SLOTS];
    }

    /// Stop and restart reception after a malformed record; the ring is empty afterwards.
    fn resync_rx(&mut self) {
        self.regs.write8(CR, CR_TE);
        self.regs.write8(CR, CR_RE | CR_TE);
        self.regs.write32(RCR, RCR_VALUE);
        self.regs.write32(RBSTART, self.rx.phys() as u32);
        self.rx_off = 0;
        self.regs.write16(CAPR, 0xfff0);
    }

    /// Copy bytes at ring offset `off` (< 8192); a record may run past 8192 into the spare room.
    fn ring_read(&self, off: usize, out: &mut [u8]) {
        // `Dma::read` checks the range against the buffer (12 KiB), which holds the largest record.
        self.rx.read(off, out);
    }
}

impl Nic for Rtl8139 {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&self) -> bool {
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        let m = i.regs.read8(MSR);
        if m == 0xff {
            i.dead = true;
            return false;
        }
        m & MSR_LINKB == 0
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            return false;
        }
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        let slot = i.tx_next;
        let tsd = TSD0 + slot as u64 * 4;
        if i.tx_busy[slot] {
            // The chip sets OWN when it has fetched the frame (sent or aborted).
            if i.regs.read32(tsd) & TSD_OWN == 0 {
                i.stats.tx_dropped += 1;
                return false;
            }
            i.tx_busy[slot] = false;
        }
        let len = frame.len().max(60); // the chip does not pad
        i.tx.write(slot * TX_BUF, frame);
        if len > frame.len() {
            i.tx.write(slot * TX_BUF + frame.len(), &[0u8; 60][..len - frame.len()]);
        }
        // Writing the size (with OWN clear) starts the transmission.
        i.regs.write32(tsd, TSD_ETH_256 | (len as u32 & TSD_SIZE_MASK));
        let _ = i.regs.read32(tsd); // posted writes to the chip can be lost otherwise
        i.tx_busy[slot] = true;
        i.tx_next = (slot + 1) % TX_SLOTS;
        i.stats.tx_frames += 1;
        i.stats.tx_bytes += frame.len() as u64;
        true
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut i = self.inner.lock();
        if i.dead {
            return false;
        }
        // Bounded: 8 KiB hold at most ~128 minimal records.
        for _ in 0..256 {
            let cr = i.regs.read8(CR);
            if cr == 0xff {
                i.dead = true;
                return false;
            }
            if cr & CR_BUFE != 0 {
                return false;
            }
            // The record header is 4-aligned, so it never straddles the ring end.
            let off = i.rx_off;
            let mut hdr = [0u8; 4];
            i.ring_read(off, &mut hdr);
            let status = u16::from_le_bytes([hdr[0], hdr[1]]);
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            if len == RX_INCOMPLETE {
                return false;
            }
            // Untrusted: the record must be a good, plausible frame (+4 CRC).
            if status & RX_ROK == 0 || !(14 + 4..=MAX_RECORD).contains(&len) {
                i.stats.rx_dropped += 1;
                i.resync_rx();
                return false;
            }
            let frame_len = len - 4;
            out.resize(frame_len, 0);
            i.ring_read(off + 4, out);
            i.stats.rx_frames += 1;
            i.stats.rx_bytes += frame_len as u64;
            // Next record: header + data, rounded up to 4; CAPR trails by 16.
            let next = ((off + 4 + len + 3) & !3) % RX_RING;
            i.rx_off = next;
            i.regs.write16(CAPR, (next as u16).wrapping_sub(16));
            return true;
        }
        false
    }

    fn stats(&self) -> NicStats {
        let mut i = self.inner.lock();
        if !i.dead {
            // Missed-packet counter (24 bit, cleared by writing).
            let missed = i.regs.read32(MPC) & 0xff_ffff;
            if missed != 0 {
                i.regs.write32(MPC, 0);
                i.stats.rx_dropped += missed as u64;
            }
        }
        i.stats
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.reset() {
            core::mem::replace(&mut self.rx, Dma::empty()).leak();
            core::mem::replace(&mut self.tx, Dma::empty()).leak();
        } else {
            self.regs.write8(CR, 0);
        }
        self.pci.set_command(0, pci::CMD_BUS_MASTER);
    }
}

fn start(pci: pci::Device, name: String) -> Result<Rtl8139, Errno> {
    let Some(Bar::Memory { addr, size, .. }) = pci.bar(1) else { return Err(ENODEV) };
    if size < REGS_LEN {
        return Err(ENODEV);
    }
    pci.enable(true, false, true);
    // Safety: the range lies inside memory BAR 1 of this device.
    let regs = unsafe { Mmio::map(addr, REGS_LEN) }.ok_or(ENOMEM)?;
    if regs.read8(CR) == 0xff {
        return Err(ENODEV);
    }
    let rx = Dma::alloc(RX_PAGES)?;
    let tx = Dma::alloc(TX_SLOTS * TX_BUF / 4096)?;
    // 32-bit DMA only.
    if rx.phys() + rx.len() as u64 > 1 << 32 || tx.phys() + tx.len() as u64 > 1 << 32 {
        return Err(ENOMEM);
    }
    let mut inner = Inner { pci, regs, rx, tx, rx_off: 0, tx_next: 0, tx_busy: [false; TX_SLOTS], stats: NicStats::default(), dead: false };
    if !inner.reset() {
        return Err(EIO);
    }
    let mut mac = [0u8; 6];
    for (n, b) in mac.iter_mut().enumerate() {
        *b = inner.regs.read8(IDR0 + n as u64);
    }
    if mac.iter().all(|&b| b == 0) || mac[0] & 1 != 0 || mac.iter().all(|&b| b == 0xff) {
        return Err(ENODEV);
    }
    inner.start();
    wait_until(300, || inner.regs.read8(MSR) & MSR_LINKB == 0);
    Ok(Rtl8139 { name, mac, inner: Spinlock::new(inner) })
}

pub fn init() {
    for pci in pci::devices() {
        if pci.vendor != REALTEK || pci.device != DEVICE {
            continue;
        }
        let name = net::next_name();
        match start(pci, name.clone()) {
            Ok(nic) => {
                let m = nic.mac;
                println!(
                    "{}: rtl8139, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}",
                    name,
                    m[0],
                    m[1],
                    m[2],
                    m[3],
                    m[4],
                    m[5],
                    if nic.link_up() { "up" } else { "down" }
                );
                net::set_model(&name, "Realtek RTL8139");
                net::register(Arc::new(nic));
            }
            Err(e) => println!("{}: cannot start the rtl8139 (errno {})", name, e.0),
        }
    }
}
