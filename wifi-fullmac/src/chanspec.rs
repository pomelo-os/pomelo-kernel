// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Chanspec (d11ac format, 16 bits): bits 0-7 channel (for 40/80 MHz the CENTRE channel), 8-10 control sideband, 11-13 bandwidth, 14-15 band.
//! Conversions between (band, control channel, bandwidth) and the chanspec, 2.4 GHz channels 1-14 and 5 GHz 36..165 at 20/40/80 MHz.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    Ghz2,
    Ghz5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bw {
    Mhz20,
    Mhz40,
    Mhz80,
}

impl Bw {
    pub fn mhz(self) -> u32 {
        match self {
            Bw::Mhz20 => 20,
            Bw::Mhz40 => 40,
            Bw::Mhz80 => 80,
        }
    }
}

pub const BAND_MASK: u16 = 0xc000;
pub const BAND_2G: u16 = 0x0000;
pub const BAND_5G: u16 = 0xc000;
pub const BW_MASK: u16 = 0x3800;
pub const BW_20: u16 = 0x1000;
pub const BW_40: u16 = 0x1800;
pub const BW_80: u16 = 0x2000;
pub const SB_MASK: u16 = 0x0700;

/// A decoded chanspec: control channel (where beacons are), band, bandwidth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chan {
    pub band: Band,
    pub ctl: u8,
    pub bw: Bw,
}

/// Valid 20 MHz channel numbers of a band.
pub fn valid_channel(band: Band, ch: u8) -> bool {
    match band {
        Band::Ghz2 => (1..=14).contains(&ch),
        Band::Ghz5 => matches!(ch, 36..=64 | 100..=144) && ch % 4 == 0 || matches!(ch, 149..=165) && ch % 4 == 1,
    }
}

/// Band of a control channel number (no overlap between 2.4 GHz 1-14 and 5 GHz 36+).
pub fn band_of(ch: u8) -> Option<Band> {
    if (1..=14).contains(&ch) {
        Some(Band::Ghz2)
    } else if valid_channel(Band::Ghz5, ch) {
        Some(Band::Ghz5)
    } else {
        None
    }
}

/// Centre channel of the 80 MHz block that holds control channel `ctl` (5 GHz), with the control position 0..3 (LL, LU, UL, UU).
fn block80(ctl: u8) -> Option<(u8, u16)> {
    const STARTS: [u8; 6] = [36, 52, 100, 116, 132, 149];
    let start = *STARTS.iter().rev().find(|&&s| ctl >= s)?;
    let pos = (ctl - start) / 4;
    if pos > 3 || !valid_channel(Band::Ghz5, ctl) {
        return None;
    }
    Some((start + 6, pos as u16))
}

/// Encode a chanspec.  None when the combination does not exist (e.g. 40 MHz on channel 14, 80 MHz at 165, 2.4 GHz 80 MHz).
pub fn encode(c: Chan) -> Option<u16> {
    match (c.band, c.bw) {
        (Band::Ghz2, Bw::Mhz20) if valid_channel(Band::Ghz2, c.ctl) => Some(BAND_2G | BW_20 | c.ctl as u16),
        (Band::Ghz2, Bw::Mhz40) if (1..=13).contains(&c.ctl) => {
            // upper neighbour when it fits (ctl <= 9), else the lower one
            if c.ctl <= 9 {
                Some(BAND_2G | BW_40 | c.ctl as u16 + 2) // control is the lower half
            } else {
                Some(BAND_2G | BW_40 | 0x0100 | c.ctl as u16 - 2)
            }
        }
        (Band::Ghz5, Bw::Mhz20) if valid_channel(Band::Ghz5, c.ctl) => Some(BAND_5G | BW_20 | c.ctl as u16),
        (Band::Ghz5, Bw::Mhz40) if valid_channel(Band::Ghz5, c.ctl) && c.ctl != 165 => {
            // 40 MHz pairs: (36,40) (44,48) ... lower channel is the one with ((ch-36)/4) even; 149 pairs likewise
            let base = if c.ctl >= 149 { 149 } else { 36 };
            let lower = (c.ctl - base) / 4 % 2 == 0;
            let centre = if lower { c.ctl + 2 } else { c.ctl - 2 };
            let sb = if lower { 0 } else { 0x0100 };
            // ensure the partner exists
            let partner = if lower { c.ctl + 4 } else { c.ctl - 4 };
            if !valid_channel(Band::Ghz5, partner) {
                return None;
            }
            Some(BAND_5G | BW_40 | sb | centre as u16)
        }
        (Band::Ghz5, Bw::Mhz80) => {
            let (centre, pos) = block80(c.ctl)?;
            Some(BAND_5G | BW_80 | pos << 8 | centre as u16)
        }
        _ => None,
    }
}

/// Decode a chanspec into band, control channel and bandwidth.  None for chanspecs this driver does not handle (160 MHz, 3G/4G bands, bad numbers).
pub fn decode(cs: u16) -> Option<Chan> {
    let band = match cs & BAND_MASK {
        BAND_2G => Band::Ghz2,
        BAND_5G => Band::Ghz5,
        _ => return None,
    };
    let ch = (cs & 0xff) as u8;
    let sb = (cs & SB_MASK) >> 8;
    let (ctl, bw) = match cs & BW_MASK {
        BW_20 if sb == 0 => (ch, Bw::Mhz20),
        BW_40 if sb <= 1 => (if sb == 0 { ch.checked_sub(2)? } else { ch.checked_add(2)? }, Bw::Mhz40),
        BW_80 if sb <= 3 => (ch.checked_add(4 * sb as u8)?.checked_sub(6)?, Bw::Mhz80),
        _ => return None,
    };
    let c = Chan { band, ctl, bw };
    if !valid_channel(band, ctl) {
        return None;
    }
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_20() {
        for ch in 1..=14u8 {
            let cs = encode(Chan { band: Band::Ghz2, ctl: ch, bw: Bw::Mhz20 }).unwrap();
            assert_eq!(cs, BW_20 | ch as u16);
            assert_eq!(decode(cs), Some(Chan { band: Band::Ghz2, ctl: ch, bw: Bw::Mhz20 }));
        }
        let mut n5 = 0;
        for ch in 0..=255u8 {
            if let Some(cs) = encode(Chan { band: Band::Ghz5, ctl: ch, bw: Bw::Mhz20 }) {
                n5 += 1;
                assert_eq!(cs & BAND_MASK, BAND_5G);
                assert_eq!(decode(cs).unwrap().ctl, ch);
            }
        }
        assert_eq!(n5, 8 + 12 + 5, "36-64 (8) + 100-144 (12) + 149-165 (5)");
    }

    #[test]
    fn five_ghz_valid_set() {
        let v: std::vec::Vec<u8> = (0..=255u8).filter(|&c| valid_channel(Band::Ghz5, c)).collect();
        assert_eq!(v, [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]);
    }

    #[test]
    fn forty_and_eighty() {
        // 5 GHz 40 MHz: ctl 36 -> centre 38, lower; ctl 40 -> centre 38, upper
        let a = encode(Chan { band: Band::Ghz5, ctl: 36, bw: Bw::Mhz40 }).unwrap();
        assert_eq!(a, BAND_5G | BW_40 | 38);
        let b = encode(Chan { band: Band::Ghz5, ctl: 40, bw: Bw::Mhz40 }).unwrap();
        assert_eq!(b, BAND_5G | BW_40 | 0x0100 | 38);
        assert_eq!(decode(a).unwrap().ctl, 36);
        assert_eq!(decode(b).unwrap().ctl, 40);
        // 80 MHz block 36-48: centre 42; ctl 44 is position 2 (UL)
        let c = encode(Chan { band: Band::Ghz5, ctl: 44, bw: Bw::Mhz80 }).unwrap();
        assert_eq!(c, BAND_5G | BW_80 | 0x0200 | 42);
        assert_eq!(decode(c), Some(Chan { band: Band::Ghz5, ctl: 44, bw: Bw::Mhz80 }));
        // every valid 5 GHz channel with an 80 MHz block round-trips; 165 has none
        for ch in 0..=255u8 {
            if valid_channel(Band::Ghz5, ch) {
                match encode(Chan { band: Band::Ghz5, ctl: ch, bw: Bw::Mhz80 }) {
                    Some(cs) => assert_eq!(decode(cs).unwrap().ctl, ch),
                    None => assert!(ch == 165, "no 80 MHz block for {ch}"),
                }
            }
        }
        // 2.4 GHz 40 MHz
        let d = encode(Chan { band: Band::Ghz2, ctl: 6, bw: Bw::Mhz40 }).unwrap();
        assert_eq!(decode(d).unwrap().ctl, 6);
        let e = encode(Chan { band: Band::Ghz2, ctl: 11, bw: Bw::Mhz40 }).unwrap();
        assert_eq!(decode(e).unwrap().ctl, 11);
        assert!(encode(Chan { band: Band::Ghz2, ctl: 14, bw: Bw::Mhz40 }).is_none());
    }

    #[test]
    fn decode_rejects_junk() {
        assert!(decode(0).is_none()); // no bandwidth
        assert!(decode(BAND_5G | BW_20 | 37).is_none());
        assert!(decode(0x4000 | BW_20 | 36).is_none()); // 3G band
        assert!(decode(BAND_2G | BW_20 | 15).is_none());
        assert!(decode(BAND_5G | BW_80 | 0x0300 | 255).is_none());
        assert!(decode(BAND_5G | BW_40 | 0x0100 | 255).is_none());
        for cs in 0..=u16::MAX {
            let _ = decode(cs); // never panics
        }
    }
}
