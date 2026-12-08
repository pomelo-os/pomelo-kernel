// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Regulatory table: which channels a country allows and which of them need DFS (radar detection: the host must scan them passively and never
//! transmit probes).  A deliberately SIMPLIFIED, conservative reading of the usual rules (indoor use, no power limits, no 6 GHz); it decides
//! only which channels this driver asks the firmware to scan and which results it shows.  The firmware enforces its own regulatory data too
//! (the "country" iovar); this table is not legal advice.
use crate::chanspec::{Band, band_of, valid_channel};
use alloc::vec::Vec;

/// Allowed channel range: (first, last, dfs).
type Range = (u8, u8, bool);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Canonical code ("00", "US", "JP", "TW", "EU", "CN").
    pub code: &'static str,
    ch2: (u8, u8),
    ch5: &'static [Range],
}

const WORLD: Rules = Rules { code: "00", ch2: (1, 11), ch5: &[(36, 48, false), (52, 64, true), (149, 161, false)] };
const US: Rules = Rules { code: "US", ch2: (1, 11), ch5: &[(36, 48, false), (52, 64, true), (100, 144, true), (149, 165, false)] };
const JP: Rules = Rules { code: "JP", ch2: (1, 14), ch5: &[(36, 48, false), (52, 64, true), (100, 144, true)] };
const TW: Rules = Rules { code: "TW", ch2: (1, 11), ch5: &[(36, 48, false), (52, 64, true), (100, 144, true), (149, 165, false)] };
const EU: Rules = Rules { code: "EU", ch2: (1, 13), ch5: &[(36, 48, false), (52, 64, true), (100, 140, true)] };
const CN: Rules = Rules { code: "CN", ch2: (1, 13), ch5: &[(36, 48, false), (52, 64, true), (149, 165, false)] };

/// ISO 3166 codes that follow the European (ETSI) rules above.
const EU_MEMBERS: &[&str] = &[
    "EU", "AT", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MT", "NL",
    "NO", "PL", "PT", "RO", "SE", "SI", "SK",
];

/// Rules for a two-letter country code (case-insensitive).  None: unknown country (the caller must refuse, not guess).
pub fn lookup(cc: &str) -> Option<Rules> {
    let b = cc.as_bytes();
    if b.len() != 2 || !b.iter().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let up = [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
    let s = core::str::from_utf8(&up).ok()?;
    let r = match s {
        "00" | "WW" | "XV" => WORLD,
        "US" | "CA" => US,
        "JP" => JP,
        "TW" => TW,
        "CN" => CN,
        _ if EU_MEMBERS.contains(&s) => EU,
        _ => return None,
    };
    Some(r)
}

/// How a channel may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChanUse {
    /// Radar detection required: passive scanning only, no probe requests.
    pub dfs: bool,
}

impl Rules {
    /// Is the control channel `ch` of `band` allowed, and how?
    pub fn channel(&self, band: Band, ch: u8) -> Option<ChanUse> {
        if !valid_channel(band, ch) {
            return None;
        }
        match band {
            Band::Ghz2 => (self.ch2.0..=self.ch2.1).contains(&ch).then_some(ChanUse { dfs: false }),
            Band::Ghz5 => self.ch5.iter().find(|r| (r.0..=r.1).contains(&ch)).map(|r| ChanUse { dfs: r.2 }),
        }
    }

    pub fn allows(&self, ch: u8) -> bool {
        band_of(ch).is_some_and(|b| self.channel(b, ch).is_some())
    }

    /// All allowed channels of a band, ascending, as (channel, dfs).
    pub fn channels(&self, band: Band) -> Vec<(u8, bool)> {
        (1..=165u8).filter_map(|c| self.channel(band, c).map(|u| (c, u.dfs))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn five(r: &Rules) -> Vec<u8> {
        r.channels(Band::Ghz5).into_iter().map(|c| c.0).collect()
    }

    #[test]
    fn lookup_table() {
        for c in ["00", "us", "JP", "tw", "DE", "gb", "EU", "CN"] {
            assert!(lookup(c).is_some(), "{c}");
        }
        assert_eq!(lookup("de").unwrap().code, "EU");
        assert!(lookup("ZZ").is_none());
        assert!(lookup("USA").is_none());
        assert!(lookup("").is_none());
        assert!(lookup("\u{e9}").is_none());
    }

    #[test]
    fn five_ghz_sets() {
        assert_eq!(five(&lookup("US").unwrap()), [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]);
        assert_eq!(five(&lookup("EU").unwrap()), [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140]);
        assert_eq!(five(&lookup("JP").unwrap()).last(), Some(&144));
        assert_eq!(five(&lookup("CN").unwrap()), [36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165]);
        assert_eq!(five(&lookup("00").unwrap()), [36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161]);
        assert!(!lookup("EU").unwrap().allows(149), "EU has no 149+");
        assert!(lookup("TW").unwrap().allows(165));
    }

    #[test]
    fn dfs_flags() {
        let us = lookup("US").unwrap();
        assert_eq!(us.channel(Band::Ghz5, 36), Some(ChanUse { dfs: false }));
        assert_eq!(us.channel(Band::Ghz5, 52), Some(ChanUse { dfs: true }));
        assert_eq!(us.channel(Band::Ghz5, 100), Some(ChanUse { dfs: true }));
        assert_eq!(us.channel(Band::Ghz5, 149), Some(ChanUse { dfs: false }));
        assert_eq!(us.channel(Band::Ghz5, 37), None);
        assert_eq!(us.channel(Band::Ghz2, 6), Some(ChanUse { dfs: false }));
        for r in ["00", "US", "JP", "TW", "EU", "CN"] {
            let r = lookup(r).unwrap();
            assert!(r.channels(Band::Ghz2).iter().all(|c| !c.1), "2.4 GHz is never DFS");
            assert!(r.channels(Band::Ghz5).iter().filter(|c| (52..=144).contains(&c.0)).all(|c| c.1), "52..144 is always DFS");
        }
    }

    #[test]
    fn two_ghz_sets() {
        assert_eq!(lookup("US").unwrap().channels(Band::Ghz2).len(), 11);
        assert_eq!(lookup("EU").unwrap().channels(Band::Ghz2).len(), 13);
        assert_eq!(lookup("JP").unwrap().channels(Band::Ghz2).len(), 14);
        assert!(!lookup("US").unwrap().allows(13));
    }
}
