// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Advanced Error Reporting: decode and count only.
//!
//! The tick polls the status registers of every function with an AER capability, logs new errors
//! with the device address and decoded names, and clears the (write-1-to-clear) status bits.
//! Counters feed `aer_dev_correctable` / `aer_dev_nonfatal` / `aer_dev_fatal` in sysfs.
//! NO recovery is attempted: no link reset, no device reset, no driver notification, no DPC.

#![allow(dead_code)]

use core::fmt::Write;

pub const UNC_STATUS: u16 = 0x04;
pub const UNC_MASK: u16 = 0x08;
pub const UNC_SEVERITY: u16 = 0x0c;
pub const COR_STATUS: u16 = 0x10;
pub const COR_MASK: u16 = 0x14;
pub const HEADER_LOG: u16 = 0x1c;

/// Correctable error names by bit (Linux `aer_correctable_error_string`).
pub const COR_NAMES: [(u8, &str); 8] = [
    (0, "RxErr"),
    (6, "BadTLP"),
    (7, "BadDLLP"),
    (8, "Rollover"),
    (12, "Timeout"),
    (13, "NonFatalErr"),
    (14, "CorrIntErr"),
    (15, "HeaderOF"),
];

/// Uncorrectable error names by bit.
pub const UNC_NAMES: [(u8, &str); 19] = [
    (0, "Undefined"),
    (4, "DLP"),
    (5, "SDES"),
    (12, "TLP"),
    (13, "FCP"),
    (14, "CmpltTO"),
    (15, "CmpltAbrt"),
    (16, "UnxCmplt"),
    (17, "RxOF"),
    (18, "MalfTLP"),
    (19, "ECRC"),
    (20, "UnsupReq"),
    (21, "ACSViol"),
    (22, "UncorrIntErr"),
    (23, "BlockedTLP"),
    (24, "AtomicOpBlocked"),
    (25, "TLPBlockedErr"),
    (26, "PoisonTLPBlocked"),
    (27, "DMWrReqBlocked"),
];

/// Per-device error counters, in the order of the two name tables plus the totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub cor: [u64; 8],
    pub nonfatal: [u64; 19],
    pub fatal: [u64; 19],
    pub total_cor: u64,
    pub total_nonfatal: u64,
    pub total_fatal: u64,
}

/// What one poll found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    pub cor: u32,
    pub unc_nonfatal: u32,
    pub unc_fatal: u32,
}

impl Counters {
    /// Account `cor` and `unc` status values (already masked by the device's mask registers) with the
    /// severity register `sev` (bit set = fatal).  Returns what was new.
    pub fn account(&mut self, cor: u32, unc: u32, sev: u32) -> Event {
        let ev = Event { cor, unc_nonfatal: unc & !sev, unc_fatal: unc & sev };
        for (i, (bit, _)) in COR_NAMES.iter().enumerate() {
            if cor & (1 << bit) != 0 {
                self.cor[i] += 1;
                self.total_cor += 1;
            }
        }
        for (i, (bit, _)) in UNC_NAMES.iter().enumerate() {
            if ev.unc_nonfatal & (1 << bit) != 0 {
                self.nonfatal[i] += 1;
                self.total_nonfatal += 1;
            }
            if ev.unc_fatal & (1 << bit) != 0 {
                self.fatal[i] += 1;
                self.total_fatal += 1;
            }
        }
        ev
    }
}

/// Names of the set bits, e.g. `"BadTLP RxErr"`; unknown bits print as `bitN`.
pub fn decode(names: &[(u8, &str)], status: u32, out: &mut impl Write) -> core::fmt::Result {
    let mut first = true;
    for bit in 0..32u8 {
        if status & (1 << bit) == 0 {
            continue;
        }
        let name = names.iter().find(|n| n.0 == bit).map(|n| n.1);
        if !first {
            out.write_char(' ')?;
        }
        first = false;
        match name {
            Some(n) => out.write_str(n)?,
            None => write!(out, "bit{}", bit)?,
        }
    }
    Ok(())
}

/// The sysfs text of `aer_dev_correctable`.
pub fn format_cor(c: &Counters, out: &mut impl Write) -> core::fmt::Result {
    for (i, (_, n)) in COR_NAMES.iter().enumerate() {
        writeln!(out, "{} {}", n, c.cor[i])?;
    }
    writeln!(out, "TOTAL_ERR_COR {}", c.total_cor)
}

pub fn format_unc(c: &Counters, fatal: bool, out: &mut impl Write) -> core::fmt::Result {
    let (arr, tot, label) = if fatal { (&c.fatal, c.total_fatal, "TOTAL_ERR_FATAL") } else { (&c.nonfatal, c.total_nonfatal, "TOTAL_ERR_NONFATAL") };
    for (i, (_, n)) in UNC_NAMES.iter().enumerate() {
        writeln!(out, "{} {}", n, arr[i])?;
    }
    writeln!(out, "{} {}", label, tot)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::String;

    #[test]
    fn decode_and_count() {
        let mut c = Counters::default();
        // BadTLP + unknown bit 3, UnsupReq nonfatal, MalfTLP fatal.
        let ev = c.account(1 << 6 | 1 << 3, 1 << 20 | 1 << 18, 1 << 18);
        assert_eq!((ev.unc_nonfatal, ev.unc_fatal), (1 << 20, 1 << 18));
        assert_eq!((c.total_cor, c.total_nonfatal, c.total_fatal), (1, 1, 1));
        let mut s = String::new();
        decode(&COR_NAMES, 1 << 6 | 1 << 3, &mut s).unwrap();
        assert_eq!(s, "bit3 BadTLP");
        let mut t = String::new();
        format_unc(&c, false, &mut t).unwrap();
        assert!(t.contains("UnsupReq 1") && t.ends_with("TOTAL_ERR_NONFATAL 1\n"));
    }

    #[test]
    fn garbage_never_panics() {
        let mut c = Counters::default();
        for v in [0u32, !0, 0x5555_5555, 0xaaaa_aaaa] {
            c.account(v, v, !v);
            let mut s = String::new();
            decode(&UNC_NAMES, v, &mut s).unwrap();
        }
    }
}
