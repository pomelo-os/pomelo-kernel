// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! WLC_* ioctl numbers used for bring-up and the iovar (named variable) encoder.  Payloads are little endian.

pub const WLC_UP: u32 = 2;
pub const WLC_DOWN: u32 = 3;
pub const WLC_SET_INFRA: u32 = 20;
pub const WLC_SET_AUTH: u32 = 22;
pub const WLC_GET_BSSID: u32 = 23;
pub const WLC_SET_SSID: u32 = 26;
pub const WLC_GET_CHANNEL: u32 = 29;
pub const WLC_DISASSOC: u32 = 52;
pub const WLC_GET_COUNTRY: u32 = 83;
pub const WLC_SET_COUNTRY: u32 = 84;
pub const WLC_GET_BANDLIST: u32 = 140;
pub const WLC_GET_BAND: u32 = 141;
pub const WLC_SET_BAND: u32 = 142;
pub const WLC_GET_RSSI: u32 = 127;
pub const WLC_SET_WSEC: u32 = 134;
pub const WLC_SET_WPA_AUTH: u32 = 165;
pub const WLC_GET_VAR: u32 = 262;
pub const WLC_SET_VAR: u32 = 263;
pub const WLC_SET_WSEC_PMK: u32 = 268;

pub const BAND_AUTO: u32 = 0;
pub const BAND_5G: u32 = 1;
pub const BAND_2G: u32 = 2;
pub const BAND_ALL: u32 = 3;

pub const WSEC_NONE: u32 = 0;
pub const WSEC_TKIP: u32 = 2;
pub const WSEC_AES: u32 = 4;
pub const WPA_AUTH_DISABLED: u32 = 0;
pub const WPA_AUTH_PSK: u32 = 0x0004;
pub const WPA2_AUTH_PSK: u32 = 0x0080;
pub const WSEC_PASSPHRASE: u16 = 1;

use crate::Error;
use alloc::vec::Vec;

/// `name\0value` as sent with WLC_SET_VAR; for WLC_GET_VAR the value is the optional query argument.
pub fn iovar(name: &str, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 1 + value.len());
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v.extend_from_slice(value);
    v
}

pub fn iovar_u32(name: &str, value: u32) -> Vec<u8> {
    iovar(name, &value.to_le_bytes())
}

/// A per-BSS-config iovar (`bsscfg:sup_wpa`, ...): name, then `bsscfg index u32, value u32`.
pub fn bsscfg_iovar(name: &str, idx: u32, value: u32) -> Vec<u8> {
    let mut a = [0u8; 8];
    a[..4].copy_from_slice(&idx.to_le_bytes());
    a[4..].copy_from_slice(&value.to_le_bytes());
    let mut n = alloc::string::String::from("bsscfg:");
    n.push_str(name);
    iovar(&n, &a)
}

/// `wl_country` for the "country" iovar: abbrev[4], rev i32 (-1 = default), ccode[4].
pub fn country_struct(cc: [u8; 2]) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = cc[0];
    b[1] = cc[1];
    b[4..8].copy_from_slice(&(-1i32).to_le_bytes());
    b[8] = cc[0];
    b[9] = cc[1];
    b
}

/// `wsec_pmk` for WLC_SET_WSEC_PMK: key_len u16, flags u16, key[64].  A passphrase is 8..=63 printable ASCII characters.
pub fn wsec_pmk(pass: &str) -> Result<[u8; 68], Error> {
    let p = pass.as_bytes();
    if !(8..=63).contains(&p.len()) || !p.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        return Err(Error::Invalid);
    }
    let mut b = [0u8; 68];
    b[0..2].copy_from_slice(&(p.len() as u16).to_le_bytes());
    b[2..4].copy_from_slice(&WSEC_PASSPHRASE.to_le_bytes());
    b[4..4 + p.len()].copy_from_slice(p);
    Ok(b)
}

/// `wlc_ssid` for WLC_SET_SSID: len u32, ssid[32].
pub fn ssid_struct(ssid: &[u8]) -> Result<[u8; 36], Error> {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err(Error::Invalid);
    }
    let mut b = [0u8; 36];
    b[0..4].copy_from_slice(&(ssid.len() as u32).to_le_bytes());
    b[4..4 + ssid.len()].copy_from_slice(ssid);
    Ok(b)
}

/// The data part of a WLC_GET_VAR answer as a u32.
pub fn answer_u32(data: &[u8]) -> Result<u32, Error> {
    crate::le32(data, 0).ok_or(Error::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iovar_encoding() {
        assert_eq!(iovar("cur_etheraddr", &[]), b"cur_etheraddr\0");
        assert_eq!(iovar_u32("roam_off", 1), b"roam_off\0\x01\0\0\0");
        let b = bsscfg_iovar("sup_wpa", 0, 1);
        assert_eq!(&b[..16], b"bsscfg:sup_wpa\0\0"[..16].as_ref());
        assert_eq!(b.len(), 15 + 8);
        assert_eq!(b[15..], [0, 0, 0, 0, 1, 0, 0, 0]);
        let e = bsscfg_iovar("sup_wpa2_eapver", 0, u32::MAX);
        assert_eq!(e[e.len() - 4..], [0xff; 4]);
        assert!(core::str::from_utf8(&e[..23]).unwrap().starts_with("bsscfg:sup_wpa2_eapver"));
    }

    #[test]
    fn country_and_pmk() {
        let c = country_struct(*b"JP");
        assert_eq!(&c[..2], b"JP");
        assert_eq!(c[4..8], [0xff; 4]);
        assert_eq!(&c[8..10], b"JP");
        let k = wsec_pmk("hunter2hunter2").unwrap();
        assert_eq!(k[0..2], [14, 0]);
        assert_eq!(k[2..4], [1, 0]);
        assert_eq!(&k[4..18], b"hunter2hunter2");
        assert!(k[18..].iter().all(|&b| b == 0));
        assert_eq!(wsec_pmk("short"), Err(Error::Invalid));
        assert_eq!(wsec_pmk(&"x".repeat(64)), Err(Error::Invalid));
        assert_eq!(wsec_pmk("tab\there1234"), Err(Error::Invalid));
        assert!(wsec_pmk(&"x".repeat(63)).is_ok());
    }

    #[test]
    fn ssid() {
        let s = ssid_struct(b"net").unwrap();
        assert_eq!(s[..4], [3, 0, 0, 0]);
        assert_eq!(&s[4..7], b"net");
        assert_eq!(ssid_struct(b""), Err(Error::Invalid));
        assert_eq!(ssid_struct(&[b'a'; 33]), Err(Error::Invalid));
    }
}
