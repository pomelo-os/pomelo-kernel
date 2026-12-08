// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Scan: the "escan" iovar request, the `wl_escan_result` / `bss_info` parser (SSID, BSSID, channel, band, RSSI, security from the RSN/WPA
//! information elements) and a result list.  Everything the chip sends is untrusted: every offset is bounds-checked.  Unverified against hardware.
use crate::chanspec::{self, Band, Bw};
use crate::{Error, le16, le32};
use alloc::string::String;
use alloc::vec::Vec;

pub const ESCAN_VERSION: u32 = 1;
pub const ACTION_START: u16 = 1;
pub const ACTION_ABORT: u16 = 3;
pub const SCAN_ACTIVE: u8 = 0;
pub const SCAN_PASSIVE: u8 = 1;
pub const BSS_ANY: u8 = 2;
const BSS_INFO_MIN: usize = 128;
const MAX_BSS: usize = 128;

/// Build the iovar payload of one escan request.  `channels`: chanspecs (empty = every channel the firmware allows).
pub fn escan_request(sync_id: u16, passive: bool, channels: &[u16]) -> Vec<u8> {
    let mut v = Vec::with_capacity(72 + channels.len() * 2);
    v.extend_from_slice(&ESCAN_VERSION.to_le_bytes());
    v.extend_from_slice(&ACTION_START.to_le_bytes());
    v.extend_from_slice(&sync_id.to_le_bytes());
    v.extend_from_slice(&[0u8; 36]); // ssid: empty = broadcast
    v.extend_from_slice(&[0xff; 6]); // bssid
    v.push(BSS_ANY);
    v.push(if passive { SCAN_PASSIVE } else { SCAN_ACTIVE });
    v.extend_from_slice(&(-1i32).to_le_bytes()); // nprobes
    v.extend_from_slice(&(-1i32).to_le_bytes()); // active time
    v.extend_from_slice(&(-1i32).to_le_bytes()); // passive time
    v.extend_from_slice(&(-1i32).to_le_bytes()); // home time
    v.extend_from_slice(&(channels.len() as u32 & 0xffff).to_le_bytes());
    for c in channels {
        v.extend_from_slice(&c.to_le_bytes());
    }
    v
}

/// Parse an escan request back (the mock chip and the tests): (sync_id, passive, chanspecs).
pub fn parse_request(b: &[u8]) -> Result<(u16, bool, Vec<u16>), Error> {
    if le32(b, 0) != Some(ESCAN_VERSION) || le16(b, 4) != Some(ACTION_START) {
        return Err(Error::Protocol);
    }
    let n = le32(b, 68).ok_or(Error::Protocol)? as usize & 0xffff;
    let mut ch = Vec::new();
    for i in 0..n {
        ch.push(le16(b, 72 + i * 2).ok_or(Error::Protocol)?);
    }
    Ok((le16(b, 6).ok_or(Error::Protocol)?, *b.get(51).ok_or(Error::Protocol)? == SCAN_PASSIVE, ch))
}

/// What the information elements say about security.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Security {
    /// Privacy bit of the capability field.
    pub privacy: bool,
    pub wpa: bool,
    pub rsn: bool,
    pub psk: bool,
    pub sae: bool,
    pub eap: bool,
}

impl Security {
    pub fn label(&self) -> &'static str {
        match (self.rsn, self.wpa, self.sae, self.psk, self.eap) {
            (true, _, true, true, _) => "WPA2/WPA3-PSK",
            (true, _, true, false, _) => "WPA3-SAE",
            (true, _, _, _, true) => "WPA2-EAP",
            (true, true, ..) => "WPA/WPA2-PSK",
            (true, ..) => "WPA2-PSK",
            (false, true, _, _, true) => "WPA-EAP",
            (false, true, ..) => "WPA-PSK",
            _ if self.privacy => "WEP",
            _ => "open",
        }
    }
    /// A network this driver can join with a passphrase (WPA/WPA2-PSK) or without (open).
    pub fn joinable_with_psk(&self) -> bool {
        (self.psk && (self.rsn || self.wpa)) || (!self.privacy && !self.rsn && !self.wpa)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bss {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    /// Control channel.
    pub channel: u8,
    pub band: Band,
    pub bw: Bw,
    pub rssi: i16,
    pub capability: u16,
    pub chanspec: u16,
    pub security: Security,
}

impl Bss {
    /// The SSID for display: printable ASCII kept, everything else as `?` (so a hostile name cannot inject control bytes).
    pub fn ssid_text(&self) -> String {
        self.ssid.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect()
    }
}

fn parse_ies(ies: &[u8], sec: &mut Security) {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, l) = (ies[i], ies[i + 1] as usize);
        let Some(body) = ies.get(i + 2..i + 2 + l) else { break };
        match id {
            48 => {
                sec.rsn = true;
                // version(2) group(4) pcount(2) pairwise(4*n) acount(2) akm(4*n)
                if let Some(pc) = le16(body, 6) {
                    let off = 8 + pc as usize * 4;
                    if let Some(ac) = le16(body, off) {
                        for k in 0..ac as usize {
                            let s = off + 2 + k * 4;
                            if let Some(a) = body.get(s..s + 4) {
                                if a[..3] == [0x00, 0x0f, 0xac] {
                                    match a[3] {
                                        2 | 4 | 6 => sec.psk = true,
                                        8 | 9 => sec.sae = true,
                                        1 | 3 | 5 | 11 | 12 => sec.eap = true,
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            221 if body.len() >= 4 && body[..4] == [0x00, 0x50, 0xf2, 0x01] => {
                sec.wpa = true;
                // version(2) group(4) pcount(2) pairwise(4*n) acount(2) akm(4*n); body here starts at the OUI+type
                let b = &body[4..];
                if let Some(pc) = le16(b, 6) {
                    let off = 8 + pc as usize * 4;
                    if let Some(ac) = le16(b, off) {
                        for k in 0..ac as usize {
                            let s = off + 2 + k * 4;
                            if let Some(a) = b.get(s..s + 4) {
                                if a[..3] == [0x00, 0x50, 0xf2] {
                                    match a[3] {
                                        2 => sec.psk = true,
                                        1 => sec.eap = true,
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 2 + l;
    }
}

/// Parse one `bss_info` (at the start of `b`); returns the BSS and its length.
pub fn parse_bss(b: &[u8]) -> Result<(Bss, usize), Error> {
    let len = le32(b, 4).ok_or(Error::Protocol)? as usize;
    if len < BSS_INFO_MIN || len > b.len() {
        return Err(Error::Protocol);
    }
    let b = &b[..len];
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&b[8..14]);
    let capability = le16(b, 16).ok_or(Error::Protocol)?;
    let sl = b[18] as usize;
    if sl > 32 {
        return Err(Error::Protocol);
    }
    let ssid = b[19..19 + sl].to_vec();
    let chanspec = le16(b, 72).ok_or(Error::Protocol)?;
    let c = chanspec::decode(chanspec).ok_or(Error::Protocol)?;
    let rssi = le16(b, 78).ok_or(Error::Protocol)? as i16;
    let ie_off = le16(b, 116).ok_or(Error::Protocol)? as usize;
    let ie_len = le32(b, 120).ok_or(Error::Protocol)? as usize;
    let ies = if ie_len == 0 { &[][..] } else { b.get(ie_off..ie_off.checked_add(ie_len).ok_or(Error::Protocol)?).ok_or(Error::Protocol)? };
    let mut security = Security { privacy: capability & 0x10 != 0, ..Default::default() };
    parse_ies(ies, &mut security);
    Ok((Bss { ssid, bssid, channel: c.ctl, band: c.band, bw: c.bw, rssi, capability, chanspec, security }, len))
}

/// Serialize a `bss_info` (mock chip / tests).
pub fn build_bss(b: &Bss) -> Vec<u8> {
    let mut ies = Vec::new();
    ies.push(0);
    ies.push(b.ssid.len() as u8);
    ies.extend_from_slice(&b.ssid);
    if b.security.rsn {
        let akm: u8 = if b.security.sae && !b.security.psk { 8 } else if b.security.eap { 1 } else { 2 };
        let mut r = Vec::new();
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
        let n = 1 + (b.security.sae && b.security.psk) as u16;
        r.extend_from_slice(&n.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x0f, 0xac, akm]);
        if n == 2 {
            r.extend_from_slice(&[0x00, 0x0f, 0xac, 8]);
        }
        ies.push(48);
        ies.push(r.len() as u8);
        ies.extend_from_slice(&r);
    }
    if b.security.wpa {
        let mut r = alloc::vec![0x00, 0x50, 0xf2, 0x01];
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x50, 0xf2, 2]);
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x50, 0xf2, 2]);
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&[0x00, 0x50, 0xf2, 2]);
        ies.push(221);
        ies.push(r.len() as u8);
        ies.extend_from_slice(&r);
    }
    let total = BSS_INFO_MIN + ies.len();
    let mut v = alloc::vec![0u8; BSS_INFO_MIN];
    v[0..4].copy_from_slice(&109u32.to_le_bytes());
    v[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    v[8..14].copy_from_slice(&b.bssid);
    v[14..16].copy_from_slice(&100u16.to_le_bytes());
    let cap = b.capability & !0x10 | if b.security.privacy { 0x10 } else { 0 };
    v[16..18].copy_from_slice(&cap.to_le_bytes());
    v[18] = b.ssid.len().min(32) as u8;
    v[19..19 + b.ssid.len().min(32)].copy_from_slice(&b.ssid[..b.ssid.len().min(32)]);
    v[72..74].copy_from_slice(&b.chanspec.to_le_bytes());
    v[78..80].copy_from_slice(&b.rssi.to_le_bytes());
    v[88] = b.channel;
    v[116..118].copy_from_slice(&(BSS_INFO_MIN as u16).to_le_bytes());
    v[120..124].copy_from_slice(&(ies.len() as u32).to_le_bytes());
    v.extend_from_slice(&ies);
    v
}

/// `wl_escan_result` header + BSSes -> (sync_id, partial results).  `data` is the event payload.
pub fn parse_result(data: &[u8]) -> Result<(u16, Vec<Bss>), Error> {
    let buflen = le32(data, 0).ok_or(Error::Protocol)? as usize;
    let sync = le16(data, 8).ok_or(Error::Protocol)?;
    let count = le16(data, 10).ok_or(Error::Protocol)? as usize;
    if buflen > data.len() || buflen < 12 || count > 8 {
        return Err(Error::Protocol);
    }
    let mut off = 12;
    let mut out = Vec::new();
    for _ in 0..count {
        let (b, l) = parse_bss(&data[off..buflen])?;
        out.push(b);
        off += l;
    }
    Ok((sync, out))
}

pub fn build_result(sync_id: u16, bss: &[Bss]) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 12];
    for b in bss {
        v.extend_from_slice(&build_bss(b));
    }
    let n = v.len() as u32;
    v[0..4].copy_from_slice(&n.to_le_bytes());
    v[4..8].copy_from_slice(&109u32.to_le_bytes());
    v[8..10].copy_from_slice(&sync_id.to_le_bytes());
    v[10..12].copy_from_slice(&(bss.len() as u16).to_le_bytes());
    v
}

/// The scan list: one entry per BSSID (the strongest report wins), bounded.
#[derive(Default, Debug)]
pub struct ScanList {
    pub list: Vec<Bss>,
}

impl ScanList {
    pub fn clear(&mut self) {
        self.list.clear();
    }
    pub fn add(&mut self, b: Bss) {
        if let Some(e) = self.list.iter_mut().find(|e| e.bssid == b.bssid) {
            if b.rssi > e.rssi {
                *e = b;
            }
        } else if self.list.len() < MAX_BSS {
            self.list.push(b);
        }
    }
    pub fn find(&self, ssid: &[u8]) -> Option<&Bss> {
        self.list.iter().filter(|b| b.ssid == ssid).max_by_key(|b| b.rssi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chanspec::{Chan, encode};

    pub fn sample(ssid: &str, ch: u8, band: Band, rssi: i16, sec: Security) -> Bss {
        let cs = encode(Chan { band, ctl: ch, bw: Bw::Mhz20 }).unwrap();
        Bss { ssid: ssid.as_bytes().to_vec(), bssid: [2, 0, 0, 0, 0, ch], channel: ch, band, bw: Bw::Mhz20, rssi, capability: 0x401 | if sec.privacy { 0x10 } else { 0 }, chanspec: cs, security: sec }
    }

    #[test]
    fn request_roundtrip() {
        let r = escan_request(0x4321, true, &[0x1024, 0xd024]);
        assert_eq!(r.len(), 72 + 4);
        assert_eq!(parse_request(&r), Ok((0x4321, true, alloc::vec![0x1024, 0xd024])));
        assert!(parse_request(&r[..40]).is_err());
        assert!(parse_request(&r[..74]).is_err(), "channel list cut short");
    }

    #[test]
    fn bss_roundtrip_and_security() {
        let wpa2 = Security { privacy: true, rsn: true, psk: true, ..Default::default() };
        let b = sample("home", 6, Band::Ghz2, -50, wpa2);
        let raw = build_bss(&b);
        let (p, l) = parse_bss(&raw).unwrap();
        assert_eq!(l, raw.len());
        assert_eq!(p, b);
        assert_eq!(p.security.label(), "WPA2-PSK");
        let five = sample("fast", 149, Band::Ghz5, -60, Security { privacy: true, rsn: true, sae: true, ..Default::default() });
        assert_eq!(parse_bss(&build_bss(&five)).unwrap().0.security.label(), "WPA3-SAE");
        let mixed = sample("m", 36, Band::Ghz5, -60, Security { privacy: true, rsn: true, sae: true, psk: true, ..Default::default() });
        let pm = parse_bss(&build_bss(&mixed)).unwrap().0;
        assert_eq!(pm.security.label(), "WPA2/WPA3-PSK");
        assert!(pm.security.joinable_with_psk());
        let wpa = sample("old", 1, Band::Ghz2, -70, Security { privacy: true, wpa: true, psk: true, ..Default::default() });
        assert_eq!(parse_bss(&build_bss(&wpa)).unwrap().0.security.label(), "WPA-PSK");
        let wep = sample("wep", 1, Band::Ghz2, -70, Security { privacy: true, ..Default::default() });
        assert_eq!(parse_bss(&build_bss(&wep)).unwrap().0.security.label(), "WEP");
        let open = sample("cafe", 11, Band::Ghz2, -70, Security::default());
        let po = parse_bss(&build_bss(&open)).unwrap().0;
        assert_eq!(po.security.label(), "open");
        assert!(po.security.joinable_with_psk());
        assert!(!parse_bss(&build_bss(&five)).unwrap().0.security.joinable_with_psk());
        assert_eq!(p.band, Band::Ghz2);
        assert_eq!(parse_bss(&build_bss(&five)).unwrap().0.band, Band::Ghz5);
    }

    #[test]
    fn hostile_input() {
        let b = sample("home", 6, Band::Ghz2, -50, Security::default());
        let raw = build_bss(&b);
        for n in 0..raw.len() {
            assert!(parse_bss(&raw[..n]).is_err(), "truncated at {n}");
        }
        let mut bad = raw.clone();
        bad[18] = 40; // ssid_len > 32
        assert!(parse_bss(&bad).is_err());
        let mut bad = raw.clone();
        bad[120..124].copy_from_slice(&u32::MAX.to_le_bytes()); // ie_length huge
        assert!(parse_bss(&bad).is_err());
        let mut bad = raw.clone();
        bad[116..118].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_bss(&bad).is_err());
        let mut bad = raw.clone();
        bad[72] = 0; // chanspec channel 0
        bad[73] = 0;
        assert!(parse_bss(&bad).is_err());
        // garbage IEs never panic
        let mut g = raw.clone();
        for i in 128..g.len() {
            g[i] = 0xff;
        }
        let _ = parse_bss(&g);
        let res = build_result(1, &[b.clone()]);
        let mut bad = res.clone();
        bad[10] = 200; // count > buffer
        assert!(parse_result(&bad).is_err());
        for n in 0..res.len() {
            assert!(parse_result(&res[..n]).is_err());
        }
        assert_eq!(parse_result(&res).unwrap().1, alloc::vec![b]);
    }

    #[test]
    fn ssid_sanitised_and_list() {
        let mut b = sample("a\u{1b}[31mb", 6, Band::Ghz2, -50, Security::default());
        b.ssid = b"a\x1b[0m\xffz".to_vec();
        assert_eq!(b.ssid_text(), "a?[0m?z");
        let mut l = ScanList::default();
        let x = sample("n", 6, Band::Ghz2, -80, Security::default());
        let mut y = x.clone();
        y.rssi = -40;
        l.add(x);
        l.add(y);
        assert_eq!(l.list.len(), 1);
        assert_eq!(l.find(b"n").unwrap().rssi, -40);
        assert!(l.find(b"zz").is_none());
    }
}
