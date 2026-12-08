// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A scripted software model of the chip behind [`Sdio`]: window registers, chipcommon id, ARM core wrapper, RAM, clocks, SDPCM framing on
//! function 2, an ioctl/iovar handler, a few access points, and (once associated) a tiny network: ARP, DHCP, ICMP echo and UDP echo (port 7).
//!
//! THIS IS A MOCK.  It is built from the same understanding of the protocol as the driver, so it proves the driver's logic and the kernel
//! plumbing are self-consistent; it does NOT prove that a real CYW43455 behaves this way.  Used by the host tests and by the kernel's
//! `wifi.mock=1` backend (off by default).
use crate::chanspec::{self, Band, Bw, Chan};
use crate::chip::*;
use crate::escan::{self, Bss, Security};
use crate::event::{self, *};
use crate::iovar::*;
use crate::regulatory;
use crate::sdpcm::*;
use crate::{Error, le16, le32};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct MockAp {
    pub ssid: String,
    pub bssid: [u8; 6],
    pub channel: u8,
    pub band: Band,
    pub rssi: i16,
    pub security: Security,
    pub passphrase: Option<String>,
}

impl MockAp {
    pub fn new(ssid: &str, channel: u8, rssi: i16, pass: Option<&str>) -> MockAp {
        let band = chanspec::band_of(channel).unwrap_or(Band::Ghz2);
        let security = if pass.is_some() { Security { privacy: true, rsn: true, psk: true, ..Default::default() } } else { Security::default() };
        MockAp { ssid: ssid.into(), bssid: [0x02, 0x50, 0x4f, 0x4d, 0x00, channel], channel, band, rssi, security, passphrase: pass.map(String::from) }
    }
    fn bss(&self) -> Bss {
        let chanspec = chanspec::encode(Chan { band: self.band, ctl: self.channel, bw: Bw::Mhz20 }).unwrap_or(0);
        Bss { ssid: self.ssid.as_bytes().to_vec(), bssid: self.bssid, channel: self.channel, band: self.band, bw: Bw::Mhz20, rssi: self.rssi, capability: 0x401 | if self.security.privacy { 0x10 } else { 0 }, chanspec, security: self.security }
    }
}

/// The access points every default mock chip can see.  Passphrases are test values.
pub fn default_aps() -> Vec<MockAp> {
    alloc::vec![
        MockAp::new("PomeloNet-2G", 6, -48, Some("pomelo-secret-2g")),
        MockAp::new("PomeloNet-5G", 36, -55, Some("pomelo-secret-5g")),
        MockAp::new("OpenCafe", 11, -70, None),
        MockAp::new("HighBand-149", 149, -62, Some("pomelo-secret-hi")),
        MockAp::new("Radar-DFS-100", 100, -66, Some("pomelo-secret-dfs")),
        MockAp::new("Ch13-Europe", 13, -75, None),
    ]
}

pub const GW_IP: [u8; 4] = [10, 9, 0, 1];
pub const CLIENT_IP: [u8; 4] = [10, 9, 0, 50];
pub const GW_MAC: [u8; 6] = [0x02, 0x50, 0x4f, 0x4d, 0xaa, 0x01];
const MAC: [u8; 6] = [0xb8, 0x27, 0xeb, 0x50, 0x4f, 0x4d];
const FW_ERR_UNSUPPORTED: i32 = -23;

pub struct MockChip {
    pub clock: u64,
    window: [u8; 3],
    clkcsr: u8,
    func_on: [bool; 3],
    pub ram: Vec<u8>,
    vector: u32,
    arm_ioctl: u32,
    arm_resetctl: u32,
    pub fw_alive: bool,
    frames: VecDeque<Vec<u8>>,
    cursor: usize,
    host_seq: u8,
    rx_seq: u8,
    /// Chip never grants transmit credit (to test the NoCredit error).
    pub no_credit: bool,
    pub seq_errors: u32,
    pub aps: Vec<MockAp>,
    pub country: [u8; 2],
    pub event_mask: Vec<u8>,
    pub clm: Vec<u8>,
    clm_ok: bool,
    band: u32,
    wsec: u32,
    wpa_auth: u32,
    sup_wpa: u32,
    pub pmk: Option<Vec<u8>>,
    pub assoc: Option<usize>,
    /// Commands seen (cmd numbers), for tests.
    pub log: Vec<u32>,
    /// Iovar names seen.
    pub iovars: Vec<String>,
    pub escans: Vec<(bool, Vec<u16>)>,
    pub data_from_host: Vec<Vec<u8>>,
    dhcp_xid_seen: bool,
}

impl MockChip {
    pub fn new() -> MockChip {
        MockChip::with_aps(default_aps())
    }

    pub fn with_aps(aps: Vec<MockAp>) -> MockChip {
        MockChip {
            clock: 0,
            window: [0; 3],
            clkcsr: 0,
            func_on: [true, false, false],
            ram: alloc::vec![0; 0xc_8000],
            vector: 0,
            arm_ioctl: SICF_CPUHALT,
            arm_resetctl: 1,
            fw_alive: false,
            frames: VecDeque::new(),
            cursor: 0,
            host_seq: 0,
            rx_seq: 0,
            no_credit: false,
            seq_errors: 0,
            aps,
            country: *b"00",
            event_mask: alloc::vec![0; 20],
            clm: Vec::new(),
            clm_ok: false,
            band: BAND_AUTO,
            wsec: 0,
            wpa_auth: 0,
            sup_wpa: 0,
            pmk: None,
            assoc: None,
            log: Vec::new(),
            iovars: Vec::new(),
            escans: Vec::new(),
            data_from_host: Vec::new(),
            dhcp_xid_seen: false,
        }
    }

    fn rambase(&self) -> u32 {
        0x19_8000
    }

    fn window_base(&self) -> u32 {
        (self.window[0] as u32) << 8 | (self.window[1] as u32) << 16 | (self.window[2] as u32) << 24
    }

    fn check_fw(&self) -> bool {
        let n = self.ram.len();
        let Some(tok) = le32(&self.ram, n - 4) else { return false };
        let words = (tok & 0xffff) as usize;
        if words == 0 || tok >> 16 != !tok & 0xffff {
            return false;
        }
        let Some(at) = n.checked_sub(4 + words * 4) else { return false };
        let nv = &self.ram[at..n - 4];
        let img = &self.ram[..at.min(16)];
        nv.ends_with(&[0, 0]) && nv.windows(7).any(|w| w == b"manfid=") && img.iter().any(|&b| b != 0) && self.vector != 0
    }

    fn arm_changed(&mut self) {
        self.fw_alive = self.arm_resetctl & 1 == 0 && self.arm_ioctl & SICF_CPUHALT == 0 && self.check_fw();
    }

    fn bp_read(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Error> {
        let rb = self.rambase();
        if buf.len() == 4 {
            let v = match addr {
                CHIPCOMMON_BASE => Some(0x1000_0000 | 3 << 16 | CHIP_43455),
                SDIO_INTSTATUS => Some(if self.frames.is_empty() { 0 } else { I_HMB_FRAME_IND }),
                a if a == 0x1810_2000 + 0x408 => Some(self.arm_ioctl),
                a if a == 0x1810_2000 + 0x800 => Some(self.arm_resetctl),
                a if a == 0x1810_2000 + 0x804 => Some(0),
                0 => Some(self.vector),
                _ => None,
            };
            if let Some(v) = v {
                buf.copy_from_slice(&v.to_le_bytes());
                return Ok(());
            }
        }
        let off = addr.checked_sub(rb).ok_or(Error::Io)? as usize;
        let src = self.ram.get(off..off.checked_add(buf.len()).ok_or(Error::Io)?).ok_or(Error::Io)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn bp_write(&mut self, addr: u32, data: &[u8]) -> Result<(), Error> {
        let rb = self.rambase();
        if data.len() == 4 {
            let v = u32::from_le_bytes(data.try_into().map_err(|_| Error::Io)?);
            match addr {
                a if a == 0x1810_2000 + 0x408 => {
                    self.arm_ioctl = v;
                    self.arm_changed();
                    return Ok(());
                }
                a if a == 0x1810_2000 + 0x800 => {
                    self.arm_resetctl = v;
                    self.arm_changed();
                    return Ok(());
                }
                SDIO_INTSTATUS => return Ok(()),
                0 => {
                    self.vector = v;
                    return Ok(());
                }
                _ => {}
            }
        }
        let off = addr.checked_sub(rb).ok_or(Error::Io)? as usize;
        let dst = self.ram.get_mut(off..off.checked_add(data.len()).ok_or(Error::Io)?).ok_or(Error::Io)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    // ---- frames to the host --------------------------------------------------------------------------------------

    fn credit(&self) -> u8 {
        if self.no_credit { 0 } else { self.host_seq.wrapping_add(4) }
    }

    fn push_frame(&mut self, channel: u8, payload: &[u8]) {
        let mut v = alloc::vec![0u8; HDR_LEN];
        v.extend_from_slice(payload);
        let h = Sdpcm { len: v.len() as u16, seq: self.rx_seq, channel, hdr_len: HDR_LEN as u8, credit: self.credit(), ..Default::default() };
        self.rx_seq = self.rx_seq.wrapping_add(1);
        v[..HDR_LEN].copy_from_slice(&encode_hdr(&h));
        while v.len() % 4 != 0 {
            v.push(0);
        }
        self.frames.push_back(v);
    }

    fn push_event(&mut self, typ: u32, status: u32, reason: u32, flags: u16, data: &[u8]) {
        if self.event_mask.get(typ as usize / 8).is_none_or(|b| b & 1 << (typ % 8) == 0) {
            return;
        }
        let ev = event::build(typ, status, reason, flags, GW_MAC, data);
        let mut p = alloc::vec![BDC_VERSION << 4, 0, 0, 0];
        p.extend_from_slice(&ev);
        self.push_frame(CH_EVENT, &p);
    }

    fn push_data(&mut self, eth: &[u8]) {
        let mut p = alloc::vec![BDC_VERSION << 4, 0, 0, 0];
        p.extend_from_slice(eth);
        self.push_frame(CH_DATA, &p);
    }

    // ---- control -------------------------------------------------------------------------------------------------

    fn respond(&mut self, id: u16, cmd: u32, data: &[u8], err: i32) {
        let mut p = Vec::new();
        p.extend_from_slice(&cmd.to_le_bytes());
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let flags = (id as u32) << CDC_ID_SHIFT | if err != 0 { CDC_ERR } else { 0 };
        p.extend_from_slice(&flags.to_le_bytes());
        p.extend_from_slice(&(err as u32).to_le_bytes());
        p.extend_from_slice(data);
        self.push_frame(CH_CONTROL, &p);
    }

    fn visible(&self, ap: &MockAp) -> bool {
        let Ok(cc) = core::str::from_utf8(&self.country) else { return false };
        let ok = regulatory::lookup(cc).is_some_and(|r| r.channel(ap.band, ap.channel).is_some());
        ok && match self.band {
            BAND_2G => ap.band == Band::Ghz2,
            BAND_5G => ap.band == Band::Ghz5,
            _ => true,
        }
    }

    fn do_escan(&mut self, req: &[u8]) -> Result<(), i32> {
        let (sync, passive, chans) = escan::parse_request(req).map_err(|_| -4)?;
        self.escans.push((passive, chans.clone()));
        let want: Vec<u8> = chans.iter().filter_map(|&c| chanspec::decode(c)).map(|c| c.ctl).collect();
        let cc = core::str::from_utf8(&self.country).unwrap_or("00");
        let rules = regulatory::lookup(cc);
        let mut hits = Vec::new();
        for (i, ap) in self.aps.iter().enumerate() {
            let dfs = rules.and_then(|r| r.channel(ap.band, ap.channel)).is_some_and(|u| u.dfs);
            let listed = chans.is_empty() || want.contains(&ap.channel);
            if listed && self.visible(ap) && (passive || !dfs) {
                hits.push(i);
            }
        }
        for i in hits {
            let r = escan::build_result(sync, &[self.aps[i].bss()]);
            self.push_event(E_ESCAN_RESULT, STATUS_PARTIAL, 0, 0, &r);
        }
        self.push_event(E_ESCAN_RESULT, STATUS_SUCCESS, 0, 0, &[]);
        Ok(())
    }

    fn do_join(&mut self, ssid: &[u8]) {
        let found = self.aps.iter().position(|a| a.ssid.as_bytes() == ssid && self.visible(a));
        let Some(i) = found else {
            self.push_event(E_SET_SSID, STATUS_NO_NETWORKS, 0, 0, &[]);
            return;
        };
        let ap = self.aps[i].clone();
        if let Some(pass) = &ap.passphrase {
            let ok = self.sup_wpa == 1 && self.wsec != 0 && self.wpa_auth != 0 && self.pmk.as_deref() == Some(pass.as_bytes());
            if !ok {
                self.push_event(E_AUTH, STATUS_SUCCESS, 0, 0, &[]);
                self.push_event(E_PSK_SUP, 8, 0, 0, &[]);
                self.push_event(E_DEAUTH_IND, 0, 15, 0, &[]);
                return;
            }
        }
        self.push_event(E_AUTH, STATUS_SUCCESS, 0, 0, &[]);
        self.push_event(E_ASSOC, STATUS_SUCCESS, 0, 0, &[]);
        self.push_event(E_SET_SSID, STATUS_SUCCESS, 0, 0, &[]);
        self.push_event(E_LINK, 0, 0, LINK_UP, &[]);
        if ap.passphrase.is_some() {
            self.push_event(E_PSK_SUP, SUP_KEYED, 0, 0, &[]);
        }
        self.assoc = Some(i);
    }

    fn control(&mut self, p: &[u8]) {
        let Ok(c) = parse_cdc(p) else { return };
        let (id, cmd) = (c.id, c.cmd);
        self.log.push(cmd);
        let set = le32(p, 8).unwrap_or(0) & CDC_SET != 0;
        let d = c.data;
        let mut out: Vec<u8> = Vec::new();
        let mut err = 0;
        match cmd {
            WLC_UP | WLC_DOWN | WLC_SET_INFRA | WLC_SET_AUTH => {}
            WLC_SET_WSEC => self.wsec = le32(d, 0).unwrap_or(0),
            WLC_SET_WPA_AUTH => self.wpa_auth = le32(d, 0).unwrap_or(0),
            WLC_SET_WSEC_PMK => match (le16(d, 0), le16(d, 2)) {
                (Some(l), Some(f)) if f == WSEC_PASSPHRASE && (8..=63).contains(&l) && d.len() >= 4 + l as usize => self.pmk = Some(d[4..4 + l as usize].to_vec()),
                _ => err = -4,
            },
            WLC_SET_BAND => self.band = le32(d, 0).unwrap_or(0),
            WLC_GET_BAND => out.extend_from_slice(&self.band.to_le_bytes()),
            WLC_GET_BANDLIST => {
                for v in [2u32, BAND_5G, BAND_2G] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            WLC_SET_SSID => {
                let n = le32(d, 0).unwrap_or(0) as usize;
                match d.get(4..4 + n.min(32)) {
                    Some(s) if n <= 32 && n > 0 => {
                        let s = s.to_vec();
                        self.do_join(&s)
                    }
                    _ => err = -4,
                }
            }
            WLC_DISASSOC => {
                if self.assoc.take().is_some() {
                    self.push_event(E_DISASSOC, 0, 3, 0, &[]);
                    self.push_event(E_LINK, 0, 0, 0, &[]);
                }
            }
            WLC_GET_RSSI => {
                let r = self.assoc.map_or(0, |i| self.aps[i].rssi as i32);
                out.extend_from_slice(&r.to_le_bytes());
            }
            WLC_GET_VAR | WLC_SET_VAR => {
                let nul = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                let name = core::str::from_utf8(&d[..nul]).unwrap_or("?");
                let val = d.get(nul + 1..).unwrap_or(&[]);
                self.iovars.push(String::from(name));
                match (name, cmd == WLC_SET_VAR || set) {
                    ("cur_etheraddr", false) => out.extend_from_slice(&MAC),
                    ("clmload_status", false) => out.extend_from_slice(&(!self.clm_ok as u32).to_le_bytes()),
                    ("clmload", true) => {
                        let flag = le16(val, 0).unwrap_or(0);
                        let len = le32(val, 4).unwrap_or(0) as usize;
                        match val.get(12..12 + len) {
                            Some(data) if flag >> 12 == 1 => {
                                if flag & 2 != 0 {
                                    self.clm.clear();
                                    self.clm_ok = false;
                                }
                                self.clm.extend_from_slice(data);
                                if flag & 4 != 0 {
                                    self.clm_ok = !self.clm.is_empty();
                                }
                            }
                            _ => err = -4,
                        }
                    }
                    ("country", true) => match val.get(..2) {
                        Some(cc) => self.country.copy_from_slice(cc),
                        None => err = -4,
                    },
                    ("event_msgs", true) => self.event_mask = val.to_vec(),
                    ("escan", true) => {
                        if let Err(e) = self.do_escan(val) {
                            err = e;
                        }
                    }
                    ("bsscfg:sup_wpa", true) => self.sup_wpa = le32(val, 4).unwrap_or(0),
                    ("bsscfg:sup_wpa2_eapver" | "bsscfg:sup_wpa_tmo" | "roam_off" | "pmkid_info", true) => {}
                    _ => err = FW_ERR_UNSUPPORTED,
                }
            }
            _ => err = FW_ERR_UNSUPPORTED,
        }
        self.respond(id, cmd, &out, err);
    }

    // ---- data ----------------------------------------------------------------------------------------------------

    fn data(&mut self, p: &[u8]) {
        let Ok((_, eth)) = parse_bdc(p) else { return };
        self.data_from_host.push(eth.to_vec());
        if self.assoc.is_none() || eth.len() < 14 {
            return;
        }
        let src = [eth[6], eth[7], eth[8], eth[9], eth[10], eth[11]];
        let ty = u16::from_be_bytes([eth[12], eth[13]]);
        let b = &eth[14..];
        if ty == 0x0806 && b.len() >= 28 && b[6..8] == [0, 1] && b[24..28] == GW_IP {
            let mut r = Vec::new();
            r.extend_from_slice(&src);
            r.extend_from_slice(&GW_MAC);
            r.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
            r.extend_from_slice(&GW_MAC);
            r.extend_from_slice(&GW_IP);
            r.extend_from_slice(&b[8..14]);
            r.extend_from_slice(&b[14..18]);
            r.resize(60, 0);
            self.push_data(&r);
        } else if ty == 0x0800 && b.len() >= 28 && b[0] >> 4 == 4 && b[0] & 15 == 5 {
            let proto = b[9];
            let sip: [u8; 4] = [b[12], b[13], b[14], b[15]];
            let dip: [u8; 4] = [b[16], b[17], b[18], b[19]];
            let total = u16::from_be_bytes([b[2], b[3]]) as usize;
            if total < 28 || total > b.len() {
                return;
            }
            let body = &b[20..total]; // not the Ethernet padding
            if proto == 17 && body.len() >= 8 {
                let (sp, dp) = (u16::from_be_bytes([body[0], body[1]]), u16::from_be_bytes([body[2], body[3]]));
                let pl = &body[8..];
                if dp == 67 {
                    self.dhcp(src, pl);
                } else if dp == 7 {
                    let u = udp(dp, sp, pl);
                    let f = eth_ip(src, GW_MAC, 17, dip, sip, &u);
                    self.push_data(&f);
                }
            } else if proto == 1 && dip == GW_IP && body.len() >= 8 && body[0] == 8 {
                let mut icmp = body.to_vec();
                icmp[0] = 0;
                icmp[2] = 0;
                icmp[3] = 0;
                let c = csum(&icmp).to_be_bytes();
                icmp[2] = c[0];
                icmp[3] = c[1];
                let f = eth_ip(src, GW_MAC, 1, GW_IP, sip, &icmp);
                self.push_data(&f);
            }
        }
    }

    fn dhcp(&mut self, client: [u8; 6], m: &[u8]) {
        if m.len() < 241 || m[0] != 1 || m[236..240] != [99, 130, 83, 99] {
            return;
        }
        let mut kind = 0;
        let mut i = 240;
        while i + 1 < m.len() && m[i] != 255 {
            if m[i] == 0 {
                i += 1;
                continue;
            }
            let l = m[i + 1] as usize;
            if m[i] == 53 && l >= 1 && i + 2 < m.len() {
                kind = m[i + 2];
            }
            i += 2 + l;
        }
        let reply = match kind {
            1 => 2,
            3 => 5,
            _ => return,
        };
        self.dhcp_xid_seen = true;
        let mut r = alloc::vec![0u8; 240];
        r[0] = 2;
        r[1] = 1;
        r[2] = 6;
        r[4..8].copy_from_slice(&m[4..8]);
        r[16..20].copy_from_slice(&CLIENT_IP);
        r[20..24].copy_from_slice(&GW_IP);
        r[28..34].copy_from_slice(&client);
        r[236..240].copy_from_slice(&[99, 130, 83, 99]);
        r.extend_from_slice(&[53, 1, reply, 54, 4]);
        r.extend_from_slice(&GW_IP);
        r.extend_from_slice(&[1, 4, 255, 255, 255, 0, 3, 4]);
        r.extend_from_slice(&GW_IP);
        r.extend_from_slice(&[6, 4]);
        r.extend_from_slice(&GW_IP);
        r.extend_from_slice(&[51, 4, 0, 1, 0x51, 0x80, 255]);
        let u = udp(67, 68, &r);
        let f = eth_ip([0xff; 6], GW_MAC, 17, GW_IP, [255; 4], &u);
        self.push_data(&f);
    }
}

impl Default for MockChip {
    fn default() -> Self {
        MockChip::new()
    }
}

fn csum(d: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in d.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn udp(sp: u16, dp: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sp.to_be_bytes());
    v.extend_from_slice(&dp.to_be_bytes());
    v.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]); // checksum 0 = none (legal for IPv4 UDP)
    v.extend_from_slice(data);
    v
}

fn eth_ip(dst: [u8; 6], src: [u8; 6], proto: u8, sip: [u8; 4], dip: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&[8, 0]);
    let mut ip = alloc::vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, proto, 0, 0];
    ip.extend_from_slice(&sip);
    ip.extend_from_slice(&dip);
    let total = (20 + body.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let c = csum(&ip).to_be_bytes();
    ip[10] = c[0];
    ip[11] = c[1];
    v.extend_from_slice(&ip);
    v.extend_from_slice(body);
    if v.len() < 60 {
        v.resize(60, 0);
    }
    v
}

impl Sdio for MockChip {
    fn read8(&mut self, func: u8, addr: u32) -> Result<u8, Error> {
        if func != 1 {
            return Err(Error::Io);
        }
        match addr {
            SBSDIO_FUNC1_SBADDRLOW => Ok(self.window[0]),
            SBSDIO_FUNC1_SBADDRMID => Ok(self.window[1]),
            SBSDIO_FUNC1_SBADDRHIGH => Ok(self.window[2]),
            SBSDIO_FUNC1_CHIPCLKCSR => {
                let mut v = self.clkcsr;
                if v & SBSDIO_ALP_AVAIL_REQ != 0 {
                    v |= SBSDIO_ALP_AVAIL;
                }
                if v & SBSDIO_HT_AVAIL_REQ != 0 && self.fw_alive {
                    v |= SBSDIO_HT_AVAIL;
                }
                Ok(v)
            }
            _ => Err(Error::Io),
        }
    }

    fn write8(&mut self, func: u8, addr: u32, v: u8) -> Result<(), Error> {
        if func != 1 {
            return Err(Error::Io);
        }
        match addr {
            SBSDIO_FUNC1_SBADDRLOW => self.window[0] = v & 0x80,
            SBSDIO_FUNC1_SBADDRMID => self.window[1] = v,
            SBSDIO_FUNC1_SBADDRHIGH => self.window[2] = v,
            SBSDIO_FUNC1_CHIPCLKCSR => self.clkcsr = v,
            _ => return Err(Error::Io),
        }
        Ok(())
    }

    fn read(&mut self, func: u8, addr: u32, incr: bool, buf: &mut [u8]) -> Result<(), Error> {
        match func {
            1 => {
                let off = addr & SBSDIO_SB_OFT_ADDR_MASK;
                if !incr || addr & SBSDIO_SB_ACCESS_2_4B_FLAG == 0 || off as usize + buf.len() > WINDOW as usize {
                    return Err(Error::Io); // a transfer must stay inside the 32 KiB window
                }
                let a = self.window_base() + off;
                self.bp_read(a, buf)
            }
            2 => {
                if !self.func_on[2] || incr {
                    return Err(Error::Io);
                }
                buf.fill(0);
                if let Some(f) = self.frames.front() {
                    let rem = f.len() - self.cursor;
                    let n = buf.len().min(rem);
                    buf[..n].copy_from_slice(&f[self.cursor..self.cursor + n]);
                    if buf.len() >= rem {
                        self.frames.pop_front();
                        self.cursor = 0;
                    } else {
                        self.cursor += n;
                    }
                }
                Ok(())
            }
            _ => Err(Error::Io),
        }
    }

    fn write(&mut self, func: u8, addr: u32, incr: bool, buf: &[u8]) -> Result<(), Error> {
        match func {
            1 => {
                let off = addr & SBSDIO_SB_OFT_ADDR_MASK;
                if !incr || addr & SBSDIO_SB_ACCESS_2_4B_FLAG == 0 || off as usize + buf.len() > WINDOW as usize {
                    return Err(Error::Io);
                }
                let a = self.window_base() + off;
                self.bp_write(a, buf)
            }
            2 => {
                if !self.func_on[2] || incr || !self.fw_alive {
                    return Err(Error::Io);
                }
                let len = hw_len(buf).map_err(|_| Error::Io)?;
                let h = parse_hdr(buf).map_err(|_| Error::Io)?;
                if len == 0 || buf.len() < len {
                    return Err(Error::Io);
                }
                if h.seq != self.host_seq {
                    self.seq_errors += 1;
                }
                self.host_seq = h.seq.wrapping_add(1);
                let payload = &buf[h.hdr_len as usize..len];
                match h.channel {
                    CH_CONTROL => self.control(payload),
                    CH_DATA => self.data(payload),
                    _ => {}
                }
                Ok(())
            }
            _ => Err(Error::Io),
        }
    }

    fn delay_ms(&mut self, ms: u32) {
        self.clock += ms as u64;
    }

    fn enable_func(&mut self, func: u8) -> Result<(), Error> {
        match func {
            1 => {
                self.func_on[1] = true;
                Ok(())
            }
            2 if self.fw_alive => {
                self.func_on[2] = true;
                Ok(())
            }
            _ => Err(Error::Timeout),
        }
    }

    fn now_ms(&self) -> u64 {
        self.clock
    }
}

impl MockChip {
    /// Queue a raw (possibly malformed) frame for the host, as a misbehaving chip would (tests).
    pub fn inject_raw(&mut self, frame: Vec<u8>) {
        self.frames.push_back(frame);
    }
}
