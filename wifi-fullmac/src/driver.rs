// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The driver proper: bring-up, ioctl/iovar round trips, scan, join, data path, and the /proc/net/wifi control language.  Generic over
//! [`Sdio`]; the kernel supplies the real or the mock chip.
use crate::chanspec::{self, Band, Bw, Chan};
use crate::chip::{self, Backplane, Bp, ChipInfo, Sdio};
use crate::conn::{Conn, FailReason, Outcome, State};
use crate::escan::{self, Bss, ScanList};
use crate::event::{self, Event};
use crate::iovar::{self, *};
use crate::regulatory::{self, Rules};
use crate::sdpcm::{self, *};
use crate::Error;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// First read of a frame: enough for every header (brcmfmac BRCMF_FIRSTREAD).
const FIRST_READ: usize = 32;
const IOCTL_TIMEOUT_MS: u64 = 2000;
const MAX_RX_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandPref {
    Auto,
    Ghz2,
    Ghz5,
}

impl BandPref {
    fn allows(self, b: Band) -> bool {
        matches!((self, b), (BandPref::Auto, _) | (BandPref::Ghz2, Band::Ghz2) | (BandPref::Ghz5, Band::Ghz5))
    }
    pub fn name(self) -> &'static str {
        match self {
            BandPref::Auto => "auto",
            BandPref::Ghz2 => "2g",
            BandPref::Ghz5 => "5g",
        }
    }
}

/// A command written to /proc/net/wifi.  `Debug` never shows the passphrase.
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    Scan,
    Connect { ssid: Vec<u8>, pass: Option<String>, country: Option<String> },
    Disconnect,
    Band(BandPref),
    Country(String),
}

impl Command {
    /// Overwrite the passphrase (if any) before the command is dropped.
    pub fn wipe(&mut self) {
        if let Command::Connect { pass, .. } = self {
            if let Some(p) = pass.take() {
                let mut b = p.into_bytes();
                xor_zero(&mut b);
            }
        }
    }
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Command::Connect { ssid, pass, country } => {
                write!(f, "Connect {{ ssid: {} bytes, pass: {}, country: {:?} }}", ssid.len(), if pass.is_some() { "<redacted>" } else { "none" }, country)
            }
            Command::Scan => f.write_str("Scan"),
            Command::Disconnect => f.write_str("Disconnect"),
            Command::Band(b) => write!(f, "Band({})", b.name()),
            Command::Country(c) => write!(f, "Country({c})"),
        }
    }
}

/// `scan` | `connect <ssid> <passphrase|-> [country]` | `disconnect` | `band 2g|5g|auto` | `country <cc>`.
pub fn parse_command(line: &str) -> Result<Command, Error> {
    let mut w = line.split_ascii_whitespace();
    let c = w.next().ok_or(Error::Invalid)?;
    let args: Vec<&str> = w.collect();
    match (c, args.as_slice()) {
        ("scan", []) => Ok(Command::Scan),
        ("disconnect", []) => Ok(Command::Disconnect),
        ("band", ["2g"]) => Ok(Command::Band(BandPref::Ghz2)),
        ("band", ["5g"]) => Ok(Command::Band(BandPref::Ghz5)),
        ("band", ["auto"]) => Ok(Command::Band(BandPref::Auto)),
        ("country", [cc]) if cc.len() == 2 => Ok(Command::Country(String::from(*cc))),
        ("connect", [ssid, rest @ ..]) if rest.len() <= 2 && ssid.len() <= 32 => Ok(Command::Connect {
            ssid: ssid.as_bytes().to_vec(),
            pass: rest.first().filter(|p| **p != "-").map(|p| String::from(*p)),
            country: rest.get(1).map(|c| String::from(*c)),
        }),
        _ => Err(Error::Invalid),
    }
}

pub struct Wifi<S: Sdio> {
    pub bp: Bp<S>,
    pub info: Option<ChipInfo>,
    pub mac: [u8; 6],
    pub conn: Conn,
    pub scans: ScanList,
    pub rules: Rules,
    pub band: BandPref,
    /// The network we are connected to / joining (SSID, and the scan entry when known).
    pub cur_ssid: Vec<u8>,
    pub cur: Option<Bss>,
    pub up: bool,
    pub last_fail: Option<FailReason>,
    pub rx_dropped: u64,
    pub bad_frames: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    tx_seq: u8,
    tx_max: u8,
    ioctl_id: u16,
    resp: Option<(u16, Result<Vec<u8>, Error>)>,
    plan: VecDeque<(bool, Vec<u16>)>,
    sync_id: u16,
    need_next_scan: bool,
    rx_data: VecDeque<Vec<u8>>,
}

fn xor_zero(v: &mut [u8]) {
    for b in v.iter_mut() {
        // volatile-ish: the optimiser may drop a plain fill of a buffer about to be freed; black_box keeps it
        *b = core::hint::black_box(0);
    }
}

impl<S: Sdio> Wifi<S> {
    pub fn new(s: S) -> Self {
        Wifi {
            bp: Bp::new(s),
            info: None,
            mac: [0; 6],
            conn: Conn::new(),
            scans: ScanList::default(),
            rules: regulatory::lookup("00").unwrap(),
            band: BandPref::Auto,
            cur_ssid: Vec::new(),
            cur: None,
            up: false,
            last_fail: None,
            rx_dropped: 0,
            bad_frames: 0,
            tx_frames: 0,
            rx_frames: 0,
            tx_seq: 0,
            tx_max: 4,
            ioctl_id: 0,
            resp: None,
            plan: VecDeque::new(),
            sync_id: 0,
            need_next_scan: false,
            rx_data: VecDeque::new(),
        }
    }

    pub fn now(&self) -> u64 {
        self.bp.s.now_ms()
    }

    // ---- bring-up ----------------------------------------------------------------------------------------------

    /// Chip bring-up: clocks, chip id, firmware + NVRAM into RAM, start the ARM, function 2, firmware settings (MAC, CLM, country, events), UP.
    pub fn bring_up(&mut self, fw: &[u8], nvram_txt: &[u8], clm: Option<&[u8]>, country: &str) -> Result<(), Error> {
        let rules = regulatory::lookup(country).ok_or(Error::Invalid)?;
        let nv = chip::prepare_nvram(nvram_txt)?;
        self.bp.s.enable_func(chip::FUNC1)?;
        self.bp.request_clock(chip::SBSDIO_ALP_AVAIL_REQ, chip::SBSDIO_ALP_AVAIL, 100)?;
        let info = chip::identify(&mut self.bp)?;
        chip::halt_arm(&mut self.bp, &info)?;
        chip::download(&mut self.bp, &info, fw, &nv)?;
        chip::start_arm(&mut self.bp, &info, fw)?;
        self.bp.invalidate();
        // the firmware asks for the high-throughput clock when it is up
        self.bp.request_clock(chip::SBSDIO_HT_AVAIL_REQ, chip::SBSDIO_HT_AVAIL, 500)?;
        self.info = Some(info);
        self.bp.s.enable_func(chip::FUNC2)?;
        self.tx_seq = 0;
        self.tx_max = 4;
        let m = self.ioctl(WLC_GET_VAR, false, &iovar("cur_etheraddr", &[]), 6)?;
        self.mac = m.get(..6).ok_or(Error::Protocol)?.try_into().map_err(|_| Error::Protocol)?;
        if let Some(clm) = clm {
            self.load_clm(clm)?;
        }
        self.set_country_raw(&rules)?;
        self.rules = rules;
        self.ioctl(WLC_SET_VAR, true, &iovar("event_msgs", &event::mask()), 0)?;
        self.ioctl(WLC_UP, true, &[], 0)?;
        self.up = true;
        Ok(())
    }

    fn load_clm(&mut self, clm: &[u8]) -> Result<(), Error> {
        if clm.is_empty() {
            return Err(Error::BadFirmware);
        }
        let n = clm.len().div_ceil(chip::CLM_CHUNK);
        for (i, ch) in clm.chunks(chip::CLM_CHUNK).enumerate() {
            let blob = chip::clm_chunk(i == 0, i + 1 == n, ch);
            self.ioctl(WLC_SET_VAR, true, &iovar("clmload", &blob), 0)?;
        }
        let st = self.ioctl(WLC_GET_VAR, false, &iovar("clmload_status", &[]), 4)?;
        if iovar::answer_u32(&st)? != 0 {
            return Err(Error::BadFirmware);
        }
        Ok(())
    }

    fn set_country_raw(&mut self, r: &Rules) -> Result<(), Error> {
        let b = r.code.as_bytes();
        self.ioctl(WLC_SET_VAR, true, &iovar("country", &country_struct([b[0], b[1]])), 0).map(|_| ())
    }

    // ---- frames ------------------------------------------------------------------------------------------------

    fn frame_pending(&mut self) -> Result<bool, Error> {
        Ok(self.bp.read32(chip::SDIO_INTSTATUS)? & chip::I_HMB_FRAME_IND != 0)
    }

    /// Read every frame the chip has and process it.  Returns the number of frames.
    fn drain(&mut self) -> Result<usize, Error> {
        let mut n = 0;
        while n < 64 && self.frame_pending()? {
            self.bp.write32(chip::SDIO_INTSTATUS, chip::I_HMB_FRAME_IND)?;
            let mut first = [0u8; FIRST_READ];
            self.bp.s.read(chip::FUNC2, 0, false, &mut first)?;
            let len = match sdpcm::hw_len(&first) {
                Ok(0) => break,
                Ok(l) => l,
                Err(_) => {
                    self.bad_frames += 1;
                    break;
                }
            };
            let mut frame = Vec::with_capacity(len.next_multiple_of(4));
            frame.extend_from_slice(&first[..len.min(FIRST_READ)]);
            if len > FIRST_READ {
                let rest = len.next_multiple_of(4) - FIRST_READ;
                let at = frame.len();
                frame.resize(at + rest, 0);
                self.bp.s.read(chip::FUNC2, 0, false, &mut frame[at..])?;
                frame.truncate(len);
            }
            self.handle_frame(&frame);
            n += 1;
        }
        Ok(n)
    }

    fn handle_frame(&mut self, f: &[u8]) {
        let Ok(h) = parse_hdr(f) else {
            self.bad_frames += 1;
            return;
        };
        let d = h.credit.wrapping_sub(self.tx_seq);
        if d & 0x80 != 0 || d > 0x40 {
            self.tx_max = self.tx_seq.wrapping_add(2); // implausible credit: be careful (brcmfmac does the same)
        } else {
            self.tx_max = h.credit;
        }
        let payload = &f[h.hdr_len as usize..h.len as usize];
        match h.channel {
            CH_CONTROL => match parse_cdc(payload) {
                Ok(c) => {
                    let r = if c.error || c.status != 0 { Err(Error::Firmware(if c.status != 0 { c.status } else { -1 })) } else { Ok(c.data.to_vec()) };
                    self.resp = Some((c.id, r));
                }
                Err(_) => self.bad_frames += 1,
            },
            CH_EVENT | CH_DATA => match parse_bdc(payload) {
                Ok((_, eth)) => {
                    if eth.len() >= 14 && eth[12..14] == event::ETH_P_BRCM.to_be_bytes() {
                        match event::parse(eth) {
                            Ok(e) => self.on_event(&e),
                            Err(_) => self.bad_frames += 1,
                        }
                    } else if h.channel == CH_DATA && eth.len() >= 14 {
                        if self.rx_data.len() < MAX_RX_QUEUE {
                            self.rx_frames += 1;
                            self.rx_data.push_back(eth.to_vec());
                        } else {
                            self.rx_dropped += 1;
                        }
                    } else {
                        self.bad_frames += 1;
                    }
                }
                Err(_) => self.bad_frames += 1,
            },
            _ => {} // glom and unknown channels are not used
        }
    }

    fn accept(&self, b: &Bss) -> bool {
        self.band.allows(b.band) && self.rules.channel(b.band, b.channel).is_some()
    }

    fn on_event(&mut self, e: &Event<'_>) {
        if e.typ == event::E_ESCAN_RESULT {
            if self.conn.state != State::Scanning {
                return;
            }
            if !e.data.is_empty() {
                match escan::parse_result(e.data) {
                    Ok((sync, list)) if sync == self.sync_id => {
                        for b in list {
                            if self.accept(&b) {
                                self.scans.add(b);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => self.bad_frames += 1,
                }
            }
            if e.status != event::STATUS_PARTIAL {
                self.need_next_scan = true;
            }
            return;
        }
        match self.conn.on_event(e) {
            Outcome::Connected => {
                self.cur = self.scans.find(&self.cur_ssid).cloned();
                self.last_fail = None;
            }
            Outcome::Failed(r) => {
                self.last_fail = Some(r);
                self.cur = None;
            }
            Outcome::Lost => self.cur = None,
            _ => {}
        }
    }

    /// Service the chip: read frames, advance the scan, run the timeouts.  Call every few milliseconds (or on the card interrupt).
    pub fn poll(&mut self) -> Result<(), Error> {
        if !self.up {
            return Ok(());
        }
        self.drain()?;
        if self.need_next_scan {
            self.need_next_scan = false;
            self.next_scan_step()?;
        }
        let now = self.now();
        if let Outcome::Failed(r) = self.conn.tick(now) {
            self.last_fail = Some(r);
            self.plan.clear();
            self.cur = None;
        }
        Ok(())
    }

    fn next_scan_step(&mut self) -> Result<(), Error> {
        match self.plan.pop_front() {
            Some((passive, chans)) => {
                self.sync_id = self.sync_id.wrapping_add(1);
                let req = escan::escan_request(self.sync_id, passive, &chans);
                self.ioctl(WLC_SET_VAR, true, &iovar("escan", &req), 0).map(|_| ())
            }
            None => {
                self.conn.scan_done();
                Ok(())
            }
        }
    }

    // ---- ioctl -------------------------------------------------------------------------------------------------

    fn wait_credit(&mut self) -> Result<(), Error> {
        let end = self.now() + IOCTL_TIMEOUT_MS;
        while !have_credit(self.tx_seq, self.tx_max) {
            self.drain()?;
            if have_credit(self.tx_seq, self.tx_max) {
                break;
            }
            if self.now() >= end {
                return Err(Error::NoCredit);
            }
            self.bp.s.delay_ms(1);
        }
        Ok(())
    }

    fn send_frame_raw(&mut self, frame: &mut [u8]) -> Result<(), Error> {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let r = self.bp.s.write(chip::FUNC2, 0, false, frame);
        xor_zero(frame); // frames may carry a passphrase
        r
    }

    /// One ioctl round trip.  `rdlen`: bytes expected back for a read.  Returns the data part of the answer.
    pub fn ioctl(&mut self, cmd: u32, set: bool, payload: &[u8], rdlen: usize) -> Result<Vec<u8>, Error> {
        // the SDPCM length field is 16 bits and the chip accepts MAX_FRAME at most: refuse instead of truncating `len as u16`
        if payload.len().max(rdlen) > MAX_FRAME - HDR_LEN - CDC_LEN - 4 {
            return Err(Error::Invalid);
        }
        self.wait_credit()?;
        self.ioctl_id = self.ioctl_id.wrapping_add(1);
        let id = self.ioctl_id;
        let mut f = control_frame(self.tx_seq, id, cmd, set, 0, payload, payload.len().max(rdlen));
        self.resp = None;
        self.send_frame_raw(&mut f)?;
        let end = self.now() + IOCTL_TIMEOUT_MS;
        loop {
            self.drain()?;
            if let Some((rid, r)) = self.resp.take() {
                if rid == id {
                    let mut d = r?;
                    if !set && rdlen > 0 {
                        d.truncate(rdlen);
                    }
                    return Ok(d);
                }
            }
            if self.now() >= end {
                return Err(Error::Timeout);
            }
            self.bp.s.delay_ms(1);
        }
    }

    // ---- scan / join ---------------------------------------------------------------------------------------------

    fn build_plan(&self) -> VecDeque<(bool, Vec<u16>)> {
        let cs = |band: Band, list: &[(u8, bool)], dfs: bool| -> Vec<u16> {
            list.iter().filter(|c| c.1 == dfs).filter_map(|c| chanspec::encode(Chan { band, ctl: c.0, bw: Bw::Mhz20 })).collect()
        };
        let mut p = VecDeque::new();
        if self.band.allows(Band::Ghz2) {
            let l = self.rules.channels(Band::Ghz2);
            p.push_back((false, cs(Band::Ghz2, &l, false)));
        }
        if self.band.allows(Band::Ghz5) {
            let l = self.rules.channels(Band::Ghz5);
            p.push_back((false, cs(Band::Ghz5, &l, false)));
            p.push_back((true, cs(Band::Ghz5, &l, true))); // DFS channels: passive only
        }
        p.retain(|s| !s.1.is_empty());
        p
    }

    /// Start a scan of all channels the country and the band preference allow (2.4 GHz, 5 GHz active, 5 GHz DFS passive).  Results arrive through
    /// [`Wifi::poll`]; `conn.state` leaves `Scanning` when done.
    pub fn start_scan(&mut self) -> Result<(), Error> {
        if !self.up {
            return Err(Error::State);
        }
        if self.conn.state == State::Scanning || self.conn.state == State::Joining {
            return Err(Error::State);
        }
        self.plan = self.build_plan();
        if self.plan.is_empty() {
            return Err(Error::Invalid);
        }
        self.scans.clear();
        let now = self.now();
        self.conn.start_scan(now);
        self.last_fail = None;
        if let Err(e) = self.next_scan_step() {
            self.conn.scan_done();
            return Err(e);
        }
        Ok(())
    }

    pub fn set_country(&mut self, cc: &str) -> Result<(), Error> {
        let r = regulatory::lookup(cc).ok_or(Error::Invalid)?;
        if r == self.rules {
            return Ok(());
        }
        self.set_country_raw(&r)?;
        self.rules = r;
        let rules = self.rules;
        self.scans.list.retain(|b| rules.channel(b.band, b.channel).is_some());
        Ok(())
    }

    pub fn set_band(&mut self, b: BandPref) -> Result<(), Error> {
        if self.up {
            let v = match b {
                BandPref::Auto => BAND_AUTO,
                BandPref::Ghz2 => BAND_2G,
                BandPref::Ghz5 => BAND_5G,
            };
            self.ioctl(WLC_SET_BAND, true, &v.to_le_bytes(), 0)?;
        }
        self.band = b;
        let pref = self.band;
        self.scans.list.retain(|x| pref.allows(x.band));
        Ok(())
    }

    /// Join `ssid` (WPA/WPA2-PSK with `pass`, or open when None).  The scan list is consulted when the network is in it.  Progress arrives via poll.
    pub fn connect(&mut self, ssid: &[u8], pass: Option<&str>, country: Option<&str>) -> Result<(), Error> {
        if !self.up || self.conn.state == State::Joining {
            return Err(Error::State);
        }
        let ssid_arg = ssid_struct(ssid)?; // validates the length
        if let Some(c) = country {
            self.set_country(c)?;
        }
        let known = self.scans.find(ssid).cloned();
        let secured = match (&known, pass) {
            (Some(b), p) => {
                if !b.security.joinable_with_psk() || (b.security.psk || b.security.rsn || b.security.wpa) != p.is_some() {
                    return Err(Error::Invalid);
                }
                p.is_some()
            }
            (None, p) => p.is_some(),
        };
        let pmk = match pass {
            Some(p) if secured => Some(wsec_pmk(p)?),
            _ => None,
        };
        if self.conn.state == State::Connected {
            self.disconnect()?;
        }
        self.ioctl(WLC_SET_INFRA, true, &1u32.to_le_bytes(), 0)?;
        self.ioctl(WLC_SET_AUTH, true, &0u32.to_le_bytes(), 0)?;
        if let Some(mut k) = pmk {
            self.ioctl(WLC_SET_WSEC, true, &(WSEC_AES | WSEC_TKIP).to_le_bytes(), 0)?;
            self.ioctl(WLC_SET_VAR, true, &bsscfg_iovar("sup_wpa", 0, 1), 0)?;
            self.ioctl(WLC_SET_VAR, true, &bsscfg_iovar("sup_wpa2_eapver", 0, u32::MAX), 0)?;
            self.ioctl(WLC_SET_VAR, true, &bsscfg_iovar("sup_wpa_tmo", 0, 2500), 0)?;
            self.ioctl(WLC_SET_WPA_AUTH, true, &(WPA_AUTH_PSK | WPA2_AUTH_PSK).to_le_bytes(), 0)?;
            let r = self.ioctl(WLC_SET_WSEC_PMK, true, &k, 0);
            xor_zero(&mut k);
            r?;
        } else {
            self.ioctl(WLC_SET_WSEC, true, &WSEC_NONE.to_le_bytes(), 0)?;
            self.ioctl(WLC_SET_VAR, true, &bsscfg_iovar("sup_wpa", 0, 0), 0)?;
            self.ioctl(WLC_SET_WPA_AUTH, true, &WPA_AUTH_DISABLED.to_le_bytes(), 0)?;
        }
        self.cur_ssid = ssid.to_vec();
        self.cur = None;
        let now = self.now();
        self.conn.start_join(now, secured);
        self.last_fail = None;
        if let Err(e) = self.ioctl(WLC_SET_SSID, true, &ssid_arg, 0) {
            self.conn.disconnect();
            return Err(e);
        }
        Ok(())
    }

    pub fn disconnect(&mut self) -> Result<(), Error> {
        if !self.up {
            return Err(Error::State);
        }
        self.plan.clear();
        let r = self.ioctl(WLC_DISASSOC, true, &[], 0).map(|_| ());
        self.conn.disconnect();
        self.cur = None;
        self.cur_ssid.clear();
        // the firmware answers with link-down events: let them be consumed
        let _ = self.drain();
        r
    }

    pub fn run(&mut self, c: &Command) -> Result<(), Error> {
        match c {
            Command::Scan => self.start_scan(),
            Command::Connect { ssid, pass, country } => self.connect(ssid, pass.as_deref(), country.as_deref()),
            Command::Disconnect => self.disconnect(),
            Command::Band(b) => self.set_band(*b),
            Command::Country(c) => self.set_country(c),
        }
    }

    // ---- data path -----------------------------------------------------------------------------------------------

    pub fn connected(&self) -> bool {
        self.conn.state == State::Connected
    }

    /// Send one Ethernet frame (needs a link and an SDPCM credit).
    pub fn send_eth(&mut self, eth: &[u8]) -> Result<(), Error> {
        if !self.connected() {
            return Err(Error::State);
        }
        if eth.len() < 14 || eth.len() > 1600 {
            return Err(Error::Invalid);
        }
        if !have_credit(self.tx_seq, self.tx_max) {
            self.drain()?;
            if !have_credit(self.tx_seq, self.tx_max) {
                return Err(Error::NoCredit);
            }
        }
        let mut f = data_frame(self.tx_seq, 0, eth);
        self.tx_frames += 1;
        self.send_frame_raw(&mut f)
    }

    pub fn recv_eth(&mut self) -> Option<Vec<u8>> {
        self.rx_data.pop_front()
    }

    // ---- report --------------------------------------------------------------------------------------------------

    /// The text of /proc/net/wifi: link state, then one line per scan result.
    pub fn report(&self) -> String {
        let mut s = String::new();
        let m = self.mac;
        let _ = writeln!(s, "state: {}", self.conn.state.name());
        if let Some(r) = self.last_fail {
            let _ = writeln!(s, "failure: {:?}", r);
        }
        let _ = writeln!(s, "mac: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
        let _ = writeln!(s, "country: {}", self.rules.code);
        let _ = writeln!(s, "band: {}", self.band.name());
        if let Some(c) = &self.info {
            let _ = writeln!(s, "chip: {:#x} rev {}", c.id, c.rev);
        }
        if self.connected() {
            let ssid: String = self.cur_ssid.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
            match &self.cur {
                Some(b) => {
                    let _ = writeln!(s, "link: up ssid {} channel {} band {} rssi {}", ssid, b.channel, if b.band == Band::Ghz5 { "5GHz" } else { "2.4GHz" }, b.rssi);
                }
                None => {
                    let _ = writeln!(s, "link: up ssid {}", ssid);
                }
            }
        } else {
            let _ = writeln!(s, "link: down");
        }
        let _ = writeln!(s, "tx_frames: {}\nrx_frames: {}\nbad_frames: {}\nrx_dropped: {}", self.tx_frames, self.rx_frames, self.bad_frames, self.rx_dropped);
        let _ = writeln!(s, "scan: {} result(s)", self.scans.list.len());
        let _ = writeln!(s, "# ssid bssid channel band rssi security");
        for b in &self.scans.list {
            let a = b.bssid;
            let _ = writeln!(
                s,
                "{} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {} {} {} {}",
                if b.ssid.is_empty() { String::from("<hidden>") } else { b.ssid_text().replace(' ', "_") },
                a[0], a[1], a[2], a[3], a[4], a[5], b.channel, if b.band == Band::Ghz5 { "5GHz" } else { "2.4GHz" }, b.rssi, b.security.label()
            );
        }
        s
    }
}
