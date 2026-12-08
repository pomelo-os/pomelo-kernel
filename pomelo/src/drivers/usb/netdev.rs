// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! USB Ethernet adapters as `Nic`s: CDC-ECM, RNDIS (QEMU's `usb-net` offers both, RNDIS first)
//! and CDC-NCM (no emulation available: unit-tested wire format only).
//!
//! Frames arrive through a continuous bulk-IN reader with several page-sized buffers posted:
//! a transfer ends at a short packet, so each completion is one frame (ECM), one or more RNDIS
//! messages, or one NTB.  Sending is a synchronous bulk-OUT transfer.  `receive` also drains the
//! controller's events itself, so the network stack does not depend on the 100 Hz USB poll.

use super::netproto::*;
use super::xhci::{delay_ms, Xhci};
use super::{with_ctrl, Class, DevInfo, IfaceInfo, SlotId};
use crate::drivers::net::{self, Nic, NicStats, MAX_FRAME};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

const RX_QUEUE_MAX: usize = 256;
const RX_BUFFERS: usize = 8;
const RX_BUF_BYTES: usize = 4096;
const TX_TIMEOUT_MS: u64 = 1000;
const RNDIS_REPLY_MAX: usize = 1025;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Ecm,
    Rndis,
    Ncm,
}

pub struct UsbNic {
    name: String,
    mac: [u8; 6],
    kind: Kind,
    ctrl: u8,
    slot: SlotId,
    comm_iface: u8,
    bulk_in_dci: usize,
    int_dci: usize,
    bulk_out: u8,
    out_mps: usize,
    ntb: Option<NtbParams>,
    seq: AtomicU16,
    rx: Spinlock<VecDeque<Vec<u8>>>,
    link: AtomicBool,
    gone: AtomicBool,
    tx_frames: AtomicU64,
    tx_bytes: AtomicU64,
    tx_dropped: AtomicU64,
    rx_frames: AtomicU64,
    rx_bytes: AtomicU64,
    rx_dropped: AtomicU64,
}

/// Preferred flavour when a device offers both (`usb.net=ecm`); RNDIS otherwise (config order).
fn find_data_iface<'a>(info: &'a DevInfo, funcs: &CdcFuncs, comm: u8) -> Option<(u8, &'a IfaceInfo)> {
    let number = funcs
        .union_slaves
        .iter()
        .copied()
        .find(|n| info.interfaces.iter().any(|i| i.number == *n && i.class == 0x0a))
        .or_else(|| info.interfaces.iter().find(|i| i.class == 0x0a && i.number != comm).map(|i| i.number))?;
    // The alternate setting that carries the bulk endpoints (0 for RNDIS, 1 for ECM/NCM).
    let alt = info.interfaces.iter().filter(|i| i.number == number && i.eps.iter().any(|e| e.attrs & 3 == 2)).min_by_key(|i| i.alt)?;
    Some((number, alt))
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    let kind = match (iface.class, iface.subclass, iface.proto) {
        (2, 6, _) => Kind::Ecm,
        (2, 13, _) => Kind::Ncm,
        (2, 2, 0xff) | (0xe0, 1, 3) => Kind::Rndis,
        _ => return None,
    };
    match try_bind(hc, id, info, iface, kind) {
        Ok(c) => Some(c),
        Err(why) => {
            println!("usb: network interface {} of \"{}\" not used: {}", iface.number, info.product, why);
            None
        }
    }
}

fn try_bind(hc: &mut Xhci, id: SlotId, info: &DevInfo, iface: &IfaceInfo, kind: Kind) -> Result<Arc<dyn Class>, &'static str> {
    let funcs = parse_cdc_funcs(&info.cfg_raw, iface.number);
    let (data_num, data_alt) = find_data_iface(info, &funcs, iface.number).ok_or("no data interface with bulk endpoints")?;
    let bulk_in = data_alt.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 != 0).ok_or("no bulk IN")?;
    let bulk_out = data_alt.eps.iter().find(|e| e.attrs & 3 == 2 && e.addr & 0x80 == 0).ok_or("no bulk OUT")?;
    let int_ep = iface.eps.iter().find(|e| e.attrs & 3 == 3 && e.addr & 0x80 != 0).map(|e| e.addr);
    let (comm, out_mps) = (iface.number, bulk_out.mps as usize);
    if out_mps == 0 {
        return Err("bulk OUT endpoint without packet size");
    }

    // Per-flavour bring-up; any failure leaves the device alone (usbfs can still use it).
    let mut ntb = None;
    let mac = match kind {
        Kind::Ecm | Kind::Ncm => {
            if kind == Kind::Ncm {
                let mut p = [0u8; 28];
                let n = hc.control(id, 0xa1, 0x80, 0, comm as u16, &mut p).map_err(|_| "GET_NTB_PARAMETERS failed")?;
                let mut params = NtbParams::parse(&p[..n]).ok_or("unusable NTB parameters")?;
                // Ask for NTBs that fit one receive buffer.
                let want = (RX_BUF_BYTES as u32).min(params.in_max);
                let mut sz = [0u8; 4];
                sz.copy_from_slice(&want.to_le_bytes());
                hc.control(id, 0x21, 0x86, 0, comm as u16, &mut sz).map_err(|_| "SET_NTB_INPUT_SIZE failed")?;
                params.in_max = want;
                ntb = Some(params);
            }
            let mac_str = funcs.mac_index.map(|i| hc.read_string(id, i)).unwrap_or_default();
            let mac = parse_mac_hex(&mac_str).ok_or("no valid MAC address string")?;
            if data_alt.alt != 0 {
                hc.set_interface(id, data_num, data_alt.alt).map_err(|_| "SET_INTERFACE failed")?;
            }
            // directed + broadcast + multicast; a device that stalls this keeps its default filter
            let _ = hc.control(id, 0x21, 0x43, 0x001c, comm as u16, &mut []);
            mac
        }
        Kind::Rndis => rndis_setup(hc, id, comm).ok_or("RNDIS initialisation failed")?,
    };

    let nic = Arc::new(UsbNic {
        name: net::next_name(),
        mac,
        kind,
        ctrl: hc.index,
        slot: id,
        comm_iface: comm,
        bulk_in_dci: super::xhci::dci(bulk_in.addr),
        int_dci: int_ep.map_or(usize::MAX, super::xhci::dci),
        bulk_out: bulk_out.addr,
        out_mps,
        ntb,
        seq: AtomicU16::new(0),
        rx: Spinlock::new(VecDeque::new()),
        link: AtomicBool::new(true),
        gone: AtomicBool::new(false),
        tx_frames: AtomicU64::new(0),
        tx_bytes: AtomicU64::new(0),
        tx_dropped: AtomicU64::new(0),
        rx_frames: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        rx_dropped: AtomicU64::new(0),
    });
    hc.start_continuous_ex(id, bulk_in.addr, nic.clone(), RX_BUF_BYTES, RX_BUFFERS).map_err(|_| "cannot start the receive pipe")?;
    if let Some(ep) = int_ep {
        let _ = hc.start_continuous(id, ep, nic.clone());
    }
    println!(
        "usb: {} \"{}\" -> {} mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        match kind {
            Kind::Ecm => "CDC-ECM",
            Kind::Rndis => "RNDIS",
            Kind::Ncm => "CDC-NCM",
        },
        info.product,
        nic.name,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );
    net::register(nic.clone());
    Ok(nic)
}

// ---------------------------------------------------------------------------
// RNDIS control channel.
// ---------------------------------------------------------------------------

/// Send one encapsulated command and wait for its completion by polling (the interrupt
/// endpoint's "response available" notification is only a hint).
fn rndis_command(hc: &mut Xhci, id: SlotId, comm: u8, msg: &mut Vec<u8>, req: u32, expect: u32) -> Result<(u32, Vec<u8>, u32), Errno> {
    hc.control(id, 0x21, 0, 0, comm as u16, msg)?;
    let mut buf = alloc::vec![0u8; RNDIS_REPLY_MAX];
    for _ in 0..50 {
        match hc.control(id, 0xa1, 1, 0, comm as u16, &mut buf) {
            Ok(n) if n >= 12 => {
                if let Some(r) = rndis_parse_reply(&buf[..n]) {
                    if r.msg_type == RNDIS_KEEPALIVE {
                        let mut k = rndis_keepalive_cmplt(r.req_id);
                        let _ = hc.control(id, 0x21, 0, 0, comm as u16, &mut k);
                    } else if r.msg_type == expect && r.req_id == req {
                        return Ok((r.status, r.info.to_vec(), r.max_transfer));
                    }
                }
            }
            Ok(_) | Err(_) => {}
        }
        delay_ms(10);
    }
    Err(ETIMEDOUT)
}

fn rndis_setup(hc: &mut Xhci, id: SlotId, comm: u8) -> Option<[u8; 6]> {
    let mut m = rndis_init_msg(1, RX_BUF_BYTES as u32);
    let (status, _, _) = rndis_command(hc, id, comm, &mut m, 1, RNDIS_INIT | RNDIS_COMPLETE).ok()?;
    if status != RNDIS_STATUS_SUCCESS {
        return None;
    }
    let mut m = rndis_query_msg(2, OID_802_3_PERMANENT_ADDRESS);
    let (status, info, _) = rndis_command(hc, id, comm, &mut m, 2, RNDIS_QUERY | RNDIS_COMPLETE).ok()?;
    if status != RNDIS_STATUS_SUCCESS || info.len() < 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&info[..6]);
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return None;
    }
    let filter = FILTER_DIRECTED | FILTER_MULTICAST | FILTER_BROADCAST;
    let mut m = rndis_set_msg(3, OID_GEN_CURRENT_PACKET_FILTER, &filter.to_le_bytes());
    let (status, _, _) = rndis_command(hc, id, comm, &mut m, 3, RNDIS_SET | RNDIS_COMPLETE).ok()?;
    if status != RNDIS_STATUS_SUCCESS {
        return None;
    }
    Some(mac)
}

// ---------------------------------------------------------------------------
// Class and Nic.
// ---------------------------------------------------------------------------

impl UsbNic {
    fn push_rx(&self, frame: Vec<u8>) {
        if frame.len() < 14 || frame.len() > MAX_FRAME {
            self.rx_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut q = self.rx.lock();
        if q.len() >= RX_QUEUE_MAX {
            self.rx_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
        q.push_back(frame);
    }

    /// CDC notification: NETWORK_CONNECTION (bmRequestType 0xa1, bNotification 0, wValue 1 = up).
    fn notification(&self, hc: &mut Xhci, d: &[u8]) {
        if d.len() < 8 || d[0] != 0xa1 {
            return;
        }
        match (self.kind, d[1]) {
            (Kind::Ecm | Kind::Ncm, 0) => self.link.store(u16::from_le_bytes([d[2], d[3]]) != 0, Ordering::Relaxed),
            // RESPONSE_AVAILABLE: the only unsolicited message RNDIS devices send is a keepalive.
            (Kind::Rndis, 1) => {
                let mut buf = alloc::vec![0u8; RNDIS_REPLY_MAX];
                if let Ok(n) = hc.control(self.slot, 0xa1, 1, 0, self.comm_iface as u16, &mut buf) {
                    if let Some(r) = rndis_parse_reply(&buf[..n.min(RNDIS_REPLY_MAX)]) {
                        if r.msg_type == RNDIS_KEEPALIVE {
                            let mut k = rndis_keepalive_cmplt(r.req_id);
                            let _ = hc.control(self.slot, 0x21, 0, 0, self.comm_iface as u16, &mut k);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

impl Class for UsbNic {
    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
        self.link.store(false, Ordering::Relaxed);
    }

    fn data(&self, hc: &mut Xhci, _slot: SlotId, dci: usize, data: &[u8]) {
        if dci == self.int_dci {
            self.notification(hc, data);
            return;
        }
        if dci != self.bulk_in_dci || data.is_empty() {
            return; // zero-length packets only terminate transfers
        }
        match self.kind {
            Kind::Ecm => self.push_rx(data.to_vec()),
            Kind::Rndis => {
                let mut frames = Vec::new();
                rndis_unwrap(data, MAX_FRAME, &mut frames);
                if frames.is_empty() {
                    self.rx_dropped.fetch_add(1, Ordering::Relaxed);
                }
                for f in frames {
                    self.push_rx(f);
                }
            }
            Kind::Ncm => {
                let ranges = ncm_parse_ntb16(data);
                if ranges.is_empty() {
                    self.rx_dropped.fetch_add(1, Ordering::Relaxed);
                }
                for (s, e) in ranges {
                    self.push_rx(data[s..e].to_vec());
                }
            }
        }
    }

    fn driver_name(&self) -> &'static str {
        match self.kind {
            Kind::Ecm => "cdc_ether",
            Kind::Rndis => "rndis_host",
            Kind::Ncm => "cdc_ncm",
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl Nic for UsbNic {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&self) -> bool {
        self.link.load(Ordering::Relaxed) && !self.gone.load(Ordering::Relaxed)
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        if self.gone.load(Ordering::Relaxed) || frame.len() < 14 || frame.len() > MAX_FRAME {
            self.tx_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut wire = match self.kind {
            Kind::Ecm => frame.to_vec(),
            Kind::Rndis => rndis_wrap(frame),
            Kind::Ncm => {
                let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                match self.ntb.and_then(|p| ncm_build_ntb16(frame, seq, &p)) {
                    Some(v) => v,
                    None => {
                        self.tx_dropped.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                }
            }
        };
        let ok = with_ctrl(self.ctrl, |hc| {
            hc.bulk(self.slot, self.bulk_out, &mut wire, TX_TIMEOUT_MS)?;
            if wire.len() % self.out_mps == 0 {
                hc.bulk(self.slot, self.bulk_out, &mut [], TX_TIMEOUT_MS)?; // zero-length packet ends the transfer
            }
            Ok::<(), Errno>(())
        })
        .is_some_and(|r| r.is_ok());
        if ok {
            self.tx_frames.fetch_add(1, Ordering::Relaxed);
            self.tx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
        } else {
            self.tx_dropped.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    fn receive(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.rx.lock().is_empty() && !self.gone.load(Ordering::Relaxed) {
            with_ctrl(self.ctrl, |hc| super::dispatch(hc));
        }
        match self.rx.lock().pop_front() {
            Some(f) => {
                out.extend_from_slice(&f);
                true
            }
            None => false,
        }
    }

    fn stats(&self) -> NicStats {
        NicStats {
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            tx_dropped: self.tx_dropped.load(Ordering::Relaxed),
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            rx_dropped: self.rx_dropped.load(Ordering::Relaxed),
        }
    }
}
