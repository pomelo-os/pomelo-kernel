// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Bluetooth controllers on USB (the `btusb` transport) and the HCI socket
//! (`AF_BLUETOOTH`, `BTPROTO_HCI`) that user space talks to them through.
//!
//! USB transport (Bluetooth Core spec, HCI USB transport layer): commands travel as class
//! control requests (`bmRequestType 0x20`, `bRequest 0`), events arrive on the interrupt IN
//! endpoint, ACL data on the bulk endpoints, SCO voice on the isochronous endpoints of the
//! second interface (alternate settings 1..6 pick the bandwidth).  Events and ACL packets can
//! span several USB transfers; `hci_proto::Reassembler` puts them back together.
//!
//! Vendor bring-up (`bt_vendor`): Intel and Realtek controllers need their firmware downloaded
//! from `/lib/firmware` before they work; this runs lazily on the first power-up (HCIDEVUP, MGMT
//! Set Powered, HCI_CHANNEL_USER bind) and once at boot for controllers that are already there.
//! A missing firmware file is a clear message in the boot log and an `ENOENT` for the caller.
//!
//! The socket speaks the BlueZ ABI on four channels: RAW (`HCIGETDEVLIST`, `HCIDEVUP`, ...,
//! `HCI_FILTER`), USER (the whole controller for one process: hcitool-like stacks, `btmon`-free
//! debugging), MONITOR (every packet of every controller, as `btmon` reads it) and CONTROL (the
//! management interface `bluetoothd` uses, see `bt_mgmt`).  L2CAP sockets are in `bt_l2cap`.
//! Not implemented: RFCOMM, BNEP, HIDP, SMP (LE pairing), the LOGGING channel, SCO sockets
//! (SCO packets are carried to HCI sockets only), firmware flows for Broadcom/MediaTek/Qualcomm.
//!
//! NOT TESTED WITH ANY REAL CONTROLLER: only against software models (a scripted controller on
//! usb-redir, see `tools/btmodel.py`, and host-side unit tests).

use super::bt_vendor::{self, BtErr, FwError, Hci, IntelState, SetupInfo, Vendor, Wait, WaitResult};
use super::hci_proto::*;
use super::xhci::Xhci;
use super::{with_ctrl, Class, DevInfo, IfaceInfo, SlotId};
use crate::drivers::Deadline;
use crate::errno::*;
use crate::fs::{File, FileObject, POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use crate::task::{Process, WaitQueue};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

pub const AF_BLUETOOTH: u64 = 31;
pub const BTPROTO_L2CAP: u64 = 0;
const BTPROTO_HCI: u64 = 1;
const SOCK_RAW: u32 = 3;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
pub const HCI_CHANNEL_RAW: u16 = 0;
pub const HCI_CHANNEL_USER: u16 = 1;
pub const HCI_CHANNEL_MONITOR: u16 = 2;
pub const HCI_CHANNEL_CONTROL: u16 = 3;
pub const HCI_DEV_NONE: u16 = 0xffff;
const SOL_HCI: u64 = 0;
const HCI_FILTER: u64 = 2;
pub const MAX_DEVICES: usize = 4;
const EBADFD: Errno = Errno(77);
const EALREADY: Errno = Errno(114);
const RX_QUEUE_MAX: usize = 512;
const CMD_TIMEOUT_MS: u64 = 3000;
/// Largest firmware file accepted (Intel's current images are under 2 MiB).
const FW_MAX: usize = 8 << 20;

const HCIDEVUP: u64 = 0x4004_48c9;
const HCIDEVDOWN: u64 = 0x4004_48ca;
const HCIDEVRESET: u64 = 0x4004_48cb;
const HCIGETDEVLIST: u64 = 0x8004_48d2;
const HCIGETDEVINFO: u64 = 0x8004_48d3;
const HCISETSCAN: u64 = 0x4004_48dd;
const HCIINQUIRY: u64 = 0x8004_48f0;

// btmon's monitor channel opcodes
const MON_NEW_INDEX: u16 = 0;
const MON_DEL_INDEX: u16 = 1;
const MON_COMMAND_PKT: u16 = 2;
const MON_EVENT_PKT: u16 = 3;
const MON_ACL_TX_PKT: u16 = 4;
const MON_ACL_RX_PKT: u16 = 5;
const MON_SCO_TX_PKT: u16 = 6;
const MON_SCO_RX_PKT: u16 = 7;
const MON_OPEN_INDEX: u16 = 8;
const MON_CLOSE_INDEX: u16 = 9;

const ISO_DEPTH: usize = 6;

/// HCI_USER_CHANNEL flag in `Inner::flags` (not exported in `hci_dev_info`).
const FLAG_USER_CHANNEL: u32 = 1 << 31;

#[derive(Clone)]
struct ScoAlt {
    alt: u8,
    ep_in: u8,
    ep_out: u8,
}

#[derive(Default)]
struct Inner {
    info: Info,
    flags: u32,
    events: Option<Reassembler>,
    acl: Option<Reassembler>,
    sco: Option<Reassembler>,
    stat: [u32; 10], // err_rx err_tx cmd_tx evt_rx acl_tx acl_rx sco_tx sco_rx byte_rx byte_tx
    /// Command whose completion `bring_up` / a command wait is waiting for, and the answer.
    pending: Option<(u16, Option<(u8, Vec<u8>)>, bool)>,
    /// Intel vendor-event flags (set up by the vendor flow, cleared by events).
    intel: IntelState,
    setup_done: bool,
    setup_running: bool,
    setup_error: Option<String>,
    hw_info: String,
    /// Open SCO/eSCO connection handles and the voice setting last written.
    sco_links: Vec<u16>,
    voice_setting: u16,
    /// ACL buffers the controller can still take (Number of Completed Packets gives them back).
    acl_credits: i32,
    /// Air coding (voice setting bits 1:0) of the SCO link set up last: 3 = transparent (wideband).
    sco_air: u16,
    sco_alt_want: u8,
    sco_alt_cur: u8,
    sco_rx_ep: u8,
    sco_tx_ep: u8,
    sco_pkt: usize,
    /// HCIINQUIRY in progress: results so far (`struct inquiry_info`, 14 bytes each) and whether it completed.
    inq: Option<(Vec<[u8; 14]>, bool, usize)>,
    /// Commands and ACL packets that reactions inside the event path queued: sent by `flush`.
    outq: VecDeque<(u8, Vec<u8>)>,
}

pub struct HciDev {
    pub id: u16,
    ctrl: u8,
    slot: SlotId,
    intr_dci: usize,
    bulk_dci: usize,
    bulk_out: u8,
    vendor: Vendor,
    quirks: u32,
    vid: u16,
    pid: u16,
    name: String,
    /// (interface number, its alternate settings) of the isochronous interface.
    sco_iface: Option<(u8, Vec<ScoAlt>)>,
    me: Weak<HciDev>,
    inner: Spinlock<Inner>,
    gone: AtomicBool,
}

static DEVICES: Spinlock<Vec<Option<Arc<HciDev>>>> = Spinlock::new(Vec::new());
static SOCKETS: Spinlock<Vec<Weak<HciSocket>>> = Spinlock::new(Vec::new());

pub fn reset() {
    *DEVICES.lock() = Vec::new();
    *SOCKETS.lock() = Vec::new();
    super::bt_l2cap::reset();
    super::bt_mgmt::reset();
}

pub fn devices() -> Vec<Arc<HciDev>> {
    DEVICES.lock().iter().flatten().cloned().collect()
}

pub fn device(id: u64) -> Result<Arc<HciDev>, Errno> {
    DEVICES.lock().get(id as usize).cloned().flatten().ok_or(ENODEV)
}

macro_rules! btlog {
    ($d:expr, $($arg:tt)*) => { println!("bt: hci{}: {}", $d.id, alloc::format!($($arg)*)) };
}

pub fn bind(hc: &mut Xhci, id: SlotId, _gen: u32, info: &DevInfo, iface: &IfaceInfo) -> Option<Arc<dyn Class>> {
    if (iface.class, iface.subclass, iface.proto) != (0xe0, 1, 1) {
        return None;
    }
    let find = |ty: u8, input: bool| iface.eps.iter().find(|e| e.attrs & 3 == ty && (e.addr & 0x80 != 0) == input).map(|e| e.addr);
    let (intr, bulk_in, bulk_out) = (find(3, true)?, find(2, true)?, find(2, false)?);
    let (vendor, quirks) = bt_vendor::classify(info.vid, info.pid);
    // The isochronous interface follows the HCI interface; its alternate settings 1.. carry SCO.
    let sco_iface = if quirks & bt_vendor::quirk::BROKEN_ISOC != 0 {
        None
    } else {
        let n = iface.number + 1;
        let alts: Vec<ScoAlt> = info
            .interfaces
            .iter()
            .filter(|i| i.number == n && i.alt != 0 && (i.class, i.subclass, i.proto) == (0xe0, 1, 1))
            .filter_map(|i| {
                let ei = i.eps.iter().find(|e| e.attrs & 3 == 1 && e.addr & 0x80 != 0)?;
                let eo = i.eps.iter().find(|e| e.attrs & 3 == 1 && e.addr & 0x80 == 0)?;
                Some(ScoAlt { alt: i.alt, ep_in: ei.addr, ep_out: eo.addr })
            })
            .collect();
        (!alts.is_empty()).then_some((n, alts))
    };
    let mut list = DEVICES.lock();
    if list.iter().flatten().count() >= MAX_DEVICES {
        return None;
    }
    let index = list.iter().position(|d| d.is_none()).unwrap_or(list.len());
    let dev = Arc::new_cyclic(|me| HciDev {
        id: index as u16,
        ctrl: hc.index,
        slot: id,
        intr_dci: super::xhci::dci(intr),
        bulk_dci: super::xhci::dci(bulk_in),
        bulk_out,
        vendor,
        quirks,
        vid: info.vid,
        pid: info.pid,
        name: info.product.clone(),
        sco_iface,
        me: me.clone(),
        inner: Spinlock::new(Inner {
            events: Some(Reassembler::new(Stream::Event)),
            acl: Some(Reassembler::new(Stream::Acl)),
            sco: Some(Reassembler::new(Stream::Sco)),
            ..Inner::default()
        }),
        gone: AtomicBool::new(false),
    });
    if hc.start_continuous(id, intr, dev.clone()).is_err() || hc.start_continuous_ex(id, bulk_in, dev.clone(), 1024, 4).is_err() {
        return None;
    }
    if index == list.len() {
        list.push(Some(dev.clone()));
    } else {
        list[index] = Some(dev.clone());
    }
    drop(list);
    println!(
        "usb: Bluetooth controller \"{}\" {:04x}:{:04x} ({}{}) -> hci{}",
        info.product,
        info.vid,
        info.pid,
        vendor.name(),
        if dev.sco_iface.is_some() { ", SCO over isochronous alt settings" } else { "" },
        index
    );
    if matches!(vendor, Vendor::Intel | Vendor::Realtek) && quirks & bt_vendor::quirk::INTEL_BOOT == 0 {
        println!("bt: hci{}: {} controller: firmware is loaded from /lib/firmware/{} when the controller is first opened (uncompressed files; see docs/BLUETOOTH.md)", index, vendor.name(), if vendor == Vendor::Intel { "intel/" } else { "rtl_bt/" });
    } else if quirks & bt_vendor::quirk::SETUP_UNSUPPORTED != 0 {
        println!("bt: hci{}: {} controller: no vendor firmware flow, only a controller that works out of reset is usable", index, vendor.name());
    }
    monitor_send(MON_NEW_INDEX, index as u16, &new_index_payload(&dev));
    super::bt_mgmt::index_added(&dev);
    Some(dev)
}

fn new_index_payload(d: &HciDev) -> Vec<u8> {
    // { type(1: BR/EDR), bus(1: USB), bdaddr(6), name(8) }
    let mut v = alloc::vec![0u8, 1];
    v.extend_from_slice(&d.inner.lock().info.bdaddr);
    let mut name = [0u8; 8];
    let n = alloc::format!("hci{}", d.id);
    name[..n.len().min(7)].copy_from_slice(&n.as_bytes()[..n.len().min(7)]);
    v.extend_from_slice(&name);
    v
}

/// Run the vendor setup of every controller that has not been set up yet (the root file system is
/// there now).  Called once at boot after the disks are mounted, and from the first
/// `socket(AF_BLUETOOTH, ...)`.
pub fn late_setup() {
    for d in devices() {
        let todo = {
            let i = d.inner.lock();
            !i.setup_done && !i.setup_running && i.setup_error.is_none() && i.flags & FLAG_USER_CHANNEL == 0
        };
        if todo {
            let _ = d.run_setup();
        }
    }
}

// ---------------------------------------------------------------------------
// The controller.
// ---------------------------------------------------------------------------

impl HciDev {
    pub fn flags(&self) -> u32 {
        self.inner.lock().flags & !FLAG_USER_CHANNEL
    }

    pub fn is_up(&self) -> bool {
        self.inner.lock().flags & HCI_UP != 0
    }

    pub fn info(&self) -> Info {
        self.inner.lock().info.clone()
    }

    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }

    pub fn display_name(&self) -> &str {
        &self.name
    }

    /// Deliver one packet to every socket that wants it: RAW sockets bound to this controller
    /// whose filter accepts it, USER-channel sockets bound to it, and every MONITOR socket.
    fn broadcast(&self, pkt_type: u8, packet: &[u8], to_host: bool) {
        let socks: Vec<Arc<HciSocket>> = SOCKETS.lock().iter().filter_map(|w| w.upgrade()).collect();
        let mon_op = match (pkt_type, to_host) {
            (PKT_COMMAND, _) => MON_COMMAND_PKT,
            (PKT_EVENT, _) => MON_EVENT_PKT,
            (PKT_ACL, true) => MON_ACL_RX_PKT,
            (PKT_ACL, false) => MON_ACL_TX_PKT,
            (_, true) => MON_SCO_RX_PKT,
            (_, false) => MON_SCO_TX_PKT,
        };
        for s in socks {
            let ch = s.channel.load(Ordering::Relaxed);
            let dev = *s.dev.lock();
            let frame = match ch {
                HCI_CHANNEL_RAW if to_host && dev == Some(self.id) && s.filter.lock().accepts(pkt_type, packet) => Some(typed(pkt_type, packet)),
                HCI_CHANNEL_USER if to_host && dev == Some(self.id) => Some(typed(pkt_type, packet)),
                HCI_CHANNEL_MONITOR => Some(monitor_frame(mon_op, self.id, packet)),
                _ => None,
            };
            if let Some(v) = frame {
                s.push(v);
            }
        }
        crate::fs::notify();
    }

    fn handle_event(&self, ev: &[u8]) {
        let consumed = {
            let mut i = self.inner.lock();
            i.stat[3] += 1;
            i.stat[8] = i.stat[8].wrapping_add(ev.len() as u32);
            if let Some((eop, status, ret)) = parse_command_event(ev) {
                if let Some((op, slot, accept_status)) = i.pending.as_mut() {
                    if *op == eop && slot.is_none() {
                        // Command Status with an error answers a command whose Command Complete never comes;
                        // some commands (Disconnect, Inquiry, Create Connection) answer with a Command Status only.
                        if ev[0] == EVT_COMMAND_COMPLETE || status != 0 || *accept_status {
                            *slot = Some((status, ret.to_vec()));
                        }
                    }
                }
            }
            for (_, n) in parse_num_completed(ev) {
                let cap = i.info.acl_pkts.max(1) as i32;
                i.acl_credits = (i.acl_credits + n as i32).min(cap);
            }
            if let Some((list, done, max)) = i.inq.as_mut() {
                inquiry_collect(list, done, *max, ev);
            }
            let consumed = self.vendor == Vendor::Intel && bt_vendor::intel_recv_event(&mut i.intel, ev);
            if let Some(c) = parse_conn_complete(ev) {
                if c.status == 0 && c.link_type != 1 {
                    if !i.sco_links.contains(&c.handle) {
                        i.sco_links.push(c.handle);
                    }
                    i.sco_alt_want = 0xff; // recompute in flush
                }
            } else if let Some((st, h, _)) = parse_disconn_complete(ev) {
                if st == 0 && i.sco_links.contains(&h) {
                    i.sco_links.retain(|x| *x != h);
                    i.sco_alt_want = 0xff;
                }
            }
            consumed
        };
        if !consumed {
            self.broadcast(PKT_EVENT, ev, true);
            super::bt_mgmt::on_event(self, ev);
            super::bt_l2cap::on_event(self, ev);
        } else {
            self.broadcast(PKT_EVENT, ev, true); // the monitor sees vendor events too; RAW filters hide them
        }
    }

    /// Queue a packet for `flush` (reactions inside the event path must not block on USB).
    pub fn queue(&self, pkt_type: u8, packet: Vec<u8>) {
        self.inner.lock().outq.push_back((pkt_type, packet));
    }

    /// Send what `queue` collected, apply SCO alternate setting changes.  Runs after events were
    /// dispatched, with the controller at hand.
    fn flush(&self, hc: &mut Xhci) {
        loop {
            let Some((ty, pkt)) = self.inner.lock().outq.pop_front() else { break };
            let r = match ty {
                PKT_COMMAND => self.send_command_hc(hc, &pkt),
                PKT_ACL => self.send_acl_hc(hc, &pkt),
                _ => Ok(()),
            };
            if r.is_err() {
                self.inner.lock().stat[1] += 1;
            }
        }
        self.sco_apply(hc);
    }

    fn send_command_hc(&self, hc: &mut Xhci, packet: &[u8]) -> Result<(), Errno> {
        let mut pkt = packet.to_vec();
        hc.control(self.slot, 0x20, 0, 0, 0, &mut pkt)?;
        let mut i = self.inner.lock();
        i.stat[2] += 1;
        i.stat[9] = i.stat[9].wrapping_add(packet.len() as u32);
        drop(i);
        self.broadcast(PKT_COMMAND, packet, false);
        Ok(())
    }

    fn send_acl_hc(&self, hc: &mut Xhci, packet: &[u8]) -> Result<(), Errno> {
        let mut p = packet.to_vec();
        hc.bulk(self.slot, self.bulk_out, &mut p, 2000)?;
        let mut i = self.inner.lock();
        i.stat[4] += 1;
        i.stat[9] = i.stat[9].wrapping_add(packet.len() as u32);
        drop(i);
        self.broadcast(PKT_ACL, packet, false);
        Ok(())
    }

    pub fn send_packet_command(&self, packet: &[u8]) -> Result<(), Errno> {
        if packet.len() >= 5 {
            let op = u16::from_le_bytes([packet[0], packet[1]]);
            let word = |at: usize| packet.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
            // The air coding of a SCO link is chosen when it is set up: Write Voice Setting (applies to
            // Add SCO Connection), Setup Synchronous Connection (voice setting at +10 of the parameters),
            // Accept Synchronous Connection Request (at +16).
            let mut i = self.inner.lock();
            if op == opcode(3, 0x26) {
                i.voice_setting = word(3).unwrap_or(0);
                i.sco_air = i.voice_setting & 3;
            } else if op == opcode(1, 0x07) {
                i.sco_air = i.voice_setting & 3;
            } else if op == opcode(1, 0x28) {
                i.sco_air = word(3 + 10).map_or(0, |v| v & 3);
            } else if op == opcode(1, 0x29) {
                i.sco_air = word(3 + 16).map_or(0, |v| v & 3);
            }
        }
        with_ctrl(self.ctrl, |hc| self.send_command_hc(hc, packet)).ok_or(ENODEV)?
    }

    pub fn send_acl(&self, packet: &[u8]) -> Result<(), Errno> {
        with_ctrl(self.ctrl, |hc| self.send_acl_hc(hc, packet)).ok_or(ENODEV)?
    }

    /// Send an ACL packet once the controller has a free buffer (its credit comes back with Number
    /// of Completed Packets): the path of L2CAP data, which must not overrun the controller.
    pub fn send_acl_credit(&self, packet: &[u8], timeout_ms: u64) -> Result<(), Errno> {
        let mut d = Deadline::after_ms(timeout_ms);
        loop {
            {
                let mut i = self.inner.lock();
                if i.acl_credits > 0 {
                    i.acl_credits -= 1;
                    break;
                }
            }
            if self.is_gone() {
                return Err(ENODEV);
            }
            if d.expired() {
                return Err(ETIMEDOUT);
            }
            with_ctrl(self.ctrl, |hc| super::dispatch(hc));
        }
        self.send_acl(packet)
    }

    fn send_sco(&self, packet: &[u8]) -> Result<(), Errno> {
        let (ep, sent, pkt) = {
            let i = self.inner.lock();
            (i.sco_tx_ep, i.sco_alt_cur, i.sco_pkt.max(1))
        };
        if ep == 0 || sent == 0 {
            return Err(ENOTCONN);
        }
        let mut off = 0usize;
        let mut d = Deadline::after_ms(500);
        while off < packet.len() {
            let r = with_ctrl(self.ctrl, |hc| {
                super::dispatch(hc);
                let n = (packet.len() - off).min(pkt);
                hc.iso_submit(self.slot, ep, &packet[off..off + n]).map(|ok| (ok, n))
            })
            .ok_or(ENODEV)??;
            if r.0 {
                off += r.1;
            } else if d.expired() {
                return Err(EAGAIN);
            }
        }
        let mut i = self.inner.lock();
        i.stat[6] += 1;
        i.stat[9] = i.stat[9].wrapping_add(packet.len() as u32);
        drop(i);
        self.broadcast(PKT_SCO, packet, false);
        Ok(())
    }

    /// Switch the isochronous interface to the alternate setting the open SCO links need.
    fn sco_apply(&self, hc: &mut Xhci) {
        let Some((iface, alts)) = self.sco_iface.as_ref() else { return };
        let (want, cur) = {
            let mut i = self.inner.lock();
            if i.sco_alt_want != 0xff {
                return;
            }
            let transparent = i.sco_air == 3;
            let pcm16 = i.voice_setting & 0x0020 != 0;
            let count = i.sco_links.len();
            let want = bt_vendor::sco_alt(count, transparent, pcm16, self.quirks, i.info.sco_mtu as u16, |a| alts.iter().any(|x| x.alt == a));
            let want = if want != 0 && !alts.iter().any(|x| x.alt == want) { alts.iter().map(|x| x.alt).max().unwrap_or(0).min(want) } else { want };
            i.sco_alt_want = want;
            (want, i.sco_alt_cur)
        };
        if want == cur {
            return;
        }
        if let Some(old) = alts.iter().find(|a| a.alt == cur) {
            hc.iso_stop(self.slot, old.ep_in);
            hc.iso_stop(self.slot, old.ep_out);
        }
        let (mut rx, mut tx, mut pkt) = (0u8, 0u8, 0usize);
        let ok = (|| -> Result<(), Errno> {
            hc.set_interface(self.slot, *iface, want)?;
            if let Some(a) = alts.iter().find(|a| a.alt == want) {
                let owner: Arc<dyn Class> = self.me.upgrade().ok_or(ENODEV)?;
                hc.iso_start(self.slot, a.ep_in, owner.clone(), ISO_DEPTH)?;
                pkt = hc.iso_start(self.slot, a.ep_out, owner, ISO_DEPTH)?;
                rx = a.ep_in;
                tx = a.ep_out;
            }
            Ok(())
        })();
        let mut i = self.inner.lock();
        match ok {
            Ok(()) => {
                i.sco_alt_cur = want;
                i.sco_rx_ep = rx;
                i.sco_tx_ep = tx;
                i.sco_pkt = pkt;
                i.sco.as_mut().map(|r| r.reset());
            }
            Err(e) => {
                i.sco_alt_cur = 0;
                i.sco_rx_ep = 0;
                i.sco_tx_ep = 0;
                i.sco_pkt = 0;
                drop(i);
                btlog!(self, "cannot set isochronous alternate setting {want}: errno {}", e.0);
            }
        }
    }

    /// Send a command and wait for its Command Complete: (status, return parameters).
    pub fn command(&self, op: u16, params: &[u8]) -> Result<(u8, Vec<u8>), Errno> {
        self.command_t(op, params, CMD_TIMEOUT_MS)
    }

    pub fn command_t(&self, op: u16, params: &[u8], timeout_ms: u64) -> Result<(u8, Vec<u8>), Errno> {
        self.command_x(op, params, timeout_ms, false)
    }

    /// Send a command that is answered by a Command Status event (Inquiry, Create Connection,
    /// Disconnect, Authentication Requested, LE Create Connection): returns the status.
    pub fn command_status(&self, op: u16, params: &[u8]) -> Result<u8, Errno> {
        self.command_x(op, params, CMD_TIMEOUT_MS, true).map(|r| r.0)
    }

    /// Read the controller's address, buffer sizes and features without the Reset of a power-up
    /// (management wants them while the controller is still down).
    pub fn probe_info(&self) {
        if self.run_setup().is_err() {
            return;
        }
        let mut info = Info::default();
        for op in [OP_READ_LOCAL_VERSION, OP_READ_BD_ADDR, OP_READ_BUFFER_SIZE, OP_READ_LOCAL_FEATURES] {
            match self.command(op, &[]) {
                Ok((0, ret)) if apply_reply(&mut info, op, &ret) => {}
                _ => return,
            }
        }
        let mut i = self.inner.lock();
        if i.flags & HCI_UP == 0 {
            i.info = info;
        }
    }

    fn command_x(&self, op: u16, params: &[u8], timeout_ms: u64, accept_status: bool) -> Result<(u8, Vec<u8>), Errno> {
        if self.is_gone() {
            return Err(ENODEV);
        }
        self.inner.lock().pending = Some((op, None, accept_status));
        if let Err(e) = self.send_packet_command(&command_packet(op, params)) {
            self.inner.lock().pending = None;
            return Err(e);
        }
        let mut d = Deadline::after_ms(timeout_ms);
        loop {
            with_ctrl(self.ctrl, |hc| super::dispatch(hc));
            if let Some((_, Some(r), _)) = self.inner.lock().pending.take_if(|p| p.1.is_some()) {
                return Ok(r);
            }
            if self.is_gone() {
                self.inner.lock().pending = None;
                return Err(ENODEV);
            }
            if d.expired() {
                self.inner.lock().pending = None;
                return Err(ETIMEDOUT);
            }
        }
    }

    /// Vendor firmware flow, once per controller (a failure is retried at the next open).
    fn run_setup(&self) -> Result<(), Errno> {
        {
            let mut i = self.inner.lock();
            if i.setup_done {
                return Ok(());
            }
            if i.setup_running {
                return Err(EBUSY);
            }
            i.setup_running = true;
        }
        let mut h = KHci { dev: self, st: IntelState::default() };
        let r = bt_vendor::setup(&mut h, self.vendor, self.quirks);
        let mut i = self.inner.lock();
        i.setup_running = false;
        match r {
            Ok(info) => {
                i.setup_done = true;
                i.setup_error = None;
                if let Some(SetupInfo { hw_info, firmware_loaded, .. }) = info {
                    i.hw_info = hw_info.clone();
                    drop(i);
                    btlog!(self, "{} setup done{}", hw_info, if firmware_loaded { ", firmware loaded" } else { "" });
                }
                Ok(())
            }
            Err(e) => {
                let en = match &e {
                    BtErr::FwMissing(_) => ENOENT,
                    BtErr::Timeout => ETIMEDOUT,
                    BtErr::NoDevice => ENODEV,
                    BtErr::Unsupported(_) => EOPNOTSUPP,
                    BtErr::FwInvalid(_) => EBADF,
                    _ => EIO,
                };
                i.setup_error = Some(alloc::format!("{e}"));
                drop(i);
                btlog!(self, "setup failed: {} (will retry when the controller is opened again)", e);
                Err(en)
            }
        }
    }

    pub fn power_on(&self) -> Result<(), Errno> {
        self.bring_up()
    }

    pub fn power_off(&self) -> Result<(), Errno> {
        self.bring_down()
    }

    fn bring_up(&self) -> Result<(), Errno> {
        {
            let i = self.inner.lock();
            if i.flags & FLAG_USER_CHANNEL != 0 {
                return Err(EBUSY);
            }
            if i.flags & HCI_UP != 0 {
                return Err(EALREADY);
            }
        }
        self.run_setup()?;
        {
            let mut i = self.inner.lock();
            i.flags = HCI_INIT;
            i.info = Info::default();
        }
        let r = (|| {
            for op in INIT_SEQUENCE {
                let (status, ret) = self.command(op, &[])?;
                let mut i = self.inner.lock();
                if status != 0 || !apply_reply(&mut i.info, op, &ret) {
                    return Err(EIO);
                }
            }
            Ok(())
        })();
        {
            let mut i = self.inner.lock();
            i.flags = if r.is_ok() { HCI_UP | HCI_RUNNING } else { 0 };
            i.acl_credits = i.info.acl_pkts as i32;
        }
        if r.is_ok() {
            monitor_send(MON_OPEN_INDEX, self.id, &[]);
            super::bt_mgmt::powered(self, true);
        }
        r
    }

    fn bring_down(&self) -> Result<(), Errno> {
        {
            let i = self.inner.lock();
            if i.flags & FLAG_USER_CHANNEL != 0 {
                return Err(EBUSY);
            }
            if i.flags & HCI_UP == 0 {
                return Err(ENETDOWN);
            }
        }
        if self.quirks & bt_vendor::quirk::RESET_ON_CLOSE != 0 {
            let _ = self.command(OP_RESET, &[]); // Realtek firmware crashes without it
        }
        self.inner.lock().flags = 0;
        super::bt_l2cap::dev_down(self);
        monitor_send(MON_CLOSE_INDEX, self.id, &[]);
        super::bt_mgmt::powered(self, false);
        Ok(())
    }
}

impl Class for HciDev {
    fn heavy(&self) -> bool {
        true // events lead to commands (firmware download, pairing flows): control and bulk transfers
    }

    fn removed(&self) {
        self.gone.store(true, Ordering::Relaxed);
        self.inner.lock().flags = 0;
        for d in DEVICES.lock().iter_mut() {
            if d.as_ref().is_some_and(|x| core::ptr::eq(Arc::as_ptr(x), self)) {
                *d = None;
            }
        }
        monitor_send(MON_DEL_INDEX, self.id, &new_index_payload(self));
        super::bt_l2cap::dev_removed(self);
        super::bt_mgmt::index_removed(self);
        for s in SOCKETS.lock().iter().filter_map(|w| w.upgrade()) {
            s.wq.wake_all();
        }
        crate::fs::notify();
        btlog!(self, "controller removed");
    }

    fn data(&self, _hc: &mut Xhci, _slot: SlotId, dci: usize, data: &[u8]) {
        if dci == self.intr_dci {
            let evs = self.inner.lock().events.as_mut().map(|r| r.feed(data)).unwrap_or_default();
            for e in evs {
                self.handle_event(&e);
            }
        } else if dci == self.bulk_dci {
            let pkts = self.inner.lock().acl.as_mut().map(|r| r.feed(data)).unwrap_or_default();
            for p in pkts {
                {
                    let mut i = self.inner.lock();
                    i.stat[5] += 1;
                    i.stat[8] = i.stat[8].wrapping_add(p.len() as u32);
                }
                self.broadcast(PKT_ACL, &p, true);
                super::bt_l2cap::on_acl(self, &p);
            }
        } else {
            // isochronous IN: SCO data in packets of the alternate setting's size
            let rx = self.inner.lock().sco_rx_ep;
            if rx != 0 && dci == super::xhci::dci(rx) {
                let pkts = self.inner.lock().sco.as_mut().map(|r| r.feed(data)).unwrap_or_default();
                for p in pkts {
                    {
                        let mut i = self.inner.lock();
                        i.stat[7] += 1;
                        i.stat[8] = i.stat[8].wrapping_add(p.len() as u32);
                    }
                    self.broadcast(PKT_SCO, &p, true);
                }
            }
        }
    }

    fn driver_name(&self) -> &'static str {
        "btusb"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Fold an inquiry event into the HCIINQUIRY result list (`struct inquiry_info`: bdaddr, pscan rep
/// mode, pscan period mode, pscan mode, class of device, clock offset).
fn inquiry_collect(list: &mut Vec<[u8; 14]>, done: &mut bool, max: usize, ev: &[u8]) {
    if ev.len() < 3 || ev[1] as usize + 2 != ev.len() {
        return;
    }
    let p = &ev[2..];
    let mut add = |bd: &[u8], rep: u8, period: u8, class: &[u8], clock: &[u8]| {
        if list.len() < max && !list.iter().any(|r| r[..6] == bd[..6]) {
            let mut r = [0u8; 14];
            r[..6].copy_from_slice(&bd[..6]);
            r[6] = rep;
            r[7] = period;
            r[8] = 0;
            r[9..12].copy_from_slice(&class[..3]);
            r[12..14].copy_from_slice(&clock[..2]);
            list.push(r);
        }
    };
    match ev[0] {
        0x01 => *done = true,
        0x02 => {
            for i in 0..(p[0] as usize).min((p.len() - 1) / 14) {
                let r = &p[1 + 14 * i..];
                add(&r[..6], r[6], r[7], &r[9..12], &r[12..14]);
            }
        }
        0x22 => {
            for i in 0..(p[0] as usize).min((p.len() - 1) / 14) {
                let r = &p[1 + 14 * i..];
                add(&r[..6], r[6], r[7], &r[8..11], &r[11..13]);
            }
        }
        0x2f if p.len() >= 16 && p[0] >= 1 => {
            let r = &p[1..];
            add(&r[..6], r[6], 0, &r[8..11], &r[11..13]);
        }
        _ => {}
    }
}

/// Called by the USB core after it dispatched the notes of controller `hc`: send what the event
/// path queued and apply pending SCO alternate-setting changes.
/// Does a Bluetooth controller on xHCI `ctrl` have something to send (needs the worker, not the tick)?
pub fn wants_flush(ctrl: u8) -> bool {
    let Some(devs) = DEVICES.try_lock() else { return false };
    devs.iter().flatten().filter(|d| d.ctrl == ctrl).any(|d| match d.inner.try_lock() {
        Some(i) => !i.outq.is_empty() || i.sco_alt_want == 0xff,
        None => false,
    })
}

pub fn after_dispatch(hc: &mut Xhci) {
    let devs: Vec<Arc<HciDev>> = DEVICES.lock().iter().flatten().filter(|d| d.ctrl == hc.index).cloned().collect();
    for d in devs {
        let need = {
            let i = d.inner.lock();
            !i.outq.is_empty() || i.sco_alt_want == 0xff
        };
        if need {
            d.flush(hc);
        }
    }
}

// ---------------------------------------------------------------------------
// The vendor flows' view of a controller.
// ---------------------------------------------------------------------------

struct KHci<'a> {
    dev: &'a HciDev,
    st: IntelState,
}

impl KHci<'_> {
    fn pull(&mut self) {
        self.st = self.dev.inner.lock().intel;
    }
    fn push(&mut self) {
        self.dev.inner.lock().intel = self.st;
    }
}

impl Hci for KHci<'_> {
    fn cmd(&mut self, op: u16, params: &[u8], timeout_ms: u64) -> Result<Vec<u8>, BtErr> {
        self.push();
        let r = self.dev.command_t(op, params, timeout_ms);
        self.pull();
        match r {
            Ok((0, d)) => Ok(d),
            Ok((s, _)) => Err(BtErr::Status(s)),
            Err(e) if e == ETIMEDOUT => Err(BtErr::Timeout),
            Err(e) if e == ENODEV => Err(BtErr::NoDevice),
            Err(_) => Err(BtErr::Failed(String::from("USB transfer failed"))),
        }
    }

    fn cmd_nowait(&mut self, op: u16, params: &[u8]) -> Result<(), BtErr> {
        self.dev.send_packet_command(&command_packet(op, params)).map_err(|e| if e == ENODEV { BtErr::NoDevice } else { BtErr::Failed(String::from("USB transfer failed")) })
    }

    fn wait(&mut self, what: Wait, timeout_ms: u64) -> WaitResult {
        self.push();
        let mut d = Deadline::after_ms(timeout_ms);
        loop {
            with_ctrl(self.dev.ctrl, |hc| super::dispatch(hc));
            let st = self.dev.inner.lock().intel;
            let pending = match what {
                Wait::Downloaded => st.downloading,
                Wait::Booted => st.booting,
            };
            if !pending {
                self.pull();
                return WaitResult::Done;
            }
            if self.dev.is_gone() {
                self.pull();
                return WaitResult::Gone;
            }
            if d.expired() {
                self.pull();
                return WaitResult::TimedOut;
            }
        }
    }

    fn intel(&mut self) -> &mut IntelState {
        &mut self.st
    }

    fn firmware(&mut self, name: &str) -> Result<Vec<u8>, FwError> {
        match crate::drivers::firmware::request_max(name, FW_MAX) {
            Ok(d) => Ok(d),
            Err(crate::drivers::firmware::FwError::NotFound) => {
                if crate::drivers::firmware::exists(&alloc::format!("{name}.zst")) {
                    btlog!(self.dev, "found {name}.zst but not {name}: the kernel has no zstd decoder, run `zstd -d` on it");
                }
                Err(FwError::NotFound)
            }
            Err(_) => Err(FwError::Bad),
        }
    }

    fn delay_ms(&mut self, ms: u64) {
        let mut d = Deadline::after_ms(ms);
        while !d.expired() {
            with_ctrl(self.dev.ctrl, |hc| super::dispatch(hc));
        }
    }

    fn log(&mut self, msg: &str) {
        btlog!(self.dev, "{}", msg);
    }
}

// ---------------------------------------------------------------------------
// Monitor channel framing.
// ---------------------------------------------------------------------------

fn typed(pkt_type: u8, packet: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + packet.len());
    v.push(pkt_type);
    v.extend_from_slice(packet);
    v
}

fn monitor_frame(op: u16, index: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(6 + data.len());
    v.extend_from_slice(&op.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

fn monitor_send(op: u16, index: u16, data: &[u8]) {
    let socks: Vec<Arc<HciSocket>> = SOCKETS.lock().iter().filter_map(|w| w.upgrade()).collect();
    for s in socks.iter().filter(|s| s.channel.load(Ordering::Relaxed) == HCI_CHANNEL_MONITOR) {
        s.push(monitor_frame(op, index, data));
    }
}

/// Queue a management frame for the CONTROL socket identified by its address (None if it is gone).
pub(super) fn control_send_to(sock: usize, frame: Vec<u8>) {
    let socks: Vec<Arc<HciSocket>> = SOCKETS.lock().iter().filter_map(|w| w.upgrade()).collect();
    if let Some(s) = socks.iter().find(|s| Arc::as_ptr(s) as usize == sock && s.channel.load(Ordering::Relaxed) == HCI_CHANNEL_CONTROL) {
        s.push(frame);
    }
}

/// Queue a management frame for every CONTROL socket (`only`: None = all).
pub(super) fn control_broadcast(frame: &[u8], skip: Option<*const HciSocket>) {
    let socks: Vec<Arc<HciSocket>> = SOCKETS.lock().iter().filter_map(|w| w.upgrade()).collect();
    for s in socks.iter().filter(|s| s.channel.load(Ordering::Relaxed) == HCI_CHANNEL_CONTROL && skip != Some(Arc::as_ptr(s))) {
        s.push(frame.to_vec());
    }
}

// ---------------------------------------------------------------------------
// The socket.
// ---------------------------------------------------------------------------

pub struct HciSocket {
    dev: Spinlock<Option<u16>>,
    channel: AtomicU16,
    filter: Spinlock<Filter>,
    rx: Spinlock<VecDeque<Vec<u8>>>,
    wq: WaitQueue,
    /// This socket owns the controller (HCI_CHANNEL_USER).
    owns: AtomicBool,
}

impl HciSocket {
    fn push(&self, v: Vec<u8>) {
        let mut q = self.rx.lock();
        if q.len() < RX_QUEUE_MAX {
            q.push_back(v);
        }
        drop(q);
        self.wq.wake_all();
    }

    pub(super) fn push_frame(&self, v: Vec<u8>) {
        self.push(v)
    }

    pub(super) fn bound_dev(&self) -> Option<u16> {
        *self.dev.lock()
    }
}

impl Drop for HciSocket {
    fn drop(&mut self) {
        if self.owns.swap(false, Ordering::Relaxed) {
            if let Some(d) = self.dev.lock().and_then(|id| device(id as u64).ok()) {
                d.inner.lock().flags = 0;
                monitor_send(MON_CLOSE_INDEX, d.id, &[]);
                super::bt_mgmt::user_channel_released(&d);
            }
        }
    }
}

pub fn sys_socket(p: &Process, type_flags: u64, protocol: u64) -> Result<u64, Errno> {
    late_setup();
    let ty = (type_flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32;
    if protocol == BTPROTO_L2CAP {
        return super::bt_l2cap::sys_socket(p, type_flags);
    }
    if ty != SOCK_RAW {
        return Err(ESOCKTNOSUPPORT);
    }
    if protocol != BTPROTO_HCI {
        return Err(EPROTONOSUPPORT);
    }
    let sock = Arc::new(HciSocket { dev: Spinlock::new(None), channel: AtomicU16::new(HCI_CHANNEL_RAW), filter: Spinlock::new(Filter::default()), rx: Spinlock::new(VecDeque::new()), wq: WaitQueue::new(), owns: AtomicBool::new(false) });
    {
        let mut list = SOCKETS.lock();
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(&sock));
    }
    let flags = if type_flags & SOCK_NONBLOCK != 0 { crate::fs::O_NONBLOCK } else { 0 };
    p.files.lock().install(File::object(sock, flags), type_flags & SOCK_CLOEXEC != 0, 0).map(|fd| fd as u64)
}

/// `bind(fd, struct sockaddr_hci)`.
pub fn sys_bind(p: &Process, s: &HciSocket, addr: u64, len: u64) -> Result<u64, Errno> {
    use crate::syscall::uread;
    let mut raw = [0u8; 6];
    if len < 6 {
        return Err(EINVAL);
    }
    uread(p, addr, &mut raw)?;
    let (family, dev, channel) = (u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[2], raw[3]]), u16::from_le_bytes([raw[4], raw[5]]));
    if family as u64 != AF_BLUETOOTH {
        return Err(EINVAL);
    }
    if s.dev.lock().is_some() || s.channel.load(Ordering::Relaxed) != HCI_CHANNEL_RAW && s.owns.load(Ordering::Relaxed) {
        return Err(EINVAL);
    }
    match channel {
        HCI_CHANNEL_RAW => {
            if dev != HCI_DEV_NONE && DEVICES.lock().get(dev as usize).and_then(|d| d.as_ref()).is_none() {
                return Err(ENODEV);
            }
            *s.dev.lock() = (dev != HCI_DEV_NONE).then_some(dev);
        }
        HCI_CHANNEL_USER => {
            // The whole controller for this socket: it must be down and unclaimed; no init is run.
            if dev == HCI_DEV_NONE {
                return Err(EINVAL);
            }
            let d = device(dev as u64)?;
            {
                let i = d.inner.lock();
                if i.flags != 0 {
                    return Err(EBUSY);
                }
            }
            d.run_setup()?;
            {
                let mut i = d.inner.lock();
                if i.flags != 0 {
                    return Err(EBUSY);
                }
                i.flags = HCI_UP | HCI_RUNNING | FLAG_USER_CHANNEL;
            }
            super::bt_mgmt::user_channel_claimed(&d);
            monitor_send(MON_OPEN_INDEX, d.id, &[]);
            s.owns.store(true, Ordering::Relaxed);
            s.channel.store(HCI_CHANNEL_USER, Ordering::Relaxed);
            *s.dev.lock() = Some(dev);
        }
        HCI_CHANNEL_MONITOR | HCI_CHANNEL_CONTROL => {
            if dev != HCI_DEV_NONE {
                return Err(EINVAL);
            }
            s.channel.store(channel, Ordering::Relaxed);
            *s.dev.lock() = None;
            if channel == HCI_CHANNEL_MONITOR {
                // btmon expects the existing controllers announced when it binds
                for d in devices() {
                    s.push(monitor_frame(MON_NEW_INDEX, d.id, &new_index_payload(&d)));
                    if d.is_up() {
                        s.push(monitor_frame(MON_OPEN_INDEX, d.id, &[]));
                    }
                }
            }
        }
        _ => return Err(EOPNOTSUPP),
    }
    Ok(0)
}

pub fn sys_setsockopt(p: &Process, s: &HciSocket, level: u64, name: u64, value: u64, len: u64) -> Result<u64, Errno> {
    use crate::syscall::uread;
    if level != SOL_HCI {
        return Err(ENOPROTOOPT);
    }
    match name {
        HCI_FILTER => {
            let n = (len as usize).min(16);
            let mut raw = [0u8; 16];
            uread(p, value, &mut raw[..n])?;
            *s.filter.lock() = Filter::parse(&raw[..n.max(14)]).ok_or(EINVAL)?;
            Ok(0)
        }
        1 | 3 => Ok(0), // HCI_DATA_DIR, HCI_TIME_STAMP: accepted, nothing extra is delivered
        _ => Err(ENOPROTOOPT),
    }
}

pub fn sys_getsockopt(p: &Process, s: &HciSocket, level: u64, name: u64, value: u64, len_ptr: u64) -> Result<u64, Errno> {
    use crate::syscall::{uread, uwrite};
    if level != SOL_HCI || name != HCI_FILTER {
        return Err(ENOPROTOOPT);
    }
    let mut l = [0u8; 4];
    uread(p, len_ptr, &mut l)?;
    let n = (u32::from_le_bytes(l) as usize).min(16);
    uwrite(p, value, &s.filter.lock().to_bytes()[..n])?;
    uwrite(p, len_ptr, &(n as u32).to_le_bytes()).map(|_| 0)
}

impl HciSocket {
    fn gone(&self) -> bool {
        self.dev.lock().is_some_and(|d| DEVICES.lock().get(d as usize).is_none_or(|x| x.is_none()))
    }
}

impl FileObject for HciSocket {
    fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        loop {
            if let Some(pkt) = self.rx.lock().pop_front() {
                let n = pkt.len().min(out.len());
                out[..n].copy_from_slice(&pkt[..n]);
                return Ok(n);
            }
            if self.gone() {
                return Err(ENODEV);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::task::signal::pending() {
                return Err(EINTR);
            }
            self.wq.sleep();
        }
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        let channel = self.channel.load(Ordering::Relaxed);
        match channel {
            HCI_CHANNEL_MONITOR => return Err(EOPNOTSUPP),
            HCI_CHANNEL_CONTROL => return super::bt_mgmt::write(self, buf),
            _ => {}
        }
        let id = (*self.dev.lock()).ok_or(EBADFD)?;
        let dev = device(id as u64)?;
        let (ty, packet) = parse_socket_write(buf).ok_or(EINVAL)?;
        if dev.inner.lock().flags & (HCI_UP | HCI_INIT) == 0 {
            return Err(ENETDOWN);
        }
        match ty {
            PKT_COMMAND => dev.send_packet_command(packet)?,
            PKT_SCO => dev.send_sco(packet)?,
            _ => dev.send_acl(packet)?,
        }
        Ok(buf.len())
    }

    fn poll(&self) -> u32 {
        let mut r = POLLOUT;
        if !self.rx.lock().is_empty() {
            r |= POLLIN;
        }
        if self.gone() {
            r |= POLLERR | POLLHUP;
        }
        r
    }

    fn mode(&self) -> u32 {
        0o140777
    }

    fn label(&self) -> &'static str {
        "socket:[bluetooth]"
    }

    fn ioctl(&self, p: &Process, req: u64, arg: u64) -> Option<Result<u64, Errno>> {
        use crate::syscall::{uread, uwrite};
        let r = (|| -> Result<u64, Errno> {
            match req {
                HCIGETDEVLIST => {
                    // struct hci_dev_list_req { u16 dev_num; struct hci_dev_req { u16 dev_id; u32 dev_opt; } dev_req[]; }
                    let mut head = [0u8; 2];
                    uread(p, arg, &mut head)?;
                    let max = (u16::from_le_bytes(head) as usize).min(MAX_DEVICES);
                    let list: Vec<(u16, u32)> = devices().iter().take(max).map(|d| (d.id, d.flags())).collect();
                    let mut out = alloc::vec![0u8; 4 + 8 * list.len()];
                    out[0..2].copy_from_slice(&(list.len() as u16).to_le_bytes());
                    for (k, (id, flags)) in list.iter().enumerate() {
                        out[4 + 8 * k..6 + 8 * k].copy_from_slice(&id.to_le_bytes());
                        out[8 + 8 * k..12 + 8 * k].copy_from_slice(&flags.to_le_bytes());
                    }
                    uwrite(p, arg, &out)?;
                    Ok(0)
                }
                HCIGETDEVINFO => {
                    let mut raw = [0u8; 2];
                    uread(p, arg, &mut raw)?;
                    let id = u16::from_le_bytes(raw);
                    let dev = device(id as u64)?;
                    let i = dev.inner.lock();
                    let name = alloc::format!("hci{}", id);
                    uwrite(p, arg, &dev_info_bytes(id, &name, i.flags & !FLAG_USER_CHANNEL, &i.info, &i.stat))?;
                    Ok(0)
                }
                HCIINQUIRY => {
                    // struct hci_inquiry_req { u16 dev_id; u16 flags; u8 lap[3]; u8 length; u8 num_rsp; } (10 bytes), then inquiry_info[]
                    let mut head = [0u8; 10];
                    uread(p, arg, &mut head[..9])?;
                    let d = device(u16::from_le_bytes([head[0], head[1]]) as u64)?;
                    if !d.is_up() {
                        return Err(ENETDOWN);
                    }
                    let max = if head[8] == 0 { 255 } else { head[8] as usize }.min(64);
                    let secs = (head[7] as u64).clamp(1, 61) * 128 / 100 + 3;
                    d.inner.lock().inq = Some((Vec::new(), false, max));
                    let r = d.command_status(opcode(1, 1), &[head[4], head[5], head[6], head[7], max as u8]);
                    let mut res = Vec::new();
                    if matches!(r, Ok(0)) {
                        let mut dl = Deadline::after_ms(secs * 1000);
                        loop {
                            with_ctrl(d.ctrl, |hc| super::dispatch(hc));
                            let i = d.inner.lock();
                            if i.inq.as_ref().is_some_and(|q| q.1) || d.is_gone() {
                                break;
                            }
                            drop(i);
                            if dl.expired() {
                                break;
                            }
                        }
                    }
                    if let Some((list, _, _)) = d.inner.lock().inq.take() {
                        res = list;
                    }
                    match r {
                        Ok(0) => {}
                        Ok(_) => return Err(EIO),
                        Err(e) => return Err(e),
                    }
                    head[8] = res.len() as u8;
                    let mut out = head.to_vec();
                    for r in &res {
                        out.extend_from_slice(r);
                    }
                    uwrite(p, arg, &out)?;
                    Ok(0)
                }
                HCIDEVUP => device(arg)?.bring_up().map(|_| 0),
                HCIDEVDOWN => device(arg)?.bring_down().map(|_| 0),
                HCIDEVRESET => {
                    let d = device(arg)?;
                    if d.inner.lock().flags & HCI_UP == 0 {
                        return Err(ENETDOWN);
                    }
                    d.command(OP_RESET, &[]).map(|_| 0)
                }
                HCISETSCAN => {
                    // struct hci_dev_req { u16 dev_id; u32 dev_opt }: dev_opt is the scan-enable value
                    let mut raw = [0u8; 8];
                    uread(p, arg, &mut raw)?;
                    let d = device(u16::from_le_bytes([raw[0], raw[1]]) as u64)?;
                    if d.inner.lock().flags & HCI_UP == 0 {
                        return Err(ENETDOWN);
                    }
                    d.command(opcode(3, 0x1a), &[raw[4]]).map(|_| 0)
                }
                _ => Err(ENOTTY),
            }
        })();
        match r {
            Err(e) if e == ENOTTY => None,
            r => Some(r),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
