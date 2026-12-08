// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Isochronous transfers: one TD per service interval, a fixed pool of buffers.
//!
//! IN streams (webcams) keep every buffer posted and re-post each as it completes; the data
//! reaches the class driver as `Note::In` like a continuous bulk reader.  OUT streams (audio)
//! are fed by the class driver with `iso_submit`, one interval of data per call, from the
//! timer tick; completions only free the buffer.  Every TD asks to start as soon as possible
//! (SIA): the driver cannot know the controller's microframe clock closely enough to schedule
//! frames, and a polled driver tolerates the jitter through its queue depth.
//!
//! Missed service intervals, underruns and overruns are normal on isochronous endpoints (the
//! protocol has no retry): they are counted, never fatal.

use super::*;

/// Ring underrun / overrun completion codes (xHCI 6.4.5): events without a TD of ours.
const CC_RING_UNDERRUN: u8 = 14;
const CC_RING_OVERRUN: u8 = 15;

const TRB_ISOCH: u32 = 5;
const TRB_SIA: u32 = 1 << 31;

/// Most TDs in flight on one isochronous endpoint.
pub const ISO_MAX_DEPTH: usize = 64;

pub struct IsoSlot {
    trb: u64,
    busy: bool,
    len: u32,
}

pub struct IsoStream {
    buf: Dma,
    /// Bytes between two buffers: a power of two, so no buffer crosses a 64 KiB boundary.
    stride: usize,
    /// Largest payload of one TD (packets per interval times packet size).
    pub pkt: usize,
    inbound: bool,
    slots: Vec<IsoSlot>,
    /// OUT: where the search for a free buffer starts.
    next: usize,
    pub errors: u32,
    pub completed: u64,
}

/// Burst fields of an isochronous TRB for a TD of `len` bytes: (TBC, TLBPC) (xHCI 4.11.2.3).
/// Below SuperSpeed a TD is the 1..=3 packets of one microframe and TBC stays 0.
pub fn burst_fields(speed: u8, len: usize, mps: usize, max_burst: usize) -> (u32, u32) {
    let packets = len.div_ceil(mps.max(1)).max(1);
    if speed < 4 {
        return (0, (packets - 1).min(2) as u32);
    }
    let per_burst = max_burst + 1;
    let tbc = packets.div_ceil(per_burst) - 1;
    let last = match packets % per_burst {
        0 => per_burst - 1,
        r => r - 1,
    };
    (tbc.min(31) as u32, last.min(15) as u32)
}

impl Xhci {
    fn iso_post(&mut self, slot_id: u8, dci: usize, idx: usize, len: u32) -> Result<(), Errno> {
        let speed = self.slot(slot_id).ok_or(ENODEV)?.speed;
        let s = self.slot_mut(slot_id).ok_or(ENODEV)?;
        let ep = s.eps.get_mut(dci).ok_or(EINVAL)?;
        let (mps, burst) = (ep.mps as usize, ep.max_burst as usize);
        let (Some(ring), Some(st)) = (ep.ring.as_mut(), ep.iso.as_mut()) else { return Err(ENODEV) };
        let phys = st.buf.phys() + (idx * st.stride) as u64;
        let (tbc, tlbpc) = burst_fields(speed, len as usize, mps, burst);
        let control = (TRB_ISOCH << 10) | TRB_IOC | TRB_ISP | TRB_SIA | tbc << 7 | tlbpc << 16;
        let t = ring.push(phys, len, control);
        st.slots[idx] = IsoSlot { trb: t, busy: true, len };
        self.ring_db(slot_id, dci as u32);
        Ok(())
    }

    /// Prepare an isochronous endpoint of the current alternate setting.  IN: `depth` TDs are
    /// posted at once and their data goes to `owner`.  OUT: buffers wait for `iso_submit`.
    /// Returns the payload size of one TD.
    pub fn iso_start(&mut self, slot_id: u8, ep_addr: u8, owner: Arc<dyn super::super::Class>, depth: usize) -> Result<usize, Errno> {
        let dci = dci_of(ep_addr);
        let inbound = ep_addr & 0x80 != 0;
        if !(2..32).contains(&dci) || depth == 0 || depth > ISO_MAX_DEPTH {
            return Err(EINVAL);
        }
        let s = self.slot_mut(slot_id).ok_or(ENODEV)?;
        let ep = s.eps.get_mut(dci).ok_or(EINVAL)?;
        if ep.ring.is_none() || !matches!(ep.ty, 1 | 5) || ep.iso.is_some() || ep.cont.is_some() {
            return Err(EINVAL);
        }
        let pkt = (ep.mps as usize) * (ep.max_burst as usize + 1);
        if pkt == 0 || pkt > 4096 {
            return Err(EINVAL);
        }
        let stride = pkt.next_power_of_two().max(64);
        let pages = (depth * stride).div_ceil(4096);
        let slots = (0..depth).map(|_| IsoSlot { trb: 0, busy: false, len: 0 }).collect();
        ep.iso = Some(IsoStream { buf: Dma::alloc(pages)?, stride, pkt, inbound, slots, next: 0, errors: 0, completed: 0 });
        ep.owner = Some(owner);
        if inbound {
            for i in 0..depth {
                self.iso_post(slot_id, dci, i, pkt as u32)?;
            }
        }
        Ok(pkt)
    }

    /// Queue one OUT TD with `data` (at most `pkt` bytes).  `Ok(false)`: every buffer is in flight.
    pub fn iso_submit(&mut self, slot_id: u8, ep_addr: u8, data: &[u8]) -> Result<bool, Errno> {
        let dci = dci_of(ep_addr);
        let s = self.slot_mut(slot_id).ok_or(ENODEV)?;
        let st = s.eps.get_mut(dci).and_then(|e| e.iso.as_mut()).ok_or(EINVAL)?;
        if st.inbound || data.len() > st.pkt {
            return Err(EINVAL);
        }
        let n = st.slots.len();
        let Some(idx) = (0..n).map(|k| (st.next + k) % n).find(|&i| !st.slots[i].busy) else { return Ok(false) };
        st.buf.write(idx * st.stride, data);
        st.next = (idx + 1) % n;
        st.slots[idx].busy = true; // claimed until iso_post replaces the entry
        self.iso_post(slot_id, dci, idx, data.len() as u32)?;
        Ok(true)
    }

    /// OUT buffers not in flight.
    pub fn iso_free(&self, slot_id: u8, ep_addr: u8) -> usize {
        self.slot(slot_id).and_then(|s| s.eps.get(dci_of(ep_addr))).and_then(|e| e.iso.as_ref()).map_or(0, |st| st.slots.iter().filter(|x| !x.busy).count())
    }

    /// (completed TDs, TDs with an error status) so far.
    pub fn iso_counters(&self, slot_id: u8, ep_addr: u8) -> (u64, u32) {
        self.slot(slot_id).and_then(|s| s.eps.get(dci_of(ep_addr))).and_then(|e| e.iso.as_ref()).map_or((0, 0), |st| (st.completed, st.errors))
    }

    /// Stop an isochronous endpoint and release its buffers.  Run it before an alternate
    /// setting change drops the endpoint.
    pub fn iso_stop(&mut self, slot_id: u8, ep_addr: u8) {
        let dci = dci_of(ep_addr);
        if !self.slot(slot_id).and_then(|s| s.eps.get(dci)).is_some_and(|e| e.iso.is_some()) {
            return;
        }
        if let Some(st) = self.slot_mut(slot_id).and_then(|s| s.eps.get_mut(dci)).and_then(|e| e.iso.as_mut()) {
            for x in st.slots.iter_mut() {
                x.trb = 0; // late events find no buffer and are ignored
            }
        }
        let stopped = self.command(0, 0, (CMD_STOP_EP << 10) | ((slot_id as u32) << 24) | ((dci as u32) << 16)).is_ok_and(|(cc, _)| cc == CC_SUCCESS || cc == 19 /* context state error: already stopped */);
        let _ = self.set_dequeue(slot_id, dci);
        let dead = self.dead;
        if let Some(e) = self.slot_mut(slot_id).and_then(|s| s.eps.get_mut(dci)) {
            // If the controller did not confirm the stop it may still DMA into the buffers: never reuse that memory.
            if let (false, Some(st)) = (stopped && !dead, e.iso.take()) {
                core::mem::forget(st);
            }
            e.iso = None;
            e.owner = None;
        }
    }

    /// Transfer event of an isochronous endpoint.
    pub(super) fn iso_event(&mut self, slot_id: u8, dci: usize, ptr: u64, cc: u8, resid: u32) {
        let Some(slot) = self.slots.get_mut(slot_id as usize).and_then(|s| s.as_deref_mut()) else { return };
        let generation = slot.generation;
        let Some(st) = slot.eps.get_mut(dci).and_then(|e| e.iso.as_mut()) else { return };
        let Some(i) = st.slots.iter().position(|x| x.busy && x.trb == ptr && ptr != 0) else {
            // Ring underrun/overrun events carry no TD of ours; nothing to do.
            if matches!(cc, CC_RING_UNDERRUN | CC_RING_OVERRUN) {
                st.errors = st.errors.saturating_add(1);
            }
            return;
        };
        st.slots[i].busy = false;
        st.completed += 1;
        let ok = matches!(cc, CC_SUCCESS | CC_SHORT);
        if !ok {
            st.errors = st.errors.saturating_add(1);
        }
        if !st.inbound {
            return;
        }
        let n = if ok { (st.slots[i].len.saturating_sub(resid) as usize).min(st.stride) } else { 0 };
        if n > 0 {
            let mut data = alloc::vec![0u8; n];
            st.buf.read(i * st.stride, &mut data);
            self.notes.push_back(Note::In { slot: slot_id, generation, dci, data });
        }
        let len = self.slot(slot_id).and_then(|s| s.eps.get(dci)).and_then(|e| e.iso.as_ref()).map_or(0, |s| s.pkt as u32);
        if len > 0 {
            let _ = self.iso_post(slot_id, dci, i, len);
        }
    }
}
