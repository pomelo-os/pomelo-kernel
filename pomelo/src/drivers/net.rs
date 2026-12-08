// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Network interfaces: the common face of every NIC driver.
//!
//! Drivers register each interface they find; the protocol stack (`crate::net`)
//! is written against [`Nic`] and never sees the hardware.  Like all drivers
//! here they poll: kernel mode runs with interrupts disabled, so the stack asks
//! for received frames whenever it runs (timer tick, idle loop, socket calls).

use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Largest Ethernet frame handled (without FCS): header + 1500 bytes of payload.
pub const MAX_FRAME: usize = 1514;

pub trait Nic: Send + Sync {
    /// `eth0`, `eth1`, ...
    fn name(&self) -> &str;

    fn mac(&self) -> [u8; 6];

    /// Is the link up?
    fn link_up(&self) -> bool {
        true
    }

    /// Queue one Ethernet frame for sending.  False if the interface cannot
    /// take it now (queues full): the frame is dropped, protocols retry.
    fn transmit(&self, frame: &[u8]) -> bool;

    /// Take one received frame, if there is one, into `out` (cleared first).
    fn receive(&self, out: &mut Vec<u8>) -> bool;

    /// Frames sent / received / dropped so far (statistics).
    fn stats(&self) -> NicStats {
        NicStats::default()
    }

    /// Free-form driver/chip diagnostics (one `key: value` per line) for /proc and /sys.
    fn info(&self) -> Option<String> {
        None
    }

    /// Called once after the root file system is mounted (firmware that was not readable at probe).
    fn late_init(&self) {}

    /// Administrative state (`ip link set up/down`).  Wired drivers are always up.
    fn admin_up(&self) -> bool {
        true
    }

    /// Change the administrative state; false if this interface cannot be switched.
    fn set_admin_up(&self, _up: bool) -> bool {
        false
    }

    /// (IFLA_OPERSTATE, IFLA_LINKMODE) as last set by user space (wpa_supplicant's dormant mode).
    fn oper_state(&self) -> (u8, u8) {
        (0, 0)
    }

    fn set_oper_state(&self, _oper: u8, _linkmode: u8) {}

    /// A wireless interface (listed with `phy80211`/`wireless` in sysfs).
    fn is_wireless(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct NicStats {
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub rx_dropped: u64,
}

static NICS: Spinlock<Vec<Arc<dyn Nic>>> = Spinlock::new(Vec::new());

pub fn register(nic: Arc<dyn Nic>) {
    NICS.lock().push(nic);
}

/// A user-space driver host went away: forget its interface.
pub fn unregister(nic: &Arc<dyn Nic>) {
    NICS.lock().retain(|n| !Arc::ptr_eq(n, nic));
}

pub fn devices() -> Vec<Arc<dyn Nic>> {
    NICS.lock().clone()
}

/// Forget every interface (shutdown; the drivers release the hardware afterwards).
pub fn clear() {
    *NICS.lock() = Vec::new();
    *MODELS.lock() = Vec::new(); // the model strings are heap too (leak check at shutdown)
}

/// Name for the next interface: `eth0`, `eth1`, ...
pub fn next_name() -> String {
    alloc::format!("eth{}", NICS.lock().len())
}

/// Diagnostics of the interface called `name` (`Nic::info`), if its driver has any.
pub fn info_of(name: &str) -> Option<String> {
    devices().into_iter().find(|n| n.name() == name).and_then(|n| n.info())
}

/// Model strings drivers record for the network settings (`model: ...` in /proc/net/nic_info).
static MODELS: Spinlock<Vec<(String, String)>> = Spinlock::new(Vec::new());

/// A driver says what the interface `name` is ("Intel PRO/1000 (e1000) 8086:100e").
pub fn set_model(name: &str, model: &str) {
    let mut m = MODELS.lock();
    m.retain(|e| e.0 != name);
    m.push((String::from(name), String::from(model)));
}

/// Diagnostics of every interface that has any, for /proc/net/nic_info.
pub fn all_info() -> String {
    let mut out = String::new();
    let models = MODELS.lock().clone();
    for n in devices() {
        let model = models.iter().find(|e| e.0 == n.name()).map(|e| alloc::format!("model: {}\n", e.1)).unwrap_or_default();
        let info = n.info();
        if info.is_some() || !model.is_empty() {
            out.push_str(&alloc::format!("[{}]\n{}{}\n", n.name(), model, info.unwrap_or_default()));
        }
    }
    out
}
