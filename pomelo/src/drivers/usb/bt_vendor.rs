// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 The Pomelo OS authors
//! Vendor-specific Bluetooth controller bring-up: which USB ids are which chip family and what
//! quirks they need, and the firmware download flows of Intel (legacy bootloader and TLV
//! generations) and Realtek controllers.
//!
//! Written from the public Bluetooth Core specification and from a reading of the Linux drivers
//! (`drivers/bluetooth/btintel.c`, `btrtl.c`, `btusb.c`), which are the only available description
//! of the vendor commands; the command numbers, structure layouts and the order of operations
//! follow them.  Nothing here has run against real silicon: it is verified against software
//! models of the controllers (`tools/usbproto/tests/btvendor.rs`, `tools/btmodel.py`).
//!
//! No kernel types: the flows are written against the [`Hci`] trait (send a command, wait for a
//! vendor event, fetch a firmware file), so the very same code runs in the kernel and in the host
//! tests.  Everything a controller returns is untrusted and bounds-checked; firmware files are
//! root-supplied but are still parsed defensively.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Which chip is this?
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vendor {
    Generic,
    Intel,
    Realtek,
    Broadcom,
    Csr,
    Qualcomm,
    Mediatek,
}

impl Vendor {
    pub fn name(self) -> &'static str {
        match self {
            Vendor::Generic => "generic",
            Vendor::Intel => "Intel",
            Vendor::Realtek => "Realtek",
            Vendor::Broadcom => "Broadcom",
            Vendor::Csr => "CSR",
            Vendor::Qualcomm => "Qualcomm/Atheros",
            Vendor::Mediatek => "MediaTek",
        }
    }
}

pub mod quirk {
    /// The first command's Command Complete reports zero credits: send HCI Reset first.
    pub const BROKEN_INITIAL_NCMD: u32 = 1 << 0;
    /// Controller may sit in SW-RFKILL after shutdown: HCI Reset first.
    pub const BROKEN_SHUTDOWN_LED: u32 = 1 << 1;
    /// Wideband speech needs alternate setting 3 (not 6) of the isochronous interface.
    pub const ALT3_FOR_WBS: u32 = 1 << 2;
    /// HCI Reset when the controller is closed (Realtek: avoids firmware crashes).
    pub const RESET_ON_CLOSE: u32 = 1 << 3;
    /// Intel controller that is not running its operational image (raw device).
    pub const INTEL_BOOT: u32 = 1 << 4;
    /// The isochronous endpoints of this device are known not to work.
    pub const BROKEN_ISOC: u32 = 1 << 5;
    pub const NO_WBS: u32 = 1 << 6;
    pub const WIDEBAND_SPEECH: u32 = 1 << 7;
    /// No firmware flow is implemented for this family: only a controller whose ROM already
    /// works can be used.
    pub const SETUP_UNSUPPORTED: u32 = 1 << 8;
}

const REALTEK_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe085), (0x0489, 0xe08b), (0x0489, 0xe112), (0x0489, 0xe122), (0x0489, 0xe123),
    (0x0489, 0xe125), (0x0489, 0xe12f), (0x0489, 0xe130), (0x04c5, 0x161f), (0x04c5, 0x165c),
    (0x04c5, 0x1675), (0x04ca, 0x4005), (0x04ca, 0x4006), (0x04ca, 0x4007), (0x04f2, 0xb49f),
    (0x0930, 0x021d), (0x0b05, 0x17dc), (0x0b05, 0x185c), (0x0b05, 0x18ef), (0x0b05, 0x190e),
    (0x0b05, 0x1bef), (0x0b05, 0x1d70), (0x0bda, 0x2852), (0x0bda, 0x385a), (0x0bda, 0x4852),
    (0x0bda, 0x4853), (0x0bda, 0x8520), (0x0bda, 0x8771), (0x0bda, 0x887b), (0x0bda, 0x8922),
    (0x0bda, 0xa728), (0x0bda, 0xb009), (0x0bda, 0xb00c), (0x0bda, 0xb850), (0x0bda, 0xb85b),
    (0x0bda, 0xc123), (0x0bda, 0xc822), (0x0bda, 0xc852), (0x0bda, 0xd922), (0x0bda, 0xd923),
    (0x0cb5, 0xc547), (0x0cb8, 0xc549), (0x0cb8, 0xc558), (0x0cb8, 0xc559), (0x1357, 0xc123),
    (0x1358, 0xc123), (0x13d3, 0x3394), (0x13d3, 0x3410), (0x13d3, 0x3414), (0x13d3, 0x3416),
    (0x13d3, 0x3458), (0x13d3, 0x3459), (0x13d3, 0x3461), (0x13d3, 0x3462), (0x13d3, 0x3494),
    (0x13d3, 0x3526), (0x13d3, 0x3529), (0x13d3, 0x3533), (0x13d3, 0x3548), (0x13d3, 0x3549),
    (0x13d3, 0x3553), (0x13d3, 0x3555), (0x13d3, 0x3570), (0x13d3, 0x3571), (0x13d3, 0x3572),
    (0x13d3, 0x3586), (0x13d3, 0x3587), (0x13d3, 0x3591), (0x13d3, 0x3592), (0x13d3, 0x3600),
    (0x13d3, 0x3601), (0x13d3, 0x3612), (0x13d3, 0x3616), (0x13d3, 0x3617), (0x13d3, 0x3618),
    (0x13d3, 0x3619), (0x14b0, 0x047a), (0x2001, 0x332a), (0x2357, 0x0604), (0x2357, 0x0607),
    (0x2550, 0x8761), (0x2b89, 0x6275), (0x2b89, 0x8761), (0x2c0a, 0x8761), (0x2c4e, 0x0115),
    (0x2c4e, 0x0128), (0x2ff8, 0x3051), (0x2ff8, 0xb011), (0x3625, 0x010b), (0x37ad, 0x0600),
    (0x6655, 0x8771), (0x7392, 0xa611), (0x7392, 0xc611), (0x7392, 0xe611),
];
const MEDIATEK_IDS: &[(u16, u16)] = &[
    (0x043e, 0x3109), (0x043e, 0x310c), (0x0489, 0xe0c8), (0x0489, 0xe0cd), (0x0489, 0xe0d8),
    (0x0489, 0xe0d9), (0x0489, 0xe0e0), (0x0489, 0xe0e2), (0x0489, 0xe0e4), (0x0489, 0xe0f1),
    (0x0489, 0xe0f2), (0x0489, 0xe0f5), (0x0489, 0xe0f6), (0x0489, 0xe0fa), (0x0489, 0xe102),
    (0x0489, 0xe10f), (0x0489, 0xe110), (0x0489, 0xe111), (0x0489, 0xe113), (0x0489, 0xe116),
    (0x0489, 0xe118), (0x0489, 0xe11d), (0x0489, 0xe11e), (0x0489, 0xe124), (0x0489, 0xe134),
    (0x0489, 0xe135), (0x0489, 0xe139), (0x0489, 0xe13a), (0x0489, 0xe14e), (0x0489, 0xe14f),
    (0x0489, 0xe150), (0x0489, 0xe151), (0x0489, 0xe152), (0x0489, 0xe153), (0x0489, 0xe156),
    (0x0489, 0xe158), (0x0489, 0xe170), (0x0489, 0xe174), (0x04ca, 0x3801), (0x04ca, 0x3802),
    (0x04ca, 0x3804), (0x04ca, 0x3807), (0x04ca, 0x38e4), (0x0e8d, 0x0608), (0x0e8d, 0x1ede),
    (0x0e8d, 0x223c), (0x0e8d, 0x8c38), (0x13d3, 0x3560), (0x13d3, 0x3563), (0x13d3, 0x3564),
    (0x13d3, 0x3567), (0x13d3, 0x3568), (0x13d3, 0x3576), (0x13d3, 0x3578), (0x13d3, 0x3579),
    (0x13d3, 0x3580), (0x13d3, 0x3583), (0x13d3, 0x3584), (0x13d3, 0x3585), (0x13d3, 0x3588),
    (0x13d3, 0x3594), (0x13d3, 0x3596), (0x13d3, 0x3602), (0x13d3, 0x3603), (0x13d3, 0x3604),
    (0x13d3, 0x3605), (0x13d3, 0x3606), (0x13d3, 0x3607), (0x13d3, 0x3608), (0x13d3, 0x3609),
    (0x13d3, 0x3610), (0x13d3, 0x3613), (0x13d3, 0x3614), (0x13d3, 0x3615), (0x13d3, 0x3620),
    (0x13d3, 0x3621), (0x13d3, 0x3622), (0x13d3, 0x3625), (0x13d3, 0x3627), (0x13d3, 0x3628),
    (0x13d3, 0x3630), (0x13d3, 0x3633), (0x2c7c, 0x7009), (0x35f5, 0x7922),
];
const QUALCOMM_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe092), (0x0489, 0xe09f), (0x0489, 0xe0a2), (0x04ca, 0x3011), (0x04ca, 0x3015),
    (0x04ca, 0x3016), (0x04ca, 0x301a), (0x04ca, 0x3021), (0x0cf3, 0x535b), (0x0cf3, 0xe007),
    (0x0cf3, 0xe009), (0x0cf3, 0xe010), (0x0cf3, 0xe300), (0x0cf3, 0xe301), (0x0cf3, 0xe360),
    (0x0cf3, 0xe500), (0x13d3, 0x3491), (0x13d3, 0x3496), (0x13d3, 0x3501), (0x13d3, 0x3503),
];
const QCA_WCN_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe0c7), (0x0489, 0xe0c9), (0x0489, 0xe0ca), (0x0489, 0xe0cb), (0x0489, 0xe0cc),
    (0x0489, 0xe0ce), (0x0489, 0xe0d0), (0x0489, 0xe0d6), (0x0489, 0xe0de), (0x0489, 0xe0df),
    (0x0489, 0xe0e1), (0x0489, 0xe0e3), (0x0489, 0xe0ea), (0x0489, 0xe0ec), (0x0489, 0xe0f3),
    (0x0489, 0xe0fc), (0x0489, 0xe100), (0x0489, 0xe103), (0x0489, 0xe10a), (0x0489, 0xe10d),
    (0x0489, 0xe11b), (0x0489, 0xe11c), (0x0489, 0xe11f), (0x0489, 0xe141), (0x0489, 0xe14a),
    (0x0489, 0xe14b), (0x0489, 0xe14d), (0x04ca, 0x3022), (0x04ca, 0x3023), (0x04ca, 0x3024),
    (0x04ca, 0x3a22), (0x04ca, 0x3a24), (0x04ca, 0x3a26), (0x04ca, 0x3a27), (0x0cf3, 0xe600),
    (0x0cf3, 0xe700), (0x10ab, 0x9108), (0x10ab, 0x9109), (0x10ab, 0x9208), (0x10ab, 0x9209),
    (0x10ab, 0x9308), (0x10ab, 0x9309), (0x10ab, 0x9408), (0x10ab, 0x9409), (0x10ab, 0x9508),
    (0x10ab, 0x9509), (0x10ab, 0x9608), (0x10ab, 0x9609), (0x10ab, 0x9f09), (0x13d3, 0x3623),
    (0x13d3, 0x3624), (0x28de, 0x1401), (0x2c7c, 0x0130), (0x2c7c, 0x0131), (0x2c7c, 0x0132),
];
const ATHEROS_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe036), (0x0489, 0xe03c), (0x0489, 0xe04d), (0x0489, 0xe04e), (0x0489, 0xe056),
    (0x0489, 0xe057), (0x0489, 0xe05f), (0x0489, 0xe076), (0x0489, 0xe078), (0x0489, 0xe095),
    (0x04c5, 0x1330), (0x04ca, 0x3004), (0x04ca, 0x3005), (0x04ca, 0x3006), (0x04ca, 0x3007),
    (0x04ca, 0x3008), (0x04ca, 0x300b), (0x04ca, 0x300d), (0x04ca, 0x300f), (0x04ca, 0x3010),
    (0x04ca, 0x3014), (0x04ca, 0x3018), (0x0930, 0x0219), (0x0930, 0x021c), (0x0930, 0x0220),
    (0x0930, 0x0227), (0x0b05, 0x17d0), (0x0cf3, 0x0036), (0x0cf3, 0x3004), (0x0cf3, 0x3008),
    (0x0cf3, 0x311d), (0x0cf3, 0x311e), (0x0cf3, 0x311f), (0x0cf3, 0x3121), (0x0cf3, 0x817a),
    (0x0cf3, 0x817b), (0x0cf3, 0xe003), (0x0cf3, 0xe004), (0x0cf3, 0xe005), (0x0cf3, 0xe006),
    (0x13d3, 0x3362), (0x13d3, 0x3375), (0x13d3, 0x3393), (0x13d3, 0x3395), (0x13d3, 0x3402),
    (0x13d3, 0x3408), (0x13d3, 0x3423), (0x13d3, 0x3432), (0x13d3, 0x3472), (0x13d3, 0x3474),
    (0x13d3, 0x3487), (0x13d3, 0x3490),
];
const INTEL_IDS: &[(u16, u16)] = &[
    (0x8087, 0x0025), (0x8087, 0x0026), (0x8087, 0x0029), (0x8087, 0x0032), (0x8087, 0x0033),
    (0x8087, 0x0035), (0x8087, 0x0036), (0x8087, 0x0037), (0x8087, 0x0038), (0x8087, 0x0039),
    (0x8087, 0x0040), (0x8087, 0x07dc), (0x8087, 0x0a2a), (0x8087, 0x0a2b), (0x8087, 0x0aa7),
    (0x8087, 0x0aaa),
];

const CSR_IDS: &[(u16, u16)] = &[(0x0a12, 0x0001), (0x8087, 0x07da)];
const BROADCOM_IDS: &[(u16, u16)] = &[(0x19ff, 0x0239)];

/// Intel ids with a per-device quirk; every other Intel id of `INTEL_IDS` has none.
fn intel_quirks(pid: u16) -> u32 {
    match pid {
        0x07dc => quirk::NO_WBS | quirk::BROKEN_INITIAL_NCMD | quirk::BROKEN_SHUTDOWN_LED,
        0x0a2a => quirk::NO_WBS | quirk::BROKEN_SHUTDOWN_LED,
        0x0aa7 => quirk::BROKEN_SHUTDOWN_LED,
        _ => 0,
    }
}

/// Classify a USB Bluetooth controller (interface class e0/01/01) by its ids.
pub fn classify(vid: u16, pid: u16) -> (Vendor, u32) {
    let has = |t: &[(u16, u16)]| t.contains(&(vid, pid));
    if vid == 0x8087 && pid == 0x0a5a {
        return (Vendor::Intel, quirk::INTEL_BOOT | quirk::BROKEN_ISOC);
    }
    if has(INTEL_IDS) {
        return (Vendor::Intel, intel_quirks(pid));
    }
    if has(CSR_IDS) {
        return (Vendor::Csr, quirk::SETUP_UNSUPPORTED);
    }
    if has(BROADCOM_IDS) || vid == 0x0a5c {
        return (Vendor::Broadcom, quirk::SETUP_UNSUPPORTED);
    }
    if has(REALTEK_IDS) || vid == 0x0bda {
        return (Vendor::Realtek, quirk::RESET_ON_CLOSE | quirk::ALT3_FOR_WBS);
    }
    if has(MEDIATEK_IDS) || vid == 0x0e8d {
        return (Vendor::Mediatek, quirk::SETUP_UNSUPPORTED);
    }
    if has(QUALCOMM_IDS) || has(QCA_WCN_IDS) || has(ATHEROS_IDS) {
        return (Vendor::Qualcomm, quirk::SETUP_UNSUPPORTED);
    }
    if vid == 0x8087 {
        return (Vendor::Intel, 0);
    }
    (Vendor::Generic, 0)
}

/// Alternate setting of the isochronous interface for `sco_count` open SCO links (btusb_work).
/// `transparent`: air coding is transparent (mSBC / wideband speech); `pcm16`: the voice setting
/// asks for 16-bit linear PCM samples (more bandwidth with CVSD); `sco_mtu`: the controller's SCO
/// buffer size; `has`: which alternate settings the interface offers.
pub fn sco_alt(sco_count: usize, transparent: bool, pcm16: bool, quirks: u32, sco_mtu: u16, has: impl Fn(u8) -> bool) -> u8 {
    if sco_count == 0 {
        return 0;
    }
    if transparent {
        // The USB spec recommends alt 6 (63 bytes); some devices prefer 3 (needs a 72-byte SCO MTU).
        if has(6) {
            return 6;
        }
        if has(3) && sco_mtu >= 72 && quirks & quirk::ALT3_FOR_WBS != 0 {
            return 3;
        }
        return 1;
    }
    if pcm16 {
        const ALTS: [u8; 3] = [2, 4, 5];
        return ALTS[(sco_count - 1).min(2)];
    }
    sco_count.min(6) as u8
}

// ---------------------------------------------------------------------------
// The controller as the setup flows see it.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtErr {
    Timeout,
    /// The controller went away (hot-unplug) while the flow ran.
    NoDevice,
    /// Command Complete carried a non-zero status.
    Status(u8),
    /// The reply did not have the documented shape.
    BadReply(&'static str),
    /// Firmware file `name` is not installed under /lib/firmware.
    FwMissing(String),
    FwInvalid(String),
    Unsupported(String),
    Failed(String),
}

impl core::fmt::Display for BtErr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BtErr::Timeout => write!(f, "timeout"),
            BtErr::NoDevice => write!(f, "device gone"),
            BtErr::Status(s) => write!(f, "HCI status 0x{s:02x}"),
            BtErr::BadReply(w) => write!(f, "malformed reply: {w}"),
            BtErr::FwMissing(n) => write!(f, "firmware file {n} not found"),
            BtErr::FwInvalid(w) => write!(f, "invalid firmware: {w}"),
            BtErr::Unsupported(w) => write!(f, "unsupported: {w}"),
            BtErr::Failed(w) => write!(f, "{w}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FwError {
    NotFound,
    Bad,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wait {
    /// Intel: the bootloader's "firmware download finished" vendor event.
    Downloaded,
    /// Intel: the operational firmware's boot-up vendor event.
    Booted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitResult {
    Done,
    TimedOut,
    Gone,
}

/// Intel setup flags that vendor events change (the equivalents of `INTEL_*` in btintel.h).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct IntelState {
    pub bootloader: bool,
    pub downloading: bool,
    pub firmware_failed: bool,
    pub booting: bool,
}

/// What the setup flows need from the transport.
pub trait Hci {
    /// Send a command and wait for its Command Complete.  `data` excludes the status byte; a
    /// non-zero status is `Err(BtErr::Status)`.
    fn cmd(&mut self, op: u16, params: &[u8], timeout_ms: u64) -> Result<Vec<u8>, BtErr>;
    /// Send a command without waiting for any answer (Realtek 0xfc66 does not answer).
    fn cmd_nowait(&mut self, op: u16, params: &[u8]) -> Result<(), BtErr>;
    /// Run the receive path until `what` happened (see [`intel_recv_event`]) or `timeout_ms` passed.
    fn wait(&mut self, what: Wait, timeout_ms: u64) -> WaitResult;
    fn intel(&mut self) -> &mut IntelState;
    /// `/lib/firmware/<name>`.
    fn firmware(&mut self, name: &str) -> Result<Vec<u8>, FwError>;
    fn delay_ms(&mut self, ms: u64);
    fn log(&mut self, msg: &str);
}

pub const HCI_INIT_TIMEOUT: u64 = 10_000;
pub const HCI_CMD_TIMEOUT: u64 = 2_000;

/// What a finished setup tells the core.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct SetupInfo {
    pub hw_info: String,
    pub firmware_loaded: bool,
    pub wideband_speech: bool,
}

// ---------------------------------------------------------------------------
// Intel.
// ---------------------------------------------------------------------------

pub const OP_INTEL_RESET: u16 = 0xfc01;
pub const OP_INTEL_READ_VERSION: u16 = 0xfc05;
pub const OP_INTEL_SECURE_SEND: u16 = 0xfc09;
pub const OP_INTEL_READ_BOOT_PARAMS: u16 = 0xfc0d;
pub const OP_INTEL_WRITE_BOOT_PARAMS: u16 = 0xfc0e;
pub const OP_INTEL_SET_EVENT_MASK: u16 = 0xfc52;
pub const OP_INTEL_WRITE_DDC: u16 = 0xfc8b;

const RSA_HEADER_LEN: usize = 644;
const CSS_HEADER_OFFSET: usize = 8;
const ECDSA_OFFSET: usize = 644;
const ECDSA_HEADER_LEN: usize = 320;
const RSA_HEADER_VER: u32 = 0x0001_0000;
const ECDSA_HEADER_VER: u32 = 0x0002_0000;
const HYBRID_HEADER_VER: u32 = 0x0006_9700;
const CSS_HEADER_SIZE: usize = 128;
const ECDSA_PUB_KEY_SIZE: usize = 96;
const ECDSA_SIG_SIZE: usize = 96;
const LMS_OFFSET: usize = 320;
const LMS_PUB_KEY_SIZE: usize = 52;
const LMS_SIG_SIZE: usize = 1744;
const CMD_BUFFER_OFFSET: usize = 2116;
const ECDSA_HDR_OFFSET: usize = 128;

pub const IMG_BOOTLOADER: u8 = 0x01;
pub const IMG_IML: u8 = 0x02;
pub const IMG_OP: u8 = 0x03;

/// `struct intel_version`, without the status byte (nine bytes on the wire after it).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct IntelVersion {
    pub hw_platform: u8,
    pub hw_variant: u8,
    pub hw_revision: u8,
    pub fw_variant: u8,
    pub fw_revision: u8,
    pub fw_build_num: u8,
    pub fw_build_ww: u8,
    pub fw_build_yy: u8,
    pub fw_patch_num: u8,
}

pub fn intel_parse_version(d: &[u8]) -> Option<IntelVersion> {
    if d.len() != 9 {
        return None;
    }
    Some(IntelVersion {
        hw_platform: d[0],
        hw_variant: d[1],
        hw_revision: d[2],
        fw_variant: d[3],
        fw_revision: d[4],
        fw_build_num: d[5],
        fw_build_ww: d[6],
        fw_build_yy: d[7],
        fw_patch_num: d[8],
    })
}

/// `struct intel_boot_params` without the status byte (22 bytes).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct IntelBootParams {
    pub dev_revid: u16,
    pub secure_boot: u8,
    pub otp_lock: u8,
    pub api_lock: u8,
    pub debug_lock: u8,
    pub otp_bdaddr: [u8; 6],
    pub min_fw_build_nn: u8,
    pub min_fw_build_cw: u8,
    pub min_fw_build_yy: u8,
    pub limited_cce: u8,
}

pub fn intel_parse_boot_params(d: &[u8]) -> Option<IntelBootParams> {
    if d.len() != 22 {
        return None;
    }
    let mut bd = [0u8; 6];
    bd.copy_from_slice(&d[11..17]);
    Some(IntelBootParams {
        dev_revid: u16::from_le_bytes([d[3], d[4]]),
        secure_boot: d[5],
        otp_lock: d[8],
        api_lock: d[9],
        debug_lock: d[10],
        otp_bdaddr: bd,
        min_fw_build_nn: d[17],
        min_fw_build_cw: d[18],
        min_fw_build_yy: d[19],
        limited_cce: d[20],
    })
}

pub const MAX_FWID: usize = 64;

/// The TLV form of Read Version (AX200 and later).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntelTlv {
    pub cnvi_top: u32,
    pub cnvr_top: u32,
    pub cnvi_bt: u32,
    pub cnvr_bt: u32,
    pub dev_rev_id: u16,
    pub img_type: u8,
    pub timestamp: u16,
    pub build_type: u8,
    pub build_num: u32,
    pub secure_boot: u8,
    pub otp_lock: u8,
    pub api_lock: u8,
    pub debug_lock: u8,
    pub min_fw_build_nn: u8,
    pub min_fw_build_cw: u8,
    pub min_fw_build_yy: u8,
    pub limited_cce: u8,
    pub sbe_type: u8,
    pub git_sha1: u32,
    pub fw_id: Vec<u8>,
    pub otp_bd_addr: [u8; 6],
}

impl Default for IntelTlv {
    fn default() -> Self {
        IntelTlv {
            cnvi_top: 0,
            cnvr_top: 0,
            cnvi_bt: 0,
            cnvr_bt: 0,
            dev_rev_id: 0,
            img_type: 0,
            timestamp: 0,
            build_type: 0,
            build_num: 0,
            secure_boot: 0,
            otp_lock: 0,
            api_lock: 0,
            debug_lock: 0,
            min_fw_build_nn: 0,
            min_fw_build_cw: 0,
            min_fw_build_yy: 0,
            limited_cce: 0,
            sbe_type: 0,
            git_sha1: 0,
            fw_id: Vec::new(),
            otp_bd_addr: [0; 6],
        }
    }
}

impl IntelTlv {
    pub fn hw_platform(&self) -> u8 {
        ((self.cnvi_bt & 0x0000_ff00) >> 8) as u8
    }
    pub fn hw_variant(&self) -> u8 {
        ((self.cnvi_bt & 0x003f_0000) >> 16) as u8
    }
}

/// Parse the parameters of a TLV Read Version reply (after the status byte).
pub fn intel_parse_version_tlv(mut d: &[u8]) -> Result<IntelTlv, BtErr> {
    let mut v = IntelTlv::default();
    while !d.is_empty() {
        if d.len() < 2 {
            return Err(BtErr::BadReply("TLV header truncated"));
        }
        let (ty, len) = (d[0], d[1] as usize);
        if d.len() < 2 + len {
            return Err(BtErr::BadReply("TLV value truncated"));
        }
        let val = &d[2..2 + len];
        let need = tlv_need(ty);
        if len < need {
            return Err(BtErr::BadReply("TLV value too short"));
        }
        let u32le = |v: &[u8]| u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
        match ty {
            0x10 => v.cnvi_top = u32le(val),
            0x11 => v.cnvr_top = u32le(val),
            0x12 => v.cnvi_bt = u32le(val),
            0x13 => v.cnvr_bt = u32le(val),
            0x16 => v.dev_rev_id = u16::from_le_bytes([val[0], val[1]]),
            0x1c => v.img_type = val[0],
            0x1d => {
                v.timestamp = u16::from_le_bytes([val[0], val[1]]);
                v.min_fw_build_cw = val[0];
                v.min_fw_build_yy = val[1];
            }
            0x1e => v.build_type = val[0],
            0x1f => {
                v.min_fw_build_nn = val[0];
                v.build_num = u32le(val);
            }
            0x28 => v.secure_boot = val[0],
            0x2a => v.otp_lock = val[0],
            0x2b => v.api_lock = val[0],
            0x2c => v.debug_lock = val[0],
            0x2d => {
                v.min_fw_build_nn = val[0];
                v.min_fw_build_cw = val[1];
                v.min_fw_build_yy = val[2];
            }
            0x2e => v.limited_cce = val[0],
            0x2f => v.sbe_type = val[0],
            0x30 => v.otp_bd_addr.copy_from_slice(&val[..6]),
            0x32 => v.git_sha1 = u32le(val),
            0x50 => {
                let n = len.min(MAX_FWID);
                v.fw_id = val[..n].iter().copied().take_while(|&b| b != 0).collect();
            }
            _ => {}
        }
        d = &d[2 + len..];
    }
    Ok(v)
}

/// Minimum value length per TLV type, as `btintel_version_tlv_min_len`.
fn tlv_need(ty: u8) -> usize {
    match ty {
        0x10..=0x13 | 0x1f | 0x32 => 4,
        0x16 | 0x1d => 2,
        0x1c | 0x1e | 0x28 | 0x2a | 0x2b | 0x2c | 0x2e | 0x2f => 1,
        0x2d => 3,
        0x30 => 6,
        _ => 0,
    }
}

fn swab16(x: u16) -> u16 {
    x.rotate_left(8)
}

fn cnvx_pack(top: u32) -> u16 {
    let (ty, step) = (top & 0xfff, (top & 0x0f00_0000) >> 24);
    swab16(((ty << 4) | step) as u16)
}

/// Firmware or DDC file name of a TLV-generation controller.
pub fn intel_fw_name_tlv(v: &IntelTlv, suffix: &str) -> String {
    let (cnvi, cnvr) = (cnvx_pack(v.cnvi_top), cnvx_pack(v.cnvr_top));
    if v.hw_variant() >= 0x1e {
        if v.img_type == IMG_BOOTLOADER {
            return format!("intel/ibt-{cnvi:04x}-{cnvr:04x}-iml.{suffix}");
        }
        if v.fw_id.iter().any(|&b| b != 0) {
            let id = String::from_utf8_lossy(&v.fw_id);
            return format!("intel/ibt-{cnvi:04x}-{cnvr:04x}-{id}.{suffix}");
        }
    }
    format!("intel/ibt-{cnvi:04x}-{cnvr:04x}.{suffix}")
}

pub fn intel_iml_name_tlv(v: &IntelTlv, suffix: &str) -> String {
    format!("intel/ibt-{:04x}-{:04x}-iml.{suffix}", cnvx_pack(v.cnvi_top), cnvx_pack(v.cnvr_top))
}

/// Firmware or DDC file name of a legacy-bootloader controller (None: unknown naming).
pub fn intel_fw_name_legacy(v: &IntelVersion, p: &IntelBootParams, suffix: &str) -> Option<String> {
    match v.hw_variant {
        0x0b | 0x0c => Some(format!("intel/ibt-{}-{}.{suffix}", v.hw_variant, p.dev_revid)),
        0x11..=0x14 => Some(format!("intel/ibt-{}-{}-{}.{suffix}", v.hw_variant, v.hw_revision, v.fw_revision)),
        _ => None,
    }
}

/// One Intel vendor event (`ev` is a whole HCI event packet).  Returns true when the event is
/// consumed (not to be shown to user space).  Only meaningful while `st.bootloader` is set.
pub fn intel_recv_event(st: &mut IntelState, ev: &[u8]) -> bool {
    if ev.len() < 3 || ev[0] != 0xff || ev[1] as usize + 2 != ev.len() || !st.bootloader {
        return false;
    }
    let payload = &ev[3..];
    match ev[2] {
        0x02 => {
            // boot-up notification of the operational firmware: struct intel_bootup is 6 bytes
            if payload.len() == 6 {
                st.booting = false;
            }
            true
        }
        0x06 => {
            // secure-send result: { result, opcode(2), status }
            if payload.len() == 4 {
                if payload[0] != 0 {
                    st.firmware_failed = true;
                }
                st.downloading = false;
            }
            true
        }
        _ => false,
    }
}

/// Split a firmware command stream starting at `offset` into the data fragments the bootloader
/// takes: runs of whole HCI commands whose total size is a multiple of four (the file carries
/// Intel_NOP commands for alignment).  Returns (start, length) pairs.
pub fn intel_payload_fragments(fw: &[u8], offset: usize) -> Result<Vec<(usize, usize)>, BtErr> {
    let mut out = Vec::new();
    let mut start = offset;
    let mut len = 0usize;
    while start + len < fw.len() {
        let at = start + len;
        if at + 3 > fw.len() {
            return Err(BtErr::FwInvalid(format!("command header truncated at offset {at}")));
        }
        let plen = fw[at + 2] as usize;
        len += 3 + plen;
        if start + len > fw.len() {
            return Err(BtErr::FwInvalid(format!("command at offset {at} runs past the end of the file")));
        }
        if len % 4 == 0 {
            out.push((start, len));
            start += len;
            len = 0;
        }
    }
    if len != 0 {
        return Err(BtErr::FwInvalid(String::from("command stream does not end on a 4-byte boundary")));
    }
    Ok(out)
}

/// Boot address and firmware build the file's Write_Boot_Params command carries.  The scan starts
/// at `from`, the start of the command stream.
pub fn intel_fw_boot_params(fw: &[u8], from: usize) -> Option<(u32, u8, u8, u8)> {
    let mut at = from;
    while at + 3 <= fw.len() {
        let op = u16::from_le_bytes([fw[at], fw[at + 1]]);
        let plen = fw[at + 2] as usize;
        if at + 3 + plen > fw.len() {
            return None;
        }
        if op == OP_INTEL_WRITE_BOOT_PARAMS && plen >= 7 {
            let p = &fw[at + 3..];
            return Some((u32::from_le_bytes([p[0], p[1], p[2], p[3]]), p[4], p[5], p[6]));
        }
        at += 3 + plen;
    }
    None
}

fn secure_send(h: &mut dyn Hci, ty: u8, data: &[u8]) -> Result<(), BtErr> {
    for chunk in data.chunks(252) {
        let mut p = Vec::with_capacity(1 + chunk.len());
        p.push(ty);
        p.extend_from_slice(chunk);
        h.cmd(OP_INTEL_SECURE_SEND, &p, HCI_INIT_TIMEOUT)?;
    }
    Ok(())
}

fn slice<'a>(fw: &'a [u8], off: usize, len: usize) -> Result<&'a [u8], BtErr> {
    fw.get(off..off.checked_add(len).ok_or(BtErr::FwInvalid(String::from("offset overflow")))?).ok_or_else(|| BtErr::FwInvalid(format!("file too short for offset {off}+{len}")))
}

/// RSA header fragments: init (CSS, 128 B), public key (256 B), signature (256 B at +388).
fn header_rsa(h: &mut dyn Hci, fw: &[u8]) -> Result<(), BtErr> {
    secure_send(h, 0x00, slice(fw, 0, 128)?)?;
    secure_send(h, 0x03, slice(fw, 128, 256)?)?;
    secure_send(h, 0x02, slice(fw, 388, 256)?)
}

fn header_ecdsa(h: &mut dyn Hci, fw: &[u8]) -> Result<(), BtErr> {
    secure_send(h, 0x00, slice(fw, 644, 128)?)?;
    secure_send(h, 0x03, slice(fw, 644 + 128, 96)?)?;
    secure_send(h, 0x02, slice(fw, 644 + 224, 96)?)
}

fn header_hybrid(h: &mut dyn Hci, fw: &[u8]) -> Result<(), BtErr> {
    secure_send(h, 0x00, slice(fw, 0, CSS_HEADER_SIZE)?)?;
    secure_send(h, 0x03, slice(fw, ECDSA_HDR_OFFSET, ECDSA_PUB_KEY_SIZE)?)?;
    secure_send(h, 0x02, slice(fw, ECDSA_HDR_OFFSET + ECDSA_PUB_KEY_SIZE, ECDSA_SIG_SIZE)?)?;
    secure_send(h, 0x05, slice(fw, LMS_OFFSET, LMS_PUB_KEY_SIZE)?)?;
    secure_send(h, 0x04, slice(fw, LMS_OFFSET + LMS_PUB_KEY_SIZE, LMS_SIG_SIZE)?)
}

fn download_payload(h: &mut dyn Hci, fw: &[u8], offset: usize) -> Result<(), BtErr> {
    for (s, l) in intel_payload_fragments(fw, offset)? {
        secure_send(h, 0x01, &fw[s..s + l])?;
    }
    Ok(())
}

enum Dl {
    Done,
    AlreadyLoaded,
}

fn le32(f: &[u8], off: usize) -> Result<u32, BtErr> {
    let b = slice(f, off, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn intel_reset_cmd(h: &mut dyn Hci, reset_type: u8, patch: u8, ddc: u8, boot_option: u8, boot_param: u32) -> Result<(), BtErr> {
    let mut p = [0u8; 8];
    p[0] = reset_type;
    p[1] = patch;
    p[2] = ddc;
    p[3] = boot_option;
    p[4..8].copy_from_slice(&boot_param.to_le_bytes());
    h.cmd(OP_INTEL_RESET, &p, HCI_INIT_TIMEOUT).map(|_| ())
}

/// After a failed download: hard-reset the controller back into the bootloader so a retry is
/// possible.  (A USB controller re-enumerates; that shows up as a disconnect.)
fn reset_to_bootloader(h: &mut dyn Hci) {
    match intel_reset_cmd(h, 1, 1, 1, 0, 0) {
        Ok(()) => {
            h.log("Intel reset sent to retry FW download");
            h.delay_ms(150);
        }
        Err(e) => h.log(&format!("FW download error recovery failed ({e})")),
    }
}

/// Boot the downloaded firmware: Intel Reset with the boot address, then wait for the boot-up
/// event.  The bootloader never says when it is ready; the operational image does.
fn intel_boot(h: &mut dyn Hci, boot_addr: u32) -> Result<(), BtErr> {
    h.intel().booting = true;
    if let Err(e) = intel_reset_cmd(h, 0, 1, 0, 1, boot_addr) {
        h.log(&format!("Intel Soft Reset failed ({e})"));
        reset_to_bootloader(h);
        return Err(e);
    }
    h.log("Waiting for device to boot");
    match h.wait(Wait::Booted, 5000) {
        WaitResult::Done => Ok(()),
        WaitResult::Gone => Err(BtErr::NoDevice),
        WaitResult::TimedOut => {
            h.log("Device boot timeout");
            reset_to_bootloader(h);
            Err(BtErr::Timeout)
        }
    }
}

fn intel_wait_download(h: &mut dyn Hci) -> Result<(), BtErr> {
    h.log("Waiting for firmware download to complete");
    match h.wait(Wait::Downloaded, 5000) {
        WaitResult::Done => {}
        WaitResult::Gone => return Err(BtErr::NoDevice),
        WaitResult::TimedOut => {
            h.log("Firmware loading timeout");
            reset_to_bootloader(h);
            return Err(BtErr::Timeout);
        }
    }
    if h.intel().firmware_failed {
        h.log("Firmware loading failed");
        return Err(BtErr::Failed(String::from("Intel bootloader rejected the firmware")));
    }
    Ok(())
}

fn intel_set_event_mask(h: &mut dyn Hci) -> Result<(), BtErr> {
    // Enables Intel's extra vendor events; the controller works without them.
    let mask = [0x87u8, 0x0c, 0, 0, 0, 0, 0, 0];
    h.cmd(OP_INTEL_SET_EVENT_MASK, &mask, HCI_INIT_TIMEOUT).map(|_| ())
}

/// Apply a DDC file: records of { length, id(2), value } (the length excludes itself).
fn intel_load_ddc(h: &mut dyn Hci, name: &str) {
    let ddc = match h.firmware(name) {
        Ok(d) => d,
        Err(_) => {
            h.log(&format!("Failed to load Intel DDC file {name}: not found (the controller works without it)"));
            return;
        }
    };
    h.log(&format!("Found Intel DDC parameters: {name}"));
    let mut at = 0usize;
    while at < ddc.len() {
        let plen = ddc[at] as usize + 1;
        if plen < 3 || plen > ddc.len() - at {
            h.log(&format!("Malformed DDC record (plen={plen}, remaining={})", ddc.len() - at));
            return;
        }
        if let Err(e) = h.cmd(OP_INTEL_WRITE_DDC, &ddc[at..at + plen], HCI_INIT_TIMEOUT) {
            h.log(&format!("Failed to send Intel_Write_DDC ({e})"));
            return;
        }
        at += plen;
    }
    h.log("Applying Intel DDC parameters completed");
}

fn missing(h: &mut dyn Hci, name: &str, e: FwError) -> BtErr {
    match e {
        FwError::NotFound => {
            h.log(&format!("firmware file {name} not found in /lib/firmware: this controller cannot work without it (install linux-firmware's intel/ files, uncompressed)"));
            BtErr::FwMissing(String::from(name))
        }
        FwError::Bad => BtErr::FwInvalid(format!("{name} cannot be read")),
    }
}

/// Legacy bootloader generation: SfP, WsP, JfP, ThP, HrP, CcP (hw_variant 0x0b, 0x0c, 0x11..0x14).
fn intel_bootloader_setup(h: &mut dyn Hci, ver: &IntelVersion) -> Result<SetupInfo, BtErr> {
    let mut boot_param = 0u32;
    h.intel().bootloader = true;
    let mut downloaded = false;
    let mut params = IntelBootParams::default();
    'download: {
        if ver.fw_variant == 0x23 {
            h.intel().bootloader = false;
            if matches!(ver.hw_variant, 0x0b | 0x0c) {
                // operational and no version check possible
                return Ok(SetupInfo { hw_info: format!("INTEL platform={} variant={} revision={}", ver.hw_platform, ver.hw_variant, ver.hw_revision), firmware_loaded: false, wideband_speech: true });
            }
        } else {
            let d = h.cmd(OP_INTEL_READ_BOOT_PARAMS, &[], HCI_INIT_TIMEOUT)?;
            params = intel_parse_boot_params(&d).ok_or(BtErr::BadReply("boot parameters size"))?;
            h.log(&format!(
                "Device revision is {}, secure boot {}, OTP lock {}, API lock {}, debug lock {}, minimum firmware build {} week {} {}",
                params.dev_revid,
                params.secure_boot,
                params.otp_lock,
                params.api_lock,
                params.debug_lock,
                params.min_fw_build_nn,
                params.min_fw_build_cw,
                2000 + params.min_fw_build_yy as u32
            ));
            // Every fragment must be acknowledged with a Command Complete.
            if params.limited_cce != 0 {
                return Err(BtErr::Unsupported(format!("Intel firmware loading method {}", params.limited_cce)));
            }
            if params.otp_bdaddr == [0; 6] {
                h.log("No device address configured");
            }
        }
        let Some(name) = intel_fw_name_legacy(ver, &params, "sfi") else {
            if h.intel().bootloader {
                return Err(BtErr::Unsupported(String::from("Intel firmware naming")));
            }
            break 'download;
        };
        let fw = match h.firmware(&name) {
            Ok(f) => f,
            Err(e) => {
                if !h.intel().bootloader {
                    break 'download;
                }
                return Err(missing(h, &name, e));
            }
        };
        h.log(&format!("Found device firmware: {name}"));
        if fw.len() < RSA_HEADER_LEN {
            return Err(BtErr::FwInvalid(format!("{name} has {} bytes", fw.len())));
        }
        h.intel().downloading = true;
        h.intel().firmware_failed = false;
        let r = (|| -> Result<Dl, BtErr> {
            if !matches!(ver.hw_variant, 0x0b | 0x0c) {
                if let Some((addr, nn, ww, yy)) = intel_fw_boot_params(&fw, RSA_HEADER_LEN) {
                    boot_param = addr;
                    h.log(&format!("Boot Address: 0x{addr:x}, Firmware Version: {nn}-{ww}.{yy}"));
                    if (nn, ww, yy) == (ver.fw_build_num, ver.fw_build_ww, ver.fw_build_yy) {
                        h.log("Firmware already loaded");
                        return Ok(Dl::AlreadyLoaded);
                    }
                }
            } else if let Some((addr, ..)) = intel_fw_boot_params(&fw, RSA_HEADER_LEN) {
                boot_param = addr;
            }
            // Running operational firmware that differs from the file would have to be reset
            // into the bootloader first.
            if ver.fw_variant == 0x23 {
                return Err(BtErr::Failed(String::from("operational firmware differs from the file")));
            }
            header_rsa(h, &fw)?;
            download_payload(h, &fw, RSA_HEADER_LEN)?;
            Ok(Dl::Done)
        })();
        match r {
            Ok(Dl::AlreadyLoaded) => h.intel().downloading = false,
            Ok(Dl::Done) => {
                intel_wait_download(h)?;
                downloaded = true;
            }
            Err(e) => {
                reset_to_bootloader(h);
                return Err(e);
            }
        }
    }
    if ver.fw_variant != 0x23 {
        intel_boot(h, boot_param)?;
        h.intel().bootloader = false;
        if let Some(ddc) = intel_fw_name_legacy(ver, &params, "ddc") {
            intel_load_ddc(h, &ddc);
        }
        let d = h.cmd(OP_INTEL_READ_VERSION, &[], HCI_CMD_TIMEOUT)?;
        if let Some(n) = intel_parse_version(&d) {
            h.log(&format!("Intel firmware revision {} build {}-{}.{}", n.fw_revision, n.fw_build_num, n.fw_build_ww, n.fw_build_yy));
        }
    }
    let _ = intel_set_event_mask(h);
    Ok(SetupInfo { hw_info: format!("INTEL platform={} variant={} revision={}", ver.hw_platform, ver.hw_variant, ver.hw_revision), firmware_loaded: downloaded, wideband_speech: true })
}

/// Download the firmware for a TLV-generation controller (`btintel_prepare_fw_download_tlv`).
fn intel_prepare_download_tlv(h: &mut dyn Hci, ver: &IntelTlv, boot_param: &mut u32) -> Result<(), BtErr> {
    if ver.img_type == IMG_OP {
        h.intel().bootloader = false;
    } else if ver.otp_bd_addr == [0; 6] {
        h.log("No device address configured");
    }
    let name = if ver.img_type == IMG_OP && ver.hw_variant() >= 0x1e { intel_iml_name_tlv(ver, "sfi") } else { intel_fw_name_tlv(ver, "sfi") };
    let fw = match h.firmware(&name) {
        Ok(f) => f,
        Err(e) => {
            if !h.intel().bootloader {
                return Ok(()); // operational firmware is running; the file is only for the version check
            }
            return Err(missing(h, &name, e));
        }
    };
    h.log(&format!("Found device firmware: {name}"));
    if fw.len() < RSA_HEADER_LEN {
        return Err(BtErr::FwInvalid(format!("{name} has {} bytes", fw.len())));
    }
    h.intel().downloading = true;
    h.intel().firmware_failed = false;
    let hw_variant = ver.hw_variant();
    let r = (|| -> Result<Dl, BtErr> {
        // CSS header version at +8 decides which secure-boot header layout the file has.
        let css = le32(&fw, CSS_HEADER_OFFSET)?;
        // Skip the download if the file is the firmware that already runs.
        if let Some((addr, nn, cw, yy)) = intel_fw_boot_params(&fw, if css == HYBRID_HEADER_VER { CMD_BUFFER_OFFSET } else { RSA_HEADER_LEN }) {
            *boot_param = addr;
            h.log(&format!("Boot Address: 0x{addr:x}, Firmware Version: {nn}-{cw}.{yy}"));
            if (nn, cw, yy) == (ver.min_fw_build_nn, ver.min_fw_build_cw, ver.min_fw_build_yy) {
                h.log("Firmware already loaded");
                return Ok(Dl::AlreadyLoaded);
            }
        }
        if ver.img_type == IMG_OP {
            return Err(BtErr::Failed(String::from("operational firmware differs from the file: reset into the bootloader needed")));
        }
        if css != RSA_HEADER_VER && css != HYBRID_HEADER_VER {
            return Err(BtErr::FwInvalid(format!("invalid CSS header version 0x{css:08x}")));
        }
        if hw_variant <= 0x14 {
            if ver.sbe_type != 0 {
                return Err(BtErr::FwInvalid(format!("invalid SBE type for hardware variant {hw_variant}")));
            }
            header_rsa(h, &fw)?;
            download_payload(h, &fw, RSA_HEADER_LEN)?;
        } else if hw_variant >= 0x17 && css == RSA_HEADER_VER {
            if *slice(&fw, ECDSA_OFFSET, 1)?.first().unwrap_or(&0) != 0x06 {
                return Err(BtErr::FwInvalid(String::from("no ECDSA header behind the RSA header")));
            }
            let c2 = le32(&fw, ECDSA_OFFSET + CSS_HEADER_OFFSET)?;
            if c2 != ECDSA_HEADER_VER {
                return Err(BtErr::FwInvalid(format!("invalid ECDSA CSS header version 0x{c2:08x}")));
            }
            match ver.sbe_type {
                0x00 => header_rsa(h, &fw)?,
                0x01 => header_ecdsa(h, &fw)?,
                _ => {}
            }
            if ver.sbe_type <= 1 {
                download_payload(h, &fw, RSA_HEADER_LEN + ECDSA_HEADER_LEN)?;
            }
        } else if hw_variant >= 0x20 && css == HYBRID_HEADER_VER {
            header_hybrid(h, &fw)?;
            download_payload(h, &fw, CMD_BUFFER_OFFSET)?;
        }
        Ok(Dl::Done)
    })();
    match r {
        Ok(Dl::AlreadyLoaded) => {
            h.intel().downloading = false;
            Ok(())
        }
        Ok(Dl::Done) => intel_wait_download(h),
        Err(e) => {
            reset_to_bootloader(h);
            Err(e)
        }
    }
}

fn read_version_tlv(h: &mut dyn Hci) -> Result<IntelTlv, BtErr> {
    let d = h.cmd(OP_INTEL_READ_VERSION, &[0xff], HCI_CMD_TIMEOUT)?;
    intel_parse_version_tlv(&d)
}

fn intel_bootloader_setup_tlv(h: &mut dyn Hci, ver: &mut IntelTlv) -> Result<(), BtErr> {
    let mut boot_param = 0u32;
    *h.intel() = IntelState { bootloader: true, ..IntelState::default() };
    intel_prepare_download_tlv(h, ver, &mut boot_param)?;
    if ver.img_type != IMG_OP {
        intel_boot(h, boot_param)?;
        *ver = read_version_tlv(h)?;
        // Blazar: the bootloader first takes an intermediate loader image, then the real one.
        if ver.img_type == IMG_IML {
            intel_prepare_download_tlv(h, ver, &mut boot_param)?;
            intel_boot(h, boot_param)?;
        }
        h.intel().bootloader = false;
        intel_load_ddc(h, &intel_fw_name_tlv(ver, "ddc"));
        let n = read_version_tlv(h)?;
        h.log(&format!("Intel firmware: image type {} build {} {}-{}.{}", n.img_type, n.build_num, n.min_fw_build_nn, n.min_fw_build_cw, n.min_fw_build_yy));
        *ver = n;
    }
    let _ = intel_set_event_mask(h);
    Ok(())
}

/// Bring up an Intel controller: Read Version decides between the ROM, legacy bootloader and
/// TLV generations; the firmware is downloaded when the controller sits in its bootloader.
pub fn intel_setup(h: &mut dyn Hci, quirks: u32) -> Result<SetupInfo, BtErr> {
    if quirks & (quirk::BROKEN_INITIAL_NCMD | quirk::BROKEN_SHUTDOWN_LED) != 0 {
        // works around controllers whose first command reports zero credits / that sleep in RFKILL
        h.cmd(super::hci_proto::OP_RESET, &[], HCI_INIT_TIMEOUT)?;
    }
    let d = h.cmd(OP_INTEL_READ_VERSION, &[0xff], HCI_CMD_TIMEOUT)?;
    if d.len() == 9 && d[0] == 0x37 {
        let ver = intel_parse_version(&d).ok_or(BtErr::BadReply("version"))?;
        h.log(&format!("Intel legacy version: platform {} variant {} revision {} fw variant 0x{:02x} revision {} build {}-{}.{}", ver.hw_platform, ver.hw_variant, ver.hw_revision, ver.fw_variant, ver.fw_revision, ver.fw_build_num, ver.fw_build_ww, ver.fw_build_yy));
        return match ver.hw_variant {
            0x07 | 0x08 => Err(BtErr::Unsupported(String::from("Intel ROM generation (hw_variant 7/8: 7260/7265 .bseq patching) is not implemented"))),
            0x0b | 0x0c | 0x11..=0x14 => intel_bootloader_setup(h, &ver),
            v => Err(BtErr::Unsupported(format!("Intel hw variant {v}"))),
        };
    }
    let mut tlv = intel_parse_version_tlv(&d)?;
    if tlv.hw_platform() != 0x37 {
        return Err(BtErr::Unsupported(format!("Intel hardware platform 0x{:02x}", tlv.hw_platform())));
    }
    let hw = tlv.hw_variant();
    h.log(&format!("Intel TLV version: hw variant 0x{hw:02x} image type {} build {} timestamp {}-{}", tlv.img_type, tlv.build_num, tlv.min_fw_build_cw, tlv.min_fw_build_yy));
    match hw {
        0x11..=0x14 => {
            // These parts' bootloaders want the legacy naming: re-read the version without parameters.
            let d = h.cmd(OP_INTEL_READ_VERSION, &[], HCI_CMD_TIMEOUT)?;
            let ver = intel_parse_version(&d).ok_or(BtErr::BadReply("legacy version"))?;
            intel_bootloader_setup(h, &ver)
        }
        0x17 | 0x18 | 0x19 | 0x1b | 0x1c | 0x1d | 0x1e | 0x1f | 0x20 | 0x21 | 0x22 => {
            intel_bootloader_setup_tlv(h, &mut tlv)?;
            Ok(SetupInfo { hw_info: format!("INTEL platform={} variant={}", tlv.hw_platform(), hw), firmware_loaded: true, wideband_speech: true })
        }
        v => Err(BtErr::Unsupported(format!("Intel hw variant 0x{v:02x}"))),
    }
}

// ---------------------------------------------------------------------------
// Realtek.
// ---------------------------------------------------------------------------

pub const RTL_FRAG_LEN: usize = 252;
const RTL_EPATCH_SIGNATURE: &[u8; 8] = b"Realtech";
const RTL_EPATCH_SIGNATURE_V2: &[u8; 8] = b"RTBTCore";
const RTL_EXT_SIG: [u8; 4] = [0x51, 0x04, 0xfd, 0x77];
const RTL_EPATCH_HDR: usize = 14;
const RTL_EPATCH_HDR_V2: usize = 20;
const RTL_CHIP_SUBVER: [u8; 5] = [0x10, 0x38, 0x04, 0x28, 0x80];
const RTL_CHIP_REV: [u8; 5] = [0x10, 0x3a, 0x04, 0x28, 0x80];
const RTL_SEC_PROJ: [u8; 5] = [0x10, 0xa4, 0xad, 0x00, 0xb0];

pub const OP_RTL_DOWNLOAD: u16 = 0xfc20;
pub const OP_RTL_READ_REG: u16 = 0xfc61;
pub const OP_RTL_DROP_FW: u16 = 0xfc66;
pub const OP_RTL_ROM_VERSION: u16 = 0xfc6d;

#[derive(Clone, Copy, Debug)]
pub struct RtlIc {
    pub lmp_subver: u16,
    pub hci_rev: u16,
    pub hci_ver: u8,
    pub config_needed: bool,
    pub has_rom_version: bool,
    pub fw_name: &'static str,
    pub cfg_name: Option<&'static str>,
    pub hw_info: &'static str,
}

const fn ic(lmp: u16, rev: u16, ver: u8, config_needed: bool, rom: bool, fw: &'static str, cfg: Option<&'static str>, hw: &'static str) -> RtlIc {
    RtlIc { lmp_subver: lmp, hci_rev: rev, hci_ver: ver, config_needed, has_rom_version: rom, fw_name: fw, cfg_name: cfg, hw_info: hw }
}

/// The USB Realtek controllers `btrtl.c` knows (the UART variants are left out).
pub const RTL_IC_TABLE: &[RtlIc] = &[
    ic(0x1200, 0xb, 0x6, false, false, "rtl_bt/rtl8723a_fw", None, "rtl8723au"),
    ic(0x8723, 0xb, 0x6, false, true, "rtl_bt/rtl8723b_fw", Some("rtl_bt/rtl8723b_config"), "rtl8723bu"),
    ic(0x8723, 0xd, 0x8, true, true, "rtl_bt/rtl8723d_fw", Some("rtl_bt/rtl8723d_config"), "rtl8723du"),
    ic(0x8821, 0xa, 0x6, false, true, "rtl_bt/rtl8821a_fw", Some("rtl_bt/rtl8821a_config"), "rtl8821au"),
    ic(0x8821, 0xc, 0x8, false, true, "rtl_bt/rtl8821c_fw", Some("rtl_bt/rtl8821c_config"), "rtl8821cu"),
    ic(0x8761, 0xa, 0x6, false, true, "rtl_bt/rtl8761a_fw", Some("rtl_bt/rtl8761a_config"), "rtl8761au"),
    ic(0x8761, 0xb, 0xa, false, true, "rtl_bt/rtl8761bu_fw", Some("rtl_bt/rtl8761bu_config"), "rtl8761bu"),
    ic(0x8761, 0x0e, 0, false, true, "rtl_bt/rtl8761cu_fw", Some("rtl_bt/rtl8761cu_config"), "rtl8761cu"),
    ic(0x8822, 0xc, 0xa, false, true, "rtl_bt/rtl8822cu_fw", Some("rtl_bt/rtl8822cu_config"), "rtl8822cu"),
    ic(0x8822, 0xb, 0x7, true, true, "rtl_bt/rtl8822b_fw", Some("rtl_bt/rtl8822b_config"), "rtl8822bu"),
    ic(0x8852, 0xa, 0xb, false, true, "rtl_bt/rtl8852au_fw", Some("rtl_bt/rtl8852au_config"), "rtl8852au"),
    ic(0x8852, 0xb, 0xb, false, true, "rtl_bt/rtl8852bu_fw", Some("rtl_bt/rtl8852bu_config"), "rtl8852bu"),
    ic(0x8852, 0xc, 0xc, false, true, "rtl_bt/rtl8852cu_fw", Some("rtl_bt/rtl8852cu_config"), "rtl8852cu"),
    ic(0x8851, 0xb, 0xc, false, true, "rtl_bt/rtl8851bu_fw", Some("rtl_bt/rtl8851bu_config"), "rtl8851bu"),
    ic(0x8922, 0xa, 0xc, false, true, "rtl_bt/rtl8922au_fw", Some("rtl_bt/rtl8922au_config"), "rtl8922au"),
    ic(0x8852, 0x87, 0xc, false, true, "rtl_bt/rtl8852btu_fw", Some("rtl_bt/rtl8852btu_config"), "rtl8852btu"),
];

pub fn rtl_match_ic(lmp_subver: u16, hci_rev: u16, hci_ver: u8) -> Option<&'static RtlIc> {
    RTL_IC_TABLE.iter().find(|i| i.lmp_subver == lmp_subver && i.hci_rev == hci_rev && (i.hci_ver == hci_ver || i.hci_ver == 0))
}

/// (project id in the patch file, LMP subversion of the ROM it is for).
const RTL_PROJECTS: &[(u8, u16)] = &[
    (0, 0x1200),
    (1, 0x8723),
    (2, 0x8821),
    (3, 0x8761),
    (7, 0x8703),
    (8, 0x8822),
    (9, 0x8723),
    (10, 0x8821),
    (13, 0x8822),
    (14, 0x8761),
    (18, 0x8852),
    (20, 0x8852),
    (25, 0x8852),
    (36, 0x8851),
    (44, 0x8922),
    (47, 0x8852),
    (51, 0x8761),
];

struct Iov<'a> {
    d: &'a [u8],
}

impl<'a> Iov<'a> {
    fn pull(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.d.len() < n {
            return None;
        }
        let (a, b) = self.d.split_at(n);
        self.d = b;
        Some(a)
    }
}

fn rd32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn bad(w: &str) -> BtErr {
    BtErr::FwInvalid(String::from(w))
}

/// Parse a Realtek patch file for the chip (`lmp_subver` of the matched IC, `rom_version`, `key_id`)
/// into the byte stream to download.  Returns (stream, project id).
pub fn rtl_parse_firmware(fw: &[u8], lmp_subver: u16, rom_version: u8, key_id: u8) -> Result<(Vec<u8>, u8), BtErr> {
    if fw.len() <= 8 {
        return Err(bad("too short"));
    }
    let v2 = if &fw[..8] == RTL_EPATCH_SIGNATURE {
        false
    } else if &fw[..8] == RTL_EPATCH_SIGNATURE_V2 {
        true
    } else {
        return Err(bad("bad EPATCH signature"));
    };
    let min = if v2 { RTL_EPATCH_HDR_V2 } else { RTL_EPATCH_HDR } + RTL_EXT_SIG.len() + 3;
    if fw.len() < min {
        return Err(bad("too short for its header"));
    }
    if fw[fw.len() - 4..] != RTL_EXT_SIG {
        return Err(bad("extension section signature mismatch"));
    }
    // Walk the instructions backwards from the end until the one naming the project.
    let mut p = fw.len() - 4;
    let mut project_id: Option<u8> = None;
    while p >= RTL_EPATCH_HDR + 3 {
        p -= 1;
        let opcode = fw[p];
        p -= 1;
        let length = fw[p] as usize;
        p -= 1;
        let data = fw[p];
        if opcode == 0xff {
            break;
        }
        if length == 0 {
            return Err(bad("instruction with length 0"));
        }
        if opcode == 0 && length == 1 {
            project_id = Some(data);
            break;
        }
        match p.checked_sub(length) {
            Some(q) => p = q,
            None => break,
        }
    }
    let project_id = project_id.ok_or_else(|| bad("no version instruction"))?;
    let want = RTL_PROJECTS.iter().find(|(id, _)| *id == project_id).ok_or_else(|| BtErr::FwInvalid(format!("unknown project id {project_id}")))?.1;
    if want != lmp_subver {
        return Err(BtErr::FwInvalid(format!("firmware is for {want:04x} but this is a {lmp_subver:04x}")));
    }
    if v2 {
        return rtl_parse_v2(fw, rom_version, key_id).map(|v| (v, project_id));
    }
    let num_patches = u16::from_le_bytes([fw[12], fw[13]]) as usize;
    if fw.len() < min + 8 * num_patches {
        return Err(bad("patch table runs past the end"));
    }
    let id_base = RTL_EPATCH_HDR;
    let len_base = id_base + 2 * num_patches;
    let off_base = len_base + 2 * num_patches;
    let mut found: Option<(usize, usize)> = None;
    for i in 0..num_patches {
        let chip = u16::from_le_bytes([fw[id_base + 2 * i], fw[id_base + 2 * i + 1]]);
        if chip as usize == rom_version as usize + 1 {
            let plen = u16::from_le_bytes([fw[len_base + 2 * i], fw[len_base + 2 * i + 1]]) as usize;
            let poff = rd32(&fw[off_base + 4 * i..]) as usize;
            found = Some((plen, poff));
            break;
        }
    }
    let (plen, poff) = found.ok_or_else(|| bad("no patch for this chip revision"))?;
    if poff == 0 {
        return Err(bad("no patch for this chip revision"));
    }
    if plen < 4 || poff > fw.len() || plen > fw.len() - poff {
        return Err(bad("patch outside the file"));
    }
    let mut out = Vec::with_capacity(plen);
    out.extend_from_slice(&fw[poff..poff + plen - 4]);
    out.extend_from_slice(&fw[8..12]); // the firmware version goes at the end
    Ok((out, project_id))
}

fn rtl_parse_v2(fw: &[u8], rom_version: u8, key_id: u8) -> Result<Vec<u8>, BtErr> {
    // the last seven bytes are a tail, not sections
    let mut iov = Iov { d: &fw[..fw.len() - 7] };
    let hdr = iov.pull(RTL_EPATCH_HDR_V2).ok_or_else(|| bad("v2 header"))?;
    let num_sections = rd32(&hdr[16..]);
    // (priority, data) of the selected subsections, kept ordered by priority
    let mut subs: Vec<(u8, &[u8])> = Vec::new();
    for _ in 0..num_sections {
        let Some(sec) = iov.pull(8) else { break };
        let (opcode, slen) = (rd32(sec), rd32(&sec[4..]) as usize);
        let Some(body) = iov.pull(slen) else { break };
        match opcode {
            1 | 2 => {}
            3 if key_id != 0 => {}
            _ => continue,
        }
        let mut b = Iov { d: body };
        let Some(sh) = b.pull(4) else { return Err(bad("section header")) };
        let n = u16::from_le_bytes([sh[0], sh[1]]);
        for _ in 0..n {
            let Some(c) = b.pull(8) else { break };
            let (eco, prio, cb0, len) = (c[0], c[1], c[2], rd32(&c[4..]) as usize);
            let Some(data) = b.pull(len) else { break };
            if eco as usize != rom_version as usize + 1 {
                continue;
            }
            if opcode == 3 && cb0 != key_id {
                continue;
            }
            let at = subs.iter().position(|s| s.0 >= prio).unwrap_or(subs.len());
            subs.insert(at, (prio, data));
        }
    }
    let total: usize = subs.iter().map(|s| s.1.len()).sum();
    if total == 0 {
        return Err(bad("no patch for this chip revision (v2)"));
    }
    let mut out = Vec::with_capacity(total);
    for s in subs {
        out.extend_from_slice(s.1);
    }
    Ok(out)
}

/// The 0xfc20 download commands for `data`: (index byte, chunk).  `frag_num = len/252 + 1`, so a
/// length that is a multiple of 252 ends with an empty last fragment, exactly as the Linux driver.
pub fn rtl_fragments(data: &[u8]) -> Vec<(u8, &[u8])> {
    let frag_num = data.len() / RTL_FRAG_LEN + 1;
    let mut out = Vec::with_capacity(frag_num);
    let mut j: u8 = 0;
    for i in 0..frag_num {
        let mut index = j;
        j += 1;
        if index == 0x7f {
            j = 1;
        }
        let start = i * RTL_FRAG_LEN;
        let end = if i == frag_num - 1 {
            index |= 0x80;
            data.len()
        } else {
            start + RTL_FRAG_LEN
        };
        out.push((index, &data[start.min(data.len())..end]));
    }
    out
}

fn rtl_read_reg16(h: &mut dyn Hci, cmd: &[u8; 5]) -> Result<u16, BtErr> {
    let d = h.cmd(OP_RTL_READ_REG, cmd, HCI_INIT_TIMEOUT)?;
    if d.len() != 2 {
        return Err(BtErr::BadReply("Realtek register read length"));
    }
    Ok(u16::from_le_bytes([d[0], d[1]]))
}

struct LocalVersion {
    hci_ver: u8,
    hci_rev: u16,
    lmp_ver: u8,
    lmp_subver: u16,
}

fn rtl_read_local_version(h: &mut dyn Hci) -> Result<LocalVersion, BtErr> {
    let d = h.cmd(super::hci_proto::OP_READ_LOCAL_VERSION, &[], HCI_INIT_TIMEOUT)?;
    if d.len() != 8 {
        return Err(BtErr::BadReply("Read Local Version length"));
    }
    Ok(LocalVersion { hci_ver: d[0], hci_rev: u16::from_le_bytes([d[1], d[2]]), lmp_ver: d[3], lmp_subver: u16::from_le_bytes([d[6], d[7]]) })
}

fn rtl_load(h: &mut dyn Hci, name: &str) -> Result<Vec<u8>, FwError> {
    h.log(&format!("loading {name}"));
    h.firmware(name)
}

/// Bring up a Realtek USB controller: identify it, download its patch (+ config) and report.
pub fn realtek_setup(h: &mut dyn Hci) -> Result<SetupInfo, BtErr> {
    let mut dropped = false;
    let (ic, lv) = loop {
        let mut lmp_subver = rtl_read_reg16(h, &RTL_CHIP_SUBVER)?;
        let lv = if lmp_subver == 0x8822 && rtl_read_reg16(h, &RTL_CHIP_REV)? == 0x000e {
            LocalVersion { hci_ver: 0x0c, hci_rev: 0x000e, lmp_ver: 0x0c, lmp_subver }
        } else {
            let lv = rtl_read_local_version(h)?;
            lmp_subver = lv.lmp_subver;
            lv
        };
        let ic = rtl_match_ic(lmp_subver, lv.hci_rev, lv.hci_ver);
        h.log(&format!("examining hci_ver={:02x} hci_rev={:04x} lmp_ver={:02x} lmp_subver={:04x}", lv.hci_ver, lv.hci_rev, lv.lmp_ver, lmp_subver));
        if ic.is_none() && !dropped {
            // Not a known ROM: possibly firmware that is already running; ask the chip to drop it
            // and look again (Linux does this once).
            h.cmd_nowait(OP_RTL_DROP_FW, &[])?;
            h.delay_ms(200);
            dropped = true;
            continue;
        }
        break (ic, lv);
    };
    let Some(ic) = ic else {
        h.log(&format!("unknown IC info, lmp subver {:04x}, hci rev {:04x}, hci ver {:04x}: assuming no firmware upload needed", lv.lmp_subver, lv.hci_rev, lv.hci_ver));
        return Ok(SetupInfo { hw_info: String::from("RTL unknown"), firmware_loaded: false, wideband_speech: false });
    };
    let mut rom_version = 0u8;
    if ic.has_rom_version {
        let d = h.cmd(OP_RTL_ROM_VERSION, &[], HCI_INIT_TIMEOUT)?;
        if d.len() != 1 {
            return Err(BtErr::BadReply("ROM version length"));
        }
        rom_version = d[0];
        h.log(&format!("rom_version status=0 version={rom_version:x}"));
    }
    let key_id = (rtl_read_reg16(h, &RTL_SEC_PROJ)? & 0xff) as u8;
    h.log(&format!("key id {key_id}"));
    let mut fw = Err(FwError::NotFound);
    let mut tried = String::new();
    if ic.lmp_subver == 0x8852 && lv.hci_rev == 0x000c {
        let n = format!("{}_v2.bin", ic.fw_name);
        fw = rtl_load(h, &n);
        tried = n;
    }
    if fw.is_err() {
        let n = format!("{}.bin", ic.fw_name);
        fw = rtl_load(h, &n);
        tried = n;
    }
    let fw = match fw {
        Ok(f) => f,
        Err(e) => return Err(missing_rtl(h, &tried, e)),
    };
    let mut cfg = Vec::new();
    if let (Some(cname), 0) = (ic.cfg_name, key_id) {
        let n = format!("{cname}.bin");
        match rtl_load(h, &n) {
            Ok(c) => cfg = c,
            Err(e) => {
                if ic.config_needed {
                    h.log(&format!("mandatory config file {n} not found in /lib/firmware"));
                    return Err(missing_rtl(h, &n, e));
                }
                h.log(&format!("optional config file {n} not found: continuing without"));
            }
        }
    }
    let (patch, project) = if ic.lmp_subver == 0x1200 {
        if fw.len() < 8 || &fw[..8] == RTL_EPATCH_SIGNATURE {
            return Err(bad("unexpected EPATCH signature for an RTL8723A"));
        }
        (fw, 0u8)
    } else {
        let (mut p, id) = rtl_parse_firmware(&fw, ic.lmp_subver, rom_version, key_id)?;
        p.extend_from_slice(&cfg);
        (p, id)
    };
    h.log(&format!("cfg_sz {}, total sz {}", cfg.len(), patch.len()));
    for (index, chunk) in rtl_fragments(&patch) {
        let mut cmd = Vec::with_capacity(1 + chunk.len());
        cmd.push(index);
        cmd.extend_from_slice(chunk);
        let d = h.cmd(OP_RTL_DOWNLOAD, &cmd, HCI_INIT_TIMEOUT)?;
        if d.len() != 1 {
            return Err(BtErr::BadReply("download response length"));
        }
    }
    let nv = rtl_read_local_version(h)?;
    h.log(&format!("fw version 0x{:04x}{:04x}", nv.hci_rev, nv.lmp_subver));
    let wbs = matches!(project, 13 | 18 | 20 | 25 | 36 | 44 | 47 | 51);
    Ok(SetupInfo { hw_info: format!("RTL lmp_subver={} hci_rev={} hci_ver={} {}", ic.lmp_subver, ic.hci_rev, ic.hci_ver, ic.hw_info), firmware_loaded: true, wideband_speech: wbs })
}

fn missing_rtl(h: &mut dyn Hci, name: &str, e: FwError) -> BtErr {
    match e {
        FwError::NotFound => {
            h.log(&format!("firmware file {name} not found in /lib/firmware: this controller cannot work without it (install linux-firmware's rtl_bt/ files, uncompressed)"));
            BtErr::FwMissing(String::from(name))
        }
        FwError::Bad => BtErr::FwInvalid(format!("{name} cannot be read")),
    }
}

/// Run the vendor flow for `vendor` (Generic: nothing to do).
pub fn setup(h: &mut dyn Hci, vendor: Vendor, quirks: u32) -> Result<Option<SetupInfo>, BtErr> {
    match vendor {
        Vendor::Intel if quirks & quirk::INTEL_BOOT == 0 => intel_setup(h, quirks).map(Some),
        Vendor::Intel => Err(BtErr::Unsupported(String::from("Intel controller in raw boot mode (8087:0a5a)"))),
        Vendor::Realtek => realtek_setup(h).map(Some),
        _ if quirks & quirk::SETUP_UNSUPPORTED != 0 => {
            h.log(&format!("{} controller: the vendor firmware flow is not implemented, using it as it came out of reset", vendor.name()));
            Ok(None)
        }
        _ => Ok(None),
    }
}
