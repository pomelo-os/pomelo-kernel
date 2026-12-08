// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The ACPI `TPM2` table (TCG ACPI specification): which interface the TPM has and where.
//!
//! Firmware memory is untrusted: every field is read through bounds-checked accessors, and
//! revisions with and without the optional trailer (start-method parameters, event log area) are
//! accepted.

use alloc::string::String;
use alloc::format;

/// Fixed part: header (36) + platform class (2) + reserved (2) + control address (8) + start method (4).
const FIXED_LEN: usize = 52;
/// Start-method specific parameters, present in revision 4 tables (12 bytes).
const PARAMS_LEN: usize = 12;
/// With the trailer: minimum log length (u32) and log address (u64) follow the parameters.
const FULL_LEN: usize = FIXED_LEN + PARAMS_LEN + 4 + 8;

pub const SM_NOT_ALLOWED: u32 = 0;
pub const SM_ACPI_START: u32 = 2;
pub const SM_MEMORY_MAPPED: u32 = 6;
pub const SM_CRB: u32 = 7;
pub const SM_CRB_ACPI_START: u32 = 8;
pub const SM_CRB_SMC: u32 = 11;
pub const SM_CRB_PLUTON: u32 = 13;
pub const SM_CRB_FFA: u32 = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tpm2Table {
    pub revision: u8,
    pub length: u32,
    pub checksum_ok: bool,
    pub platform_class: u16,
    pub control_address: u64,
    pub start_method: u32,
    /// Start-method specific parameters actually present (zero padded).
    pub params: [u8; PARAMS_LEN],
    pub params_len: usize,
    /// Event log area (LAML/LASA), when the table is long enough to carry it.
    pub log_min_len: u32,
    pub log_addr: u64,
    pub has_log: bool,
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// Decode a copy of the table.  `None` when it is not a TPM2 table or too short to name a start method.
pub fn parse(data: &[u8]) -> Option<Tpm2Table> {
    if data.get(0..4)? != b"TPM2" {
        return None;
    }
    let length = le32(data, 4)?;
    // The header length must fit the bytes we have; trailing bytes (copy padding) are ignored.
    if (length as usize) < FIXED_LEN || length as usize > data.len() {
        return None;
    }
    let t = &data[..length as usize];
    let checksum_ok = t.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0;
    let mut params = [0u8; PARAMS_LEN];
    let params_len = (t.len() - FIXED_LEN).min(PARAMS_LEN);
    params[..params_len].copy_from_slice(&t[FIXED_LEN..FIXED_LEN + params_len]);
    let has_log = t.len() >= FULL_LEN;
    let (log_min_len, log_addr) = if has_log { (le32(t, FIXED_LEN + PARAMS_LEN)?, le64(t, FIXED_LEN + PARAMS_LEN + 4)?) } else { (0, 0) };
    Some(Tpm2Table {
        revision: *t.get(8)?,
        length,
        checksum_ok,
        platform_class: le16(t, 36)?,
        control_address: le64(t, 40)?,
        start_method: le32(t, 48)?,
        params,
        params_len,
        log_min_len,
        log_addr,
        has_log,
    })
}

pub fn start_method_name(sm: u32) -> &'static str {
    match sm {
        SM_NOT_ALLOWED => "not allowed",
        SM_ACPI_START => "ACPI start",
        SM_MEMORY_MAPPED => "memory-mapped I/O (TIS)",
        SM_CRB => "CRB",
        SM_CRB_ACPI_START => "CRB with ACPI start",
        SM_CRB_SMC => "CRB with Arm SMC",
        SM_CRB_PLUTON => "CRB with Pluton",
        SM_CRB_FFA => "CRB with Arm FF-A",
        _ => "reserved",
    }
}

/// What the kernel does for a start method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Tis,
    Crb {
        /// The TPM is also started through the device's `_DSM` (function 1).
        acpi_start: bool,
        /// goIdle / cmdReady handshakes exist (Linux `tpm_crb_has_idle`).
        idle: bool,
        /// The 0x40-byte locality register head lies in front of the control area.
        head: bool,
    },
    Unsupported(&'static str),
}

pub fn plan(sm: u32) -> Plan {
    match sm {
        SM_MEMORY_MAPPED => Plan::Tis,
        SM_CRB => Plan::Crb { acpi_start: false, idle: true, head: true },
        SM_ACPI_START | SM_CRB_ACPI_START => Plan::Crb { acpi_start: true, idle: false, head: false },
        SM_CRB_SMC => Plan::Unsupported("Arm SMC start is not implemented (x86 has none)"),
        SM_CRB_FFA => Plan::Unsupported("Arm FF-A start is not implemented (x86 has none)"),
        SM_CRB_PLUTON => Plan::Unsupported("Pluton doorbell start is not implemented"),
        SM_NOT_ALLOWED => Plan::Unsupported("the firmware says no start method is allowed"),
        _ => Plan::Unsupported("reserved start method"),
    }
}

impl Tpm2Table {
    /// One line for the boot log.
    pub fn describe(&self) -> String {
        let mut s = format!(
            "ACPI TPM2 table rev {}, {} bytes, checksum {}, platform class {}, start method {} ({}), control area {:#x}",
            self.revision,
            self.length,
            if self.checksum_ok { "ok" } else { "BAD" },
            match self.platform_class {
                0 => "client",
                1 => "server",
                _ => "other",
            },
            self.start_method,
            start_method_name(self.start_method),
            self.control_address
        );
        if self.params_len > 0 && self.params[..self.params_len].iter().any(|&b| b != 0) {
            s += &format!(", start parameters {:02x?}", &self.params[..self.params_len]);
        }
        if self.has_log {
            s += &format!(", event log {:#x} (min {} bytes)", self.log_addr, self.log_min_len);
        } else {
            s += ", no event log fields";
        }
        s
    }
}

/// `tpm.selftest=1`: the decoder against synthetic tables (all revisions, truncations, hostile lengths).
pub fn selftest() -> usize {
    fn make(len: usize, rev: u8, sm: u32, ctl: u64) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8; len];
        v[0..4].copy_from_slice(b"TPM2");
        v[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        v[8] = rev;
        if len >= 52 {
            v[40..48].copy_from_slice(&ctl.to_le_bytes());
            v[48..52].copy_from_slice(&sm.to_le_bytes());
        }
        if len >= FULL_LEN {
            v[64..68].copy_from_slice(&0x10000u32.to_le_bytes());
            v[68..76].copy_from_slice(&0x7ffe_0000u64.to_le_bytes());
        }
        let sum = v.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        v[9] = 0u8.wrapping_sub(sum);
        v
    }
    let mut fail = 0;
    let mut check = |ok: bool, what: &str| {
        println!("tpm.selftest: {} {}", if ok { "ok  " } else { "FAIL" }, what);
        if !ok {
            fail += 1;
        }
    };
    let t = parse(&make(76, 4, SM_CRB, 0xfed4_0040));
    check(matches!(&t, Some(t) if t.start_method == 7 && t.control_address == 0xfed4_0040 && t.has_log && t.log_addr == 0x7ffe_0000 && t.log_min_len == 0x10000 && t.checksum_ok), "revision 4 with log fields");
    let t = parse(&make(52, 3, SM_MEMORY_MAPPED, 0));
    check(matches!(&t, Some(t) if t.start_method == 6 && !t.has_log && t.params_len == 0), "short table without trailer");
    let t = parse(&make(56, 3, SM_ACPI_START, 0xfed4_0040));
    check(matches!(&t, Some(t) if t.start_method == 2 && !t.has_log && t.params_len == 4), "revision 3 with the 4-byte reserved trailer");
    let t = parse(&make(64, 4, SM_CRB_ACPI_START, 0xfed4_0040));
    check(matches!(&t, Some(t) if t.params_len == 12 && !t.has_log), "parameters but no log");
    check(parse(&make(51, 4, 7, 0)).is_none(), "51 bytes is too short");
    let mut bad = make(76, 4, 7, 0);
    bad[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
    check(parse(&bad).is_none(), "length larger than the copy is refused");
    let mut bad = make(76, 4, 7, 0);
    bad[4..8].copy_from_slice(&10u32.to_le_bytes());
    check(parse(&bad).is_none(), "length smaller than the fixed part is refused");
    let mut bad = make(76, 4, 7, 0);
    bad[0] = b'X';
    check(parse(&bad).is_none(), "wrong signature");
    check(parse(&[]).is_none() && parse(b"TPM2").is_none(), "empty and truncated input");
    let mut bad = make(76, 4, 7, 0);
    bad[20] ^= 1;
    check(matches!(parse(&bad), Some(t) if !t.checksum_ok), "bad checksum is reported, table still decoded");
    check(plan(7) == Plan::Crb { acpi_start: false, idle: true, head: true }, "start method 7 plan");
    check(matches!(plan(2), Plan::Crb { acpi_start: true, idle: false, head: false }) && matches!(plan(8), Plan::Crb { acpi_start: true, .. }), "ACPI start plans");
    check(plan(6) == Plan::Tis && matches!(plan(11), Plan::Unsupported(_)) && matches!(plan(15), Plan::Unsupported(_)) && matches!(plan(99), Plan::Unsupported(_)), "TIS, SMC, FF-A, reserved");
    println!("tpm.selftest: {}", if fail == 0 { "PASS" } else { "FAILED" });
    fail
}
