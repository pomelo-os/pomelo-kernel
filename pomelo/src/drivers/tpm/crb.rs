// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! TPM 2.0 through the Command Response Buffer interface (TCG PC Client Platform TPM Profile).
//!
//! This is what firmware TPMs (Intel PTT, AMD fTPM) and many discrete TPMs on UEFI machines
//! use.  The ACPI `TPM2` table gives the address of the control area; the 0x40 bytes in front of
//! it hold the locality registers.  The control area names the command and response buffers
//! (system memory reserved by the firmware, or device memory) and has the doorbell (`START`).
//!
//! A command goes: request locality 0 -> cmdReady -> copy the command -> START -> wait for START
//! to clear -> read the response -> goIdle -> relinquish.  The register layout and the quirks
//! (no idle handshake with the ACPI start methods, START written even for ACPI start on
//! "MSFT0101" devices) follow Linux's tpm_crb.c, rewritten here.
//!
//! The TPM is untrusted: the response length is bounded by the buffer it announced and by
//! `MAX_RESPONSE`, buffer addresses and sizes are checked before they are mapped.

use super::table::Plan;
use super::{Interface, MAX_RESPONSE};
use crate::drivers::Deadline;
use crate::mm::paging;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use tpm2::Error;

// Head (locality) registers, relative to the start of the head.
const LOC_STATE: u64 = 0x00;
const LOC_CTRL: u64 = 0x08;
const INTF_ID: u64 = 0x30;
const HEAD_LEN: u64 = 0x40;
// Control area, relative to the control address.
const CTRL_REQ: u64 = 0x00;
const CTRL_STS: u64 = 0x04;
const CTRL_CANCEL: u64 = 0x08;
const CTRL_START: u64 = 0x0c;
const CTRL_CMD_SIZE: u64 = 0x18;
const CTRL_CMD_PA_LOW: u64 = 0x1c;
const CTRL_CMD_PA_HIGH: u64 = 0x20;
const CTRL_RSP_SIZE: u64 = 0x24;
const CTRL_RSP_PA: u64 = 0x28;
const TAIL_LEN: u64 = 0x30;

const LOC_STATE_ASSIGNED: u32 = 1 << 1;
const LOC_STATE_VALID: u32 = 1 << 7;
const LOC_CTRL_REQUEST: u32 = 1 << 0;
const LOC_CTRL_RELINQUISH: u32 = 1 << 1;
const REQ_CMD_READY: u32 = 1 << 0;
const REQ_GO_IDLE: u32 = 1 << 1;
const STS_ERROR: u32 = 1 << 0;
const START_INVOKE: u32 = 1;
const CANCEL_INVOKE: u32 = 1;

/// Time for the handshakes (locality, idle, ready).  The PTP says 200 ms; a firmware TPM that was
/// just resumed can be slower, and a late answer is better than none.
const HANDSHAKE_MS: u64 = 2000;
/// Smallest and largest buffer sizes taken at face value.
const MIN_BUF: u32 = 10;
const MAX_BUF: u32 = 1 << 16;
/// Physical addresses must fit the 48 bits the kernel's page tables handle.
const PA_LIMIT: u64 = 1 << 48;

const DSM_UUID: [u8; 16] = [0xab, 0x6c, 0xbf, 0x6b, 0x63, 0x54, 0x14, 0x47, 0xb7, 0xcd, 0xf0, 0x20, 0x3c, 0x03, 0x68, 0xd4];

static DSM_LOGGED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub struct Crb {
    head: Option<u64>,
    tail: u64,
    cmd: u64,
    rsp: u64,
    cmd_size: usize,
    rsp_size: usize,
    idle: bool,
    acpi_start: Option<u32>,
    intf_id: u64,
    pub description: String,
}

fn r32(va: u64) -> u32 {
    // Safety: callers pass addresses inside the mappings created in `open`.
    unsafe { read_volatile(va as *const u32) }
}
fn w32(va: u64, v: u32) {
    // Safety: as in `r32`.
    unsafe { write_volatile(va as *mut u32, v) }
}

/// Copy into device/firmware memory with aligned 64-bit stores where possible.
fn copy_to_io(dst: u64, src: &[u8]) {
    let mut i = 0;
    // Safety (all accesses): `dst..dst+src.len()` lies inside the buffer mapping, checked by the caller.
    while i < src.len() && (dst + i as u64) & 7 != 0 {
        unsafe { write_volatile((dst + i as u64) as *mut u8, src[i]) };
        i += 1;
    }
    while i + 8 <= src.len() {
        let v = u64::from_le_bytes(src[i..i + 8].try_into().unwrap_or([0; 8]));
        unsafe { write_volatile((dst + i as u64) as *mut u64, v) };
        i += 8;
    }
    while i < src.len() {
        unsafe { write_volatile((dst + i as u64) as *mut u8, src[i]) };
        i += 1;
    }
}

fn copy_from_io(src: u64, out: &mut [u8]) {
    let mut i = 0;
    // Safety (all accesses): as in `copy_to_io`.
    while i < out.len() && (src + i as u64) & 7 != 0 {
        out[i] = unsafe { read_volatile((src + i as u64) as *const u8) };
        i += 1;
    }
    while i + 8 <= out.len() {
        let v = unsafe { read_volatile((src + i as u64) as *const u64) };
        out[i..i + 8].copy_from_slice(&v.to_le_bytes());
        i += 8;
    }
    while i < out.len() {
        out[i] = unsafe { read_volatile((src + i as u64) as *const u8) };
        i += 1;
    }
}

fn wait32(va: u64, mask: u32, value: u32, ms: u64) -> bool {
    let mut d = Deadline::after_ms(ms);
    loop {
        if r32(va) & mask == value {
            return true;
        }
        if d.expired() {
            return r32(va) & mask == value;
        }
        core::hint::spin_loop();
    }
}

/// Evaluate the TPM device's `_DSM` (UUID 6bbf6cab-..., revision 1, function 1): the ACPI start method.
fn acpi_start_dsm(node: u32) -> Result<(), String> {
    use crate::acpi::aml::Val;
    use alloc::rc::Rc;
    use alloc::vec;
    use core::cell::RefCell;
    let r = crate::acpi::with(|i| {
        let args = [Val::Buf(Rc::new(RefCell::new(DSM_UUID.to_vec()))), Val::Int(1), Val::Int(1), Val::Pkg(Rc::new(RefCell::new(vec![])))];
        match i.eval_child(node, "_DSM", &args) {
            None => Err(String::from("the TPM device has no _DSM")),
            Some(Ok(Val::Int(0))) => Ok(()),
            Some(Ok(Val::Int(v))) => Err(format!("_DSM returned {v:#x}")),
            Some(Ok(_)) => Err(String::from("_DSM returned something that is not an integer")),
            Some(Err(_)) => Err(String::from("_DSM failed in the AML interpreter")),
        }
    });
    r.unwrap_or_else(|| Err(String::from("the AML interpreter is not available")))
}

impl Crb {
    fn head_r32(&self, off: u64) -> u32 {
        self.head.map(|h| r32(h + off)).unwrap_or(0)
    }

    fn t(&self, off: u64) -> u64 {
        self.tail + off
    }

    fn request_locality(&self) -> Result<(), Error> {
        let Some(h) = self.head else { return Ok(()) };
        w32(h + LOC_CTRL, LOC_CTRL_REQUEST);
        let both = LOC_STATE_ASSIGNED | LOC_STATE_VALID;
        if !wait32(h + LOC_STATE, both, both, HANDSHAKE_MS) {
            println!("tpm: crb: locality 0 was not granted (state {:#x})", self.head_r32(LOC_STATE));
            return Err(Error::Transport);
        }
        Ok(())
    }

    fn relinquish_locality(&self) {
        let Some(h) = self.head else { return };
        w32(h + LOC_CTRL, LOC_CTRL_RELINQUISH);
        let both = LOC_STATE_ASSIGNED | LOC_STATE_VALID;
        if !wait32(h + LOC_STATE, both, LOC_STATE_VALID, HANDSHAKE_MS) {
            println!("tpm: crb: locality relinquish timed out");
        }
    }

    fn cmd_ready(&self) -> Result<(), Error> {
        if !self.idle {
            return Ok(());
        }
        w32(self.t(CTRL_REQ), REQ_CMD_READY);
        if !wait32(self.t(CTRL_REQ), REQ_CMD_READY, 0, HANDSHAKE_MS) {
            println!("tpm: crb: cmdReady timed out");
            return Err(Error::Transport);
        }
        Ok(())
    }

    /// The device need not acknowledge goIdle before the next cmdReady (PTP), so a failure here is only logged.
    fn go_idle(&self) {
        if !self.idle {
            return;
        }
        w32(self.t(CTRL_REQ), REQ_GO_IDLE);
        if !wait32(self.t(CTRL_REQ), REQ_GO_IDLE, 0, HANDSHAKE_MS) {
            println!("tpm: crb: goIdle timed out");
        }
    }

    fn start(&self) -> Result<(), Error> {
        // PTT in 4th-generation Core CPUs advertises only ACPI start but needs the doorbell too; the
        // only HID Linux binds is MSFT0101, so the doorbell is rung for every start method.
        w32(self.t(CTRL_START), START_INVOKE);
        if let Some(node) = self.acpi_start {
            if let Err(e) = acpi_start_dsm(node) {
                println!("tpm: crb: ACPI start failed: {e}");
                return Err(Error::Transport);
            }
            if !DSM_LOGGED.swap(true, Ordering::Relaxed) {
                println!("tpm: crb: ACPI start through _DSM works");
            }
        }
        Ok(())
    }

    fn do_cancel(&self) {
        w32(self.t(CTRL_CANCEL), CANCEL_INVOKE);
        if let Some(node) = self.acpi_start {
            // The TPM learns about the cancel the same way it learns about a command.
            let _ = acpi_start_dsm(node);
        }
    }

    fn run(&self, command: &[u8], timeout_ms: u64) -> Result<Vec<u8>, Error> {
        if command.len() < 10 || command.len() > self.cmd_size {
            return Err(Error::Invalid);
        }
        w32(self.t(CTRL_CANCEL), 0); // a stale cancel would abort this command
        self.cmd_ready()?;
        copy_to_io(self.cmd, command);
        fence(Ordering::SeqCst); // the command must be in memory before the doorbell
        self.start()?;
        if !wait32(self.t(CTRL_START), START_INVOKE, 0, timeout_ms) {
            println!("tpm: crb: command {:#x} timed out after {} ms, cancelling", u32::from_be_bytes(command[6..10].try_into().unwrap_or([0; 4])), timeout_ms);
            self.do_cancel();
            let done = wait32(self.t(CTRL_START), START_INVOKE, 0, HANDSHAKE_MS);
            w32(self.t(CTRL_CANCEL), 0);
            if !done {
                println!("tpm: crb: the TPM does not react to cancel");
            }
            return Err(Error::Transport);
        }
        // CTRL_STS.tpmSts = 1 means the TPM is in failure mode: the response (if any) is not usable.
        if r32(self.t(CTRL_STS)) & STS_ERROR != 0 {
            println!("tpm: crb: the TPM reports a fatal error (status {:#x})", r32(self.t(CTRL_STS)));
            return Err(Error::Transport);
        }
        let mut head = [0u8; 10];
        copy_from_io(self.rsp, &mut head);
        let total = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
        if total < 10 || total > self.rsp_size || total > MAX_RESPONSE {
            println!("tpm: crb: response length {total} outside the {} byte buffer", self.rsp_size);
            return Err(Error::Protocol);
        }
        let mut resp = alloc::vec![0u8; total];
        copy_from_io(self.rsp, &mut resp);
        Ok(resp)
    }
}

impl Interface for Crb {
    fn name(&self) -> &'static str {
        "CRB"
    }

    fn ids(&self) -> (u16, u16) {
        // TPM_CRB_INTF_ID: VID in bits 47:32, DID in bits 63:48.
        (((self.intf_id >> 32) & 0xffff) as u16, (self.intf_id >> 48) as u16)
    }

    fn max_command(&self) -> usize {
        self.cmd_size
    }

    fn cancel(&mut self) {
        self.do_cancel();
    }

    fn transmit(&mut self, command: &[u8], timeout_ms: u64) -> Result<Vec<u8>, Error> {
        self.request_locality()?;
        let r = self.run(command, timeout_ms);
        self.go_idle();
        self.relinquish_locality();
        r
    }
}

fn map(pa: u64, len: u64, what: &str) -> Result<u64, String> {
    if pa == 0 || pa >= PA_LIMIT || pa.checked_add(len).is_none_or(|e| e > PA_LIMIT) {
        return Err(format!("{what} address {pa:#x} is not usable"));
    }
    // Safety: the range is firmware-declared TPM registers or the TPM's command buffers (device
    // memory, or RAM that the memory map marks reserved, so the allocator never hands it out);
    // an uncached mapping is correct for both.
    unsafe { paging::ioremap(pa, len) }.ok_or_else(|| format!("cannot map {what} at {pa:#x}"))
}

impl Crb {
    /// Bring up the CRB described by `ctl` (control area address) and `plan`.  `node` is the ACPI
    /// device whose `_DSM` implements the ACPI start methods.
    pub fn open(ctl: u64, plan: Plan, node: Option<u32>) -> Result<Crb, String> {
        let Plan::Crb { acpi_start, idle, head } = plan else { return Err(String::from("not a CRB start method")) };
        if ctl & 3 != 0 {
            return Err(format!("control area address {ctl:#x} is not 4-byte aligned"));
        }
        if head && ctl < HEAD_LEN {
            return Err(format!("control area address {ctl:#x} leaves no room for the locality registers"));
        }
        if acpi_start && node.is_none() {
            return Err(String::from("ACPI start needs the TPM's ACPI device (MSFT0101), which the firmware does not describe or the interpreter could not list"));
        }
        let (base, len) = if head { (ctl - HEAD_LEN, HEAD_LEN + TAIL_LEN) } else { (ctl, TAIL_LEN) };
        let va = map(base, len, "CRB registers")?;
        let (head_va, tail) = if head { (Some(va), va + HEAD_LEN) } else { (None, va) };
        let mut crb = Crb { head: head_va, tail, cmd: 0, rsp: 0, cmd_size: 0, rsp_size: 0, idle, acpi_start: if acpi_start { node } else { None }, intf_id: 0, description: String::new() };
        if let Some(h) = head_va {
            let st = r32(h + LOC_STATE);
            if st == 0xffff_ffff {
                return Err(String::from("the locality registers read as all ones: no device there"));
            }
            crb.intf_id = (r32(h + INTF_ID) as u64) | ((r32(h + INTF_ID + 4) as u64) << 32);
        }
        crb.request_locality().map_err(|_| String::from("locality 0 not granted"))?;
        // From here on every exit relinquishes.
        let r = crb.read_buffers();
        crb.go_idle();
        crb.relinquish_locality();
        r?;
        let it = crb.intf_id;
        crb.description = if head {
            format!(
                "interface id {:#018x}: type {}, version {}, locality cap {}, idle bypass {}, vendor {:04x} device {:04x} rev {:02x}",
                it,
                match it & 0xf {
                    0 => "FIFO (PTP)",
                    1 => "CRB",
                    0xf => "FIFO (TIS 1.3)",
                    _ => "unknown",
                },
                match (it >> 4) & 0xf {
                    0 => "1.3",
                    1 => "2.0",
                    _ => "?",
                },
                (it >> 8) & 1,
                (it >> 9) & 1,
                (it >> 32) & 0xffff,
                it >> 48,
                (it >> 24) & 0xff
            )
        } else {
            String::from("no locality registers (ACPI start layout)")
        };
        
        Ok(crb)
    }

    fn read_buffers(&mut self) -> Result<(), String> {
        self.cmd_ready().map_err(|_| String::from("cmdReady timed out"))?; // PTT quirk: registers may not be retained until ready
        let cmd_pa = (r32(self.t(CTRL_CMD_PA_HIGH)) as u64) << 32 | r32(self.t(CTRL_CMD_PA_LOW)) as u64;
        let cmd_size = r32(self.t(CTRL_CMD_SIZE));
        let rsp_pa = (r32(self.t(CTRL_RSP_PA + 4)) as u64) << 32 | r32(self.t(CTRL_RSP_PA)) as u64;
        let rsp_size = r32(self.t(CTRL_RSP_SIZE));
        if !(MIN_BUF..=MAX_BUF).contains(&cmd_size) || !(MIN_BUF..=MAX_BUF).contains(&rsp_size) {
            return Err(format!("implausible buffer sizes: command {cmd_size}, response {rsp_size} bytes"));
        }
        // A cmd/rsp pair that overlaps must be the same buffer (PTP); anything else is a firmware bug.
        let (c_end, r_end) = (cmd_pa.saturating_add(cmd_size as u64), rsp_pa.saturating_add(rsp_size as u64));
        if cmd_pa != rsp_pa && cmd_pa < r_end && rsp_pa < c_end {
            return Err(format!("command buffer {cmd_pa:#x}+{cmd_size:#x} partly overlaps response buffer {rsp_pa:#x}+{rsp_size:#x}"));
        }
        if cmd_pa == rsp_pa && cmd_size != rsp_size {
            return Err(String::from("overlapping command and response buffer sizes are not identical"));
        }
        self.cmd = map(cmd_pa, cmd_size as u64, "command buffer")?;
        self.rsp = if cmd_pa == rsp_pa { self.cmd } else { map(rsp_pa, rsp_size as u64, "response buffer")? };
        self.cmd_size = cmd_size as usize;
        self.rsp_size = rsp_size as usize;
        self.description_buffers(cmd_pa, rsp_pa);
        Ok(())
    }

    fn description_buffers(&mut self, cmd_pa: u64, rsp_pa: u64) {
        println!("tpm: crb: command buffer {:#x} ({} bytes), response buffer {:#x} ({} bytes)", cmd_pa, self.cmd_size, rsp_pa, self.rsp_size);
    }
}
