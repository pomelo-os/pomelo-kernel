// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The user-space face of the TPM: `/dev/tpm0`, `/dev/tpmrm0` and `/sys/class/tpm/tpm0`.
//!
//! `/dev/tpm0` is the raw command device of Linux (what tpm2-tools' device TCTI uses): write one
//! complete command, read its response (reads may be partial).  One opener at a time, root only.
//! The command runs inside `write` (the caller waits until the TPM is done) under the same lock
//! as the kernel's own TPM use, so the two never interleave.  Transient objects and sessions
//! that a program created through the descriptor and did not flush are flushed when it closes.
//!
//! `/dev/tpmrm0` (the kernel resource manager that virtualises handles) is NOT implemented: opening
//! it fails with EOPNOTSUPP.  Use `TPM2TOOLS_TCTI=device:/dev/tpm0`.

use crate::drivers::devreg::{self, DeviceInfo};
use crate::errno::*;
use crate::fs::{self, FileObject, POLLIN, POLLOUT};
use crate::sync::Spinlock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// `/dev/tpm0` is misc minor 224, `/dev/tpmrm0` 223 (as on Linux).
pub const RDEV_TPM: u64 = (10 << 8) | 224;
pub const RDEV_TPMRM: u64 = (10 << 8) | 223;
/// Largest command accepted (Linux TPM_BUFSIZE).
const MAX_COMMAND: usize = 4096;
/// Handles remembered per open file.
const MAX_HANDLES: usize = 64;

static OPEN: AtomicBool = AtomicBool::new(false);

pub fn rdev(n: u8) -> u64 {
    if n == 0 { RDEV_TPM } else { RDEV_TPMRM }
}

pub fn register() {
    if let Err(e) = fs::ramfs::add_tpm_nodes() {
        println!("tpm: cannot create /dev/tpm0 (errno {})", e.0);
    }
    let mut info = DeviceInfo::new("/devices/platform/tpm/tpm0", "tpm")
        .node("tpm0", 10, 224, false, 0o660, 0)
        .attr("tpm_version_major", "2")
        .attr("device/description", "TPM 2.0 Device")
        .dynattr("device/interface", || super::info_text(|i| String::from(i.interface)).unwrap_or_default())
        .dynattr("device/manufacturer", || super::info_text(|i| i.manufacturer.clone()).unwrap_or_default())
        .dynattr("device/firmware_version", || super::info_text(|i| alloc::format!("{:#x}", i.firmware)).unwrap_or_default());
    // pcr-<bank>/N: the value read through TPM2_PCR_Read (only the SHA-256 bank is read by the kernel).
    if super::info_text(|i| i.banks.contains(&0xb)).unwrap_or(false) {
        for n in 0..24u32 {
            info = info.dynattr(&alloc::format!("pcr-sha256/{n}"), move || match super::pcr_read(n) {
                Some(v) => v.iter().map(|b| alloc::format!("{b:02X}")).collect::<String>(),
                None => String::from("unavailable"),
            });
        }
    }
    devreg::register(info);
}

pub fn shutdown() {
    devreg::unregister("/devices/platform/tpm/tpm0");
}

pub fn open(n: u8, flags: u32, path: String) -> Result<Arc<fs::File>, Errno> {
    if n != 0 {
        return Err(EOPNOTSUPP); // no resource manager
    }
    if !super::available() {
        return Err(ENODEV);
    }
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    if OPEN.swap(true, Ordering::Acquire) {
        return Err(EBUSY);
    }
    Ok(fs::File::object_at(Arc::new(TpmFile { st: Spinlock::new(State { resp: Vec::new(), pos: 0, handles: Vec::new(), closed: false }) }), flags, path))
}

struct State {
    resp: Vec<u8>,
    pos: usize,
    /// Transient objects and sessions this file created and has not flushed.
    handles: Vec<u32>,
    closed: bool,
}

pub struct TpmFile {
    st: Spinlock<State>,
}

/// Commands whose response starts with a new handle.
fn creates_handle(cc: u32) -> bool {
    // CreatePrimary, Load, LoadExternal, CreateLoaded, ContextLoad, StartAuthSession, HMAC_Start, HashSequenceStart, EventSequenceStart
    matches!(cc, 0x131 | 0x157 | 0x167 | 0x191 | 0x161 | 0x176 | 0x15b | 0x186 | 0x185)
}

fn flushable(handle: u32) -> bool {
    // transient object, HMAC session, policy session
    matches!(handle >> 24, 0x80 | 0x02 | 0x03)
}

impl TpmFile {
    fn track(&self, command: &[u8], resp: &[u8]) {
        let cc = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        let rc = resp.get(6..10).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(1);
        if rc != 0 {
            return;
        }
        let mut st = self.st.lock();
        if creates_handle(cc) {
            if let Some(h) = resp.get(10..14).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])) {
                if flushable(h) && st.handles.len() < MAX_HANDLES && !st.handles.contains(&h) {
                    st.handles.push(h);
                }
            }
        } else if cc == 0x165 {
            // FlushContext(handle) in the command's parameter area
            if let Some(h) = command.get(10..14).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])) {
                st.handles.retain(|&x| x != h);
            }
        }
    }

    fn release(&self) {
        let handles = {
            let mut st = self.st.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.resp.clear();
            core::mem::take(&mut st.handles)
        };
        for h in handles {
            let mut c = Vec::with_capacity(14);
            c.extend_from_slice(&0x8001u16.to_be_bytes());
            c.extend_from_slice(&14u32.to_be_bytes());
            c.extend_from_slice(&0x165u32.to_be_bytes());
            c.extend_from_slice(&h.to_be_bytes());
            let _ = super::raw_command(&c); // best effort
        }
        OPEN.store(false, Ordering::Release);
    }
}

impl Drop for TpmFile {
    fn drop(&mut self) {
        self.release();
    }
}

impl FileObject for TpmFile {
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if buf.len() > MAX_COMMAND {
            return Err(E2BIG);
        }
        if buf.len() < 10 || u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize != buf.len() {
            return Err(EINVAL);
        }
        {
            let st = self.st.lock();
            if st.pos < st.resp.len() {
                return Err(EBUSY); // the previous response has not been read
            }
        }
        let resp = super::raw_command(buf).map_err(|e| match e {
            tpm2::Error::Invalid => E2BIG,
            _ => EIO,
        })?;
        self.track(buf, &resp);
        let mut st = self.st.lock();
        st.resp = resp;
        st.pos = 0;
        Ok(buf.len())
    }

    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        let mut st = self.st.lock();
        let left = st.resp.len() - st.pos;
        let n = left.min(out.len());
        out[..n].copy_from_slice(&st.resp[st.pos..st.pos + n]);
        st.pos += n;
        if st.pos >= st.resp.len() {
            st.resp.clear();
            st.pos = 0;
        }
        Ok(n)
    }

    fn poll(&self) -> u32 {
        let st = self.st.lock();
        if st.pos < st.resp.len() { POLLIN | POLLOUT } else { POLLOUT }
    }

    fn readable_bytes(&self) -> Option<usize> {
        let st = self.st.lock();
        Some(st.resp.len() - st.pos)
    }

    fn mode(&self) -> u32 {
        0o020660
    }

    fn rdev(&self) -> u64 {
        RDEV_TPM
    }

    fn label(&self) -> &'static str {
        "/dev/tpm0"
    }

    fn on_close(&self) {
        self.release();
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
