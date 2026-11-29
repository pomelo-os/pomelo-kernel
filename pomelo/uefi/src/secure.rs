// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Secure Boot support of the loader: kernel signature verification, shim detection,
//! and the `enroll` mode that writes PK/KEK/db while the firmware is in Setup Mode.
//!
//! Trust model: the firmware (or shim) verifies THIS PE image against db/MOK.  The
//! RSA public key compiled into it (POMELO_KERNEL_KEY_HEX at build time) is therefore
//! protected by that signature, and in turn authenticates kernel.elf and cmdline.txt.
//! Fail closed: with Secure Boot on, any problem means the kernel is not started.

use crate::sha256::Sha256;
use crate::sys::*;
use crate::{Out, Volume, alloc_path, bs, ucs2};
use core::fmt::Write;
use core::ptr::null_mut;

/// Modulus of the kernel signing key as hex (RSA, e = 65537); None = loader built without a key.
const KEY_HEX: Option<&str> = option_env!("POMELO_KERNEL_KEY_HEX");

const MAX_KERNEL: u64 = 512 << 20;
const MAX_SIG: usize = 512;
pub const MAX_CMDLINE_FILE: usize = 1024;

/// Page-backed file contents, freed on drop (boot services memory, before ExitBootServices).
pub struct Mem {
    addr: u64,
    pages: usize,
    len: usize,
}

impl Mem {
    pub fn bytes(&self) -> &[u8] {
        // Safety: the allocation holds `len` initialised bytes and lives as long as `self`.
        unsafe { core::slice::from_raw_parts(self.addr as *const u8, self.len) }
    }
}

impl Drop for Mem {
    fn drop(&mut self) {
        // Safety: allocated by `read_file`.
        unsafe { (bs().free_pages)(self.addr, self.pages) };
    }
}

/// Read a whole file of at most `max` bytes.
pub fn read_file(vol: &Volume, path: &str, max: u64) -> Result<Mem, Status> {
    let f = vol.file(path)?;
    let size = f.size()?;
    if size == 0 || size > max {
        return Err(INVALID_PARAMETER);
    }
    let pages = (size as usize).div_ceil(4096);
    let addr = crate::alloc_pages(ALLOCATE_ANY_PAGES, LOADER_DATA, pages, 0)?;
    let mem = Mem { addr, pages, len: size as usize };
    // Safety: freshly allocated and identity mapped; `len` bytes are written below.
    let buf = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, size as usize) };
    f.read_exact(buf)?;
    Ok(mem)
}

pub fn read_kernel(vol: &Volume) -> Result<Mem, Status> {
    read_file(vol, alloc_path("kernel.elf").as_str(), MAX_KERNEL)
}

pub fn has_key() -> bool {
    KEY_HEX.is_some()
}

fn key_bytes(out: &mut [u8; MAX_SIG]) -> Option<usize> {
    let h = KEY_HEX?.as_bytes();
    if h.len() % 2 != 0 || h.len() / 2 > MAX_SIG {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    for (i, p) in h.chunks_exact(2).enumerate() {
        out[i] = nib(p[0])? << 4 | nib(p[1])?;
    }
    Some(h.len() / 2)
}

/// Verify `sig` over `message` with the embedded key.
fn verify(message: &[u8], sig: &[u8]) -> bool {
    let mut n = [0u8; MAX_SIG];
    let Some(len) = key_bytes(&mut n) else {
        say!("pomelo-efi: embedded kernel key is malformed");
        return false;
    };
    let mut h = Sha256::new();
    h.update(message);
    crate::rsa::verify_sha256(&n[..len], sig, &h.finish())
}

pub fn kernel_hash(kernel: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(kernel);
    h.finish()
}

/// What `tools/sign-kernel.py` signs for kernel.elf.
pub fn check_kernel(vol: &Volume, khash: &[u8; 32]) -> bool {
    let Ok(sig) = read_file(vol, alloc_path("kernel.elf.sig").as_str(), MAX_SIG as u64) else {
        return false;
    };
    let mut m = [0u8; 17 + 32];
    m[..17].copy_from_slice(b"POMELO-KERNEL-V1\0");
    m[17..].copy_from_slice(khash);
    verify(&m, sig.bytes())
}

/// cmdline.txt counts only when signed together with this very kernel.
pub fn check_cmdline(vol: &Volume, khash: &[u8; 32], raw: &[u8]) -> bool {
    let Ok(sig) = read_file(vol, alloc_path("cmdline.txt.sig").as_str(), MAX_SIG as u64) else {
        return false;
    };
    let mut m = [0u8; 18 + 64];
    m[..18].copy_from_slice(b"POMELO-CMDLINE-V1\0");
    m[18..50].copy_from_slice(khash);
    m[50..].copy_from_slice(&kernel_hash(raw));
    verify(&m, sig.bytes())
}

/// shim flags: (shim present, its signature validation switched off).
pub fn shim_state() -> (bool, bool) {
    let mut p: *mut core::ffi::c_void = null_mut();
    // Safety: valid call with a valid out pointer.
    let present = unsafe { !is_error((bs().locate_protocol)(&SHIM_LOCK, null_mut(), &mut p)) };
    let mut off = false;
    for name in ["MokSBState", "MokSBStateRT"] {
        let n = ucs2::<16>(name);
        let mut size = 1usize;
        let mut data = [0u8; 1];
        // Safety: valid buffers; runtime services are live until ExitBootServices.
        let st = unsafe {
            let rt = (*crate::SYSTEM_TABLE).runtime_services;
            ((*rt).get_variable)(n.as_ptr(), &SHIM_LOCK, null_mut(), &mut size, data.as_mut_ptr())
        };
        if !is_error(st) && size == 1 && data[0] == 1 {
            off = true;
        }
    }
    (present, off)
}

// ---------------------------------------------------------------------------
// enroll mode
// ---------------------------------------------------------------------------

fn set_var(name: &str, guid: &Guid, data: &[u8]) -> Status {
    let n = ucs2::<8>(name);
    // Safety: valid name and data; runtime services are live.
    unsafe {
        let rt = (*crate::SYSTEM_TABLE).runtime_services;
        ((*rt).set_variable)(n.as_ptr(), guid, VAR_NV_BS_RT_AUTH, data.len(), data.as_ptr())
    }
}

/// With `\EFI\pomelo\keys\ENROLL` present and the firmware in Setup Mode, write db, KEK and
/// PK (in that order: PK ends Setup Mode) from the signed .auth files, then reset so the
/// next boot runs with Secure Boot on.  Returns normally when there is nothing to do.
pub fn enroll_if_requested(vol: &Volume, setup_mode: i32) {
    if vol.file("\\EFI\\pomelo\\keys\\ENROLL").is_err() {
        return;
    }
    say!("pomelo-efi: enroll: marker \\EFI\\pomelo\\keys\\ENROLL found");
    if setup_mode != 1 {
        say!("pomelo-efi: enroll: SetupMode={} - the firmware is not in Setup Mode, not touching the key variables", setup_mode);
        say!("pomelo-efi: enroll: (clear the Platform Key in the firmware menu, or install the keys from there)");
        return;
    }
    let steps: [(&str, &str, &Guid); 3] = [
        ("db", "\\EFI\\pomelo\\keys\\db.auth", &IMAGE_SECURITY_DATABASE),
        ("KEK", "\\EFI\\pomelo\\keys\\KEK.auth", &GLOBAL_VARIABLE),
        ("PK", "\\EFI\\pomelo\\keys\\PK.auth", &GLOBAL_VARIABLE),
    ];
    for (name, path, guid) in steps {
        let Ok(m) = read_file(vol, path, 16384) else {
            say!("pomelo-efi: enroll: cannot read {} - stopping", path);
            return;
        };
        let st = set_var(name, guid, m.bytes());
        say!("pomelo-efi: enroll: SetVariable({}) from {} ({} bytes): status {:#x}", name, path, m.bytes().len(), st);
        if is_error(st) {
            say!("pomelo-efi: enroll: failed, stopping (the firmware may reject the file's timestamp or signature)");
            return;
        }
    }
    say!("pomelo-efi: enroll: done, PK/KEK/db written; resetting so Secure Boot takes effect");
    // Safety: ResetSystem does not return.
    unsafe {
        let rt = (*crate::SYSTEM_TABLE).runtime_services;
        ((*rt).reset_system)(RESET_COLD, SUCCESS, 0, core::ptr::null())
    }
}
