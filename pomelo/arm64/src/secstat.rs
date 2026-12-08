// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Counters of the second hardening round (shown at the end of /proc/hardening, root only), so that tests and operators can
//! see that a protection fired: refused W^X file mappings, wiped write buffers, FUSE requests reaped, directory budgets hit.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// mmap / mprotect refused because a file would be reachable both writable (MAP_SHARED PROT_WRITE) and executable.
pub static WX_FILE_REFUSED: AtomicU64 = AtomicU64::new(0);
/// Bytes of kernel-side write buffers zeroized after a node's write handler returned (`Inode::wipe`).
pub static WIPED_BYTES: AtomicU64 = AtomicU64::new(0);
/// FUSE: requests in `processing` right now (all connections), and how many were reaped after an interrupted wait.
pub static FUSE_PROCESSING: AtomicU64 = AtomicU64::new(0);
pub static FUSE_REAPED: AtomicU64 = AtomicU64::new(0);
/// Directory loads refused because the memory budget (`fs::dir_budget`) ran out, and the last budget in bytes.
pub static DIR_REFUSED: AtomicU64 = AtomicU64::new(0);
pub static DIR_BUDGET_LAST: AtomicU64 = AtomicU64::new(0);
/// RLIMIT_DATA / RLIMIT_STACK refusals.
pub static DATA_REFUSED: AtomicU64 = AtomicU64::new(0);
pub static STACK_REFUSED: AtomicU64 = AtomicU64::new(0);

pub fn render() -> alloc::string::String {
    alloc::format!(
        "wx_file_mappings_refused: {}\n\
         wiped_write_bytes: {}\n\
         fuse_processing: {} (reaped after interrupt: {})\n\
         dir_loads_refused: {} (budget of the last load {} bytes)\n\
         rlimit_data_refused: {}\n\
         rlimit_stack_refused: {}\n",
        WX_FILE_REFUSED.load(Relaxed),
        WIPED_BYTES.load(Relaxed),
        FUSE_PROCESSING.load(Relaxed),
        FUSE_REAPED.load(Relaxed),
        DIR_REFUSED.load(Relaxed),
        DIR_BUDGET_LAST.load(Relaxed),
        DATA_REFUSED.load(Relaxed),
        STACK_REFUSED.load(Relaxed),
    )
}

/// Zeroize a buffer in a way the optimiser cannot drop, and count it.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    WIPED_BYTES.fetch_add(b.len() as u64, Relaxed);
}
