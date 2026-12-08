// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Windows NT x64 system-call layer (reserved).
//!
//! A process whose `personality` is `PERS_NT` enters here instead of the Linux
//! table.  Nothing sets that personality yet (there is no PE loader), so this
//! module is never reached by any current program; it exists so the dispatch
//! seam, the register convention and the error convention are fixed early.
//!
//! Convention (Windows x64 `syscall`): service number in `eax`, arguments in
//! `r10` (the user-mode `rcx` saved by `syscall`), `rdx`, `r8`, `r9`, then the
//! stack; the result is an `NTSTATUS` in `rax`.
//!
//! Numbers are build-specific on real Windows, so a table keyed by raw number
//! would be wrong the moment a different `ntdll.dll` is loaded.  The intended
//! use is Pomelo's own `ntdll`, which agrees with this table.

use super::*;

pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;

/// Registered services (number -> name), for documentation and tests.
/// Empty until the first one is implemented.
pub const SERVICES: &[(u32, &str)] = &[];

pub(super) fn dispatch(p: &Arc<Process>, tf: &mut TrapFrame) -> Result<Flow, Errno> {
    let (_a0, _a1, _a2, _a3) = (tf.r10, tf.rdx, tf.r8, tf.r9);
    let status = match tf.rax as u32 {
        nr => {
            if LOG_UNIMPLEMENTED {
                println!("pomelo: pid {}: unimplemented NT service {:#x}", p.pid, nr);
            }
            STATUS_NOT_IMPLEMENTED
        }
    };
    Ok(Flow::Return(status as u64))
}
