// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Capability sets with the Linux numbering and transition rules (capabilities(7)), without file capabilities and
//! without ambient capabilities (an executable never carries capabilities; only uid 0 gets the bounding set).

/// Capability numbers (identical to Linux, so `capget`/`capset` data is binary compatible).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Cap {
    Chown = 0,
    DacOverride = 1,
    DacReadSearch = 2,
    Fowner = 3,
    Fsetid = 4,
    Kill = 5,
    Setgid = 6,
    Setuid = 7,
    Setpcap = 8,
    LinuxImmutable = 9,
    NetBindService = 10,
    NetBroadcast = 11,
    NetAdmin = 12,
    NetRaw = 13,
    IpcLock = 14,
    IpcOwner = 15,
    SysModule = 16,
    SysRawio = 17,
    SysChroot = 18,
    SysPtrace = 19,
    SysPacct = 20,
    SysAdmin = 21,
    SysBoot = 22,
    SysNice = 23,
    SysResource = 24,
    SysTime = 25,
    SysTtyConfig = 26,
    Mknod = 27,
    Lease = 28,
    AuditWrite = 29,
    AuditControl = 30,
    Setfcap = 31,
    MacOverride = 32,
    MacAdmin = 33,
    Syslog = 34,
    WakeAlarm = 35,
    BlockSuspend = 36,
    AuditRead = 37,
    Perfmon = 38,
    Bpf = 39,
    CheckpointRestore = 40,
}

/// Number of defined capabilities (`CAP_LAST_CAP + 1`).
pub const CAP_COUNT: u32 = 41;
/// Bit mask of all defined capabilities.
pub const CAP_ALL: u64 = (1u64 << CAP_COUNT) - 1;

impl Cap {
    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }
}

/// The four sets of one process (no ambient set).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caps {
    pub permitted: u64,
    pub effective: u64,
    pub inheritable: u64,
    pub bounding: u64,
}

impl Caps {
    /// What the kernel's first process (uid 0) starts with: everything, nothing inheritable.
    pub const ROOT: Caps = Caps { permitted: CAP_ALL, effective: CAP_ALL, inheritable: 0, bounding: CAP_ALL };
    pub const NONE: Caps = Caps { permitted: 0, effective: 0, inheritable: 0, bounding: CAP_ALL };

    #[inline]
    pub fn has(&self, c: Cap) -> bool {
        self.effective & c.bit() != 0
    }
}

/// `capset(2)` rules: may `old` become `new`?  `Err(())` is EPERM.
pub fn capset_ok(old: &Caps, new_eff: u64, new_perm: u64, new_inh: u64) -> Result<(), ()> {
    if (new_eff | new_perm | new_inh) & !CAP_ALL != 0 {
        // unknown capability bits can never be set (Linux accepts them only if they are in the old set, which they are not)
        return Err(());
    }
    // the permitted set can only shrink
    if new_perm & !old.permitted != 0 {
        return Err(());
    }
    // effective must be a subset of the new permitted set
    if new_eff & !new_perm != 0 {
        return Err(());
    }
    // inheritable: without CAP_SETPCAP it may only gain bits that are in the old permitted set (and always within bounding)
    let setpcap = old.effective & Cap::Setpcap.bit() != 0;
    if !setpcap && new_inh & !(old.inheritable | old.permitted) != 0 {
        return Err(());
    }
    if new_inh & !(old.inheritable | old.bounding) != 0 {
        return Err(());
    }
    Ok(())
}

/// Ids as (real, effective, saved).
pub type Ids = (u32, u32, u32);

/// The capability changes caused by a change of the uids from `old` to `new` (cap_emulate_setxuid of Linux).
/// `keepcaps`: `PR_SET_KEEPCAPS`.  Dropping all three uids to non-zero clears the permitted and effective sets for good;
/// effective uid 0 -> non-zero clears effective; non-zero -> 0 restores effective from permitted.
pub fn after_setuid(c: &Caps, old: Ids, new: Ids, keepcaps: bool) -> Caps {
    let mut r = *c;
    let had_root = old.0 == 0 || old.1 == 0 || old.2 == 0;
    let has_root = new.0 == 0 || new.1 == 0 || new.2 == 0;
    if had_root && !has_root && !keepcaps {
        r.permitted = 0;
        r.effective = 0;
    }
    if old.1 == 0 && new.1 != 0 {
        r.effective = 0;
    }
    if old.1 != 0 && new.1 == 0 {
        r.effective = r.permitted;
    }
    r
}

/// The capability transition of `execve` (no file capabilities): an executable run with a real or effective uid 0
/// gets the whole bounding set (as permitted and effective); everybody else loses all capabilities.  With
/// `no_new_privs` nothing can be gained beyond the old permitted set.  The bounding set is kept.
pub fn after_exec(c: &Caps, new_ruid: u32, new_euid: u32, no_new_privs: bool) -> Caps {
    let root = new_ruid == 0 || new_euid == 0;
    let mut perm = if root { c.bounding | c.inheritable & c.bounding } else { 0 };
    if no_new_privs {
        perm &= c.permitted;
    }
    Caps { permitted: perm, effective: if new_euid == 0 { perm } else { 0 }, inheritable: c.inheritable, bounding: c.bounding }
}

/// `PR_CAPBSET_DROP`: needs CAP_SETPCAP; the bit leaves the bounding set (the permitted set is unaffected).
pub fn bset_drop(c: &Caps, cap: u32) -> Result<Caps, ()> {
    if cap >= CAP_COUNT {
        return Err(());
    }
    if c.effective & Cap::Setpcap.bit() == 0 {
        return Err(());
    }
    let mut r = *c;
    r.bounding &= !(1u64 << cap);
    Ok(r)
}
