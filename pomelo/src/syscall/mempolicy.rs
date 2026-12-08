// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! get_mempolicy / set_mempolicy / mbind: "NUMA present, no memory-policy support".
//!
//! The node list is real (arch::numa) but nothing allocates by node, so every task runs with the default
//! policy and only that can be set.  A request that asks for a placement the kernel cannot honour fails with
//! EOPNOTSUPP instead of being accepted and ignored; when the machine has a single node every placement is
//! trivially satisfied, so a policy naming only node 0 succeeds.  get_mempolicy answering lets glibc/libnuma's
//! `numa_available()` see NUMA, numactl --hardware and lscpu show the nodes, and `numactl --membind` report
//! the missing support.

use super::{uread, uwrite};
use crate::errno::*;
use crate::task::Process;

const MPOL_DEFAULT: u64 = 0;
const MPOL_MAX: u64 = 7;
const MODE_FLAGS: u64 = (1 << 15) | (1 << 14) | (1 << 13);
const F_NODE: u64 = 1;
const F_ADDR: u64 = 2;
const F_MEMS_ALLOWED: u64 = 4;
const MF_ALL: u64 = 1 | 2 | 4;
/// Linux refuses node masks longer than a page of bits.
const MAX_BITS: u64 = 4096 * 8;

fn nodes() -> u32 {
    crate::arch::cpuinfo::numa().nodes.len() as u32
}

/// Read the user's node mask: Ok(bit i = node i) for the first 64 nodes; bits beyond `maxnode` are ignored as
/// Linux ignores them; set bits at or above the last node are an error.
fn read_mask(p: &Process, addr: u64, maxnode: u64) -> Result<u64, Errno> {
    if addr == 0 || maxnode == 0 {
        return Ok(0);
    }
    if maxnode > MAX_BITS {
        return Err(EINVAL);
    }
    // maxnode counts bits including one that Linux drops ("maxnode - 1").
    let bits = maxnode - 1;
    let bytes = bits.div_ceil(8) as usize;
    let mut buf = alloc::vec![0u8; bytes];
    uread(p, addr, &mut buf)?;
    let mut m = 0u64;
    for i in 0..bits.min(MAX_BITS) {
        if buf[(i / 8) as usize] >> (i % 8) & 1 != 0 {
            if i >= nodes() as u64 {
                return Err(EINVAL);
            }
            m |= 1 << i;
        }
    }
    Ok(m)
}

fn set_policy(p: &Process, mode: u64, nmask: u64, maxnode: u64) -> Result<u64, Errno> {
    let base = mode & !MODE_FLAGS;
    if base >= MPOL_MAX {
        return Err(EINVAL);
    }
    let mask = read_mask(p, nmask, maxnode)?;
    if base == MPOL_DEFAULT {
        return if mask == 0 { Ok(0) } else { Err(EINVAL) };
    }
    if nodes() == 1 && mask & !1 == 0 && (mask != 0 || base == 1 || base == 4) {
        return Ok(0);
    }
    Err(EOPNOTSUPP)
}

pub fn sys_set_mempolicy(p: &Process, mode: u64, nmask: u64, maxnode: u64) -> Result<u64, Errno> {
    set_policy(p, mode, nmask, maxnode)
}

pub fn sys_mbind(p: &Process, start: u64, len: u64, mode: u64, nmask: u64, maxnode: u64, flags: u64) -> Result<u64, Errno> {
    if flags & !MF_ALL != 0 || start & 0xfff != 0 || len > (1 << 47) {
        return Err(EINVAL);
    }
    set_policy(p, mode, nmask, maxnode)
}

pub fn sys_get_mempolicy(p: &Process, policy: u64, nmask: u64, maxnode: u64, addr: u64, flags: u64) -> Result<u64, Errno> {
    if flags & !(F_NODE | F_ADDR | F_MEMS_ALLOWED) != 0 {
        return Err(EINVAL);
    }
    if maxnode > MAX_BITS + 1 {
        return Err(EINVAL);
    }
    let bytes = (maxnode.saturating_sub(1)).div_ceil(8) as usize;
    let put_mask = |m: u64| -> Result<(), Errno> {
        if nmask == 0 || bytes == 0 {
            return Ok(());
        }
        let mut out = alloc::vec![0u8; bytes];
        for (i, b) in out.iter_mut().enumerate().take(8) {
            *b = (m >> (8 * i)) as u8;
        }
        uwrite(p, nmask, &out)
    };
    if flags & F_MEMS_ALLOWED != 0 {
        if flags & (F_NODE | F_ADDR) != 0 {
            return Err(EINVAL);
        }
        let n = nodes();
        return put_mask(if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }).map(|_| 0);
    }
    if flags & (F_NODE | F_ADDR) != 0 {
        // Which node a page lives on is not tracked.  With one node the answer is trivial.
        if nodes() != 1 || flags & F_ADDR == 0 && flags & F_NODE == 0 {
            return Err(EOPNOTSUPP);
        }
        if flags & F_ADDR != 0 {
            let mut b = [0u8; 1];
            uread(p, addr, &mut b)?;
        }
        if policy != 0 {
            uwrite(p, policy, &0i32.to_le_bytes())?;
        }
        return Ok(0);
    }
    put_mask(0)?;
    if policy != 0 {
        uwrite(p, policy, &(MPOL_DEFAULT as i32).to_le_bytes())?;
    }
    Ok(0)
}

/// Node whose SRAT memory range contains physical address `pa` (node 0 when no SRAT range does, as without NUMA data).
pub fn node_of_phys(pa: u64) -> usize {
    let n = crate::arch::cpuinfo::numa();
    n.nodes.iter().position(|nd| nd.ranges.iter().any(|r| pa >= r.base && pa - r.base < r.len)).unwrap_or(0)
}

/// move_pages(2): report where pages are (`nodes == NULL`) or ask for them to be on given nodes.  Pages are never migrated (the
/// frame allocator has no per-node free lists): a request for the node a page is on already succeeds with that node, any
/// other request reports -EOPNOTSUPP in that page's status.  Only the caller itself may be examined.
/// UNTESTED: written without any x86 emulator on the build host (compile-checked only).
pub fn sys_move_pages(p: &Process, pid: u64, count: u64, pages: u64, nodes_ptr: u64, status: u64, flags: u64) -> Result<u64, Errno> {
    const MPOL_MF_MOVE: u64 = 2;
    const MPOL_MF_MOVE_ALL: u64 = 4;
    if flags & !(MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        return Err(EINVAL);
    }
    if pid != 0 && pid != p.pid as u64 {
        return Err(ESRCH);
    }
    if count > (1 << 20) {
        return Err(E2BIG);
    }
    let n = count as usize;
    let mut pbuf = alloc::vec![0u8; n * 8];
    uread(p, pages, &mut pbuf)?;
    let mut nbuf = alloc::vec![0u8; if nodes_ptr != 0 { n * 4 } else { 0 }];
    if nodes_ptr != 0 {
        uread(p, nodes_ptr, &mut nbuf)?;
    }
    let mut out = alloc::vec![0u8; n * 4];
    for i in 0..n {
        let va = u64::from_le_bytes(pbuf[i * 8..i * 8 + 8].try_into().unwrap());
        let st: i32 = match p.mm.read().as_ref().and_then(|m| m.page_phys(va)) {
            None => -ENOENT.0,
            Some(pa) => {
                let cur = node_of_phys(pa) as i32;
                if nodes_ptr == 0 {
                    cur
                } else {
                    let want = i32::from_le_bytes(nbuf[i * 4..i * 4 + 4].try_into().unwrap());
                    if want == cur {
                        cur
                    } else if want < 0 || want as u32 >= nodes() {
                        -ENODEV.0
                    } else {
                        -EOPNOTSUPP.0
                    }
                }
            }
        };
        out[i * 4..i * 4 + 4].copy_from_slice(&st.to_le_bytes());
    }
    uwrite(p, status, &out)?;
    Ok(0)
}
