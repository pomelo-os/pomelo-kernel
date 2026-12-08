// SPDX-License-Identifier: GPL-2.0-only
//! Task control block and per-task memory description (regions -> PMP image).
use crate::pmp::{self, PmpImage};
use cred_core::caps::Caps;

/// Slots 0..NUM_HARTS are the idle tasks (one per hart); 11 more slots for real tasks, as on the single-hart builds.
pub const MAX_TASKS: usize = 11 + crate::chip::NUM_HARTS;
pub const MAX_REGIONS: usize = 8;
pub const NFD: usize = 8;
pub const KSTACK: usize = 3072;
pub const GUARD: usize = 32; // unmapped bytes below a task block's stack (never inside any PMP region)
pub const USTACK_DEFAULT: usize = 2048;
pub const ARENA_DEFAULT: usize = 4096;
pub const ARENA_MAX_USER: usize = 16 * 1024;
pub const KCANARY: u32 = 0x4b53_5441; // "KSTA": at the lowest word of every kernel stack

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Free,
    Ready,
    Running,
    Blocked,
    Zombie,
}

#[derive(Clone, Copy)]
pub struct Region {
    pub base: usize,
    pub end: usize,
    pub perm: u8,
    /// Owned heap block (freed with the task) vs. a window into something else (text image).
    pub owned: bool,
}
pub const NO_REGION: Region = Region { base: 0, end: 0, perm: 0, owned: false };

pub struct Mem {
    pub regions: [Region; MAX_REGIONS],
    pub nreg: usize,
    /// The main block [blk, blk + blk_size): GUARD | stack | arena.
    pub blk: usize,
    pub blk_size: usize,
    pub stack_lo: usize,
    pub stack_top: usize,
    pub arena_base: usize,
    pub arena_brk: usize,
    pub arena_end: usize,
    pub canary: u32,
    pub pmp: PmpImage,
}
pub const MEM_NONE: Mem = Mem {
    regions: [NO_REGION; MAX_REGIONS],
    nreg: 0,
    blk: 0,
    blk_size: 0,
    stack_lo: 0,
    stack_top: 0,
    arena_base: 0,
    arena_brk: 0,
    arena_end: 0,
    canary: 0,
    pmp: PmpImage { cfg: [0; 4], addr: [0; pmp::NENT], used: 0 },
};

impl Mem {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.nreg]
    }
    /// Is [p, p+len) entirely inside regions that all carry `perm`?  Overflow-safe; adjacent regions may be crossed.
    pub fn check(&self, p: usize, len: usize, perm: u8) -> bool {
        let Some(end) = p.checked_add(len) else { return false };
        let mut cur = p;
        while cur < end {
            match self.regions().iter().find(|r| r.perm & perm == perm && r.base <= cur && cur < r.end) {
                Some(r) => cur = r.end.min(end),
                None => return false,
            }
        }
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fd {
    None,
    Console,
    Null,
    Zero,
    Random,
    Audit,
    File { ino: u8, pos: u16, flags: u8 },
    PipeR(u8),
    PipeW(u8),
    // ---- storage (BEGIN) ----
    /// Open file / raw block device in the storage open table (`storage.rs`).
    Stor(u8),
    // ---- storage (END) ----
}

#[derive(Clone, Copy)]
pub struct Cred {
    pub uid: u32,
    pub gid: u32,
    pub caps: Caps,
}
pub const ROOT: Cred = Cred { uid: 0, gid: 0, caps: Caps::ROOT };

pub struct Task {
    pub state: State,
    pub pid: u32,
    pub parent: u32,
    pub user: bool,
    pub detached: bool,
    pub name: [u8; 8],
    pub ksp: usize,
    pub kstack: usize,
    /// Wake-up tick for a timed block (0 = none); `timed_out` tells the waiter why it was woken.
    pub deadline: u64,
    pub timed_out: bool,
    pub exit_code: i32,
    pub ticks: u32,
    pub cred: Cred,
    pub mem: Mem,
    pub fds: [Fd; NFD],
    /// F extension: save area (allocated on first FP use) and "the FPU holds my registers" (fpu.rs).
    pub fp: Option<alloc::boxed::Box<crate::fpu::FpRegs>>,
    pub fp_active: bool,
    /// Kernel-lock recursion depth this task holds while it is switched out (smp.rs); set to 1 for a fresh task by `new_task`.
    pub kdepth: u32,
    /// SMP: another hart asked to kill this task while it was running; it dies at its next kernel entry.
    pub kill_pending: Option<i32>,
}
pub const TASK_FREE: Task = Task {
    state: State::Free,
    pid: 0,
    parent: 0,
    user: false,
    detached: false,
    name: [0; 8],
    ksp: 0,
    kstack: 0,
    deadline: 0,
    timed_out: false,
    exit_code: 0,
    ticks: 0,
    cred: ROOT,
    mem: MEM_NONE,
    fds: [Fd::None; NFD],
    fp: None,
    fp_active: false,
    kdepth: 0,
    kill_pending: None,
};
