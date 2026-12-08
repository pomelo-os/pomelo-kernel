// SPDX-License-Identifier: GPL-2.0-only
//! The Pomelo-native rv32 system call ABI, shared by the kernel and the user-mode test image (utest includes this file by path).
//! Convention: `ecall` with the number in a7 and arguments in a0..a5; the result comes back in a0, negative = -errno
//! (numbers of the shared errno.rs, Linux values).  Not Linux compatible: there is no MMU, hence no fork/mmap (docs/RV32.md).
pub const SYS_EXIT: usize = 0; // (code) -> !
pub const SYS_WRITE: usize = 1; // (fd, buf, len) -> n
pub const SYS_READ: usize = 2; // (fd, buf, len) -> n
pub const SYS_YIELD: usize = 3;
pub const SYS_SLEEP: usize = 4; // (ms)
pub const SYS_GETPID: usize = 5;
pub const SYS_ALLOC: usize = 6; // (size) -> ptr into the task's arena (grows the arena's PMP range; never freed individually)
pub const SYS_OPEN: usize = 7; // (path, len, flags) -> fd
pub const SYS_CLOSE: usize = 8; // (fd)
pub const SYS_PIPE: usize = 9; // (int fds[2]) -> 0
pub const SYS_SPAWN: usize = 10; // (program, arg, arena_bytes) -> pid
pub const SYS_WAIT: usize = 11; // (pid, *i32 status) -> pid
pub const SYS_REGION: usize = 12; // (len, prot) -> ptr: extra PMP-backed region; W+X is refused
pub const SYS_MQ_SEND: usize = 13; // (queue, buf, len)
pub const SYS_MQ_RECV: usize = 14; // (queue, buf, len) -> n (blocks)
pub const SYS_GETRANDOM: usize = 15; // (buf, len)
pub const SYS_GETUID: usize = 16;
pub const SYS_SETUID: usize = 17; // (uid)
pub const SYS_TIME: usize = 18; // () -> milliseconds since boot (wraps at 2^32)
pub const SYS_INFO: usize = 19; // (what) -> value
pub const SYS_UNLINK: usize = 20; // (path, len)
pub const SYS_KILL: usize = 21; // (pid)
pub const SYS_COUNT: usize = 22;

pub const O_RDONLY: usize = 0;
pub const O_WRONLY: usize = 1;
pub const O_RDWR: usize = 2;
pub const O_CREAT: usize = 0x40;
pub const O_TRUNC: usize = 0x200;
pub const O_APPEND: usize = 0x400;

pub const PROT_R: usize = 1;
pub const PROT_W: usize = 2;
pub const PROT_X: usize = 4;

pub const INFO_TICKS: usize = 0;
pub const INFO_PREEMPTS: usize = 1;
pub const INFO_HEAP_FREE: usize = 2;
pub const INFO_TASKS: usize = 3;
pub const INFO_PMP_USED: usize = 4; // PMP entries the calling task's image uses
pub const INFO_SMEPMP: usize = 5;
pub const INFO_SWITCHES: usize = 6;
pub const INFO_INSTRET: usize = 7;
pub const INFO_PMP_BUDGET: usize = 8; // entries available to one task
pub const INFO_UCOUNT: usize = 9; // live tasks of the caller's uid

/// Exit status of a task the kernel killed for a fault: -(KILLED_BASE + mcause).
pub const KILLED_BASE: i32 = 1000;
