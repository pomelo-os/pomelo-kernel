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

pub const INFO_FPU: usize = 30; // 1 if the kernel was built with F (lazy FP state is saved/restored)
pub const INFO_HARTS: usize = 31; // number of harts the kernel was built for
pub const INFO_STACK_REGION: usize = 32; // memory arena holding the caller's stack: 0 SRAM, 1 PSRAM
pub const INFO_HART: usize = 33; // hart the caller runs on right now
pub const INFO_FP_ENABLES: usize = 34; // FP-enable traps taken since boot
pub const INFO_FP_SAVES: usize = 35; // switch-outs that saved dirty FP state
pub const INFO_FP_CLEAN: usize = 36; // switch-outs of an FP task whose state was clean (no save)
pub const INFO_FP_ALLOCS: usize = 37; // tasks that ever used FP (save areas allocated)
pub const INFO_PSRAM_KIB: usize = 38; // size of the PSRAM arena (0 = none)
pub const INFO_USER_HARTS: usize = 39; // harts that are running a user task at this instant (caller included)

/// Exit status of a task the kernel killed for a fault: -(KILLED_BASE + mcause).
pub const KILLED_BASE: i32 = 1000;

// ---- storage (BEGIN: pomelo-stor integration; numbers chosen away from 0..=39 so other ports' additions do not collide) ----
pub const SYS_RENAME: usize = 40; // (old, oldlen, new, newlen): atomic, replaces an existing target; same mount only
pub const SYS_STORCTL: usize = 41; // (fd, cmd, arg)
pub const STOR_SEEK: usize = 1; // arg = absolute byte offset (files and raw devices)
pub const STOR_FSYNC: usize = 2; // flush buffered writes of this fd; raw devices: flush the device
pub const STOR_ERASE: usize = 3; // raw device: erase `arg` sectors at the current position (root, writable open)
pub const STOR_SECTOR_SIZE: usize = 4;
pub const STOR_SECTORS: usize = 5;
pub const STOR_WP: usize = 6;
pub const STOR_WEAR_MAX: usize = 7; // NOR: highest erase count of a unit since boot
pub const STOR_WEAR_MIN: usize = 8;
pub const INFO_STOR_FLASH_FILES: usize = 200;
pub const INFO_STOR_FLASH_FREE: usize = 201;
pub const INFO_STOR_FLASH_ERASES: usize = 202;
pub const INFO_STOR_SD_FILES: usize = 203;
pub const INFO_STOR_SD_FREE: usize = 204;
pub const INFO_STOR_DEVS: usize = 205;
pub const INFO_STOR_STACK_MAX: usize = 206;
pub const INFO_STOR_STACK_OP: usize = 207; // per operation (open, read, write, unlink, rename, ctl)
pub const INFO_STOR_LAST: usize = 212;
// ---- storage (END) ----
