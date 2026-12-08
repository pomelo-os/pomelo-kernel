// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Pure tables for the Darwin system-call personality: syscall classes, BSD number translation, flag translation and
//! errno translation.  No kernel dependencies, so it builds on the host (tools/macho-host).  Original work from the
//! publicly documented numbering; nothing is copied from Apple or Darling sources (docs/MACHO.md).

pub const CLASS_MACH: u32 = 1;
pub const CLASS_BSD: u32 = 2;
pub const CLASS_MACHDEP: u32 = 3;

/// Darwin errno values used by the translation.
pub const D_ENOSYS: i32 = 78;
pub const D_EINVAL: i32 = 22;
pub const D_EIO: i32 = 5;
pub const D_EOPNOTSUPP: i32 = 45;
/// kern_return_t for a Mach trap that is not implemented.
pub const KERN_NOT_SUPPORTED: u64 = 46;

pub fn class_of(eax: u32) -> u32 {
    eax >> 24
}
pub fn number_of(eax: u32) -> u32 {
    eax & 0x00ff_ffff
}

/// How a Darwin BSD call maps onto the Linux implementation: the Linux number, or `None` if not translated.
/// Argument shapes of these calls are identical in both ABIs except where [`flags_open`] / [`flags_mmap`] apply.
pub fn bsd_to_linux(nr: u32) -> Option<u64> {
    Some(match nr {
        1 => 231,   // exit -> exit_group (the process ends)
        3 => 0,     // read
        4 => 1,     // write
        5 => 2,     // open (flags translated)
        6 => 3,     // close
        10 => 87,   // unlink
        20 => 39,   // getpid
        24 => 102,  // getuid
        25 => 107,  // geteuid
        33 => 21,   // access
        54 => 16,   // ioctl (request translated, see ioctl_request)
        75 => 28,   // madvise (advice checked by madvise_ok)
        92 => 72,   // fcntl (command translated, see fcntl_cmd)
        2 => 57,    // fork (the child sees rax = 0; libSystem does not rely on Darwin's rdx = 1)
        9 => 86,    // link
        12 => 80,   // chdir
        13 => 81,   // fchdir
        15 => 90,   // chmod
        16 => 92,   // chown
        36 => 162,  // sync
        37 => 62,   // kill (signal number translated by the caller of this table, see BSD_KILL)
        57 => 88,   // symlink
        58 => 89,   // readlink
        59 => 59,   // execve (Mach-O or ELF; the personality is reset by exec)
        60 => 95,   // umask
        81 => 111,  // getpgrp
        82 => 109,  // setpgid
        95 => 74,   // fsync
        123 => 93,  // fchown
        124 => 91,  // fchmod
        128 => 82,  // rename
        131 => 73,  // flock (LOCK_SH/EX/NB/UN have the same values)
        136 => 83,  // mkdir
        137 => 84,  // rmdir
        138 => 235, // utimes (struct timeval[2] on both)
        147 => 112, // setsid
        151 => 121, // getpgid
        153 => 17,  // pread
        154 => 18,  // pwrite
        200 => 76,  // truncate
        201 => 77,  // ftruncate
        230 => 7,   // poll (struct pollfd and the basic event bits agree)
        240 => 35,  // nanosleep (struct timespec is the same)
        338 => 4,   // stat64 (result converted)
        339 => 5,   // fstat64 (result converted)
        340 => 6,   // lstat64 (result converted)
        372 => 186, // thread_selfid -> gettid
        39 => 110,  // getppid
        41 => 32,   // dup
        43 => 108,  // getegid
        47 => 104,  // getgid
        73 => 11,   // munmap
        74 => 10,   // mprotect
        90 => 33,   // dup2
        116 => 96,  // gettimeofday (struct timeval is two 64-bit words on both)
        120 => 19,  // readv
        121 => 20,  // writev
        197 => 9,   // mmap (flags translated)
        199 => 8,   // lseek
        500 => 318, // getentropy -> getrandom (flags forced to 0 by the caller of this table)
        _ => return None,
    })
}

pub const BSD_OPEN: u32 = 5;
pub const BSD_KILL: u32 = 37;
pub const BSD_STAT64: u32 = 338;
pub const BSD_FSTAT64: u32 = 339;
pub const BSD_LSTAT64: u32 = 340;
pub const BSD_FCNTL: u32 = 92;
pub const BSD_IOCTL: u32 = 54;
pub const BSD_MADVISE: u32 = 75;
pub const BSD_MMAP: u32 = 197;
pub const BSD_GETENTROPY: u32 = 500;

/// Darwin open(2) flags -> Linux.  `Err(errno)` (a Darwin errno) for flags that have no equivalent here.
pub fn flags_open(d: u64) -> Result<u64, i32> {
    let d = d as u32;
    const KNOWN: u32 = 0x3 | 0x4 | 0x8 | 0x100 | 0x200 | 0x400 | 0x800 | 0x20000 | 0x10_0000 | 0x100_0000;
    if d & 0x30 != 0 {
        return Err(D_EOPNOTSUPP); // O_SHLOCK / O_EXLOCK
    }
    if d & !KNOWN != 0 || d & 3 == 3 {
        return Err(D_EINVAL);
    }
    let mut l = (d & 3) as u64; // O_RDONLY/O_WRONLY/O_RDWR are 0/1/2 on both
    let map: [(u32, u64); 8] = [
        (0x4, 0o4000),        // O_NONBLOCK
        (0x8, 0o2000),        // O_APPEND
        (0x100, 0o400000),    // O_NOFOLLOW
        (0x200, 0o100),       // O_CREAT
        (0x400, 0o1000),      // O_TRUNC
        (0x800, 0o200),       // O_EXCL
        (0x20000, 0o400),     // O_NOCTTY
        (0x10_0000, 0o200000), // O_DIRECTORY
    ];
    for (dv, lv) in map {
        if d & dv != 0 {
            l |= lv;
        }
    }
    if d & 0x100_0000 != 0 {
        l |= 0o2000000; // O_CLOEXEC
    }
    Ok(l)
}

/// Darwin mmap(2) flags -> Linux.  MAP_JIT and other unknown bits are refused (W^X stays).
pub fn flags_mmap(d: u64) -> Result<u64, i32> {
    let d = d as u32;
    const KNOWN: u32 = 0x1 | 0x2 | 0x10 | 0x40 | 0x1000;
    if d & !KNOWN != 0 {
        return Err(D_EINVAL);
    }
    let mut l = (d & 3) as u64; // MAP_SHARED / MAP_PRIVATE
    if d & 0x10 != 0 {
        l |= 0x10;
    }
    if d & 0x40 != 0 {
        l |= 0x4000; // MAP_NORESERVE
    }
    if d & 0x1000 != 0 {
        l |= 0x20; // MAP_ANON
    }
    Ok(l)
}

/// Linux errno -> Darwin errno.  Values without a counterpart become EIO rather than a wrong-but-plausible code.
pub fn errno_to_darwin(linux: i32) -> i32 {
    match linux {
        0..=10 | 12..=34 => linux, // the classic BSD range agrees except EAGAIN
        11 => 35,  // EAGAIN
        35 => 11,  // EDEADLK
        36 => 63,  // ENAMETOOLONG
        38 => 78,  // ENOSYS
        39 => 66,  // ENOTEMPTY
        40 => 62,  // ELOOP
        37 => 77,  // ENOLCK
        42 => 91,  // ENOMSG
        43 => 90,  // EIDRM
        60 => 99,  // ENOSTR
        61 => 96,  // ENODATA
        62 => 101, // ETIME
        63 => 98,  // ENOSR
        66 => 71,  // EREMOTE
        67 => 97,  // ENOLINK
        71 => 100, // EPROTO
        72 => 95,  // EMULTIHOP
        74 => 94,  // EBADMSG
        75 => 84,  // EOVERFLOW
        87 => 68,  // EUSERS
        94 => 44,  // ESOCKTNOSUPPORT
        96 => 46,  // EPFNOSUPPORT
        102 => 52, // ENETRESET
        108 => 58, // ESHUTDOWN
        109 => 59, // ETOOMANYREFS
        112 => 64, // EHOSTDOWN
        114 => 37, // EALREADY
        115 => 36, // EINPROGRESS
        116 => 70, // ESTALE
        122 => 69, // EDQUOT
        125 => 89, // ECANCELED
        130 => 105, // EOWNERDEAD
        131 => 104, // ENOTRECOVERABLE
        84 => 92,  // EILSEQ
        88 => 38,  // ENOTSOCK
        89 => 39,  // EDESTADDRREQ
        90 => 40,  // EMSGSIZE
        91 => 41,  // EPROTOTYPE
        92 => 42,  // ENOPROTOOPT
        93 => 43,  // EPROTONOSUPPORT
        95 => 45,  // EOPNOTSUPP
        97 => 47,  // EAFNOSUPPORT
        98 => 48,  // EADDRINUSE
        99 => 49,  // EADDRNOTAVAIL
        100 => 50, // ENETDOWN
        101 => 51, // ENETUNREACH
        103 => 53, // ECONNABORTED
        104 => 54, // ECONNRESET
        105 => 55, // ENOBUFS
        106 => 56, // EISCONN
        107 => 57, // ENOTCONN
        110 => 60, // ETIMEDOUT
        111 => 61, // ECONNREFUSED
        113 => 65, // EHOSTUNREACH
        _ => D_EIO,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------------------------------------------

/// Darwin signal number -> Linux; `None` for numbers Linux has no counterpart for (SIGEMT 7, SIGINFO 29) and for 0.
pub fn sig_to_linux(d: u32) -> Option<u32> {
    Some(match d {
        1..=6 | 8 | 9 | 13..=15 => d, // HUP INT QUIT ILL TRAP ABRT FPE KILL PIPE ALRM TERM
        10 => 7,  // SIGBUS
        11 => 11, // SIGSEGV
        12 => 31, // SIGSYS
        16 => 23, // SIGURG
        17 => 19, // SIGSTOP
        18 => 20, // SIGTSTP
        19 => 18, // SIGCONT
        20 => 17, // SIGCHLD
        21 => 21, // SIGTTIN
        22 => 22, // SIGTTOU
        23 => 29, // SIGIO
        24 => 24, // SIGXCPU
        25 => 25, // SIGXFSZ
        26 => 26, // SIGVTALRM
        27 => 27, // SIGPROF
        28 => 28, // SIGWINCH
        30 => 10, // SIGUSR1
        31 => 12, // SIGUSR2
        _ => return None,
    })
}

/// Linux signal number -> Darwin; `None` for SIGSTKFLT, SIGPWR, real-time signals.
pub fn sig_to_darwin(l: u32) -> Option<u32> {
    (1..=31).find(|&d| sig_to_linux(d) == Some(l))
}

// ---------------------------------------------------------------------------------------------------------------
// struct stat (the 64-bit-inode layout, 144 bytes), fcntl, ioctl, madvise
// ---------------------------------------------------------------------------------------------------------------

pub const STAT_SIZE: usize = 144;

fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// Linux `struct stat` (x86_64, 144 bytes) -> Darwin `struct stat` (`stat64` layout, 144 bytes).  Darwin fields:
/// st_dev i32 @0, st_mode u16 @4, st_nlink u16 @6, st_ino u64 @8, st_uid @16, st_gid @20, st_rdev i32 @24, atime @32,
/// mtime @48, ctime @64, birthtime @80, st_size @96, st_blocks @104, st_blksize i32 @112, st_flags @116, st_gen @120.
/// The mode bits (S_IFMT and permission bits) agree on both systems.  Linux has no birth time: it is reported as the
/// change time, never as zero.  `Err(84)` (Darwin EOVERFLOW) when a device number or link count does not fit the
/// narrower Darwin field.
pub fn stat_to_darwin(l: &[u8; STAT_SIZE]) -> Result<[u8; STAT_SIZE], i32> {
    let mut d = [0u8; STAT_SIZE];
    let nlink = rd64(l, 16);
    // Darwin dev_t is 32 bits (major in the top byte, minor in the low 24): re-encode Linux's makedev
    let enc = |x: u64| -> Result<u32, i32> {
        let maj = ((x >> 8) & 0xfff) | ((x >> 32) & !0xfff);
        let min = (x & 0xff) | ((x >> 12) & !0xff);
        if maj > 0xff || min > 0xff_ffff { Err(84) } else { Ok(((maj as u32) << 24) | min as u32) }
    };
    if nlink > 0xffff {
        return Err(84);
    }
    d[0..4].copy_from_slice(&enc(rd64(l, 0))?.to_le_bytes());
    d[4..6].copy_from_slice(&(rd32(l, 24) as u16).to_le_bytes());
    d[6..8].copy_from_slice(&(nlink as u16).to_le_bytes());
    d[8..16].copy_from_slice(&l[8..16]);
    d[16..20].copy_from_slice(&l[28..32]);
    d[20..24].copy_from_slice(&l[32..36]);
    d[24..28].copy_from_slice(&enc(rd64(l, 40))?.to_le_bytes());
    d[32..48].copy_from_slice(&l[72..88]); // atime
    d[48..64].copy_from_slice(&l[88..104]); // mtime
    d[64..80].copy_from_slice(&l[104..120]); // ctime
    d[80..96].copy_from_slice(&l[104..120]); // birthtime := ctime
    d[96..104].copy_from_slice(&l[48..56]); // size
    d[104..112].copy_from_slice(&l[64..72]); // blocks (512-byte units on both)
    d[112..116].copy_from_slice(&(rd64(l, 56) as u32).to_le_bytes()); // blksize
    Ok(d)
}

/// Darwin fcntl command -> Linux.  Commands that need struct translation or have no counterpart are refused.
pub fn fcntl_cmd(d: u64) -> Result<u64, i32> {
    Ok(match d {
        0..=4 => d,     // F_DUPFD F_GETFD F_SETFD F_GETFL (result converted) F_SETFL (argument converted)
        67 => 1030,     // F_DUPFD_CLOEXEC
        _ => return Err(D_EINVAL),
    })
}

/// Linux file status flags -> Darwin (for F_GETFL).
pub fn fl_to_darwin(l: u64) -> u64 {
    let mut d = l & 3;
    for (lv, dv) in [(0o4000u64, 0x4u64), (0o2000, 0x8), (0o20000, 0x40), (0o200000, 0x10_0000), (0o400000, 0x100)] {
        if l & lv != 0 {
            d |= dv;
        }
    }
    d
}

/// Darwin F_SETFL argument -> Linux: only O_APPEND, O_NONBLOCK and O_ASYNC may be changed.
pub fn fl_to_linux(d: u64) -> Result<u64, i32> {
    if d & !(0x4 | 0x8 | 0x40) != 0 {
        return Err(D_EINVAL);
    }
    let mut l = 0;
    for (lv, dv) in [(0o4000u64, 0x4u64), (0o2000, 0x8), (0o20000, 0x40)] {
        if d & dv != 0 {
            l |= lv;
        }
    }
    Ok(l)
}

/// Darwin ioctl request -> Linux request (same argument layouts).  Others: `Err(25)` (ENOTTY).
pub fn ioctl_request(d: u64) -> Result<u64, i32> {
    Ok(match d as u32 {
        0x4008_7468 => 0x5413, // TIOCGWINSZ
        0x8008_7467 => 0x5414, // TIOCSWINSZ
        0x4004_667f => 0x541b, // FIONREAD
        0x8004_667e => 0x5421, // FIONBIO
        0x4004_7477 => 0x540f, // TIOCGPGRP
        _ => return Err(25),
    })
}

/// Darwin madvise advice 0..=4 (NORMAL RANDOM SEQUENTIAL WILLNEED DONTNEED) means the same on Linux; MADV_FREE and the rest are refused.
pub fn madvise_ok(advice: u64) -> bool {
    advice <= 4
}

// ---------------------------------------------------------------------------------------------------------------
// Pomelo-private "Linux passthrough" (machdep class, number 0x1000 + Linux number): libSystem does its own Darwin <->
// Linux structure translation for these (signals, threads, futex, directory reads, wait, pipe, cwd) and the kernel runs
// the ordinary Linux implementation, seccomp check included.  Only this list, with these argument limits, is reachable.
// ---------------------------------------------------------------------------------------------------------------

pub const MD_LINUX_BASE: u32 = 0x1000;

pub fn passthrough_ok(linux: u64, a0: u64, a1: u64) -> bool {
    match linux {
        13 | 14 | 15 | 131 => true, // rt_sigaction, rt_sigprocmask, rt_sigreturn, sigaltstack
        16 => a1 == 0x5401,         // ioctl: only TCGETS (isatty)
        24 | 35 => true,            // sched_yield, nanosleep
        56 => true,                 // clone: sys_clone itself accepts only thread and fork shapes
        60 => true,                 // exit (the calling thread)
        61 => true,                 // wait4
        63 | 79 | 97 | 99 | 186 | 204 | 217 | 293 => true, // uname getcwd getrlimit sysinfo gettid sched_getaffinity getdents64 pipe2
        158 => a0 == 0x1002,        // arch_prctl(ARCH_SET_FS)
        200 | 234 => true,          // tkill, tgkill
        202 => matches!(a1 & !128, 0 | 1), // futex: WAIT and WAKE, private or shared
        _ => false,
    }
}
