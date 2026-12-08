// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Group m33 of ktest: robustness fuzzing of the aarch64 kernel from inside the guest (pulled into ktest.rs with
// `include!`).  Defensive testing of our own kernel: nothing here is meant to succeed, the kernel must only
// survive.
//
// 1. System call fuzzer: child processes (forked with a raw clone, as root and as uid 1000) issue structured
//    random system calls: every implemented number, arguments from per-type generators (an fd pool of every
//    object kind, valid / NULL / unaligned / kernel-range / just-past-the-end / read-only / unmapped pointers,
//    boundary and overflowing lengths and offsets, flag combinations, random struct contents).  Each call is
//    logged in a shared page ring before it is made.  A SIGALRM (no SA_RESTART) is armed around every call so
//    that blocking calls return EINTR; a call that makes no progress for the watchdog interval is a kernel hang
//    (the parent kills the child, prints the ring and fails).  The parent keeps a heartbeat thread (the timer
//    must keep ticking), compares MemFree of /proc/meminfo before/after (frame leaks) and the children scan
//    every output buffer for kernel-looking pointers (information leaks).
// 2. Mutated ELF executables run through execve (loader fuzz) and mutated ext2 / NTFS images mounted (fs fuzz).
// 3. A hostile FUSE server.
//
// Replay: `ktest m33 seed=N iters=M uids=0` runs exactly the generator sequence of a failing child
// (the seed of every child is printed).  Arguments: seed= iters= kids= rounds= uids=0,1000 only=fuzz|elf|fuse|fs

mod fz {
    use super::*;
    use std::sync::atomic::AtomicBool;

    // ---------------------------------------------------------------------------------------------------
    // PRNG
    // ---------------------------------------------------------------------------------------------------
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        pub fn below(&mut self, n: u64) -> u64 {
            if n == 0 { 0 } else { self.next() % n }
        }
        pub fn pick<T: Copy>(&mut self, v: &[T]) -> T {
            v[self.below(v.len() as u64) as usize]
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // address space layout of a fuzz child (all fixed so that a seed means the same arguments)
    // ---------------------------------------------------------------------------------------------------
    const PG: u64 = 4096;
    const ARENA: u64 = 0x20_0000_0000; // 16 RW pages, then guard (PROT_NONE), RO page, hole
    const ARENA_PAGES: u64 = 16;
    const GUARD: u64 = ARENA + ARENA_PAGES * PG;
    const ROPAGE: u64 = GUARD + PG;
    const HOLE: u64 = ROPAGE + PG;
    const PATHS: u64 = 0x21_0000_0000; // 4 RW pages with prepared path strings, then PROT_NONE
    const VICTIM: u64 = 0x40_0000_0000; // memory-management calls act here
    const VICTIM_PAGES: u64 = 64;
    const RING: usize = 60;
    const KADDRS: [u64; 8] = [
        0xffff_0000_0000_0000, 0xffff_0000_4000_0000, 0xffff_0000_4008_0000, 0xffff_ffff_8000_0000,
        0xffff_ffff_8008_0000, 0xffff_ff00_0900_0000, 0xffff_8000_0000_0000, 0xffff_ffff_ffff_f000,
    ];

    /// The page shared between the child and the parent (MAP_SHARED|MAP_ANON, made before the fork).
    #[repr(C)]
    pub struct Shared {
        pub progress: u64,
        pub done: u64,
        pub leaks: u64,
        pub leak_nr: [u64; 4],
        pub leak_word: [u64; 4],
        pub pad: [u64; 5],
        pub ring: [[u64; 8]; RING], // nr, a0..a5, ret
    }

    fn vw(p: *mut u64, v: u64) {
        // SAFETY: p points into the shared MAP_SHARED page (or the child's own arena).
        unsafe { core::ptr::write_volatile(p, v) }
    }
    fn vr(p: *const u64) -> u64 {
        // SAFETY: as above.
        unsafe { core::ptr::read_volatile(p) }
    }

    // ---------------------------------------------------------------------------------------------------
    // the system call table: (nr, signature).  Letters: f fd, p pointer, s any path, S safe path (under the
    // child's own directory), l length, o offset, g flags, i small int, a any u64, P pid, G signal, V victim
    // address, M victim length, T timespec pointer, v iovec array, A sockaddr, h msghdr, x int or pointer.
    // ---------------------------------------------------------------------------------------------------
    const TABLE: &[(u64, &str)] = &[
        (17, "pl"), (19, "ig"), (20, "g"), (21, "fifp"), (22, "fpiipl"), (441, "fpipPl"), (23, "f"), (24, "fig"), (25, "fix"),
        (29, "fax"), (32, "fi"), (33, "fSga"), (34, "fSg"), (35, "fSg"), (36, "SfS"), (37, "fSfSg"), (38, "fSfSg"), (276, "fSfSg"),
        (39, "Sg"), (40, "SSspp"), (43, "sp"), (44, "fp"), (45, "So"), (46, "fo"), (47, "fgoo"), (48, "fsg"), (439, "fsgg"),
        (49, "S"), (50, "f"), (51, "S"), (52, "fg"), (53, "fSgg"), (54, "fSaag"), (55, "faa"), (88, "fSpg"), (56, "fSgg"),
        (57, "f"), (436, "iig"), (59, "pg"), (61, "fpl"), (62, "foi"), (63, "fpl"), (64, "fpl"), (65, "fvi"), (66, "fvi"),
        (67, "fplo"), (68, "fplo"), (69, "fvioag"), (286, "fvioag"), (70, "fvioag"), (287, "fvioag"), (71, "ffpl"),
        (72, "ippppp"), (73, "pipTl"), (78, "fspl"), (79, "fspg"), (80, "fp"), (291, "fsggp"), (81, ""), (267, "f"), (82, "f"), (83, "f"),
        (84, "fogg"), (85, "ig"), (86, "fgpp"), (87, "fp"), (74, "fplg"), (26, "g"), (27, "fsg"), (28, "fi"), (223, "foli"), (213, "fol"),
        (279, "pg"), (5, "sspll"), (6, "sspll"), (8, "sspl"), (9, "sspl"), (10, "sspl"), (11, "ssp"), (14, "sp"), (15, "sp"),
        (90, "pp"), (91, "pp"), (95, "iipgp"), (96, "p"), (98, "piiTpi"), (99, "pl"), (100, "Ppp"), (101, "Tp"), (113, "ip"),
        (114, "ip"), (115, "igTp"), (102, "ip"), (103, "ipp"), (116, "ipl"), (117, "iPpp"), (122, "Plp"), (123, "Plp"), (124, ""), (127, "Pp"),
        (129, "PG"), (130, "PG"), (131, "PPG"), (132, "pp"), (133, "pl"), (134, "Gppl"), (135, "ippl"), (136, "pl"),
        (137, "ppTl"), (138, "PGp"), (148, "ppp"), (150, "ppp"), (143, "aa"), (144, "a"), (145, "a"), (146, "a"), (147, "aaa"),
        (149, "aaa"), (151, "a"), (152, "a"), (153, "p"), (154, "PP"), (155, "P"), (156, "P"), (157, ""), (158, "ip"), (159, "lp"),
        (160, "p"), (161, "pl"), (163, "ip"), (164, "ip"), (165, "ip"), (166, "g"), (167, "iaaaa"), (168, "pp"), (169, "pp"),
        (170, "pp"), (172, ""), (173, ""), (174, ""), (175, ""), (176, ""), (177, ""), (178, ""), (179, "p"), (260, "Ppgp"),
        (261, "Pipp"), (270, "Pvivig"), (271, "Pvivig"), (278, "plg"), (277, "igp"), (214, "a"), (215, "VM"), (216, "VMMgV"),
        (222, "VMggfo"), (226, "VMg"), (227, "VMg"), (228, "VM"), (229, "VM"), (230, "i"), (231, ""), (284, "VMg"),
        (232, "VMp"), (233, "VMi"), (198, "iii"), (199, "iiip"), (200, "fAl"), (201, "fi"), (202, "fpp"), (203, "fAl"),
        (204, "fpp"), (205, "fpp"), (206, "fplgAl"), (207, "fplgpp"), (208, "fiipl"), (209, "fiipp"), (210, "fi"),
        (211, "fhg"), (212, "fhg"), (242, "fppg"), (243, "fpigT"), (269, "fpig"), (139, ""), (220, "ggpp"),
        (112, "ip"), (97, "g"), (118, "iPp"), (119, "Pip"), (120, "Pi"), (121, "P"), (125, "Pi"), (126, "iP"),
        (140, "iii"), (141, "iii"), (142, "iiip"), (162, ""), (283, "iga"), (47, "fgoo"), (12, "ssp"), (13, "ssp"), (7, "ssl"), (16, "sp"),
    ];

    /// Calls the fuzzer never makes: exit (it would end the child at once), reboot, execve (done separately in a
    /// grandchild), sigreturn is kept (it must kill the process, not the kernel).
    fn excluded(nr: u64) -> bool {
        matches!(nr, 93 | 94 | 142 | 221 | 281)
    }

    // ---------------------------------------------------------------------------------------------------
    // generators
    // ---------------------------------------------------------------------------------------------------
    struct Gen {
        rng: Rng,
        pool: Vec<i64>,
        pid: u64,
        dir: String, // /tmp/fz/<k>
        iov_slot: u64,
    }

    impl Gen {
        fn ptr(&mut self) -> u64 {
            let r = self.rng.below(100);
            let off8 = self.rng.below(512) * 8;
            match r {
                0..=39 => ARENA + self.rng.below(ARENA_PAGES) * PG + (off8 & 0xff8),
                40..=47 => ARENA + self.rng.below(ARENA_PAGES * PG - 16) + 1,
                48..=55 => GUARD - self.rng.below(64),
                56..=61 => GUARD + self.rng.below(32),
                62..=66 => ROPAGE + self.rng.below(64),
                67..=71 => HOLE + self.rng.below(64),
                72..=76 => self.rng.pick(&[0u64, 1, 8, 0xfff, 0x1000]),
                77..=84 => self.rng.pick(&KADDRS) + self.rng.pick(&[0u64, 0, 8]),
                85..=89 => self.rng.pick(&[0x7fff_ffff_f000u64, 0x7fff_ffff_fff8, 0x8000_0000_0000, 0x7fff_ffff_ffff, u64::MAX, u64::MAX - 7, 1u64 << 63, 0x1_0000_0000_0000]),
                90..=94 => self.rng.next(),
                _ => ARENA,
            }
        }
        fn fd(&mut self) -> u64 {
            let r = self.rng.below(100);
            match r {
                0..=87 => {
                    let n = self.pool.len().max(1) as u64;
                    self.pool.get(self.rng.below(n) as usize).copied().unwrap_or(3) as u64
                }
                88..=91 => self.rng.below(80),
                92..=93 => u64::MAX,
                94..=95 => (-100i64) as u64,
                96..=97 => {
                    let n = self.pool.len().max(1) as u64;
                    (1u64 << 32) | self.pool.get(self.rng.below(n) as usize).copied().unwrap_or(3) as u64
                }
                _ => 0x8000_0000 + self.rng.below(16),
            }
        }
        fn len(&mut self) -> u64 {
            let r = self.rng.below(100);
            if r < 30 {
                return self.rng.below(300);
            }
            self.rng.pick(&[
                0u64, 1, 2, 7, 8, 15, 16, 255, 256, 4095, 4096, 4097, 8191, 8192, 65535, 65536, 65537, 1 << 20, (1 << 20) + 1, 1 << 24, 1 << 28,
                (1 << 31) - 1, 1 << 31, 1 << 32, (1 << 32) + 5, 1 << 47, 1 << 62, u64::MAX, u64::MAX - 1, i64::MAX as u64, 0x7fff_ffff_ffff_f000,
                ARENA_PAGES * PG, ARENA_PAGES * PG + 1, PG - 1, 40, 56, 64, 128, 1024, 16384,
            ])
        }
        fn off(&mut self) -> u64 {
            let r = self.rng.below(100);
            if r < 30 {
                return self.rng.below(20000);
            }
            let (r1, r2) = (self.rng.next(), self.rng.next());
            self.rng.pick(&[0u64, 1, 4095, 4096, i64::MAX as u64, i64::MAX as u64 - 4095, u64::MAX, (-4096i64) as u64, 1 << 62, 1 << 63, 1 << 40, 1 << 32, (1 << 31) + 1, r1 >> 1, r2])
        }
        fn flags(&mut self) -> u64 {
            match self.rng.below(8) {
                0 => 0,
                1 | 2 => 1u64 << self.rng.below(32),
                3 => (1u64 << self.rng.below(32)) | (1u64 << self.rng.below(32)) | (1u64 << self.rng.below(32)),
                4 => self.rng.next() & 0xffff_ffff,
                5 => 0xffff_ffff,
                6 => self.rng.pick(&[0x40u64, 0x42, 0x241, 0x2, 0x80000, 0x4000, 0x800, 0x10000, 0x200000, 0x1000, 0x20, 0x8000, 0x100, 0x400, 0x2000, 0x1ff]),
                _ => self.rng.next(),
            }
        }
        fn int(&mut self) -> u64 {
            let r = self.rng.below(100);
            if r < 55 {
                return self.rng.below(24);
            }
            let (r1, r2) = (self.rng.below(300), self.rng.next());
            self.rng.pick(&[0u64, 1, 2, 3, 4, 5, 8, 16, 32, 64, 100, 255, 256, 1000, 1024, 4096, u64::MAX, 1 << 31, 1 << 32, 0x7fff_ffff, 0xffff_ffff, r1, r2 & 0xffff])
        }
        fn pidv(&mut self) -> u64 {
            let own = self.pid;
            self.rng.pick(&[own, own, own, 0, own + 1000, 99999, 0x7fff_ffff, (-(own as i64)) as u64, own + 5000, 0x7fff_fffe])
        }
        fn sig(&mut self) -> u64 {
            let mut s = if self.rng.below(10) == 0 { self.rng.pick(&[0u64, 64, 65, 100, 1 << 32, u64::MAX]) } else { self.rng.below(65) };
            if matches!(s, 4 | 7 | 8 | 9 | 11 | 19 | 20 | 21 | 22 | 31) {
                s = 10;
            }
            s
        }
        fn victim(&mut self) -> u64 {
            match self.rng.below(10) {
                0 => 0,
                1 => 0x1000,
                2 => VICTIM + 1,
                3 => u64::MAX - 4095,
                4 => 0x8000_0000_0000 - PG,
                _ => VICTIM + self.rng.below(VICTIM_PAGES) * PG,
            }
        }
        fn vlen(&mut self) -> u64 {
            match self.rng.below(12) {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                3 => 1 << 47,
                4 => u64::MAX - 4095,
                5 => 1 << 63,
                _ => (1 + self.rng.below(VICTIM_PAGES / 2)) * PG - self.rng.pick(&[0u64, 0, 1, 7]),
            }
        }
        fn path(&mut self, safe: bool) -> u64 {
            // string table prepared at PATHS (see prepare_paths): slot n at PATHS + n * 256
            let nslots = 24u64;
            if !safe {
                let r = self.rng.below(100);
                if r < 8 { return 0; }
                if r < 14 { return self.rng.pick(&KADDRS); }
                if r < 20 { return HOLE; }
                if r < 26 { return GUARD - self.rng.below(8); }
                if r < 32 { return PATHS + 4 * PG - 1 - self.rng.below(16); } // unterminated at the end of the mapping
                if r < 36 { return ARENA + self.rng.below(2048); } // random bytes as a name
            }
            let n = if safe { self.rng.below(nslots - 6) } else { self.rng.below(nslots) };
            PATHS + n * 256
        }
        /// Write an iovec array into one of the arena slots and return its address.
        fn iovec(&mut self) -> u64 {
            let slot = ARENA + 0x1000 + (self.iov_slot % 8) * 0x200;
            self.iov_slot += 1;
            let n = 1 + self.rng.below(16);
            for k in 0..n {
                let base = if self.rng.below(5) == 0 { self.ptr() } else { ARENA + 0x4000 + self.rng.below(0x3000) };
                let len = if self.rng.below(4) == 0 { self.len() } else { self.rng.below(600) };
                vw((slot + k * 16) as *mut u64, base);
                vw((slot + k * 16 + 8) as *mut u64, len);
            }
            slot
        }
        fn sockaddr(&mut self) -> u64 {
            let at = ARENA + 0x2800;
            let fam = self.rng.pick(&[1u64, 2, 10, 16, 17, 3, 0, 40, 0x1234]);
            let mut w = [0u64; 14];
            w[0] = fam | (self.rng.next() << 16);
            for x in w.iter_mut().skip(1) {
                *x = if self.rng.below(3) == 0 { 0 } else { self.rng.next() };
            }
            if fam == 2 {
                w[0] = 2 | (self.rng.pick(&[0u64, 1, 7777, 80, 53]) << 16) | (self.rng.pick(&[0u64, 0x0100_007f, 0xffff_ffff, 0x0200_000a]) << 32);
            }
            if fam == 1 {
                // "/tmp/fz/<k>/sN" so that a few unix binds succeed
                let name = format!("{}/s{}\0", self.dir, self.rng.below(3));
                // SAFETY: at points into the child's RW arena, 128 bytes available.
                unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), (at + 2) as *mut u8, name.len().min(100)) };
                vw(at as *mut u64, 1);
                unsafe { core::ptr::write_volatile(at as *mut u16, 1) };
                return at;
            }
            for (k, x) in w.iter().enumerate() {
                vw((at + 8 * k as u64) as *mut u64, *x);
            }
            at
        }
        fn msghdr(&mut self) -> u64 {
            let at = ARENA + 0x2000;
            let iov = self.iovec();
            let name = if self.rng.below(2) == 0 { self.sockaddr() } else { self.ptr() };
            let ctrl = ARENA + 0x3000;
            // a control message: len, level, type, data
            vw(ctrl as *mut u64, self.rng.pick(&[0u64, 16, 20, 24, 28, 32, 0x1000, u64::MAX, 12]));
            vw((ctrl + 8) as *mut u64, self.rng.pick(&[1u64, 0, 0x1_0000_0001, 6, 0xffff_ffff_0000_0001]) | (self.rng.pick(&[1u64, 2, 3, 0, 5]) << 32));
            vw((ctrl + 16) as *mut u64, self.rng.next());
            vw(at as *mut u64, name);
            vw((at + 8) as *mut u64, self.rng.pick(&[0u64, 16, 28, 110, 112, 128, 0xffff_ffff, 1 << 31]));
            vw((at + 16) as *mut u64, iov);
            vw((at + 24) as *mut u64, self.rng.pick(&[0u64, 1, 2, 8, 16, 1024, 1025, 1 << 32, u64::MAX]));
            vw((at + 32) as *mut u64, if self.rng.below(3) == 0 { self.ptr() } else { ctrl });
            vw((at + 40) as *mut u64, self.rng.pick(&[0u64, 16, 24, 32, 64, 0x1000, 1 << 31, u64::MAX, 0x10_0000]));
            vw((at + 48) as *mut u64, self.flags() & 0xffff_ffff);
            at
        }
        fn timespec(&mut self) -> u64 {
            let at = ARENA + 0x2f00;
            match self.rng.below(8) {
                0 => 0,
                1 => self.ptr(),
                2 => {
                    vw(at as *mut u64, self.rng.next());
                    vw((at + 8) as *mut u64, self.rng.next());
                    at
                }
                3 => {
                    vw(at as *mut u64, 0);
                    vw((at + 8) as *mut u64, 1_000_000_000 + self.rng.below(10));
                    at
                }
                _ => {
                    vw(at as *mut u64, 0);
                    vw((at + 8) as *mut u64, self.rng.below(3_000_000));
                    at
                }
            }
        }
        fn ioctl_req(&mut self) -> u64 {
            if self.rng.below(2) == 0 {
                self.rng.pick(&[
                    0x5401u64, 0x5402, 0x5403, 0x5404, 0x540a, 0x540b, 0x540e, 0x5410, 0x5411, 0x5413, 0x5414, 0x541b, 0x5421, 0x5422, 0x5429, 0x540f,
                    0x80045430, 0x40045431, 0x40045436, 0x5441, 0x4600, 0x4601, 0x4602, 0x4604, 0x4606, 0x8912, 0x8913, 0x8915, 0x8916, 0x8927, 0x8933,
                    0x4b3a, 0x4b44, 0xc0206400, 0xc0406400, 0x5451, 0x5450, 0x5452, 0x40086602, 0x80086601, 0x541c, 0x5412, 0x8b01, 0x89a0, 0x894b,
                ])
            } else {
                let ty = self.rng.pick(&[b'T', b'f', b'U', b'V', b'd', b'F', b'S', 0x89, b'u', b'E']) as u64;
                (self.rng.below(4) << 30) | (self.rng.below(0x100) << 16) | (ty << 8) | self.rng.below(0x80)
            }
        }
        fn any(&mut self) -> u64 {
            match self.rng.below(6) {
                0 => self.int(),
                1 => self.ptr(),
                2 => self.len(),
                3 => self.off(),
                4 => self.rng.next(),
                _ => self.flags(),
            }
        }

        fn arg(&mut self, nr: u64, idx: usize, kind: u8) -> u64 {
            let v = match kind {
                b'f' => self.fd(),
                b'p' => self.ptr(),
                b's' => self.path(false),
                b'S' => self.path(true),
                b'l' => self.len(),
                b'o' => self.off(),
                b'g' => self.flags(),
                b'i' => self.int(),
                b'P' => self.pidv(),
                b'G' => self.sig(),
                b'V' => self.victim(),
                b'M' => self.vlen(),
                b'T' => self.timespec(),
                b'v' => self.iovec(),
                b'A' => if self.rng.below(8) == 0 { self.ptr() } else { self.sockaddr() },
                b'h' => if self.rng.below(8) == 0 { self.ptr() } else { self.msghdr() },
                b'x' => if self.rng.below(2) == 0 { self.int() } else { self.ptr() },
                _ => self.any(),
            };
            // per-call fix-ups that keep the child alive (anything that would end the run is a separate test)
            match (nr, idx) {
                (167, 0) if v == 22 => 23,                     // prctl(PR_SET_SECCOMP) would turn later calls into SIGSYS
                (29, 1) => self.ioctl_req(),
                (22 | 441 | 73 | 72, 2 | 1) if kind == b'i' && v > 20 && nr != 73 => v & 15,
                (98, 1) => self.rng.pick(&[0u64, 1, 9, 128, 129, 137, 0x81, 0x85, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 0x80, 0x100, 0x7f, 1 << 32, v & 0xff]),
                _ => v,
            }
        }
    }

    /// Sleeping/blocking-forever calls get a shorter chance; this decides how long the alarm is.
    const ALARM_US: u64 = 150_000;

    extern "C" fn on_alarm(_s: i32) {}

    fn setup_signals() {
        // SIGALRM: handler without SA_RESTART (blocking calls fail with EINTR); everything else ignored except
        // SIGKILL/SIGSTOP (cannot be) and SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGSYS (a fault must kill the child).
        for s in 1..=64u64 {
            if matches!(s, 9 | 19 | 11 | 7 | 4 | 8 | 31 | 14) {
                continue;
            }
            sigaction(s, 1, 0, 0); // SIG_IGN
        }
        sigaction(14, on_alarm as *const () as usize, 0, 0);
        let mask = 0u64;
        unsafe { sys(SYS_SIGPROCMASK, 2, &mask as *const u64 as u64, 0, 8, 0, 0) };
    }

    fn arm_alarm() {
        let it = [0u64, 0, 0, ALARM_US];
        unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
    }

    fn cstr(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn open(path: &str, flags: u64, mode: u64) -> i64 {
        let p = cstr(path);
        unsafe { sys(SYS_OPENAT, (-100i64) as u64, p.as_ptr() as u64, flags, mode, 0, 0) }
    }

    fn mmap_fixed(addr: u64, pages: u64, prot: u64) {
        let r = mmap(addr, pages * PG, prot, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if r != addr as i64 {
            eprintln!("m33: mmap_fixed {addr:#x} failed: {r}");
        }
    }

    fn make_arena() {
        mmap_fixed(ARENA, ARENA_PAGES, PROT_READ | PROT_WRITE);
        mmap_fixed(GUARD, 1, 0);
        mmap_fixed(ROPAGE, 1, PROT_READ);
        mmap_fixed(PATHS, 4, PROT_READ | PROT_WRITE);
        mmap_fixed(PATHS + 4 * PG, 1, 0);
        mmap_fixed(VICTIM, VICTIM_PAGES, PROT_READ | PROT_WRITE);
    }

    fn put_str(at: u64, s: &str) {
        // SAFETY: at is inside the PATHS RW pages, strings are at most 255 bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), at as *mut u8, s.len().min(255));
            *((at + s.len().min(255) as u64) as *mut u8) = 0;
        }
    }

    fn prepare_paths(dir: &str) {
        let strs: Vec<String> = vec![
            format!("{dir}/f0"), format!("{dir}/f1"), format!("{dir}/d0"), format!("{dir}/d0/x"), format!("{dir}/f0/x"), format!("{dir}/lnk"),
            format!("{dir}/loop"), format!("{dir}/d0/../f0"), format!("{dir}/d0/../../.."), format!("{dir}/new"), format!("{dir}/s0"), format!("{dir}/m0"),
            format!("{dir}/m1"), format!("{dir}/hard"), format!("{dir}/f1/"), format!("{dir}//f0/."), format!("{dir}/d0/"), format!("{dir}/{}", "a".repeat(240)),
            // the last 6 slots are not used for "safe" paths: read-mostly special files and bad names
            "/proc/self/maps".into(), "/proc/meminfo".into(), "/dev/null".into(), "".into(), "/".into(), "/proc/self/fd".into(),
        ];
        for (n, s) in strs.iter().enumerate() {
            put_str(PATHS + n as u64 * 256, s);
        }
        // a >PATH_MAX path made of many components, placed in the unmapped-after page: slot 24+ are not table slots,
        // instead the 4th page holds a 3000 byte path of "a/a/a/..."
        let long: String = "a/".repeat(1500);
        // SAFETY: the 4th PATHS page (PATHS + 3*PG) is RW and 4096 bytes long; long is 3000 bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(long.as_ptr(), (PATHS + 3 * PG) as *mut u8, long.len());
            core::ptr::write_volatile((PATHS + 3 * PG + long.len() as u64) as *mut u8, 0);
        }
        // and an unterminated string right before the guard
        // SAFETY: last 16 bytes of the last RW PATHS page.
        unsafe { core::ptr::write_bytes((PATHS + 4 * PG - 16) as *mut u8, b'x', 16) };
    }

    fn make_pool(dir: &str) -> Vec<i64> {
        let mut pool = Vec::new();
        let mut add = |fd: i64| {
            if fd >= 0 {
                pool.push(fd);
            }
        };
        let fl = format!("{dir}/f0");
        let f0 = open(&fl, 2 | 0x40, 0o644);
        if f0 >= 0 {
            let data = [0x41u8; 8192];
            unsafe { sys(SYS_WRITE, f0 as u64, data.as_ptr() as u64, 8192, 0, 0, 0) };
        }
        add(f0);
        add(open(&fl, 0, 0));
        add(open(&format!("{dir}/f0"), 0x400 | 1, 0)); // O_APPEND|O_WRONLY
        add(open(&format!("{dir}/d0"), 0x10000, 0));
        add(open("/", 0x10000, 0));
        add(open("/dev", 0x10000, 0));
        add(open("/proc", 0x10000, 0));
        for p in ["/proc/meminfo", "/proc/self/maps", "/proc/self/status", "/proc/self/stat", "/proc/cpuinfo", "/proc/mounts", "/proc/version", "/proc/uptime",
            "/proc/stat", "/proc/self/cmdline", "/proc/self/fd", "/proc/loadavg", "/proc/self/exe", "/sys/devices/system/cpu/online", "/proc/net", "/proc/idregs"] {
            add(open(p, 0, 0));
        }
        for p in ["/dev/null", "/dev/zero", "/dev/full", "/dev/urandom", "/dev/random", "/dev/fuse"] {
            add(open(p, 2, 0));
        }
        // pty pair
        let m = open("/dev/ptmx", 2, 0);
        if m >= 0 {
            let z = 0u32;
            unsafe { sys(SYS_IOCTL, m as u64, 0x40045431, &z as *const u32 as u64, 0, 0, 0) }; // TIOCSPTLCK 0
            let mut n = 0u32;
            unsafe { sys(SYS_IOCTL, m as u64, 0x80045430, &mut n as *mut u32 as u64, 0, 0, 0) }; // TIOCGPTN
            add(m);
            add(open(&format!("/dev/pts/{n}"), 2, 0));
        }
        // pipes
        let mut p = [0i32; 2];
        unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
        add(p[0] as i64);
        add(p[1] as i64);
        unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0x800, 0, 0, 0, 0) };
        add(p[0] as i64);
        add(p[1] as i64);
        // socketpairs, sockets
        for (ty, _) in [(1u64, 0), (2, 0), (5, 0)] {
            let mut sp = [0i32; 2];
            if unsafe { sys(199, 1, ty, 0, sp.as_mut_ptr() as u64, 0, 0) } == 0 {
                add(sp[0] as i64);
                add(sp[1] as i64);
            }
        }
        for (dom, ty, pr) in [(2u64, 1u64, 0u64), (2, 2, 0), (10, 1, 0), (10, 2, 0), (1, 1, 0), (1, 2, 0), (1, 5, 0), (16, 3, 0), (16, 3, 15), (17, 3, 0x300), (2, 3, 1), (2, 3, 6),
            (2, 1 | 0x800, 0), (3, 1, 0), (40, 1, 0), (9, 1, 0)] {
            let s = unsafe { sys(198, dom, ty, pr, 0, 0, 0) };
            add(s);
        }
        // a unix listener + connected client, a loopback TCP pair
        let ul = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
        if ul >= 0 {
            let mut sa = [0u8; 110];
            sa[0] = 1;
            let nm = format!("{dir}/s9");
            sa[2..2 + nm.len()].copy_from_slice(nm.as_bytes());
            unsafe { sys(200, ul as u64, sa.as_ptr() as u64, 110, 0, 0, 0) };
            unsafe { sys(201, ul as u64, 4, 0, 0, 0, 0) };
            add(ul);
            let uc = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
            if uc >= 0 {
                unsafe { sys(203, uc as u64, sa.as_ptr() as u64, 110, 0, 0, 0) };
                add(uc);
            }
        }
        let tl = unsafe { sys(198, 2, 1, 0, 0, 0, 0) };
        if tl >= 0 {
            let mut sa = [0u8; 16];
            sa[0] = 2;
            sa[2] = (7000u16 >> 8) as u8;
            sa[3] = (7000u16 & 255) as u8;
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            unsafe { sys(200, tl as u64, sa.as_ptr() as u64, 16, 0, 0, 0) };
            unsafe { sys(201, tl as u64, 4, 0, 0, 0, 0) };
            add(tl);
            let tc = unsafe { sys(198, 2, 1 | 0x800, 0, 0, 0, 0) };
            if tc >= 0 {
                unsafe { sys(203, tc as u64, sa.as_ptr() as u64, 16, 0, 0, 0) };
                add(tc);
            }
        }
        // eventfd / epoll / timerfd / inotify / signalfd / memfd
        add(unsafe { sys(SYS_EVENTFD2, 0, 0, 0, 0, 0, 0) });
        add(unsafe { sys(SYS_EVENTFD2, 5, 1, 0, 0, 0, 0) }); // EFD_SEMAPHORE
        let ep = unsafe { sys(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) };
        if ep >= 0 {
            for fd in pool.iter().take(4).copied().collect::<Vec<_>>() {
                let ev = [1u32 | 4, 0, fd as u32, 0];
                unsafe { sys(SYS_EPOLL_CTL, ep as u64, 1, fd as u64, ev.as_ptr() as u64, 0, 0) };
            }
            pool.push(ep);
        }
        let tf = unsafe { sys(85, 1, 0, 0, 0, 0, 0) };
        if tf >= 0 {
            let its = [0u64, 20_000_000, 0, 20_000_000];
            unsafe { sys(86, tf as u64, 0, its.as_ptr() as u64, 0, 0, 0) };
            pool.push(tf);
        }
        let ino = unsafe { sys(26, 0x800, 0, 0, 0, 0, 0) };
        if ino >= 0 {
            let d = cstr(dir);
            unsafe { sys(27, ino as u64, d.as_ptr() as u64, 0xfff, 0, 0, 0) };
            pool.push(ino);
        }
        let mask = 1u64 << 9;
        let sfd = unsafe { sys(74, u64::MAX, &mask as *const u64 as u64, 8, 0x800, 0, 0) };
        pool.push(sfd);
        let mf = cstr("fz");
        pool.push(unsafe { sys(279, mf.as_ptr() as u64, 0, 0, 0, 0, 0) });
        pool.retain(|&f| f >= 0);
        pool
    }

    /// Watch every freshly returned fd: keep the pool useful (new files from open/socket/pipe get added now and
    /// then; the pool is rebuilt completely every 512 calls).
    fn is_fd_result(nr: u64) -> bool {
        matches!(nr, 56 | 198 | 202 | 242 | 19 | 20 | 23 | 24 | 26 | 74 | 85 | 279)
    }

    fn child_run(sh: *mut Shared, seed: u64, uid: u64, iters: u64, k: u64) -> ! {
        let pid = unsafe { sys(SYS_GETPID, 0, 0, 0, 0, 0, 0) } as u64;
        let dir = format!("/tmp/fz/{k}");
        // mkdir while still root, then become the user
        unsafe { sys(157, 0, 0, 0, 0, 0, 0) }; // setsid: kill(0) never reaches the parent
        for sig in 1..=64u64 { if !NO_CATCH.contains(&sig) { sigaction(sig, 0, 0, 0); } } // the parent catches them: the child starts with the defaults
        {
            let d = cstr(&dir);
            unsafe { sys(34, (-100i64) as u64, d.as_ptr() as u64, 0o777, 0, 0, 0) };
            unsafe { sys(54, (-100i64) as u64, d.as_ptr() as u64, uid, uid, 0, 0) };
            let d0 = cstr(&format!("{dir}/d0"));
            unsafe { sys(34, (-100i64) as u64, d0.as_ptr() as u64, 0o777, 0, 0, 0) };
            unsafe { sys(54, (-100i64) as u64, d0.as_ptr() as u64, uid, uid, 0, 0) };
            let ln = cstr(&format!("{dir}/loop"));
            unsafe { sys(36, ln.as_ptr() as u64, (-100i64) as u64, ln.as_ptr() as u64, 0, 0, 0) };
            let (t, l) = (cstr("f0"), cstr(&format!("{dir}/lnk")));
            unsafe { sys(36, t.as_ptr() as u64, (-100i64) as u64, l.as_ptr() as u64, 0, 0, 0) };
        }
        if uid != 0 {
            unsafe { sys(144, uid, 0, 0, 0, 0, 0) };
            unsafe { sys(146, uid, 0, 0, 0, 0, 0) };
        }
        // stdin/out/err -> /dev/null: random writes to fd 1 must not garble the test's output
        let nul = open("/dev/null", 2, 0);
        for fd in 0..3u64 {
            unsafe { sys(24, nul as u64, fd, 0, 0, 0, 0) };
        }
        make_arena();
        setup_signals();
        let dir_c = dir.clone();
        prepare_paths(&dir_c);
        let mut g = Gen { rng: Rng(seed), pool: Vec::new(), pid, dir: dir.clone(), iov_slot: 0 };
        // the fixed fd layout: close everything above 2 and rebuild
        let mut nrs: Vec<u64> = TABLE.iter().map(|t| t.0).filter(|&n| !excluded(n)).collect();
        let only = ONLY.lock().unwrap().clone();
        if !only.is_empty() {
            nrs = only;
        }
        nrs.sort();
        nrs.dedup();
        let mut it = 0u64;
        while it < iters {
            if it % 512 == 0 {
                unsafe { sys(436, 3, u64::MAX, 0, 0, 0, 0) };
                g.pool = make_pool(&dir);
                // clone children and similar leftovers
                let mut st = 0i32;
                while unsafe { sys(SYS_WAIT4, u64::MAX, &mut st as *mut i32 as u64, 1, 0, 0, 0) } > 0 {}
                mmap_fixed(VICTIM, VICTIM_PAGES, PROT_READ | PROT_WRITE);
                mmap_fixed(ARENA, ARENA_PAGES, PROT_READ | PROT_WRITE);
            }
            it += 1;
            // pick the call
            let r = g.rng.below(1000);
            let (nr, sig): (u64, &str) = if r < 15 {
                (g.rng.below(560), "")
            } else {
                let e = if nrs.len() < TABLE.len() / 2 {
                    let n = nrs[g.rng.below(nrs.len() as u64) as usize];
                    *TABLE.iter().find(|t| t.0 == n).unwrap_or(&(n, ""))
                } else {
                    TABLE[g.rng.below(TABLE.len() as u64) as usize]
                };
                if excluded(e.0) { (172, "") } else { e }
            };
            if excluded(nr) {
                continue;
            }
            // the struct area: a mix of random, zero and "interesting" words
            fill_arena(&mut g);
            if matches!(nr, 215 | 216 | 222 | 226 | 227 | 228 | 229 | 230 | 231 | 232 | 233 | 284 | 214 | 25) {
                mmap_fixed(VICTIM, VICTIM_PAGES, PROT_READ | PROT_WRITE);
            }
            let sb = sig.as_bytes();
            let mut a = [0u64; 6];
            for (idx, slot) in a.iter_mut().enumerate() {
                let kind = sb.get(idx).copied().unwrap_or(b'a');
                *slot = g.arg(nr, idx, kind);
            }
            // calls that take a file name for a destructive operation get a safe one (kinds S); extra guard for mount/umount
            if nr == 214 {
                a[0] = match g.rng.below(4) { 0 => 0, 1 => u64::MAX, 2 => 0x7fff_ffff_ffff_0000, _ => 0 };
            }
            // calls that install a temporary signal mask must not block SIGALRM (the watchdog alarm): that would be a
            // legitimate sleep for ever, not a kernel hang
            match nr {
                133 => unblock_alarm(a[0]),
                73 => unblock_alarm(a[3]),
                22 | 441 => unblock_alarm(a[4]),
                72 if in_arena(a[5]) => unblock_alarm(unsafe { core::ptr::read_unaligned(a[5] as *const u64) }),
                _ => {}
            }
            // log before the call
            // SAFETY: sh is the child's mapping of the shared page.
            let shr = unsafe { &mut *sh };
            let slot = (it as usize) % RING;
            let ring = &mut shr.ring[slot] as *mut [u64; 8] as *mut u64;
            vw(ring, nr);
            for (j, v) in a.iter().enumerate() {
                vw(unsafe { ring.add(1 + j) }, *v);
            }
            vw(unsafe { ring.add(7) }, 0x0bad_0bad_0bad_0bad);
            vw(&mut shr.progress as *mut u64, it);
            // SAFETY: the first 8 KiB of the RW arena are readable; the snapshot lets the scan below look only at what
            // the call itself changed (the fuzzer's own struct contents contain addresses of every kind on purpose).
            let mut snap = [0u64; 1024];
            unsafe { core::ptr::copy_nonoverlapping(ARENA as *const u64, snap.as_mut_ptr(), 1024) };
            setup_signals_cheap();
            arm_alarm();
            let ret = if nr == 220 { raw_clone(a[0], a[1], a[2], a[3]) } else if nr == 139 { sigreturn_garbage(g.rng.below(0x6000) & !15) } else { unsafe { sys(nr, a[0], a[1], a[2], a[3], a[4], a[5]) } };
            vw(unsafe { ring.add(7) }, ret as u64);
            if is_fd_result(nr) && ret >= 0 && ret < 4096 && g.pool.len() < 200 && g.rng.below(2) == 0 {
                g.pool.push(ret);
            }
            // kernel pointers in the returned value
            if looks_kernel(ret as u64) {
                note_leak(shr, nr, ret as u64);
            }
            // kernel pointers in the arena the call may have written
            for w in 0..1024u64 {
                let v = vr((ARENA + w * 8) as *const u64);
                if v != snap[w as usize] && looks_kernel(v) && !KADDRS.iter().any(|k| v.wrapping_sub(*k) < 0x40) {
                    note_leak(shr, nr, v);
                    vw((ARENA + w * 8) as *mut u64, 0);
                }
            }
        }
        vw(&mut unsafe { &mut *sh }.done as *mut u64, 1);
        unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
        loop {}
    }

    fn in_arena(p: u64) -> bool {
        (ARENA..ARENA + ARENA_PAGES * PG - 8).contains(&p)
    }

    fn unblock_alarm(p: u64) {
        if in_arena(p) {
            // SAFETY: p..p+8 lies inside the RW arena.
            unsafe {
                let m = core::ptr::read_unaligned(p as *const u64);
                core::ptr::write_unaligned(p as *mut u64, m & !(1u64 << 13));
            }
        }
    }

    fn looks_kernel(v: u64) -> bool {
        // 8-byte aligned and not a round number (setrlimit values, text and -errno patterns are not pointers)
        v & 7 == 0 && v & 0xffff_ffff != 0 && (0xffff_0000_0000_0000..0xffff_0100_0000_0000).contains(&v) || (0xffff_ffff_8000_0000..0xffff_ffff_f000_0000).contains(&v) || (0xffff_ff00_0000_0000..0xffff_ff10_0000_0000).contains(&v)
    }

    fn note_leak(sh: &mut Shared, nr: u64, w: u64) {
        let n = sh.leaks as usize;
        if n < 4 {
            sh.leak_nr[n] = nr;
            sh.leak_word[n] = w;
        }
        sh.leaks += 1;
    }

    fn setup_signals_cheap() {
        // SIGALRM handler + empty mask again (a fuzzed rt_sigaction / sigprocmask may have changed them)
        sigaction(14, on_alarm as *const () as usize, 0, 0);
        let mask = 0u64;
        unsafe { sys(SYS_SIGPROCMASK, 2, &mask as *const u64 as u64, 0, 8, 0, 0) };
    }

    fn raw_clone(flags: u64, stack: u64, ptid: u64, tls: u64) -> i64 {
        let ret: i64;
        // SAFETY: the new task (x0 == 0) exits at once without touching the stack it may share with the parent.
        unsafe {
            asm!("svc 0", "cbnz x0, 2f", "mov x8, 93", "mov x0, 0", "svc 0", "2:",
                inlateout("x0") flags as i64 => ret, in("x1") stack, in("x2") ptid, in("x3") tls, in("x4") 0u64, in("x8") 220u64, options(nostack));
        }
        ret
    }

    /// rt_sigreturn with sp inside the arena (random frame contents) in a forked task: the task dies, the kernel must not.
    fn sigreturn_garbage(off: u64) -> i64 {
        let pid = unsafe { sys(220, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            // SAFETY: sp is moved into the arena (RW), the call never returns normally.
            unsafe { asm!("mov sp, {s}", "svc 0", s = in(reg) ARENA + off, in("x8") 139u64, options(noreturn)) };
        }
        let mut st = 0i32;
        arm_alarm();
        if unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut i32 as u64, 0, 0, 0, 0) } == -4 {
            unsafe { sys(129, pid as u64, 9, 0, 0, 0, 0) };
            unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut i32 as u64, 0, 0, 0, 0) };
        }
        st as i64
    }

    fn fill_arena(g: &mut Gen) {
        let mode = g.rng.below(6);
        for w in 0..256u64 {
            let v = match mode {
                0 => 0,
                1 => 0x4141_4141_4141_4141,
                2 => w,
                _ => {
                    let r = g.rng.below(10);
                    if r < 3 {
                        g.rng.pick(&[0u64, 1, 2, 4, 8, 0xff, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 1 << 32, u64::MAX, 0x1000, 0x10, 0x100000000_0000 >> 4])
                    } else if r < 5 {
                        ARENA + g.rng.below(0x8000) // valid pointer inside the arena
                    } else {
                        g.rng.next() & 0x00ff_ffff_ffff_ffff
                    }
                }
            };
            vw((ARENA + w * 8) as *mut u64, v);
        }
        // the area above 0x4000 is the output marker area (iovec data buffers): leave it alone
    }


    // ---------------------------------------------------------------------------------------------------
    // regression tests: one per bug the fuzzers found (minimal, deterministic, explicit inputs)
    // ---------------------------------------------------------------------------------------------------
    extern "C" fn garbage_sp_handler(_sig: i32, _info: *const u8, uc: *mut u8) {
        // SAFETY: uc is the ucontext the kernel built on our signal frame; saved sp at +432, pc at +440.
        unsafe {
            *(uc.add(176 + 256) as *mut u64) = 1; // sp
            *(uc.add(176 + 264) as *mut u64) = 0x100; // pc: fetch fault right after sigreturn, with sp == 1
        }
    }

    /// Run `f` in a forked child; returns its wait status, or -1 if it did not finish within `secs` (it is killed).
    fn fork_wait(secs: u64, f: impl FnOnce()) -> i32 {
        let pid = unsafe { sys(220, SIGCHLD, 0, 0, 0, 0, 0) };
        if pid == 0 {
            f();
            unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            loop {}
        }
        let t0 = std::time::Instant::now();
        let mut st = 0i32;
        loop {
            if unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut i32 as u64, 1, 0, 0, 0) } == pid {
                return st;
            }
            if t0.elapsed().as_secs() >= secs {
                unsafe { sys(129, pid as u64, 9, 0, 0, 0, 0) };
                unsafe { sys(SYS_WAIT4, pid as u64, &mut st as *mut i32 as u64, 0, 0, 0, 0) };
                return -1;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // 4. Corrupt file system images.  The image on /dev/vda is mutated by the host driver (tools/arm64-fsfuzz.py):
    //    here: mount it (ext2 or ntfs), walk everything reachable, read data, unmount; three times, so that the
    //    error paths run too.  Must come back (no panic, no hang) and give its memory back.
    // ---------------------------------------------------------------------------------------------------
    fn walk(dir: &str, depth: u32, budget: &mut u32, stats: &mut [u64; 4]) {
        if depth > 10 || *budget == 0 { return; }
        let Ok(rd) = std::fs::read_dir(dir) else { stats[3] += 1; return };
        for e in rd.take(2000) {
            if *budget == 0 { return; }
            *budget -= 1;
            let Ok(e) = e else { stats[3] += 1; continue };
            let p = format!("{dir}/{}", e.file_name().to_string_lossy());
            let Ok(md) = std::fs::symlink_metadata(&p) else { stats[3] += 1; continue };
            let ft = md.file_type();
            if ft.is_dir() {
                walk(&p, depth + 1, budget, stats);
            } else if ft.is_symlink() {
                let _ = std::fs::read_link(&p);
                let _ = std::fs::metadata(&p);
            } else if ft.is_file() {
                use std::io::Read;
                use std::os::unix::fs::FileExt;
                stats[0] += 1;
                if let Ok(f) = std::fs::File::open(&p) {
                    let mut b = vec![0u8; 65536];
                    match f.read_at(&mut b, 0) { Ok(n) => stats[1] += n as u64, Err(_) => stats[3] += 1 }
                    let sz = md.len();
                    if sz > 4096 {
                        // a few places in a big file: middle, end, and far beyond
                        for off in [sz / 2, sz - 100, sz.saturating_mul(3), 1 << 40] {
                            if f.read_at(&mut b[..4096], off).is_err() { stats[3] += 1; }
                        }
                    }
                    let mut f2 = f;
                    let mut n = 0;
                    while n < (1 << 20) { match f2.read(&mut b) { Ok(0) | Err(_) => break, Ok(k) => n += k } }
                    stats[2] += n as u64;
                }
            }
        }
    }

    pub fn mountfs(fsname: &str) {
        let _ = std::fs::create_dir_all("/mnt");
        let free0 = memfree_kb();
        let mut summary = String::new();
        for round in 0..3 {
            let fs = std::ffi::CString::new(fsname).unwrap();
            let st = fork_wait(30, || {
                let r = unsafe { sys(40, c"/dev/vda".as_ptr() as u64, c"/mnt".as_ptr() as u64, fs.as_ptr() as u64, 1, 0, 0) };
                if r != 0 { unsafe { sys(94, 1, 0, 0, 0, 0, 0) }; }
                let mut stats = [0u64; 4];
                let mut budget = 20000u32;
                walk("/mnt", 0, &mut budget, &mut stats);
                // also the path lookups a hostile name could trip: ".." chains, a very long name
                let _ = std::fs::metadata("/mnt/../mnt/./.");
                let _ = std::fs::metadata(format!("/mnt/{}", "a".repeat(300)));
                unsafe { sys(39, c"/mnt".as_ptr() as u64, 2, 0, 0, 0, 0) }; // MNT_DETACH
                unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            });
            summary.push_str(&format!(" r{round}={st:#x}"));
            if st == -1 { println!("ktest: m33: mountfuzz: HANG (round {round})"); }
            unsafe { sys(39, c"/mnt".as_ptr() as u64, 2, 0, 0, 0, 0) };
        }
        let free1 = memfree_kb();
        println!("ktest: m33: mountfuzz {fsname}:{summary} MemFree {free0} -> {free1} kB");
        check(&format!("m33: mountfuzz {fsname}: three mount + walk + umount rounds complete (none hangs)"), !summary.contains("0xffffffff"));
        check(&format!("m33: mountfuzz {fsname}: memory comes back (within 4 MiB)"), free1 + 4096 >= free0);
    }

    // The overflow regressions; `nrs=1,3` (m33 only=reg) runs just those of this list.
    fn regress7(sel: &[u64]) {

        // BUG 7 (found by the syscall fuzzer): arithmetic on user-controlled values overflowed (the kernel is built
        // with overflow-checks, so each of these was a kernel panic) or allocated whatever size the user said.  Every
        // case runs in its own child and has to come back with an errno or a result.
        let idx = std::cell::Cell::new(0u64);
        let case = |name: &str, f: &dyn Fn()| {
            idx.set(idx.get() + 1);
            if !sel.is_empty() && !sel.contains(&idx.get()) {
                return;
            }
            let st = fork_wait(20, || {
                sigaction(14, on_alarm as *const () as usize, 0, 0);
                let it = [0u64, 50_000, 0, 50_000]; // blocking calls: EINTR every 50 ms
                unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
                f();
                unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
            });
            checkv(&format!("m33: regress {name}: the kernel survives and the call returns (panic or hang before the fix)"), st, 0);
        };
        let page = || unsafe { sys(222, 0, 4096, 3, 0x22, u64::MAX, 0) } as u64;
        case("mincore(len = 2^64-1) (pages * 4096 overflow)", &|| {
            let p = page();
            let v = [0u8; 64];
            unsafe { sys(232, p, u64::MAX, v.as_ptr() as u64, 0, 0, 0) };
            unsafe { sys(232, p, 1 << 63, v.as_ptr() as u64, 0, 0, 0) };
        });
        case("process_vm_readv/writev with iovec lengths 2^63 + 2^63 (sum overflow)", &|| {
            let p = page();
            let iov = [p, 1u64 << 63, p, 1u64 << 63];
            let me = unsafe { sys(172, 0, 0, 0, 0, 0, 0) } as u64;
            unsafe { sys(270, me, iov.as_ptr() as u64, 2, iov.as_ptr() as u64, 2, 0) };
            unsafe { sys(271, me, iov.as_ptr() as u64, 2, iov.as_ptr() as u64, 2, 0) };
        });
        case("sched_getaffinity(len = 1<<40) (kernel allocation of that size)", &|| {
            let p = page();
            unsafe { sys(123, 0, 1 << 40, p, 0, 0, 0) };
            unsafe { sys(123, 0, u64::MAX - 7, p, 0, 0, 0) };
        });
        case("mremap with lengths near 2^64 (page_up and range overflow)", &|| {
            let p = page();
            unsafe { sys(216, p, u64::MAX - 4095, 4096, 1, 0, 0) };
            unsafe { sys(216, p, 4096, u64::MAX - 4095, 1, 0, 0) };
            unsafe { sys(216, p, u64::MAX, u64::MAX, 1, 0, 0) };
            unsafe { sys(216, 0xffff_ffff_ffff_f000, 4096, 8192, 1, 0, 0) };
        });
        case("waitid(P_PGID, id = i64::MIN) (negation overflow)", &|| {
            let info = [0u8; 128];
            unsafe { sys(95, 2, 1 << 63, info.as_ptr() as u64, 4 | 1, 0, 0) };
        });
        case("setitimer with a value of i64::MAX seconds (deadline overflow)", &|| {
            let it = [0u64, 0, i64::MAX as u64, 999_999];
            unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
            let it = [0u64, 0, u64::MAX / 1_000_000_000 + 1, 0];
            unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
        });
        case("ppoll / pselect timeouts of i64::MAX seconds (seconds * 10^9 overflow)", &|| {
            let ts = [i64::MAX as u64, 999_999_999];
            unsafe { sys(73, 0, 0, ts.as_ptr() as u64, 0, 8, 0) };
            let ts = [u64::MAX / 1_000_000_000 + 1, 0];
            unsafe { sys(73, 0, 0, ts.as_ptr() as u64, 0, 8, 0) };
            unsafe { sys(72, 0, 0, 0, 0, ts.as_ptr() as u64, 0) };
        });
        case("sendmsg with an SCM_RIGHTS header of length 2^64-4 and recvmsg with iovec lengths 2^63 + 2^63", &|| {
            let mut sv = [0i32; 2];
            unsafe { sys(199, 1, 1, 0, sv.as_mut_ptr() as u64, 0, 0) };
            let buf = [0u8; 64];
            let iov = [buf.as_ptr() as u64, 4u64];
            let ctl = [u64::MAX - 3, 1 | (1 << 32), 0, 0, 0, 0, 0, 0]; // len, level SOL_SOCKET, type SCM_RIGHTS
            let mut msg = [0u64; 7];
            msg[2] = iov.as_ptr() as u64;
            msg[3] = 1;
            msg[4] = ctl.as_ptr() as u64;
            msg[5] = 64;
            unsafe { sys(211, sv[0] as u64, msg.as_ptr() as u64, 0, 0, 0, 0) };
            let iov2 = [buf.as_ptr() as u64, 1u64 << 63, buf.as_ptr() as u64, 1u64 << 63];
            let mut m2 = [0u64; 7];
            m2[2] = iov2.as_ptr() as u64;
            m2[3] = 2;
            unsafe { sys(212, sv[1] as u64, m2.as_ptr() as u64, 0x40, 0, 0, 0) };
        });
    }

    // ---------------------------------------------------------------------------------------------------
    // 5. Network ingress.  The host driver (tools/arm64-netfuzz.py) feeds mutated Ethernet frames to the virtio-net
    //    device (ARP, ICMP, UDP, DHCP replies, TCP in every state, fragments, bad lengths and options); here the
    //    guest listens (UDP 9999, TCP 7777, a raw ICMP socket), answers nothing special and has to stay alive and
    //    keep its memory.  The host checks the guest still answers ARP and echo requests during and after the flood.
    // ---------------------------------------------------------------------------------------------------
    pub fn netin(secs: u64) {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        let s = unsafe { sys(198, 2, 2, 0, 0, 0, 0) };
        let mut ifr = [0u8; 40];
        ifr[..4].copy_from_slice(b"eth0");
        ifr[16] = 2; // AF_INET
        ifr[20..24].copy_from_slice(&[10, 9, 0, 2]);
        let r = unsafe { sys(29, s as u64, 0x8916, ifr.as_ptr() as u64, 0, 0, 0) };
        println!("ktest: m33: netin: eth0 configured as 10.9.0.2 (ioctl {r})");
        let free0 = memfree_kb();
        let stop = Arc::new(AtomicBool::new(false));
        let (st1, st2) = (stop.clone(), stop.clone());
        let udp_n = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let un = udp_n.clone();
        let th1 = std::thread::spawn(move || {
            let Ok(u) = std::net::UdpSocket::bind("0.0.0.0:9999") else { return };
            let _ = u.set_read_timeout(Some(std::time::Duration::from_millis(100)));
            let mut b = vec![0u8; 4096];
            while !st1.load(Ordering::Relaxed) {
                if let Ok((n, _)) = u.recv_from(&mut b) {
                    un.fetch_add(1, Ordering::Relaxed);
                    if &b[..n.min(4)] == b"STOP" { st1.store(true, Ordering::Relaxed); }
                }
            }
        });
        let tcp_n = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let tn = tcp_n.clone();
        let th2 = std::thread::spawn(move || {
            use std::io::Read;
            let Ok(l) = std::net::TcpListener::bind("0.0.0.0:7777") else { return };
            let _ = l.set_nonblocking(true);
            let mut conns: Vec<std::net::TcpStream> = Vec::new();
            let mut b = vec![0u8; 4096];
            while !st2.load(Ordering::Relaxed) {
                if let Ok((c, _)) = l.accept() {
                    tn.fetch_add(1, Ordering::Relaxed);
                    let _ = c.set_nonblocking(true);
                    conns.push(c);
                    if conns.len() > 64 { conns.remove(0); }
                }
                for c in conns.iter_mut() { let _ = c.read(&mut b); }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        // a raw ICMP socket (reads echo replies and whatever else is handed to it)
        let raw = unsafe { sys(198, 2, 3, 1, 0, 0, 0) };
        println!("ktest: m33: netin: ready (raw icmp socket {raw})");
        let t0 = std::time::Instant::now();
        let mut rb = [0u8; 2048];
        while !stop.load(Ordering::Relaxed) && t0.elapsed().as_secs() < secs {
            if raw >= 0 { unsafe { sys(207, raw as u64, rb.as_mut_ptr() as u64, 2048, 0x40, 0, 0) }; }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop.store(true, Ordering::Relaxed);
        let _ = th1.join();
        let _ = th2.join();
        let free1 = memfree_kb();
        println!("ktest: m33: netin: done after {:.1} s: {} udp datagrams, {} tcp connections accepted; MemFree {free0} -> {free1} kB", t0.elapsed().as_secs_f64(), udp_n.load(Ordering::Relaxed), tcp_n.load(Ordering::Relaxed));
        check("m33: netin: the guest survives the frame flood (no panic, no hang) and ends normally", true);
        check("m33: netin: memory after the flood (within 8 MiB of before)", free1 + 8192 >= free0);
    }

    pub fn regressions(sel: &[u64]) {
        if !sel.is_empty() {
            regress7(sel);
            return;
        }
        // BUG 1 (signal.rs setup_frame): sigreturn restored sp = 1, the next fault tried to build a signal frame at
        // sp - FRAME_BYTES: "attempt to subtract with overflow" kernel panic.  Now the frame write fails and the
        // process is killed with SIGSEGV.
        let st = fork_wait(20, || {
            sigaction(SIGSEGV, garbage_sp_handler as *const () as usize, SA_SIGINFO, 0);
            unsafe { asm!("str xzr, [{p}]", p = in(reg) 8u64) };
        });
        checkv("m33: regress sigreturn with sp=1 then a fault: the process dies with SIGSEGV (kernel panic before the fix)", st & 0x7f, 11);

        // BUG 2 (procops.rs rt_sigtimedwait): with a NULL timeout and a signal set that does not contain the pending
        // SIGALRM, the call ignored the alarm and slept forever (not interruptible by a handler-signal).
        let st = fork_wait(20, || {
            sigaction(14, on_alarm as *const () as usize, 0, 0);
            let it = [0u64, 0, 0, 50_000];
            unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
            let set = 1u64 << (SIGUSR1 - 1);
            let r = unsafe { sys(137, &set as *const u64 as u64, 0, 0, 8, 0, 0) };
            unsafe { sys(94, if r == -4 { 0 } else { 3 }, 0, 0, 0, 0, 0) };
        });
        checkv("m33: regress rt_sigtimedwait(NULL timeout) is interrupted by a handled signal (EINTR); it hung before the fix", st, 0);

        // BUG 3 (fsops.rs writev): an iovec length of 1 << 62 made the kernel try to allocate that much (alloc error = panic).
        // BUG 4 (fsops.rs preadv/pread64/sendfile): offset 0xffff...ffff overflowed `offset + total` (overflow-checks panic).
        let st = fork_wait(30, || {
            let mut p = [0i32; 2];
            unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
            let buf = [0x55u8; 64];
            let iov = [buf.as_ptr() as u64, 1u64 << 62];
            let w = unsafe { sys(66, p[1] as u64, iov.as_ptr() as u64, 1, 0, 0, 0) };
            let iov2 = [buf.as_ptr() as u64, (1u64 << 31) + 5, buf.as_ptr() as u64, 1u64 << 32];
            let w2 = unsafe { sys(66, p[1] as u64, iov2.as_ptr() as u64, 2, 0, 0, 0) };
            let mut rb = [0u8; 64];
            let riov = [rb.as_mut_ptr() as u64, 64u64];
            let f = open("/proc/version", 0, 0);
            let r1 = unsafe { sys(69, f as u64, riov.as_ptr() as u64, 1, u64::MAX, 0, 0) };
            let r2 = unsafe { sys(67, f as u64, rb.as_mut_ptr() as u64, 64, u64::MAX, 0, 0) };
            let r3 = unsafe { sys(70, p[1] as u64, riov.as_ptr() as u64, 1, u64::MAX, 0, 0) };
            let off = u64::MAX - 10;
            let r4 = unsafe { sys(71, p[1] as u64, f as u64, &off as *const u64 as u64, 1 << 20, 0, 0) };
            let ok = (-4095..0).contains(&w) && (-4095..0).contains(&w2) && r1 == -22 && r2 == -22 && r3 == -22 && r4 == -22;
            unsafe { sys(94, if ok { 0 } else { 3 }, 0, 0, 0, 0, 0) };
        });
        checkv("m33: regress writev with a 1<<62 / 2^31+ iovec length and negative preadv/pread/sendfile offsets fail with an errno (kernel panic before the fix)", st, 0);

        // BUG 5 (fs/mod.rs page): a user could fill all RAM with a memory-backed file (sendfile from /dev/zero with a
        // huge count); the next kernel allocation then failed = kernel panic.  Now ENOSPC with a reserve left.
        let free0 = memfree_kb();
        let st = fork_wait(120, || {
            let f = open("/tmp/fz-fill", 2 | 0x40, 0o600);
            let z = open("/dev/zero", 0, 0);
            let r = unsafe { sys(71, f as u64, z as u64, 0, 1u64 << 40, 0, 0) };
            unsafe { sys(94, if r == -28 { 0 } else { 3 }, 0, 0, 0, 0, 0) };
        });
        let during = memfree_kb();
        let _ = std::fs::remove_file("/tmp/fz-fill");
        let free1 = memfree_kb();
        println!("ktest: m33: fill test: MemFree {free0} kB before, {during} kB when full, {free1} kB after unlink");
        checkv("m33: regress filling /tmp from /dev/zero ends with ENOSPC, not an out-of-memory kernel panic (panic before the fix)", st, 0);
        check("m33: the frames of the deleted file came back (within 12 MiB: the kernel heap keeps the page index it grew)", free1 + 12288 >= free0);
        regress7(&[]);
    }

    // ---------------------------------------------------------------------------------------------------
    // object life cycle leak tests: create + destroy N objects of each kind, MemFree must come back
    // ---------------------------------------------------------------------------------------------------
    fn leak_case(name: &str, n: u64, mut f: impl FnMut()) {
        for _ in 0..40 {
            f(); // warm-up: heap high-water marks, first-use allocations
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let before = memfree_kb();
        for _ in 0..n {
            f();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = memfree_kb();
        let lost = before.saturating_sub(after);
        println!("ktest: m33: leak test {name}: {n} cycles, MemFree {before} -> {after} kB ({lost} kB lost)");
        check(&format!("m33: no frame leak over {n} x {name}"), lost <= 256);
    }

    fn close(fd: i64) {
        if fd >= 0 {
            unsafe { sys(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) };
        }
    }

    pub fn leak_tests() {
        let n = 300;
        // exited children that nobody has waited for yet (zombies) must not keep their address space
        {
            let before = memfree_kb();
            let mut pids = Vec::new();
            for _ in 0..40 {
                let pid = unsafe { sys(220, SIGCHLD, 0, 0, 0, 0, 0) };
                if pid == 0 {
                    let m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                    for o in (0..1 << 20).step_by(4096) {
                        // SAFETY: just mapped RW.
                        unsafe { core::ptr::write_volatile((m as u64 + o) as *mut u8, 1) };
                    }
                    unsafe { sys(94, 0, 0, 0, 0, 0, 0) };
                }
                pids.push(pid);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            let zombies = memfree_kb();
            for p in pids {
                let mut st = 0i32;
                unsafe { sys(SYS_WAIT4, p as u64, &mut st as *mut i32 as u64, 0, 0, 0, 0) };
            }
            let reaped = memfree_kb();
            println!("ktest: m33: 40 unreaped zombies that touched 1 MiB each: MemFree {before} -> {zombies} (zombies) -> {reaped} (reaped) kB");
            check("m33: zombies do not hold their address space (40 x 1 MiB touched, MemFree drop < 4 MiB)", before.saturating_sub(zombies) < 4096);
        }
        leak_case("fork+exit", n, || {
            fork_wait(10, || {});
        });
        leak_case("fork+SIGSEGV death", n, || {
            fork_wait(10, || unsafe { asm!("str xzr, [{p}]", p = in(reg) 8u64) });
        });
        // BUG 6 (signal.rs setup_frame): a task with a SIGSEGV handler that faults with an unusable stack pointer is killed
        // because the signal frame cannot be written; do_exit never returns, so the Arc<Mm> clone held on the stack was
        // never dropped: the process's whole address space leaked (tens of KiB to MiB per such process).
        leak_case("fork + SIGSEGV handler + sp=0 + fault (signal frame cannot be written)", 100, || {
            fork_wait(10, || {
                sigaction(SIGSEGV, on_alarm as *const () as usize, 0, 0);
                // SAFETY: the task dies at the fault.
                unsafe { asm!("mov x1, #0", "mov sp, x1", "br x1", options(noreturn)) };
            });
        });
        for (what, off) in [("unmapped sp", 0x7000_0000_0000u64), ("sp -> zero page", 0)] {
            leak_case(&format!("fork + rt_sigreturn with a bad frame ({what})"), 100, || {
                let buf = vec![0u8; 8192];
                let sp = if off == 0 { (buf.as_ptr() as u64 + 15) & !15 } else { off };
                fork_wait(10, || {
                    // SAFETY: the task dies in the call (no valid frame); sp is only read by the kernel.
                    unsafe { asm!("mov sp, {s}", "svc 0", s = in(reg) sp, in("x8") 139u64, options(noreturn)) };
                });
            });
        }
        leak_case("fork with 1 MiB touched + exit", 100, || {
            fork_wait(10, || {
                let m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if !is_err(m) {
                    for o in (0..1 << 20).step_by(4096) {
                        // SAFETY: m..m+1MiB was just mapped RW.
                        unsafe { core::ptr::write_volatile((m as u64 + o) as *mut u8, 1) };
                    }
                }
            });
        });
        leak_case("mmap anon 256 KiB touch + munmap", n, || {
            let m = mmap(0, 1 << 18, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            for o in (0..1 << 18).step_by(4096) {
                // SAFETY: just mapped RW.
                unsafe { core::ptr::write_volatile((m as u64 + o) as *mut u8, 1) };
            }
            unsafe { sys(SYS_MUNMAP, m as u64, 1 << 18, 0, 0, 0, 0) };
        });
        leak_case("mmap MAP_SHARED anon fork touch", 100, || {
            let m = mmap(0, 1 << 16, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
            // SAFETY: just mapped RW.
            unsafe { core::ptr::write_volatile(m as *mut u8, 1) };
            fork_wait(10, || unsafe { core::ptr::write_volatile((m as u64 + 4096) as *mut u8, 2) });
            unsafe { sys(SYS_MUNMAP, m as u64, 1 << 16, 0, 0, 0, 0) };
        });
        leak_case("pipe + write + close", n, || {
            let mut p = [0i32; 2];
            unsafe { sys(SYS_PIPE2, p.as_mut_ptr() as u64, 0, 0, 0, 0, 0) };
            let b = [1u8; 3000];
            unsafe { sys(SYS_WRITE, p[1] as u64, b.as_ptr() as u64, 3000, 0, 0, 0) };
            close(p[0] as i64);
            close(p[1] as i64);
        });
        for (name, dom, ty) in [("unix stream socketpair", 1u64, 1u64), ("unix dgram socketpair", 1, 2), ("unix seqpacket socketpair", 1, 5)] {
            leak_case(&format!("{name} + data"), n, || {
                let mut sp = [0i32; 2];
                unsafe { sys(199, dom, ty, 0, sp.as_mut_ptr() as u64, 0, 0) };
                let b = [2u8; 1000];
                unsafe { sys(206, sp[0] as u64, b.as_ptr() as u64, 1000, 0, 0, 0) };
                close(sp[0] as i64);
                close(sp[1] as i64);
            });
        }
        leak_case("tcp socket bind+listen+connect+accept+data", 100, || {
            let l = unsafe { sys(198, 2, 1, 0, 0, 0, 0) };
            let mut sa = [0u8; 16];
            sa[0] = 2;
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            unsafe { sys(200, l as u64, sa.as_ptr() as u64, 16, 0, 0, 0) };
            let mut got = [0u8; 16];
            let mut len = 16u32;
            unsafe { sys(204, l as u64, got.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0, 0, 0) };
            unsafe { sys(201, l as u64, 4, 0, 0, 0, 0) };
            let c = unsafe { sys(198, 2, 1 | 0x800, 0, 0, 0, 0) };
            unsafe { sys(203, c as u64, got.as_ptr() as u64, 16, 0, 0, 0) };
            let a = unsafe { sys(242, l as u64, 0, 0, 0x800, 0, 0) };
            let b = [3u8; 500];
            unsafe { sys(206, c as u64, b.as_ptr() as u64, 500, 0, 0, 0) };
            close(a);
            close(c);
            close(l);
        });
        leak_case("udp socket bind + sendto self", n, || {
            let s = unsafe { sys(198, 2, 2, 0, 0, 0, 0) };
            let mut sa = [0u8; 16];
            sa[0] = 2;
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            unsafe { sys(200, s as u64, sa.as_ptr() as u64, 16, 0, 0, 0) };
            let mut got = [0u8; 16];
            let mut len = 16u32;
            unsafe { sys(204, s as u64, got.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0, 0, 0) };
            let b = [4u8; 100];
            unsafe { sys(206, s as u64, b.as_ptr() as u64, 100, 0, got.as_ptr() as u64, 16) };
            close(s);
        });
        leak_case("unix listener bind (file) + connect + accept", 100, || {
            let path = "/tmp/fz-leak.sock";
            let mut sa = [0u8; 110];
            sa[0] = 1;
            sa[2..2 + path.len()].copy_from_slice(path.as_bytes());
            let l = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
            unsafe { sys(200, l as u64, sa.as_ptr() as u64, 110, 0, 0, 0) };
            unsafe { sys(201, l as u64, 4, 0, 0, 0, 0) };
            let c = unsafe { sys(198, 1, 1, 0, 0, 0, 0) };
            unsafe { sys(203, c as u64, sa.as_ptr() as u64, 110, 0, 0, 0) };
            let a = unsafe { sys(242, l as u64, 0, 0, 0, 0, 0) };
            close(a);
            close(c);
            close(l);
            let _ = std::fs::remove_file(path);
        });
        leak_case("eventfd + epoll + timerfd + inotify + signalfd", n, || {
            let e = unsafe { sys(SYS_EVENTFD2, 1, 0, 0, 0, 0, 0) };
            let ep = unsafe { sys(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) };
            let ev = [1u32, 0, e as u32, 0];
            unsafe { sys(SYS_EPOLL_CTL, ep as u64, 1, e as u64, ev.as_ptr() as u64, 0, 0) };
            let t = unsafe { sys(85, 1, 0, 0, 0, 0, 0) };
            let its = [0u64, 1_000_000, 0, 1_000_000];
            unsafe { sys(86, t as u64, 0, its.as_ptr() as u64, 0, 0, 0) };
            unsafe { sys(SYS_EPOLL_CTL, ep as u64, 1, t as u64, ev.as_ptr() as u64, 0, 0) };
            let i = unsafe { sys(26, 0, 0, 0, 0, 0, 0) };
            unsafe { sys(27, i as u64, c"/tmp".as_ptr() as u64, 0xfff, 0, 0, 0) };
            let mask = 1u64 << 9;
            let s = unsafe { sys(74, u64::MAX, &mask as *const u64 as u64, 8, 0, 0, 0) };
            for fd in [s, i, t, ep, e] {
                close(fd);
            }
        });
        leak_case("memfd + write + mmap + close", n, || {
            let m = unsafe { sys(279, c"x".as_ptr() as u64, 0, 0, 0, 0, 0) };
            let b = [5u8; 8192];
            unsafe { sys(SYS_WRITE, m as u64, b.as_ptr() as u64, 8192, 0, 0, 0) };
            let a = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
            unsafe { sys(SYS_MUNMAP, a as u64, 8192, 0, 0, 0, 0) };
            close(m);
        });
        leak_case("pty pair open + data + close", n, || {
            let m = open("/dev/ptmx", 2, 0);
            let z = 0u32;
            unsafe { sys(SYS_IOCTL, m as u64, 0x40045431, &z as *const u32 as u64, 0, 0, 0) };
            let mut pn = 0u32;
            unsafe { sys(SYS_IOCTL, m as u64, 0x80045430, &mut pn as *mut u32 as u64, 0, 0, 0) };
            let s = open(&format!("/dev/pts/{pn}"), 2, 0);
            let b = [b'x'; 100];
            unsafe { sys(SYS_WRITE, m as u64, b.as_ptr() as u64, 100, 0, 0, 0) };
            unsafe { sys(SYS_WRITE, s as u64, b.as_ptr() as u64, 100, 0, 0, 0) };
            close(s);
            close(m);
        });
        leak_case("create file + write 40 KiB + unlink", n, || {
            let f = open("/tmp/fz-leak.dat", 2 | 0x40, 0o600);
            let b = [6u8; 40960];
            unsafe { sys(SYS_WRITE, f as u64, b.as_ptr() as u64, 40960, 0, 0, 0) };
            close(f);
            let _ = std::fs::remove_file("/tmp/fz-leak.dat");
        });
        leak_case("mkdir + symlink + rename + rmdir", n, || {
            let _ = std::fs::create_dir("/tmp/fz-d");
            let _ = std::os::unix::fs::symlink("x", "/tmp/fz-d/l");
            let _ = std::fs::rename("/tmp/fz-d/l", "/tmp/fz-d/l2");
            let _ = std::fs::remove_file("/tmp/fz-d/l2");
            let _ = std::fs::remove_dir("/tmp/fz-d");
        });
        leak_case("thread create + join", 100, || {
            let _ = std::thread::spawn(|| {}).join();
        });
        leak_case("signal handler delivery (kill self) + sigaltstack", n, || {
            sigaction(SIGUSR1, on_alarm as *const () as usize, 0, 0);
            unsafe { sys(SYS_KILL, std::process::id() as u64, SIGUSR1, 0, 0, 0, 0) };
        });
    }

    // ---------------------------------------------------------------------------------------------------
    // 2a. ELF loader: mutated executables through execve
    // ---------------------------------------------------------------------------------------------------
    pub mod elf {
        use super::*;

        /// A 2-segment static ELF that runs `exit(0)`: ehdr(64) + 2 phdr(56) + interp string + code.
        pub fn seed_elf(with_interp: bool) -> Vec<u8> {
            let mut b = vec![0u8; 0x100];
            b[0..4].copy_from_slice(b"\x7fELF");
            b[4] = 2; b[5] = 1; b[6] = 1;
            b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            b[18..20].copy_from_slice(&183u16.to_le_bytes());
            b[20..24].copy_from_slice(&1u32.to_le_bytes());
            b[24..32].copy_from_slice(&0x40_00f0u64.to_le_bytes()); // entry
            b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
            b[52..54].copy_from_slice(&64u16.to_le_bytes());
            b[54..56].copy_from_slice(&56u16.to_le_bytes());
            b[56..58].copy_from_slice(&2u16.to_le_bytes());
            let ph = |b: &mut Vec<u8>, i: usize, ty: u32, fl: u32, off: u64, va: u64, fsz: u64, msz: u64, al: u64| {
                let o = 64 + 56 * i;
                b[o..o + 4].copy_from_slice(&ty.to_le_bytes());
                b[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
                b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
                b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
                b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
                b[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
                b[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
                b[o + 48..o + 56].copy_from_slice(&al.to_le_bytes());
            };
            ph(&mut b, 0, 1, 5, 0, 0x40_0000, 0x100, 0x2100, 0x1000); // PT_LOAD R+X, bss
            if with_interp {
                ph(&mut b, 1, 3, 4, 0xd0, 0x40_00d0, 16, 16, 1);
                b[0xd0..0xd0 + 14].copy_from_slice(b"/tmp/fz/ld.so\0");
            } else {
                ph(&mut b, 1, 0x6474_e551, 6, 0, 0, 0, 0, 16); // GNU_STACK
            }
            let code: [u32; 3] = [0xd280_0ba8, 0xd280_0000, 0xd400_0001];
            for (i, c) in code.iter().enumerate() {
                b[0xf0 + 4 * i..0xf4 + 4 * i].copy_from_slice(&c.to_le_bytes());
            }
            b
        }

        const VALS: [u64; 16] = [0, 1, 0xfff, 0x1000, 0x1001, 0xffff_ffff, 1 << 31, 1 << 32, 1 << 47, 0x7fff_ffff_f000, u64::MAX, u64::MAX - 0xfff, u64::MAX - 7, 1 << 63, 0x100, 0x2100];

        pub fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
            let mut v = base.to_vec();
            for _ in 0..1 + rng.below(4) {
                match rng.below(10) {
                    0..=3 => {
                        // a 64-bit field of a program header or the ELF header
                        let i = rng.below(2) as usize;
                        let fields = [0usize, 4, 8, 16, 24, 32, 40, 48];
                        let o = if rng.below(5) == 0 { rng.pick(&[24usize, 32, 40]) } else { 64 + 56 * i + rng.pick(&fields) };
                        let val = rng.pick(&VALS);
                        if o + 8 <= v.len() {
                            if o % 8 == 4 || o == 4 { v[o..o + 4].copy_from_slice(&(val as u32).to_le_bytes()); } else { v[o..o + 8].copy_from_slice(&val.to_le_bytes()); }
                        }
                    }
                    4 => { let o = rng.pick(&[16usize, 18, 20, 52, 54, 56, 58]); let val = rng.pick(&[0u64, 1, 2, 3, 4, 55, 56, 57, 127, 128, 129, 0xffff, 183, 0x28]) as u16; if o + 2 <= v.len() { v[o..o + 2].copy_from_slice(&val.to_le_bytes()); } }
                    5 => { let n = rng.below(v.len() as u64 + 1) as usize; v.truncate(n); }
                    6 if !v.is_empty() => { let i = rng.below(v.len() as u64) as usize; v[i] ^= 1 << rng.below(8); }
                    7 if !v.is_empty() => { let i = rng.below(v.len() as u64) as usize; v[i] = rng.next() as u8; }
                    8 => { let e = rng.below(0x2000) as usize; v.resize(v.len() + e, rng.next() as u8); }
                    _ => { let o = 0xd0 + rng.below(20) as usize; if o < v.len() { v[o] = rng.pick(&[b'/', 0, b'a', b'.', 0xff]); } }
                }
            }
            v
        }

        // Deterministic regressions for src/exec.rs load_elf (BUG 8: unchecked sums of user-controlled header fields
        // were kernel panics "attempt to add/subtract with overflow").  Each must fail with an errno, not panic.
        pub fn regress() {
            let _ = std::fs::create_dir_all("/tmp/fz");
            let patch = |name: &str, f: &dyn Fn(&mut Vec<u8>)| {
                let mut b = seed_elf(false);
                f(&mut b);
                let _ = std::fs::write("/tmp/fz/r", &b);
                let _ = std::fs::set_permissions("/tmp/fz/r", std::os::unix::fs::PermissionsExt::from_mode(0o755));
                let st = fork_wait(20, || {
                    let argv = [c"r".as_ptr() as u64, 0];
                    let envp = [0u64];
                    let r = unsafe { sys(221, c"/tmp/fz/r".as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0) };
                    unsafe { sys(94, if (-4095..0).contains(&r) { (-r) as u64 } else { 126 }, 0, 0, 0, 0, 0) };
                });
                // st: 8 = ENOEXEC (2 = ENOENT would be wrong); exit code << 8
                check(&format!("m33: ELF regression [{name}]: execve fails cleanly (ENOEXEC/EACCES), no kernel panic"), st != -1 && st != 0 && ((st >> 8) == 8 || (st >> 8) == 13));
            };
            let w64 = |b: &mut Vec<u8>, o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
            patch("PT_LOAD memsz = 2^64-1 (vaddr + memsz overflow)", &|b| w64(b, 64 + 40, u64::MAX));
            patch("PT_LOAD vaddr = 2^64-0x1000, memsz 0x2000", &|b| { w64(b, 64 + 16, 0xffff_ffff_ffff_f000); w64(b, 64 + 40, 0x2000) });
            patch("PT_LOAD vaddr 0x400010 with file offset 0 (offset - skew underflow)", &|b| { w64(b, 64 + 16, 0x40_0010); });
            patch("PT_LOAD offset = 2^64-1, filesz 0x100 (offset + filesz overflow)", &|b| w64(b, 64 + 8, u64::MAX));
        }

        pub fn run(seed: u64, iters: u64) -> (u64, u64, u64) {
            let mut rng = Rng(seed);
            let _ = std::fs::create_dir_all("/tmp/fz");
            // interpreter candidates: itself (a valid tiny ELF), a directory, a script
            let _ = std::fs::write("/tmp/fz/ld.so", seed_elf(false));
            let _ = std::fs::set_permissions("/tmp/fz/ld.so", std::os::unix::fs::PermissionsExt::from_mode(0o755));
            let (mut exited0, mut failed, mut killed) = (0, 0, 0);
            for it in 0..iters {
                let base = seed_elf(it % 3 == 0);
                let m = mutate(&mut rng, &base);
                let _ = std::fs::write("/tmp/fz/elf", &m);
                let _ = std::fs::set_permissions("/tmp/fz/elf", std::os::unix::fs::PermissionsExt::from_mode(0o755));
                let st = fork_wait(20, || {
                    // a mutant that loops in user mode is not a kernel problem: SIGALRM (default action) ends it after 3 s
                    let it = [0u64, 0, 3, 0];
                    unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
                    let argv = [c"elf".as_ptr() as u64, 0];
                    let envp = [0u64];
                    let r = unsafe { sys(221, c"/tmp/fz/elf".as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0) };
                    // exec failed: report the errno as the exit code (1..=125), 126 = something else
                    unsafe { sys(94, if (-4095..0).contains(&r) { (-r) as u64 } else { 126 }, 0, 0, 0, 0, 0) };
                });
                if st == -1 { killed += 1; println!("ktest: m33: [elf seed {seed:#x}] mutant {it} did not finish in 20 s (killed)"); let _ = std::fs::write(format!("/tmp/fz-hang-elf-{it}"), &m); }
                else if st == 0 { exited0 += 1; } else { failed += 1; }
            }
            (exited0, failed, killed)
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // 3. A hostile FUSE server
    // ---------------------------------------------------------------------------------------------------
    pub mod fx {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::AtomicU32;
        use std::sync::Arc;

        #[derive(Clone, Copy, PartialEq, Debug)]
        pub enum Mode {
            Honest,
            NoInit,
            NoReply,
            CloseAfter(u32),
            Dup,
            WrongUnique,
            HugeRead,
            BadNames,
            Loop,
            NodeReuse,
            BigAttr,
            Random(u64),
        }

        fn p32(v: &mut Vec<u8>, x: u32) { v.extend(x.to_le_bytes()); }
        fn p64(v: &mut Vec<u8>, x: u64) { v.extend(x.to_le_bytes()); }
        fn r32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
        fn r64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

        fn attr(ino: u64, mode: u32, size: u64) -> Vec<u8> {
            let mut a = Vec::new();
            p64(&mut a, ino);
            p64(&mut a, size);
            p64(&mut a, size.div_ceil(512));
            for _ in 0..3 { p64(&mut a, 1_700_000_000); }
            for _ in 0..3 { p32(&mut a, 0); }
            p32(&mut a, mode); p32(&mut a, 1); p32(&mut a, 0); p32(&mut a, 0); p32(&mut a, 0); p32(&mut a, 4096); p32(&mut a, 0);
            a
        }
        fn entry(id: u64, mode: u32, size: u64) -> Vec<u8> {
            let mut e = Vec::new();
            p64(&mut e, id); p64(&mut e, 1); p64(&mut e, 3600); p64(&mut e, 3600); p32(&mut e, 0); p32(&mut e, 0);
            e.extend(attr(id, mode, size));
            e
        }
        fn attr_out(id: u64, mode: u32, size: u64) -> Vec<u8> {
            let mut b = Vec::new();
            p64(&mut b, 3600); p32(&mut b, 0); p32(&mut b, 0);
            b.extend(attr(id, mode, size));
            b
        }
        fn dirent(b: &mut Vec<u8>, ino: u64, off: u64, name: &[u8], typ: u32) {
            p64(b, ino); p64(b, off); p32(b, name.len() as u32); p32(b, typ);
            b.extend(name);
            while b.len() % 8 != 0 { b.push(0); }
        }
        const DIR: u32 = 0o040755;
        const REG: u32 = 0o100644;
        const LNK: u32 = 0o120777;

        /// The honest answer: (errno <= 0, payload).  `None` = FORGET-like, no reply.
        fn honest(mode: Mode, op: u32, node: u64, body: &[u8]) -> Option<(i32, Vec<u8>)> {
            let name = || { let e = body.iter().position(|&c| c == 0).unwrap_or(body.len()); body[..e].to_vec() };
            let ok = |v: Vec<u8>| Some((0, v));
            match op {
                26 => { let mut b = Vec::new(); for x in [7u32, 31, 65536, 0, 0, 0] { p32(&mut b, x); } p32(&mut b, 65536); ok(b) }
                1 => {
                    let n = name();
                    match (node, n.as_slice()) {
                        (1, b"file") => ok(entry(2, REG, 5000)),
                        (1, b"dir") => ok(if mode == Mode::NodeReuse { entry(2, DIR, 0) } else { entry(3, DIR, 0) }),
                        (1, b"link") => ok(if mode == Mode::NodeReuse { entry(1, DIR, 0) } else { entry(4, LNK, 4) }),
                        (1, b"big") => ok(entry(5, REG, if mode == Mode::BigAttr { 1 << 50 } else { 1 << 40 })),
                        (3, b"self") => ok(entry(3, DIR, 0)),
                        (3, b"f2") => ok(entry(2, REG, 5000)),
                        (_, b"new") | (_, b"x") if mode == Mode::NodeReuse => ok(entry(2, REG, 5000)),
                        _ => Some((-2, vec![])),
                    }
                }
                3 => match node { 1 | 3 => ok(attr_out(node, DIR, 0)), 2 => ok(attr_out(2, REG, 5000)), 4 => ok(attr_out(4, LNK, 4)), 5 => ok(attr_out(5, REG, if mode == Mode::BigAttr { 1 << 50 } else { 1 << 40 })), _ => Some((-2, vec![])) },
                5 => ok(b"file".to_vec()),
                14 | 27 => { let mut b = Vec::new(); p64(&mut b, node * 10); p32(&mut b, 0); p32(&mut b, 0); ok(b) }
                15 => {
                    let (off, sz) = (r64(body, 8), r32(body, 16) as usize);
                    if mode == Mode::HugeRead { return ok(vec![0x5a; 2 << 20]); }
                    let n = sz.min(1 << 20);
                    ok((0..n).map(|i| b'A' + ((off as usize + i) % 26) as u8).collect())
                }
                16 => { let mut b = Vec::new(); p32(&mut b, if mode == Mode::HugeRead { 0x7fff_ffff } else { r32(body, 16) }); p32(&mut b, 0); ok(b) }
                28 => {
                    let off = r64(body, 8);
                    let mut b = Vec::new();
                    if off == 0 {
                        match (mode, node) {
                            (Mode::BadNames, _) => {
                                for (i, n) in [&b"a/b"[..], b"..", b".", b"x\0y", b"", &[b'n'; 300][..], b"ok"].iter().enumerate() { dirent(&mut b, 100 + i as u64, i as u64 + 1, n, 8); }
                            }
                            (_, 1) => { for (i, n) in ["file", "dir", "link", "big"].iter().enumerate() { dirent(&mut b, 2 + i as u64, i as u64 + 1, n.as_bytes(), if *n == "dir" { 4 } else { 8 }); } }
                            (_, 3) => { dirent(&mut b, 3, 1, b"self", 4); dirent(&mut b, 2, 2, b"f2", 8); }
                            _ => {}
                        }
                    }
                    ok(b)
                }
                35 => { let mut b = entry(60, REG, 0); p64(&mut b, 600); p32(&mut b, 0); p32(&mut b, 0); ok(b) }
                9 => ok(entry(61, DIR, 0)),
                6 => ok(entry(62, LNK, 4)),
                4 => ok(attr_out(node, REG, r64(body, 16))),
                17 => ok(vec![0u8; 80]),
                10 | 11 | 12 | 13 | 18 | 20 | 25 | 29 => ok(vec![]),
                2 | 42 | 36 => None,
                _ => Some((-38, vec![])),
            }
        }

        pub struct Server {
            pub stop: Arc<AtomicBool>,
            pub served: Arc<AtomicU32>,
            pub dev: Option<std::fs::File>,
            th: Option<std::thread::JoinHandle<()>>,
            pub dir: String,
        }

        fn reply(unique: u64, err: i32, body: &[u8]) -> Vec<u8> {
            let mut r = Vec::new();
            p32(&mut r, (16 + body.len()) as u32); p32(&mut r, err as u32); p64(&mut r, unique);
            r.extend(body);
            r
        }

        fn mutate(rng: &mut Rng, mut m: Vec<u8>, unique: u64) -> Vec<Vec<u8>> {
            match rng.below(14) {
                0 => vec![],
                1 => { m[8..16].copy_from_slice(&(unique + 1 + rng.below(5)).to_le_bytes()); vec![m] }
                2 => { m[8..16].copy_from_slice(&0u64.to_le_bytes()); vec![m] }
                3 => { let n = rng.below(m.len() as u64 + 1) as usize; m.truncate(n); vec![m] }
                4 => { let l = r32(&m, 0).wrapping_add(rng.pick(&[1u32, 8, 0xffff_ffff, 0x8000_0000, 100])); m[0..4].copy_from_slice(&l.to_le_bytes()); vec![m] }
                5 => { let e = rng.pick(&[1i32, -1133, -1134, i32::MIN, -4096, 0x7fff_ffff, -5, -2, -11, -512, -513]); m[4..8].copy_from_slice(&e.to_le_bytes()); vec![m] }
                6 if m.len() > 16 => { for _ in 0..1 + rng.below(8) { let i = 16 + rng.below(m.len() as u64 - 16) as usize; m[i] ^= 1 << rng.below(8); } vec![m] }
                7 if m.len() > 24 => { let i = 16 + rng.below(m.len() as u64 - 16 - 8 + 1) as usize; let v = rng.pick(&[u64::MAX, 1 << 63, 1 << 50, (1 << 50) + 1, 0, 1, 0xffff_ffff, 1 << 32]); m[i..i + 8].copy_from_slice(&v.to_le_bytes()); vec![m] }
                8 => { let extra = rng.below(70_000) as usize; m.extend((0..extra).map(|_| rng.next() as u8)); let l = m.len() as u32; m[0..4].copy_from_slice(&l.to_le_bytes()); vec![m] }
                9 => vec![m.clone(), m],
                10 => { let mut w = m.clone(); w[8..16].copy_from_slice(&(unique ^ 0x100).to_le_bytes()); vec![w, m] }
                _ => vec![m],
            }
        }

        impl Server {
            pub fn start(mode: Mode, dir: &str) -> Server {
                let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").expect("/dev/fuse");
                let mut srv = dev.try_clone().unwrap();
                unsafe { sys(25, srv.as_raw_fd() as u64, 4, 0x800, 0, 0, 0) }; // F_SETFL O_NONBLOCK (shared by the clones)
                let stop = Arc::new(AtomicBool::new(false));
                let served = Arc::new(AtomicU32::new(0));
                let (st, sv) = (stop.clone(), served.clone());
                let th = std::thread::spawn(move || {
                    let mut buf = vec![0u8; 1 << 18];
                    let mut rng = Rng(match mode { Mode::Random(s) => s, _ => 1 });
                    let mut hist: Vec<Vec<u8>> = Vec::new();
                    let mut closed = false;
                    while !st.load(Ordering::Relaxed) && !closed {
                        let n = match srv.read(&mut buf) {
                            Ok(n) if n >= 40 => n,
                            Ok(_) => continue,
                            Err(e) if e.raw_os_error() == Some(11) => { std::thread::sleep(std::time::Duration::from_millis(3)); continue; }
                            Err(_) => break,
                        };
                        let (op, unique, node) = (r32(&buf, 4), r64(&buf, 8), r64(&buf, 16));
                        let count = sv.fetch_add(1, Ordering::Relaxed) + 1;
                        let body = buf[40..n].to_vec();
                        if op == 26 && mode == Mode::NoInit { continue; }
                        if mode == Mode::NoReply && op != 26 { continue; }
                        if let Mode::CloseAfter(k) = mode { if count > k { closed = true; continue; } }
                        let Some((err, payload)) = honest(mode, op, node, &body) else { continue };
                        let m = reply(unique, err, &payload);
                        let outs = match mode {
                            Mode::Dup => vec![m.clone(), m],
                            Mode::WrongUnique => vec![reply(unique + 1000, err, &payload), reply(unique ^ 0xff00, 0, &[]), m],
                            Mode::Random(_) if op != 26 || rng.below(4) == 0 => {
                                let mut o = mutate(&mut rng, m, unique);
                                if rng.below(6) == 0 && !hist.is_empty() { o.push(hist[rng.below(hist.len() as u64) as usize].clone()); } // a stale reply
                                o
                            }
                            _ => vec![m],
                        };
                        for o in outs {
                            if hist.len() < 32 { hist.push(o.clone()); }
                            if srv.write(&o).is_err() && matches!(mode, Mode::Random(_)) { /* the kernel may have aborted the connection */ }
                        }
                    }
                    drop(srv);
                });
                let _ = std::fs::create_dir_all(dir);
                let data = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd())).unwrap();
                let d = std::ffi::CString::new(dir).unwrap();
                // a server that never answers INIT blocks mount(2) itself: do it in a child where a handled SIGALRM
                // frees it (EINTR); the child must come back
                let (dd, dn) = (d.clone(), data.clone());
                let st = fork_wait(20, move || {
                    sigaction(14, on_alarm as *const () as usize, 0, 0);
                    let it = [0u64, 0, 0, 1_000_000 * if mode == Mode::NoInit { 2 } else { 20 }];
                    unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
                    let r = unsafe { sys(40, c"fx".as_ptr() as u64, dd.as_ptr() as u64, c"fuse.fx".as_ptr() as u64, 0, dn.as_ptr() as u64, 0) };
                    unsafe { sys(94, if r == 0 { 0 } else { 1 }, 0, 0, 0, 0, 0) };
                });
                let r = if st == -1 { -999 } else { st >> 8 };
                if r != 0 { println!("ktest: m33: fuse mount of {dir} returned {r}"); }
                drop(dev); // the mount keeps the connection; only the server thread holds the fd now
                Server { stop, served, dev: None, th: Some(th), dir: dir.to_string() }
            }

            pub fn finish(mut self) {
                self.stop.store(true, Ordering::Relaxed);
                if let Some(t) = self.th.take() { let _ = t.join(); }
                let d = std::ffi::CString::new(self.dir.clone()).unwrap();
                unsafe { sys(39, d.as_ptr() as u64, 2, 0, 0, 0, 0) }; // MNT_DETACH
                drop(self.dev);
            }
        }

        /// Client operations of one child (random order) against the mount; every result is ignored, only completing matters.
        pub fn client(dir: &str, seed: u64, ops: u32) {
            let mut rng = Rng(seed);
            let names = ["file", "dir", "link", "big", "dir/self", "dir/self/self/self/f2", "dir/f2", "new", "x", "nope", "dir/new", "file/x"];
            for _ in 0..ops {
                let p = format!("{dir}/{}", rng.pick(&names));
                match rng.below(16) {
                    0 | 1 => { let _ = std::fs::metadata(&p); }
                    2 => { let _ = std::fs::read(&p); }
                    3 => {
                        if let Ok(mut f) = std::fs::File::open(&p) {
                            use std::os::unix::fs::FileExt;
                            let mut b = vec![0u8; rng.pick(&[1usize, 100, 4096, 70_000])];
                            let _ = f.read_at(&mut b, rng.pick(&[0u64, 4095, 5000, 1 << 39, (1 << 50) - 10, 1 << 62]));
                            let _ = f.read(&mut b);
                        }
                    }
                    4 => { if let Ok(d) = std::fs::read_dir(&p) { let _ = d.take(100).count(); } }
                    5 => { let _ = std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.file_name().len()).sum::<usize>()); }
                    6 => { let _ = std::fs::read_link(&p); }
                    7 => { let _ = std::fs::write(&p, vec![1u8; rng.pick(&[1usize, 5000, 70_000])]); }
                    8 => { let _ = std::fs::create_dir(&p); }
                    9 => { let _ = std::fs::remove_file(&p); }
                    10 => { let _ = std::fs::rename(&p, format!("{dir}/{}", rng.pick(&names))); }
                    11 => { let _ = std::os::unix::fs::symlink("file", &p); }
                    12 => { if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) { let _ = f.set_len(rng.pick(&[0u64, 10, 1 << 40, 1 << 51])); } }
                    13 => { let _ = std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o600)); }
                    14 => { let c = std::ffi::CString::new(p.clone()).unwrap(); let mut b = [0u8; 120]; unsafe { sys(43, c.as_ptr() as u64, b.as_mut_ptr() as u64, 0, 0, 0, 0) }; }
                    _ => { let _ = std::fs::canonicalize(&p); }
                }
            }
        }

        fn scenario(name: &str, mode: Mode, ops: u32, secs: u64, expect: impl Fn(i32) -> bool) {
            let dir = "/fxm";
            let free0 = memfree_kb();
            let srv = Server::start(mode, dir);
            let st = fork_wait(secs, || {
                // a handled SIGALRM interrupts a call that waits for the server (EINTR)
                sigaction(14, on_alarm as *const () as usize, 0, 0);
                let it = [0u64, 200_000, 0, 200_000]; // periodic: a request the server never answers is interrupted again and again
                unsafe { sys(103, 0, it.as_ptr() as u64, 0, 0, 0, 0) };
                // the client must not keep the server's /dev/fuse alive (fork copied the descriptors)
                for fd in 3..64u64 { unsafe { sys(57, fd, 0, 0, 0, 0, 0) }; }
                client(dir, 7, ops);
            });
            let served = srv.served.load(Ordering::Relaxed);
            srv.finish();
            std::thread::sleep(std::time::Duration::from_millis(100));
            let free1 = memfree_kb();
            println!("ktest: m33: fuse attack [{name}]: child wait status {st:#x}, server saw {served} requests, MemFree {free0} -> {free1} kB");
            check(&format!("m33: fuse attack [{name}]: the client finishes or is killed, kernel healthy"), expect(st));
            check(&format!("m33: fuse attack [{name}]: memory comes back after unmount (within 4 MiB)"), free1 + 4096 >= free0);
        }

        pub fn attacks(seed: u64) {
            // normal exit (0) or death by a signal other than... any exit is fine; -1 means it hung and had to be killed
            let finished = |st: i32| st != -1;
            scenario("honest server, sanity", Mode::Honest, 60, 60, |st| st == 0);
            scenario("duplicate replies", Mode::Dup, 60, 60, finished);
            scenario("replies with wrong unique ids first", Mode::WrongUnique, 60, 60, finished);
            scenario("READ replies of 2 MiB (more than asked)", Mode::HugeRead, 60, 60, finished);
            scenario("directory with names containing / NUL . .. empty 300 bytes", Mode::BadNames, 60, 60, finished);
            scenario("directory loop (self -> self)", Mode::Loop, 60, 60, finished);
            scenario("node id reuse with different types, root aliasing", Mode::NodeReuse, 60, 60, finished);
            scenario("size 2^50 file, reads at 2^39 / 2^50-10, truncate to 2^51", Mode::BigAttr, 60, 60, finished);
            // The server closes /dev/fuse in the middle: requests must fail, not hang.
            scenario("server closes /dev/fuse after 3 requests", Mode::CloseAfter(3), 60, 60, |st| st == 0);
            // The server never answers INIT / anything: the task blocks, but a signal (SIGALRM handler, EINTR) frees it.
            scenario("server never answers INIT (handled SIGALRM -> EINTR)", Mode::NoInit, 5, 30, |st| st == 0);
            scenario("server answers INIT then nothing (handled SIGALRM -> EINTR)", Mode::NoReply, 20, 30, |st| st == 0);
            // A blocked task can be killed (SIGKILL) even with no signal handler: mount(2) of a server that never
            // answers INIT blocks in the kernel.
            {
                let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").expect("/dev/fuse");
                let data = std::ffi::CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd())).unwrap();
                let _ = std::fs::create_dir_all("/fxk");
                let st = fork_wait(3, || {
                    unsafe { sys(40, c"fx".as_ptr() as u64, c"/fxk".as_ptr() as u64, c"fuse.fx".as_ptr() as u64, 0, data.as_ptr() as u64, 0) };
                });
                drop(dev);
                check("m33: fuse attack [no INIT answer, no signal handler]: mount(2) blocks and SIGKILL ends it", st == -1);
            }
            // Random mutation of every reply: several seeds
            for k in 0..6u64 {
                scenario(&format!("random reply mutation seed {}", seed + k), Mode::Random(seed + k), 120, 90, finished);
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // parent side
    // ---------------------------------------------------------------------------------------------------
    pub fn memfree_kb_pub() -> u64 { memfree_kb() }

    fn memfree_kb() -> u64 {
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("MemFree:")).map(|l| l.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0)))
            .unwrap_or(0)
    }

    /// pid:state of every process in /proc (children that did not go away would hold memory)
    fn proc_list() -> Vec<String> {
        let mut v = Vec::new();
        if let Ok(d) = std::fs::read_dir("/proc") {
            for e in d.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.chars().all(|c| c.is_ascii_digit()) {
                    let st = std::fs::read_to_string(format!("/proc/{n}/stat")).unwrap_or_default();
                    let state = st.rsplit(')').next().unwrap_or("").trim().chars().next().unwrap_or('?');
                    v.push(format!("{n}{state}"));
                }
            }
        }
        v
    }

    fn shared_page() -> *mut Shared {
        let r = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
        assert!(!is_err(r), "m33: shared page");
        r as *mut Shared
    }

    fn dump_ring(tag: &str, sh: *const Shared) {
        // SAFETY: the shared page is mapped for the whole run.
        let s = unsafe { &*sh };
        let cur = vr(&s.progress) as usize;
        println!("ktest: m33: [{tag}] last calls (oldest first; ret 0x0bad0bad0bad0bad = the call never returned):");
        for back in (0..RING.min(cur + 1).min(24)).rev() {
            let e = &s.ring[(cur.wrapping_sub(back)) % RING];
            println!("ktest: m33:   #{} nr={} args=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}] ret={:#x}", cur.wrapping_sub(back), e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]);
        }
    }

    pub struct Opts {
        pub seed: u64,
        pub iters: u64,
        pub kids: u64,
        pub rounds: u64,
        pub uids: Vec<u64>,
        pub only: String,
        pub nrs: Vec<u64>,
    }

    pub fn parse(args: &[String]) -> Opts {
        let mut o = Opts { seed: 0x706f_6d65_6c6f, iters: 3000, kids: 2, rounds: 2, uids: vec![0, 1000], only: String::new(), nrs: Vec::new() };
        for a in args {
            if let Some((k, v)) = a.split_once('=') {
                let num = |v: &str| u64::from_str_radix(v.trim_start_matches("0x"), if v.starts_with("0x") { 16 } else { 10 }).unwrap_or(1);
                match k {
                    "seed" => o.seed = num(v),
                    "iters" => o.iters = num(v),
                    "kids" => o.kids = num(v),
                    "rounds" => o.rounds = num(v),
                    "uids" => o.uids = v.split(',').map(num).collect(),
                    "only" => o.only = v.to_string(),
                    "nrs" => o.nrs = v.split(',').map(num).collect(),
                    _ => {}
                }
            }
        }
        o
    }

    /// Fork a fuzz child, supervise it (hang watchdog), return (exit kind, leaks).
    /// Run the children, restarting a slot whose child died (from its own random calls) with a new seed until the
    /// slot has made `iters` calls.  Returns (ok, hangs, failures, total calls).
    fn supervise(seeds: &[(u64, u64)], iters: u64, label: &str) -> (bool, usize, usize, u64) {
        let mut left: Vec<u64> = seeds.iter().map(|_| iters).collect();
        let mut cur: Vec<(u64, u64)> = seeds.to_vec();
        let (mut ok, mut hangs, mut bad, mut total) = (true, 0, 0, 0);
        for life in 0..40u64 {
            let todo: Vec<usize> = (0..cur.len()).filter(|&k| left[k] >= 50).collect();
            if todo.is_empty() {
                break;
            }
            let slots: Vec<(u64, u64, u64, u64)> = todo.iter().map(|&k| (cur[k].0, cur[k].1, left[k], k as u64)).collect();
            let (o, h, b, prog) = supervise_once(&slots, &format!("{label} life{life}"));
            ok &= o;
            hangs += h;
            bad += b;
            for (j, &k) in todo.iter().enumerate() {
                total += prog[j].0;
                left[k] = if prog[j].1 { 0 } else { left[k].saturating_sub(prog[j].0) };
                cur[k].0 = cur[k].0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            }
            if h > 0 || b > 0 {
                break;
            }
        }
        (ok, hangs, bad, total)
    }

    fn supervise_once(slots: &[(u64, u64, u64, u64)], label: &str) -> (bool, usize, usize, Vec<(u64, bool)>) {
        let (mut hangs, mut bad_exit, mut leaks) = (0usize, 0usize, 0usize);
        let mut prog: Vec<(u64, bool)> = vec![(0, false); slots.len()];
        let mut kids: Vec<(i64, *mut Shared, u64, u64, u64, std::time::Instant, u64)> = Vec::new();
        for &(seed, uid, iters, k) in slots.iter() {
            let sh = shared_page();
            let pid = unsafe { sys(220, SIGCHLD, 0, 0, 0, 0, 0) };
            if pid == 0 {
                child_run(sh, seed, uid, iters, k);
            }
            println!("ktest: m33: [{label}] child pid {pid} slot {k} seed={seed:#x} uid={uid} iters={iters}");
            kids.push((pid, sh, seed, uid, 0, std::time::Instant::now(), 0));
        }
        let start = std::time::Instant::now();
        let mut alive = kids.len();
        let mut done = vec![false; kids.len()];
        while alive > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            for (i, kd) in kids.iter_mut().enumerate() {
                if done[i] {
                    continue;
                }
                let mut st = 0i32;
                let r = unsafe { sys(SYS_WAIT4, kd.0 as u64, &mut st as *mut i32 as u64, 1, 0, 0, 0) };
                // SAFETY: shared page is mapped for the whole run.
                let s = unsafe { &*kd.1 };
                if r == kd.0 {
                    done[i] = true;
                    alive -= 1;
                    let finished = vr(&s.done) == 1;
                    prog[i] = (vr(&s.progress), finished);
                    if st & 0x7f == 0 && finished && (st >> 8) & 0xff == 0 {
                        // normal
                    } else {
                        let sg = st & 0x7f;
                        let call = s.ring[(vr(&s.progress) as usize) % RING][0];
                        // A fuzzed child may legitimately die from its own random calls (kill(self, SIGSEGV), a bad
                        // sigreturn, seccomp, rlimits, an unmapped stack ...): only the kernel's survival matters, so a
                        // signal death is a note.  An exit with a status (the child never exits by itself) or SIGABRT
                        // (a Rust panic inside the fuzzer) is a harness failure.
                        if sg == 6 || sg == 0 {
                            bad_exit += 1;
                            println!("ktest: m33: [{label}] child seed={:#x} uid={} FAILED: wait status {st:#x}, iteration {}, last call nr {call}", kd.2, kd.3, vr(&s.progress));
                            dump_ring(label, kd.1);
                        } else {
                            println!("ktest: m33: [{label}] note: child seed={:#x} ended by signal {sg} after {} calls (last call nr {call})", kd.2, vr(&s.progress));
                        }
                    }
                    leaks += vr(&s.leaks) as usize;
                    if vr(&s.leaks) > 0 {
                        println!("ktest: m33: [{label}] seed={:#x}: kernel-looking values in user buffers/returns: count {} first (nr, value): {:?}", kd.2, vr(&s.leaks), (0..4).map(|j| (s.leak_nr[j], format!("{:#x}", s.leak_word[j]))).filter(|x| x.0 != 0).collect::<Vec<_>>());
                        dump_ring(label, kd.1);
                    }
                } else {
                    let p = vr(&s.progress);
                    if p != kd.4 {
                        kd.4 = p;
                        kd.5 = std::time::Instant::now();
                    } else if kd.5.elapsed().as_secs() >= 20 && std::fs::read_to_string(format!("/proc/{}/status", kd.0)).map_or(false, |t| t.contains("State:\tT")) {
                        // job-control stopped (SIGSTOP / SIGTSTP / SIGTTIN... from a fuzzed call, nothing sends SIGCONT): not a hang
                        println!("ktest: m33: [{label}] note: child pid {} was stopped by a signal at iteration {p}; SIGCONT", kd.0);
                        unsafe { sys(129, kd.0 as u64, 18, 0, 0, 0, 0) };
                        kd.5 = std::time::Instant::now();
                    } else if kd.5.elapsed().as_secs() >= 20 {
                        hangs += 1;
                        println!("ktest: m33: [{label}] HANG: child pid {} seed={:#x} made no progress for 20 s at iteration {p}", kd.0, kd.2);
                        dump_ring(label, kd.1);
                        // what the child was doing: its descriptors and kernel-side state, for the report
                        for f in ["status", "wchan", "syscall", "stack"] {
                            if let Ok(t) = std::fs::read_to_string(format!("/proc/{}/{f}", kd.0)) {
                                println!("ktest: m33: [{label}] /proc/{}/{f}: {}", kd.0, t.lines().filter(|l| f != "status" || l.starts_with("State") || l.starts_with("SigPnd") || l.starts_with("SigBlk") || l.starts_with("SigCgt")).collect::<Vec<_>>().join(" | "));
                            }
                        }
                        if let Ok(rd) = std::fs::read_dir(format!("/proc/{}/fd", kd.0)) {
                            let v: Vec<String> = rd.flatten().map(|e| format!("{}->{}", e.file_name().to_string_lossy(), std::fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default())).collect();
                            println!("ktest: m33: [{label}] fds of the hung child: {}", v.join(" "));
                        }
                        unsafe { sys(129, kd.0 as u64, 9, 0, 0, 0, 0) };
                        // the kill must work within a few seconds
                        let t0 = std::time::Instant::now();
                        let mut dead = false;
                        while t0.elapsed().as_secs() < 10 {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            if unsafe { sys(SYS_WAIT4, kd.0 as u64, &mut st as *mut i32 as u64, 1, 0, 0, 0) } == kd.0 {
                                dead = true;
                                break;
                            }
                        }
                        if !dead {
                            println!("ktest: m33: [{label}] child {} cannot be killed after SIGKILL (stuck in the kernel)", kd.0);
                        }
                        done[i] = true;
                        alive -= 1;
                    }
                    if start.elapsed().as_secs() > 600 {
                        println!("ktest: m33: [{label}] overall deadline: killing child {}", kd.0);
                        unsafe { sys(129, kd.0 as u64, 9, 0, 0, 0, 0) };
                    }
                }
            }
        }
        (hangs == 0 && bad_exit == 0 && leaks == 0, hangs, bad_exit + leaks * 1000, prog)
    }

    pub fn cleanup_tmp() {
        fn walk(d: &str, n: &mut (u64, u64)) {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    n.0 += 1;
                    if let Ok(m) = std::fs::symlink_metadata(&p) {
                        n.1 += m.len();
                        if m.is_dir() {
                            walk(&p.to_string_lossy(), n);
                        }
                    }
                }
            }
        }
        let mut before = (0u64, 0u64);
        walk("/tmp/fz", &mut before);
        let r = std::fs::remove_dir_all("/tmp/fz");
        let mut left = (0u64, 0u64);
        walk("/tmp/fz", &mut left);
        println!("ktest: m33: cleanup of /tmp/fz: {} entries / {} bytes before, remove_dir_all {:?}, {} entries left", before.0, before.1, r.as_ref().map(|_| ()).map_err(|e| e.to_string()), left.0);
        let _ = std::fs::create_dir_all("/tmp/fz");
        let _ = std::fs::set_permissions("/tmp/fz", std::os::unix::fs::PermissionsExt::from_mode(0o777));
    }

    pub static ONLY: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
    pub static BEAT: AtomicU64 = AtomicU64::new(0);
    pub static STOP: AtomicBool = AtomicBool::new(false);

    // signals the parent (pid 1 of the guest) leaves alone: SIGCHLD, SIGSTOP/SIGKILL (not catchable), the musl-internal ones
    const NO_CATCH: [u64; 5] = [9, 17, 19, 32, 33];

    pub fn syscall_fuzz(o: &Opts) {
        // a fuzzed child that signals pid 1 (kill, tkill, fcntl F_SETOWN + F_SETSIG, timers) must not end the run: catch what may be caught
        for sig in 1..=64u64 { if !NO_CATCH.contains(&sig) { sigaction(sig, on_alarm as *const () as usize, 0, 0); } }
        std::thread::spawn(|| {
            while !STOP.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(100));
                BEAT.fetch_add(1, Ordering::Relaxed);
            }
        });
        *ONLY.lock().unwrap() = o.nrs.clone();
        cleanup_tmp();
        // warm-up (allocator caches, heap growth) so that the leak comparison is meaningful
        let _ = supervise(&[(o.seed ^ 0x77, 0)], 300, "warmup");
        cleanup_tmp();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let free0 = memfree_kb();
        println!("ktest: m33: MemFree before the fuzz rounds: {free0} kB; seed {:#x}, {} iterations x {} children x {} rounds x uids {:?}", o.seed, o.iters, o.kids, o.rounds, o.uids);
        let beat0 = BEAT.load(Ordering::Relaxed);
        let t0 = std::time::Instant::now();
        let mut total = 0u64;
        let mut series: Vec<u64> = Vec::new();
        let (mut all_ok, mut hangs, mut bad) = (true, 0, 0);
        for &uid in &o.uids {
            for r in 0..o.rounds {
                let seeds: Vec<(u64, u64)> = (0..o.kids).map(|k| (o.seed.wrapping_add(uid * 1_000_003).wrapping_add(r * 7919 + k * 104_729), uid)).collect();
                let (ok, h, b, n) = supervise(&seeds, o.iters, &format!("uid{uid} round{r}"));
                all_ok &= ok;
                hangs += h;
                bad += b;
                total += n;
                cleanup_tmp();
                series.push(memfree_kb());
                println!("ktest: m33: processes left after the round: {:?}", proc_list());
            }
        }
        let secs = t0.elapsed().as_secs_f64();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let free1 = memfree_kb();
        let beats = BEAT.load(Ordering::Relaxed) - beat0;
        println!("ktest: m33: {total} fuzzed system calls in {secs:.1} s; MemFree after: {free1} kB (before {free0} kB); heartbeat ticks {beats}");
        checkv("m33: no child hangs in the kernel", hangs, 0);
        check("m33: no unexpected child death, no kernel-looking value leaked to user space", all_ok && bad == 0);
        check("m33: the timer kept ticking and the supervisor kept being scheduled", beats as f64 >= secs * 5.0);
        // MemFree after each round (the kernel heap only grows, so the first rounds may drop: heap high-water marks)
        println!("ktest: m33: MemFree after each round (kB): {:?}", series);
        let drops: Vec<u64> = series.windows(2).map(|w| w[0].saturating_sub(w[1])).collect();
        // heap high-water marks show up as one or two big drops; a leak loses memory in every round
        let steady = drops.len() >= 4 && drops[drops.len() - 4..].iter().all(|&d| d > 512);
        println!("ktest: m33: per-round MemFree drops (kB): {:?}; total since start {} kB", drops, free0.saturating_sub(free1));
        check("m33: no steady frame leak during the fuzz rounds (MemFree did not fall by > 512 kB in each of the last 4 rounds)", !steady);
        STOP.store(true, Ordering::Relaxed);
    }
}

fn m33() {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let o = fz::parse(&args);
    println!("ktest: m33: fuzz start, seed {:#x}", o.seed);
    if o.only.is_empty() || o.only == "reg" {
        fz::regressions(&o.nrs);
    }
    if o.only.is_empty() || o.only == "leak" {
        let _ = std::fs::create_dir_all("/tmp");
        fz::leak_tests();
    }
    if o.only == "netin" {
        fz::netin(o.iters);
        return;
    }
    if o.only == "mountext2" || o.only == "mountntfs" {
        fz::mountfs(&o.only[5..]);
        return;
    }
    if o.only.is_empty() || o.only == "elf" {
        fz::elf::regress();
        let iters = if o.only.is_empty() { 300 } else { o.iters };
        let t0 = std::time::Instant::now();
        let free0 = fz::memfree_kb_pub();
        let (ok, fail, killed) = fz::elf::run(o.seed, iters);
        println!("ktest: m33: ELF loader fuzz: {iters} mutated executables (seed {:#x}): {ok} ran to exit(0), {fail} refused or died, {killed} hung; {:.1} s; MemFree {free0} -> {} kB", o.seed, t0.elapsed().as_secs_f64(), fz::memfree_kb_pub());
        checkv("m33: ELF loader fuzz: no mutated executable hangs the kernel or the exec", killed, 0);
    }
    if o.only.is_empty() || o.only == "fuse" {
        fz::fx::attacks(o.seed);
    }
    if o.only.is_empty() || o.only == "fuzz" {
        fz::syscall_fuzz(&o);
    }
}
