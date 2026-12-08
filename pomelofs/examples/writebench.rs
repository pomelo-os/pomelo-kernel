// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Host micro-benchmark of the engine's write-back path: 64 MiB written as page-cache
//! pages (the way the kernel hands them over), then committed, repeated.
use pomelofs::disk::{BS, MemDisk};
use pomelofs::fs::{Fs, Rng, S_IFREG, ROOT_INO};
use std::time::Instant;

struct R(u64);
impl Rng for R {
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *x = (self.0 >> 33) as u8;
        }
    }
}

fn main() {
    let mb: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(64);
    let rounds: usize = std::env::args().nth(2).and_then(|a| a.parse().ok()).unwrap_or(5);
    let disk = Fs::mkfs(MemDisk::new(((mb * 3) << 8) as u64 + 4096), "bench", Box::new(R(1))).unwrap();
    let mut fs = Fs::mount(disk, Box::new(R(2)), false).unwrap();
    let pages: Vec<Vec<u8>> = (0..256).map(|i| vec![(i * 7) as u8; BS]).collect();
    for round in 0..rounds {
        let ino = fs.create(1, ROOT_INO, &format!("f{round}"), S_IFREG | 0o644, 0, 0).unwrap();
        let total = mb << 8; // 4 KiB blocks
        let t = Instant::now();
        let mut done = 0;
        while done < total {
            let n = 256.min(total - done);
            let v: Vec<(u64, &[u8])> = (0..n).map(|i| ((done + i) as u64, &pages[i][..])).collect();
            fs.write_pages(1, ino, ((done + n) * BS) as u64, &v).unwrap();
            done += n;
        }
        let t_write = t.elapsed();
        let t2 = Instant::now();
        fs.sync().unwrap();
        let t_sync = t2.elapsed();
        println!("round {round}: write_pages {:.1} ms, commit {:.1} ms  = {:.0} MiB/s", t_write.as_secs_f64() * 1e3, t_sync.as_secs_f64() * 1e3, mb as f64 / (t_write + t_sync).as_secs_f64());
    }
}
