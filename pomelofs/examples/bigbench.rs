// SPDX-License-Identifier: GPL-2.0-only
//! Host micro-benchmark of the engine on a RAM disk: big sequential write, overwrite, random page overwrite,
//! read, random read, truncate.  `bigbench [MiB] [rounds]`.
use pomelofs::disk::{BS, MemDisk};
use pomelofs::fs::{Fs, Rng, ROOT_INO, S_IFREG};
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
    let mb: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(256);
    let only: String = std::env::args().nth(2).unwrap_or_default();
    let disk = Fs::mkfs(MemDisk::new(((mb * 3) << 8) as u64 + 8192), "bench", Box::new(R(1))).unwrap();
    let mut fs = Fs::mount(disk, Box::new(R(2)), false).unwrap();
    let pages: Vec<Vec<u8>> = (0..4096).map(|i| vec![(i * 7) as u8; BS]).collect();
    let ino = fs.create(1, ROOT_INO, "f", S_IFREG | 0o644, 0, 0).unwrap();
    let total = mb << 8;
    let rate = |t: std::time::Duration, n: usize| format!("{:7.1} ms {:8.0} MiB/s", t.as_secs_f64() * 1e3, (n * BS) as f64 / 1048576.0 / t.as_secs_f64());
    let t = Instant::now();
    let mut done = 0;
    while done < total {
        let n = 4096.min(total - done);
        let v: Vec<(u64, &[u8])> = (0..n).map(|i| ((done + i) as u64, &pages[i][..])).collect();
        fs.write_pages(1, ino, ((done + n) * BS) as u64, &v).unwrap();
        done += n;
    }
    fs.sync().unwrap();
    println!("seqwrite 16M batches      {}", rate(t.elapsed(), total));
    for (name, batch) in [("overwrite_32p_batches", 32usize), ("overwrite_4096p_batches", 4096)] {
        if !only.is_empty() && !only.contains("ow") { continue; }
        let t = Instant::now();
        let mut done = 0;
        while done < total {
            let n = batch.min(total - done);
            let v: Vec<(u64, &[u8])> = (0..n).map(|i| ((done + i) as u64, &pages[i][..])).collect();
            fs.write_pages(1, ino, (total * BS) as u64, &v).unwrap();
            done += n;
        }
        fs.sync().unwrap();
        println!("{name:25} {}", rate(t.elapsed(), total));
    }
    // random page overwrite: sorted batches of 4096 distinct random pages
    let mut x = 88172645463325252u64;
    let mut rnd = move || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    let ops = 20000.min(total);
    let t = Instant::now();
    let mut done = 0;
    while done < ops {
        let n = 4096.min(ops - done);
        let mut idx: Vec<u64> = (0..n).map(|_| rnd() % total as u64).collect();
        idx.sort(); idx.dedup();
        let v: Vec<(u64, &[u8])> = idx.iter().enumerate().map(|(i, p)| (*p, &pages[i][..])).collect();
        fs.write_pages(1, ino, (total * BS) as u64, &v).unwrap();
        done += n;
    }
    fs.sync().unwrap();
    println!("randwrite_4K x{ops}       {}", rate(t.elapsed(), ops));
    let t = Instant::now();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < (total * BS) as u64 { fs.read(1, ino, off, &mut buf).unwrap(); off += buf.len() as u64; }
    println!("seqread 1M                {}", rate(t.elapsed(), total));
    let t = Instant::now();
    let mut b4 = vec![0u8; 4096];
    for _ in 0..20000 { fs.read(1, ino, (rnd() % total as u64) * 4096, &mut b4).unwrap(); }
    println!("randread_4K x20000        {}", rate(t.elapsed(), 20000));
    let t = Instant::now();
    fs.truncate(1, ino, 0).unwrap(); fs.sync().unwrap();
    println!("truncate to 0 + sync      {:7.1} ms", t.elapsed().as_secs_f64() * 1e3);
    let t = Instant::now();
    let r = fs.fsck().unwrap();
    println!("fsck                      {:7.1} ms clean={}", t.elapsed().as_secs_f64() * 1e3, r.clean());
}
