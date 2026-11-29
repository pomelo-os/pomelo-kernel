// SPDX-License-Identifier: GPL-2.0-only
//! mkfs / mount / fsck time of big volumes (RAM-backed device, host): `volumes GiB...`
use pomelofs::disk::{BS, MemDisk};
use pomelofs::fs::{Fs, Rng, ROOT_INO, S_IFREG};
use std::time::Instant;
struct R(u64);
impl Rng for R { fn fill(&mut self, b: &mut [u8]) { for x in b { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1); *x = (self.0 >> 33) as u8; } } }
fn main() {
    println!("{:>8} {:>10} {:>12} {:>12} {:>12} {:>12} {:>10}", "GiB", "blocks", "mkfs ms", "mount ms", "mount+1GiB", "fsck ms", "rc table");
    for gib in std::env::args().skip(1).filter_map(|a| a.parse::<u64>().ok()) {
        let blocks = gib << 18;
        let t = Instant::now();
        let disk = Fs::mkfs(MemDisk::new(blocks), "v", Box::new(R(1))).unwrap();
        let mkfs = t.elapsed();
        let t = Instant::now();
        let mut fs = Fs::mount(disk, Box::new(R(2)), false).unwrap();
        let mount = t.elapsed();
        let ino = fs.create(1, ROOT_INO, "f", S_IFREG | 0o644, 0, 0).unwrap();
        let page = vec![9u8; BS];
        let mut done = 0u64;
        while done < 262144 {
            let n = 4096u64.min(262144 - done);
            let v: Vec<(u64, &[u8])> = (0..n).map(|i| (done + i, &page[..])).collect();
            fs.write_pages(1, ino, (done + n) * BS as u64, &v).unwrap();
            done += n;
        }
        fs.sync().unwrap();
        let disk = fs.into_device();
        let t = Instant::now();
        let mut fs = Fs::mount(disk, Box::new(R(3)), false).unwrap();
        let mount2 = t.elapsed();
        let t = Instant::now();
        let rep = fs.fsck().unwrap();
        let fsck = t.elapsed();
        assert!(rep.clean());
        println!("{:>8} {:>10} {:>12.1} {:>12.1} {:>12.1} {:>12.1} {:>8} MiB", gib, blocks, mkfs.as_secs_f64() * 1e3, mount.as_secs_f64() * 1e3, mount2.as_secs_f64() * 1e3, fsck.as_secs_f64() * 1e3, blocks * 2 >> 20);
    }
}
