// SPDX-License-Identifier: GPL-2.0-only
//! Finds large allocations of the engine while a multi-GiB file is written in 16 MiB write-back batches.
use pomelofs::disk::{BS, MemDisk};
use pomelofs::fs::{Fs, Rng, ROOT_INO, S_IFREG};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

struct Spy;
static ON: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.size() >= 8 << 20 && ON.load(Ordering::Relaxed) && !BUSY.swap(true, Ordering::Relaxed) {
            eprintln!("BIG ALLOC {} bytes\n{}", l.size(), std::backtrace::Backtrace::force_capture());
            BUSY.store(false, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { System.dealloc(p, l) } }
}
#[global_allocator]
static A: Spy = Spy;

struct R(u64);
impl Rng for R { fn fill(&mut self, b: &mut [u8]) { for x in b { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1); *x = (self.0 >> 33) as u8; } } }

fn main() {
    let gb: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(3);
    let disk = Fs::mkfs(MemDisk::new(((gb * 2) << 18) as u64 + 8192), "big", Box::new(R(1))).unwrap();
    let mut fs = Fs::mount(disk, Box::new(R(2)), false).unwrap();
    ON.store(true, Ordering::Relaxed);
    let ino = fs.create(1, ROOT_INO, "f", S_IFREG | 0o644, 0, 0).unwrap();
    let page = vec![7u8; BS];
    let total = gb << 18; // blocks
    let mut done = 0;
    while done < total {
        let n = 4096.min(total - done);
        let v: Vec<(u64, &[u8])> = (0..n).map(|i| ((done + i) as u64, &page[..])).collect();
        fs.write_pages(1, ino, ((done + n) * BS) as u64, &v).unwrap();
        done += n;
    }
    fs.sync().unwrap();
    println!("ok {gb} GiB");
}
