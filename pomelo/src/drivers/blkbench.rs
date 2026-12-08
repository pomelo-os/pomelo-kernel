// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Block-device micro benchmark (kernel command line: `blk.bench=<disk name>`).
//!
//! Sequential and random reads and writes through the `BlockDevice` trait,
//! timed with the TSC.  **Destructive**: it overwrites the first 64 MiB of the
//! disk, so it is only for scratch images.  Used to compare driver revisions
//! on the same emulated disk; the numbers are only meaningful relative to each
//! other.

use super::block::{self, BlockDevice, SECTOR_SIZE};
use super::tsc_hz;
use crate::arch::cpu;
use alloc::vec;

const MIB: u64 = 1 << 20;

fn elapsed_us(start: u64) -> u64 {
    (cpu::rdtsc().wrapping_sub(start) as u128 * 1_000_000 / tsc_hz() as u128).max(1) as u64
}

/// Destructive self tests (`blk.bench`, `blk.verify`) run only on a scratch disk: refuse a disk with partitions, a recognised
/// file system / partition table / RAID / LVM signature, or any non-zero data in its first sector, unless `blk.force=1` is on the
/// command line as well.  (The command line is boot-time only: nobody who can set it needs this to destroy a disk, but a stale
/// option left in a boot entry must not wipe the owner's data.)
fn scratch_ok(tag: &str, name: &str, disk: &alloc::sync::Arc<dyn BlockDevice>, force: bool) -> bool {
    let idx = block::devices().iter().position(|d| alloc::sync::Arc::ptr_eq(d, disk));
    let mut why = None;
    if idx.is_some_and(crate::drivers::part::has_partitions) {
        why = Some("it has partitions");
    } else if crate::fs::probe::probe(&**disk).is_some() {
        why = Some("it carries a file system or partition table signature");
    } else {
        let mut sec = [0u8; 512];
        if disk.read(0, &mut sec).is_err() || sec.iter().any(|&b| b != 0) {
            why = Some("its first sector is not blank (or unreadable)");
        }
    }
    match why {
        Some(w) if !force => {
            println!("{}: refusing to overwrite {}: {} (add blk.force=1 to override)", tag, name, w);
            false
        }
        Some(w) => {
            println!("{}: blk.force=1: overwriting {} although {}", tag, name, w);
            true
        }
        None => true,
    }
}

pub fn run(name: &str, force: bool) {
    let Some(disk) = block::devices().into_iter().find(|d| d.name() == name) else {
        println!("blkbench: no disk called {}", name);
        return;
    };
    if disk.read_only() || !scratch_ok("blkbench", name, &disk, force) {
        return;
    }
    let capacity = disk.capacity_sectors() * SECTOR_SIZE as u64;
    let span = (64 * MIB).min(capacity & !4095);
    if span < 8 * MIB {
        println!("blkbench: {} is too small", name);
        return;
    }
    let mut buf = vec![0xa5u8; 256 * 1024];
    let mb_s = |bytes: u64, us: u64| bytes * 1_000_000 / us / MIB;

    let t = cpu::rdtsc();
    let mut at = 0;
    while at < span {
        let _ = disk.write(at, &buf);
        at += buf.len() as u64;
    }
    let _ = disk.flush();
    let seq_write = mb_s(span, elapsed_us(t));

    let t = cpu::rdtsc();
    let mut at = 0;
    while at < span {
        let _ = disk.read(at, &mut buf);
        at += buf.len() as u64;
    }
    let seq_read = mb_s(span, elapsed_us(t));

    // Random 4 KiB operations over the first `span` bytes.
    let ops = 4096u64;
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % (span / 4096)) * 4096
    };
    let t = cpu::rdtsc();
    for _ in 0..ops {
        let _ = disk.read(next(), &mut buf[..4096]);
    }
    let rnd_read = ops * 1_000_000 / elapsed_us(t);
    let t = cpu::rdtsc();
    for _ in 0..ops {
        let _ = disk.write(next(), &buf[..4096]);
    }
    let _ = disk.flush();
    let rnd_write = ops * 1_000_000 / elapsed_us(t);
    println!(
        "blkbench: {} seqwrite_MBps={} seqread_MBps={} rndread4k_IOPS={} rndwrite4k_IOPS={}",
        name, seq_write, seq_read, rnd_read, rnd_write
    );
}

/// Byte `i` of the verification pattern (`pattern_byte`): host-checkable (tools/scsi-test.py).
pub fn pattern_byte(i: u64) -> u8 {
    (i.wrapping_mul(131).wrapping_add(7) ^ (i >> 9)) as u8
}

/// `blk.verify=<disk name>`: write a pattern at 1 MiB (3 MiB long, written in odd-sized pieces so that unaligned and
/// multi-command transfers are used), flush, read it back in different pieces and compare.  **Destructive** from byte 1 MiB on.
pub fn verify(name: &str, force: bool) {
    let Some(disk) = block::devices().into_iter().find(|d| d.name() == name) else {
        println!("blkverify: no disk called {}", name);
        return;
    };
    const BASE: u64 = MIB;
    const LEN: usize = 3 * MIB as usize;
    if disk.read_only() {
        println!("blkverify: {} is read-only", name);
        return;
    }
    if disk.capacity_sectors() * (SECTOR_SIZE as u64) < BASE + LEN as u64 {
        println!("blkverify: {} is too small", name);
        return;
    }
    if !scratch_ok("blkverify", name, &disk, force) {
        return;
    }
    let data: alloc::vec::Vec<u8> = (0..LEN as u64).map(|i| pattern_byte(i)).collect();
    let mut at = 0usize;
    let mut sizes = [4096usize, 513, 300 * 1024, 1, 7 * 512, 1 << 20].iter().cycle();
    while at < LEN {
        let n = (*sizes.next().unwrap()).min(LEN - at);
        if let Err(e) = disk.write(BASE + at as u64, &data[at..at + n]) {
            println!("blkverify: {} write at {} failed (errno {})", name, at, e.0);
            return;
        }
        at += n;
    }
    if let Err(e) = disk.flush() {
        println!("blkverify: {} flush failed (errno {})", name, e.0);
        return;
    }
    let mut back = alloc::vec![0u8; LEN];
    let mut at = 0usize;
    let mut sizes = [1usize << 20, 777, 512, 40 * 1024, 5].iter().cycle();
    while at < LEN {
        let n = (*sizes.next().unwrap()).min(LEN - at);
        if let Err(e) = disk.read(BASE + at as u64, &mut back[at..at + n]) {
            println!("blkverify: {} read at {} failed (errno {})", name, at, e.0);
            return;
        }
        at += n;
    }
    match data.iter().zip(back.iter()).position(|(a, b)| a != b) {
        None => println!("blkverify: {} OK ({} KiB written, flushed, read back identical)", name, LEN / 1024),
        Some(p) => println!("blkverify: {} MISMATCH at byte {}", name, p),
    }
}
