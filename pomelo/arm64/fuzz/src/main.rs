// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Mutation fuzzer for the device tree code of the aarch64 kernel, run on the host.
//!
//! usage: pomelo-arm64-fdt-fuzz [--iterations N] [--seed S] <seed.dtb>...
//!
//! The kernel's `fdt.rs` and `platform.rs` are compiled into this program unchanged (they depend on nothing
//! else).  Each seed blob (QEMU's own device trees, `-machine virt,dumpdtb=`) is first cut down to its used
//! part, then mutated N times; every mutant goes through `Fdt::new`, the token iterator, the reservation map
//! and `platform::probe`.  A panic (index out of range, arithmetic overflow: overflow checks are on), a token
//! stream longer than the structure block allows (an endless loop), or an accepted platform that violates its
//! invariants is a failure: the input is saved and the exit status is 1.  No external crates.

// Stand-ins for the two kernel items platform.rs reaches outside itself: the command line lock and the
// physical-to-virtual map (used by `args_from_initrd`, which reads the tail of the initramfs: here a fixed
// buffer of boot-argument records, whatever the mutated tree says the initrd address is).
extern crate alloc;
mod sync {
    pub struct Spinlock<T>(#[allow(dead_code)] T);
    unsafe impl<T> Sync for Spinlock<T> {}
    impl<T> Spinlock<T> {
        pub const fn new(t: T) -> Self {
            Spinlock(t)
        }
    }
}
mod mm {
    pub mod paging {
        pub fn phys_to_virt(_p: u64) -> u64 {
            static mut BUF: [u8; 16384] = [0; 16384];
            // SAFETY: single-threaded fuzzer; the buffer is only read through the returned pointer.
            unsafe {
                let b = &mut *core::ptr::addr_of_mut!(BUF);
                for (i, c) in b.iter_mut().enumerate() {
                    const PAT: &[u8] = b"arm64-bootarg/quiet\0xyz arm64-bootarg/arm64.test=reset\0";
                    *c = PAT[i % PAT.len()];
                }
                b.as_ptr() as u64
            }
        }
    }
}

#[path = "../../src/fdt.rs"]
mod fdt;
#[path = "../../src/platform.rs"]
mod platform;

use std::collections::BTreeMap;
use std::panic;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn be32(b: &[u8], off: usize) -> usize {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap()) as usize
}

/// QEMU pads its blob to 1 MiB: keep the header and the blocks, so that mutations land on meaningful bytes.
fn trim(seed: &[u8]) -> Vec<u8> {
    let end = (be32(seed, 8) + be32(seed, 36)).max(be32(seed, 12) + be32(seed, 32));
    let mut v = seed[..end.min(seed.len())].to_vec();
    let len = (v.len() as u32).to_be_bytes();
    v[4..8].copy_from_slice(&len);
    v
}

const INTERESTING: [u32; 16] = [
    0, 1, 2, 3, 4, 8, 9, 16, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_fffc, 0xd00d_feed, 17, 40, 0x1000,
];

fn mutate(rng: &mut Rng, base: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(base);
    let (off_struct, size_struct) = (be32(base, 8), be32(base, 36));
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        if out.len() < 44 {
            return;
        }
        let len = out.len();
        // Most mutations aim at the structure block; some at the header and the strings.
        let in_struct = |rng: &mut Rng| (off_struct + (rng.below(size_struct.max(4)) & !3)).min(len - 4);
        match rng.below(12) {
            0 => {
                // Flip bits anywhere.
                for _ in 0..1 + rng.below(8) {
                    let i = rng.below(len);
                    out[i] ^= 1 << rng.below(8);
                }
            }
            1 => {
                // A header field.
                let i = 4 * rng.below(10);
                let v = if rng.below(2) == 0 { INTERESTING[rng.below(16)] } else { rng.next() as u32 % (2 * len as u32) };
                out[i..i + 4].copy_from_slice(&v.to_be_bytes());
            }
            2 => {
                // Truncate (with or without telling the header).
                let n = rng.below(len);
                out.truncate(n.max(8));
                if rng.below(2) == 0 && out.len() >= 8 {
                    let l = (out.len() as u32).to_be_bytes();
                    out[4..8].copy_from_slice(&l);
                }
            }
            3 | 4 => {
                // A token in the structure block.
                let i = in_struct(rng);
                let tok = [1u32, 2, 3, 4, 9, 0, 5, 0xffff_ffff][rng.below(8)];
                out[i..i + 4].copy_from_slice(&tok.to_be_bytes());
            }
            5 | 6 => {
                // An interesting or random word in the structure block (lengths, name offsets, cell values).
                let i = in_struct(rng);
                let v = if rng.below(3) != 0 { INTERESTING[rng.below(16)] } else { rng.next() as u32 };
                out[i..i + 4].copy_from_slice(&v.to_be_bytes());
            }
            7 => {
                // Copy a chunk over another place.
                let n = 4 * (1 + rng.below(16));
                if len > 2 * n {
                    let (a, b) = (rng.below(len - n), rng.below(len - n));
                    out.copy_within(a..a + n, b);
                }
            }
            8 => {
                // Random bytes in the structure block.
                let i = in_struct(rng);
                for b in &mut out[i..(i + 1 + rng.below(16)).min(len)] {
                    *b = rng.next() as u8;
                }
            }
            9 => {
                // Remove NUL terminators / add NULs.
                let i = rng.below(len);
                out[i] = if out[i] == 0 { b'x' } else { 0 };
            }
            10 => {
                // Swap two words of the structure block.
                let (a, b) = (in_struct(rng), in_struct(rng));
                for k in 0..4 {
                    out.swap(a + k, b + k);
                }
            }
            _ => {
                // Insert or delete four bytes (shifts everything behind).
                let i = in_struct(rng);
                if rng.below(2) == 0 {
                    let tok = [1u32, 2, 3, 4, 9][rng.below(5)].to_be_bytes();
                    out.splice(i..i, tok);
                } else {
                    out.drain(i..i + 4);
                }
            }
        }
    }
}

/// Everything the kernel does with a blob.  Returns a label for the statistics; panics on a broken invariant.
fn run(blob: &[u8]) -> String {
    let _ = fdt::total_size(blob);
    let f = match fdt::Fdt::new(blob) {
        Ok(f) => f,
        Err(e) => return format!("header: {e:?}"),
    };
    let mut steps = 0usize;
    for t in f.tokens() {
        steps += 1;
        assert!(steps <= blob.len() / 4 + 1, "token iterator does not terminate");
        if t.is_err() {
            break;
        }
    }
    assert!(f.reservations().count() <= blob.len() / 16, "reservation map does not terminate");
    match platform::probe(&f) {
        Err(e) => format!("probe: {}", match e {
            fdt::Error::Missing(_) => "Missing".to_string(),
            fdt::Error::Invalid(_) => "Invalid".to_string(),
            e => format!("{e:?}"),
        }),
        Ok(p) => {
            assert!(p.nmem >= 1 && p.nmem <= platform::MAX_MEM && p.ncpus >= 1 && p.ncpus <= platform::MAX_CPUS);
            assert!(p.nreserved <= platform::MAX_RESERVED && p.bootargs_len <= platform::BOOTARGS_MAX);
            let mem = p.memory();
            for (i, m) in mem.iter().enumerate() {
                assert!(m.len > 0 && m.start.checked_add(m.len).is_some(), "memory region overflows");
                for o in &mem[..i] {
                    assert!(m.end() <= o.start || o.end() <= m.start, "memory regions overlap");
                }
            }
            for r in p.reserved() {
                assert!(r.len > 0 && r.start.checked_add(r.len).is_some(), "reserved region overflows");
            }
            assert!(p.uart.len > 0 && p.uart.start.checked_add(p.uart.len).is_some());
            match p.gic {
                platform::Gic::Local { base } => assert!(base.len > 0 && base.start.checked_add(base.len).is_some()),
                platform::Gic::V2 { dist, cpu } => {
                    assert!(dist.len > 0 && cpu.len > 0 && dist.start.checked_add(dist.len).is_some());
                    assert!(cpu.start.checked_add(cpu.len).is_some());
                }
                platform::Gic::V3 { dist, redist, nredist } => {
                    assert!(dist.len > 0 && (1..=platform::MAX_REDIST).contains(&nredist));
                    assert!(redist[..nredist].iter().all(|r| r.len > 0 && r.start.checked_add(r.len).is_some()));
                }
            }
            if matches!(p.gic, platform::Gic::Local { .. }) {
                assert!(p.timer_virt_irq <= 3 && p.timer_phys_irq <= 3);
            } else {
                assert!((16..32).contains(&p.timer_virt_irq) && (16..32).contains(&p.timer_phys_irq));
            }
            assert!(p.nsdhci <= platform::MAX_SDHCI && p.sdhci[..p.nsdhci].iter().all(|d| d.region.len > 0));
            assert!(p.bootargs().bytes().all(|b| (0x20..0x7f).contains(&b)), "bootargs not printable");
            let mut q = p.clone();
            q.args_from_initrd();
            assert!(q.bootargs_len <= platform::BOOTARGS_MAX);
            let _ = p.has_arg("arm64.test=reset");
            let cpus = p.cpus();
            assert!((0..cpus.len()).all(|i| !cpus[..i].contains(&cpus[i])), "duplicate cpu");
            "accepted".to_string()
        }
    }
}

fn main() {
    let mut iterations = 200_000usize;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut files = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--iterations" => iterations = args.next().and_then(|v| v.parse().ok()).expect("--iterations N"),
            "--dump" => {
                // Print what the kernel makes of each blob (docs/arm64-pi.md: the Raspberry Pi trees) and exit.
                for f in args.by_ref() {
                    let raw = std::fs::read(&f).unwrap_or_else(|e| panic!("{f}: {e}"));
                    match fdt::Fdt::new(&raw).and_then(|t| platform::probe(&t)) {
                        Ok(p) => println!("{f}:\n{p:#x?}"),
                        Err(e) => println!("{f}: {e:?}"),
                    }
                }
                return;
            }
            "--seed" => seed = args.next().and_then(|v| v.parse().ok()).expect("--seed S"),
            _ => files.push(a),
        }
    }
    if files.is_empty() {
        eprintln!("usage: pomelo-arm64-fdt-fuzz [--iterations N] [--seed S] <seed.dtb>... | --dump <file.dtb>...");
        std::process::exit(2);
    }
    panic::set_hook(Box::new(|_| {})); // reported below, with the input
    let mut failed = false;
    for file in &files {
        let raw = std::fs::read(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        // The seed itself must be accepted, untrimmed and trimmed.
        let base = trim(&raw);
        for (what, blob) in [("as dumped", &raw), ("trimmed", &base)] {
            let label = panic::catch_unwind(|| run(blob)).unwrap_or_else(|_| "PANIC".into());
            if label != "accepted" {
                println!("{file}: the unmodified seed ({what}) is not accepted: {label}");
                failed = true;
            }
        }
        let mut rng = Rng(seed | 1);
        let mut stats: BTreeMap<String, usize> = BTreeMap::new();
        let mut mutant = Vec::new();
        for i in 0..iterations {
            mutate(&mut rng, &base, &mut mutant);
            let m = &mutant;
            match panic::catch_unwind(|| run(m)) {
                Ok(label) => *stats.entry(label).or_default() += 1,
                Err(e) => {
                    let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
                    let out = format!("{file}.crash-{i}");
                    std::fs::write(&out, m).ok();
                    println!("{file}: FAILURE at iteration {i}: {} (input saved as {out})", msg.unwrap_or_default());
                    failed = true;
                    break;
                }
            }
        }
        println!("{file}: {} bytes used of {}, {iterations} mutants:", base.len(), raw.len());
        for (label, n) in &stats {
            println!("    {n:>8}  {label}");
        }
    }
    if failed {
        println!("arm64 fdt fuzz: FAILED");
        std::process::exit(1);
    }
    println!("arm64 fdt fuzz: ok ({} seed(s) x {iterations} mutants, no panic, no hang, no invariant violation)", files.len());
}
