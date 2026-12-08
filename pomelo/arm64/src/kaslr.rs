// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Kernel image KASLR, the Rust half.  boot.S turns the MMU on with the image at its link-time address (the kernel is a
//! PIE), calls `kaslr_pick` there, and when it returns a base it applies the R_AARCH64_RELATIVE entries of .rela.dyn,
//! maps the image at that base and continues at the new address; the old address is not mapped any more.
//!
//! `kaslr_pick` runs before any relocation: it must not write any static that holds a pointer, and it reads the device
//! tree through the early window.  Entropy, in the order of trust: /chosen/kaslr-seed, /chosen/rng-seed, RNDR (FEAT_RNG),
//! the generic counter (guessable: reported as WEAK).  `arm64.noaslr` / `nokaslr` on the command line of the tree turns it off.

use crate::kaslr_math as km;
use crate::mm::paging;
use core::sync::atomic::{AtomicU64, Ordering};

pub const SRC_KASLR_SEED: u64 = 1;
pub const SRC_RNG_SEED: u64 = 2;
pub const SRC_RNDR: u64 = 4;
pub const SRC_COUNTER: u64 = 8;
/// Bit 4 of the report: KASLR was switched off on the command line.
pub const DISABLED: u64 = 16;

/// What `kaslr_pick` reported (sources | DISABLED | bits << 8), stored by `kmain`.
static REPORT: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
pub struct Pick {
    base: u64,
    report: u64,
}

/// Run-time address of a linker symbol by `adrp` / `add`, whatever the compiler would have emitted: before the relocation
/// pass a GOT slot or any other data word that holds an address is still 0.
macro_rules! pc_rel {
    ($sym:literal) => {{
        let v: u64;
        unsafe { core::arch::asm!(concat!("adrp {0}, ", $sym), concat!("add {0}, {0}, :lo12:", $sym), out(reg) v, options(nomem, nostack, pure)) };
        v
    }};
}

struct Chosen {
    kaslr_seed: u64,
    rng_seed: [u8; 32],
    rng_len: usize,
    off: bool,
}

/// Reads /chosen of the device tree at `base` (`avail` bytes are mapped).  A small walker of its own, not `fdt::Fdt`: this runs
/// at the link-time address, and the code that runs there is translated again by a TCG QEMU when the same code runs at the slid
/// address later (the translation cache is keyed by virtual address); the shared token iterator cost about 1 ms of boot time.  Every
/// read is bounds-checked against the sizes in the header; anything inconsistent gives "no seed, not off".
fn scan(base: u64, avail: usize) -> Chosen {
    let mut c = Chosen { kaslr_seed: 0, rng_seed: [0; 32], rng_len: 0, off: false };
    let p = base as *const u8;
    let be = |off: usize| -> u32 { u32::from_be(unsafe { core::ptr::read_unaligned(p.add(off) as *const u32) }) };
    if avail < 40 || be(0) != 0xd00d_feed {
        return c;
    }
    let (total, os, ost, ss, sst) = (be(4) as usize, be(8) as usize, be(12) as usize, be(36) as usize, be(32) as usize);
    if total > avail || os % 4 != 0 || ss % 4 != 0 || os.saturating_add(ss) > total || ost.saturating_add(sst) > total {
        return c;
    }
    let (mut pos, mut depth, mut in_chosen) = (0usize, 0usize, false);
    while pos + 4 <= ss {
        let tok = be(os + pos);
        pos += 4;
        match tok {
            1 => {
                // FDT_BEGIN_NODE: the name, its NUL, padding to four bytes
                let mut len = 0;
                while pos + len < ss && unsafe { *p.add(os + pos + len) } != 0 {
                    len += 1;
                }
                depth += 1;
                in_chosen = depth == 2 && len == 6 && unsafe { core::slice::from_raw_parts(p.add(os + pos), 6) } == b"chosen";
                pos += (len + 4) & !3;
            }
            2 => {
                if in_chosen && depth == 2 {
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            3 => {
                if pos + 8 > ss {
                    break;
                }
                let (len, noff) = (be(os + pos) as usize, be(os + pos + 4) as usize);
                let v = os + pos + 8;
                if len > ss - pos - 8 {
                    break;
                }
                pos = (pos + 8 + len + 3) & !3;
                if !in_chosen || depth != 2 || noff >= sst {
                    continue;
                }
                let name = unsafe { core::slice::from_raw_parts(p.add(ost + noff), (sst - noff).min(16)) };
                if name.starts_with(b"kaslr-seed\0") {
                    for k in 0..len.min(8) {
                        c.kaslr_seed = c.kaslr_seed << 8 | unsafe { *p.add(v + k) } as u64;
                    }
                } else if name.starts_with(b"rng-seed\0") {
                    c.rng_len = len.min(32);
                    for k in 0..c.rng_len {
                        c.rng_seed[k] = unsafe { *p.add(v + k) };
                    }
                } else if name.starts_with(b"bootargs\0") {
                    let args = unsafe { core::slice::from_raw_parts(p.add(v), len) };
                    let args = args.split(|&b| b == 0).next().unwrap_or(&[]);
                    c.off = args.split(|&b| b == b' ').any(|w| w == b"arm64.noaslr" || w == b"nokaslr");
                }
            }
            4 => {}
            _ => break,
        }
    }
    c
}

/// Called by boot.S with the MMU on and the image at its link address.  x0 = base (0: keep the link address), x1 = report.
#[unsafe(no_mangle)]
pub extern "C" fn kaslr_pick(dtb: u64, _kernel_phys: u64) -> Pick {
    let kstart = pc_rel!("__kernel_start");
    let size = pc_rel!("__kernel_end") - kstart;
    let blocks = km::blocks_for(size);
    let bits = km::entropy_bits(blocks) as u64;
    let early = kstart + (1 << 30) + (dtb & 0x1f_ffff); // the 1 GiB slot after the image, as paging::early_fdt_va()
    let c = scan(early, if dtb != 0 { 2 << 20 } else { 0 });
    if c.off {
        return Pick { base: 0, report: DISABLED };
    }
    let mut h = 0x504f_4d45_4c4fu64;
    let mut src = 0;
    if c.kaslr_seed != 0 {
        h = km::mix(h, c.kaslr_seed);
        src |= SRC_KASLR_SEED;
    }
    if c.rng_len > 0 {
        for w in c.rng_seed[..c.rng_len].chunks(8) {
            let mut b = [0u8; 8];
            b[..w.len()].copy_from_slice(w);
            h = km::mix(h, u64::from_le_bytes(b));
        }
        src |= SRC_RNG_SEED;
    }
    let r = crate::rng::hw_random();
    if r != 0 {
        h = km::mix(h, r);
        src |= SRC_RNDR;
    }
    // Always mixed in, but guessable from the boot time: not a source of its own.
    let cnt: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) cnt, options(nomem, nostack)) };
    h = km::mix(h, cnt);
    if src == 0 {
        src = SRC_COUNTER;
    }
    let base = km::base_from_hash(h, blocks);
    Pick { base, report: src | bits << 8 }
}

/// Store what boot.S passed to `kmain`.
pub fn record(report: u64) {
    REPORT.store(report, Ordering::Relaxed);
}

pub fn active() -> bool {
    paging::kernel_layout().0 != km::KERNEL_VMA
}

pub fn disabled() -> bool {
    REPORT.load(Ordering::Relaxed) & DISABLED != 0
}

pub fn entropy_bits() -> u64 {
    REPORT.load(Ordering::Relaxed) >> 8
}

/// Names of the sources that went into the slide.
pub fn sources() -> alloc::string::String {
    let r = REPORT.load(Ordering::Relaxed);
    let mut s = alloc::string::String::new();
    for (bit, name) in [(SRC_KASLR_SEED, "dtb-kaslr-seed"), (SRC_RNG_SEED, "dtb-rng-seed"), (SRC_RNDR, "rndr"), (SRC_COUNTER, "counter-only(WEAK)")] {
        if r & bit != 0 {
            s.push_str(name);
            s.push(' ');
        }
    }
    s
}
