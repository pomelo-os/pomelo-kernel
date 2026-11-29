// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Vector code paths (x86-64 AVX2 ChaCha20, SHA-NI SHA-256) and the rules for using them.
//!
//! The engine runs in the kernel, which never touches vector registers on its own: a thread's registers stay live
//! in the CPU through a system call.  Vector code is therefore only used between [`batch`]'s entry and exit hooks,
//! which the kernel installs with [`install`] (they save and restore the extended state of the current thread).
//! Without hooks (the default) nothing here is ever used and the scalar code runs: results are identical, which
//! the tests check.
//!
//! **Not available in the kernel build.**  The kernel target (`x86_64-unknown-none`) is soft-float; rustc warns that
//! enabling `sse`/`avx2` there is unsupported and LLVM fails to compile the intrinsics ("Do not know how to split
//! the result of this operator").  The vector code is therefore compiled for hosted targets only (host tools, the
//! unit tests); in the kernel `avx2()` and `sha_ni()` are always false.  Using it in the kernel would need these
//! kernels built as a separate object with a hard-float target and linked in, plus an XSAVE guard around each use;
//! see docs/perf-notes.md section H.  User-space tools and the unit tests call [`install_unguarded`] because user space already
//! owns its registers.
//!
//! `batch` nests: only the outermost call runs the hooks.  The engine is used by one thread at a time (the kernel
//! holds the file system lock), so the nesting counter needs no further protection.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static BEGIN: AtomicUsize = AtomicUsize::new(0);
static END: AtomicUsize = AtomicUsize::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static HAS_AVX2: AtomicBool = AtomicBool::new(false);
static HAS_SHA: AtomicBool = AtomicBool::new(false);
static DEPTH: AtomicUsize = AtomicUsize::new(0);
/// Kernel switch (`pomelofs.simd=off`): ignore the vector paths.
static DISABLED: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_arch = "x86_64", not(target_os = "none")))]
fn detect(os_avx: bool) {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    // Safety: CPUID exists on every x86-64 CPU.
    let (max, l1, l7) = unsafe {
        let max = __cpuid(0).eax;
        (max, __cpuid(1), if __cpuid(0).eax >= 7 { __cpuid_count(7, 0) } else { core::mem::zeroed() })
    };
    let _ = max;
    let sse41 = l1.ecx & (1 << 19) != 0;
    let ssse3 = l1.ecx & (1 << 9) != 0;
    HAS_AVX2.store(os_avx && l7.ebx & (1 << 5) != 0 && l1.ecx & (1 << 28) != 0, Ordering::Relaxed);
    HAS_SHA.store(l7.ebx & (1 << 29) != 0 && sse41 && ssse3, Ordering::Relaxed);
}

#[cfg(not(all(target_arch = "x86_64", not(target_os = "none"))))]
fn detect(_os_avx: bool) {}

/// Allow vector code, with hooks that make it safe to use the vector registers in between.  `os_avx`: the operating
/// system enabled the YMM state (XCR0), so AVX2 code may run.
pub fn install(begin: fn(), end: fn(), os_avx: bool) {
    BEGIN.store(begin as usize, Ordering::Relaxed);
    END.store(end as usize, Ordering::Relaxed);
    detect(os_avx);
    READY.store(true, Ordering::Release);
}

/// For programs that own their vector registers (host tools, tests).
pub fn install_unguarded() {
    fn nop() {}
    install(nop, nop, true);
}

pub fn set_disabled(off: bool) {
    DISABLED.store(off, Ordering::Relaxed);
}

fn usable() -> bool {
    READY.load(Ordering::Acquire) && !DISABLED.load(Ordering::Relaxed)
}

pub fn avx2() -> bool {
    usable() && HAS_AVX2.load(Ordering::Relaxed)
}

pub fn sha_ni() -> bool {
    usable() && HAS_SHA.load(Ordering::Relaxed)
}

/// Run `f` with the vector registers available (nests; the hooks run once for the outermost call).
pub fn batch<R>(f: impl FnOnce() -> R) -> R {
    if !usable() || (!HAS_AVX2.load(Ordering::Relaxed) && !HAS_SHA.load(Ordering::Relaxed)) {
        return f();
    }
    if DEPTH.fetch_add(1, Ordering::Relaxed) == 0 {
        // Safety: the hook was installed as a `fn()`.
        let begin: fn() = unsafe { core::mem::transmute(BEGIN.load(Ordering::Relaxed)) };
        begin();
    }
    let r = f();
    if DEPTH.fetch_sub(1, Ordering::Relaxed) == 1 {
        let end: fn() = unsafe { core::mem::transmute(END.load(Ordering::Relaxed)) };
        end();
    }
    r
}

/// Inside a [`batch`] (or when no hooks are needed): may vector code run right now?
pub fn in_batch() -> bool {
    DEPTH.load(Ordering::Relaxed) > 0
}

// ---------------------------------------------------------------------------------------------------------------
// ChaCha20, eight blocks (512 bytes) at a time
// ---------------------------------------------------------------------------------------------------------------

/// XOR `data` (a multiple of 512 bytes) with the keystream of `state` (RFC 8439 initial state, word 12 = the block
/// counter of the first block).  The caller checked `avx2()` and is inside a `batch`.
#[cfg(all(target_arch = "x86_64", not(target_os = "none")))]
#[target_feature(enable = "avx2")]
pub unsafe fn chacha20_xor_avx2(state: &[u32; 16], data: &mut [u8]) {
    use core::arch::x86_64::*;
    debug_assert!(data.len() % 512 == 0);
    let rot16 = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    let rot8 = _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    let lanes = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
    let mut counter = state[12];
    macro_rules! qr {
        ($x:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), rot16);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            let t = _mm256_xor_si256($x[$b], $x[$c]);
            $x[$b] = _mm256_or_si256(_mm256_slli_epi32(t, 12), _mm256_srli_epi32(t, 20));
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), rot8);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            let t = _mm256_xor_si256($x[$b], $x[$c]);
            $x[$b] = _mm256_or_si256(_mm256_slli_epi32(t, 7), _mm256_srli_epi32(t, 25));
        };
    }
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn transpose(a: [__m256i; 8]) -> [__m256i; 8] {
        unsafe {
            let t0 = _mm256_unpacklo_epi32(a[0], a[1]);
            let t1 = _mm256_unpackhi_epi32(a[0], a[1]);
            let t2 = _mm256_unpacklo_epi32(a[2], a[3]);
            let t3 = _mm256_unpackhi_epi32(a[2], a[3]);
            let t4 = _mm256_unpacklo_epi32(a[4], a[5]);
            let t5 = _mm256_unpackhi_epi32(a[4], a[5]);
            let t6 = _mm256_unpacklo_epi32(a[6], a[7]);
            let t7 = _mm256_unpackhi_epi32(a[6], a[7]);
            let u0 = _mm256_unpacklo_epi64(t0, t2);
            let u1 = _mm256_unpackhi_epi64(t0, t2);
            let u2 = _mm256_unpacklo_epi64(t1, t3);
            let u3 = _mm256_unpackhi_epi64(t1, t3);
            let u4 = _mm256_unpacklo_epi64(t4, t6);
            let u5 = _mm256_unpackhi_epi64(t4, t6);
            let u6 = _mm256_unpacklo_epi64(t5, t7);
            let u7 = _mm256_unpackhi_epi64(t5, t7);
            [
                _mm256_permute2x128_si256(u0, u4, 0x20),
                _mm256_permute2x128_si256(u1, u5, 0x20),
                _mm256_permute2x128_si256(u2, u6, 0x20),
                _mm256_permute2x128_si256(u3, u7, 0x20),
                _mm256_permute2x128_si256(u0, u4, 0x31),
                _mm256_permute2x128_si256(u1, u5, 0x31),
                _mm256_permute2x128_si256(u2, u6, 0x31),
                _mm256_permute2x128_si256(u3, u7, 0x31),
            ]
        }
    }
    for chunk in data.chunks_exact_mut(512) {
        unsafe {
            let mut x: [__m256i; 16] = [_mm256_setzero_si256(); 16];
            for i in 0..16 {
                x[i] = _mm256_set1_epi32(state[i] as i32);
            }
            x[12] = _mm256_add_epi32(_mm256_set1_epi32(counter as i32), lanes);
            let orig = x;
            for _ in 0..10 {
                qr!(x, 0, 4, 8, 12);
                qr!(x, 1, 5, 9, 13);
                qr!(x, 2, 6, 10, 14);
                qr!(x, 3, 7, 11, 15);
                qr!(x, 0, 5, 10, 15);
                qr!(x, 1, 6, 11, 12);
                qr!(x, 2, 7, 8, 13);
                qr!(x, 3, 4, 9, 14);
            }
            for i in 0..16 {
                x[i] = _mm256_add_epi32(x[i], orig[i]);
            }
            let lo = transpose([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
            let hi = transpose([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]);
            let p = chunk.as_mut_ptr();
            for j in 0..8 {
                let a = p.add(j * 64) as *mut __m256i;
                let b = p.add(j * 64 + 32) as *mut __m256i;
                _mm256_storeu_si256(a, _mm256_xor_si256(_mm256_loadu_si256(a), lo[j]));
                _mm256_storeu_si256(b, _mm256_xor_si256(_mm256_loadu_si256(b), hi[j]));
            }
            _mm256_zeroupper();
        }
        counter = counter.checked_add(8).expect("ChaCha20 block counter exhausted");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SHA-256 with the SHA extensions
// ---------------------------------------------------------------------------------------------------------------

/// Process whole 64-byte blocks of `data` into `state`.  The caller checked `sha_ni()` and is inside a `batch`.
#[cfg(all(target_arch = "x86_64", not(target_os = "none")))]
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
pub unsafe fn sha256_blocks_ni(state: &mut [u32; 8], data: &[u8], k: &[u32; 64]) {
    use core::arch::x86_64::*;
    unsafe {
        let mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0bu64 as i64, 0x0405_0607_0001_0203u64 as i64);
        let tmp = _mm_loadu_si128(state.as_ptr() as *const __m128i); // DCBA
        let mut state1 = _mm_loadu_si128(state.as_ptr().add(4) as *const __m128i); // HGFE
        let tmp = _mm_shuffle_epi32(tmp, 0xB1); // CDAB
        state1 = _mm_shuffle_epi32(state1, 0x1B); // EFGH
        let mut state0 = _mm_alignr_epi8(tmp, state1, 8); // ABEF
        state1 = _mm_blend_epi16(state1, tmp, 0xF0); // CDGH
        for block in data.chunks_exact(64) {
            let (save0, save1) = (state0, state1);
            let mut w = [_mm_setzero_si128(); 4];
            for i in 0..16 {
                if i < 4 {
                    w[i] = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(i * 16) as *const __m128i), mask);
                } else {
                    let t = _mm_sha256msg1_epu32(w[i % 4], w[(i + 1) % 4]);
                    let t = _mm_add_epi32(t, _mm_alignr_epi8(w[(i + 3) % 4], w[(i + 2) % 4], 4));
                    w[i % 4] = _mm_sha256msg2_epu32(t, w[(i + 3) % 4]);
                }
                let msg = _mm_add_epi32(w[i % 4], _mm_loadu_si128(k.as_ptr().add(i * 4) as *const __m128i));
                state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                let msg = _mm_shuffle_epi32(msg, 0x0E);
                state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            }
            state0 = _mm_add_epi32(state0, save0);
            state1 = _mm_add_epi32(state1, save1);
        }
        let tmp = _mm_shuffle_epi32(state0, 0x1B); // FEBA
        let s1 = _mm_shuffle_epi32(state1, 0xB1); // DCHG
        let out0 = _mm_blend_epi16(tmp, s1, 0xF0); // DCBA
        let out1 = _mm_alignr_epi8(s1, tmp, 8); // HGFE
        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, out0);
        _mm_storeu_si128(state.as_mut_ptr().add(4) as *mut __m128i, out1);
    }
}

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use crate::crypto::{chacha20, sha256};

    fn noise(seed: u64, n: usize) -> std::vec::Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// The scalar keystream XOR, written independently of `apply` (block by block).
    fn scalar_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        for (i, chunk) in data.chunks_mut(64).enumerate() {
            let ks = chacha20::block(key, counter + i as u32, nonce);
            for (d, k) in chunk.iter_mut().zip(ks) {
                *d ^= k;
            }
        }
    }

    #[test]
    fn avx2_chacha20_equals_the_scalar_code() {
        install_unguarded();
        if !avx2() {
            std::eprintln!("no AVX2: skipped");
            return;
        }
        for (seed, blocks, counter) in [(1u64, 1usize, 1u32), (2, 2, 0), (3, 8, 7), (4, 8, u32::MAX - 100), (5, 24, 12345)] {
            let key: [u8; 32] = noise(seed, 32).try_into().unwrap();
            let nonce: [u8; 12] = noise(seed + 50, 12).try_into().unwrap();
            let plain = noise(seed + 99, blocks * 512);
            let mut want = plain.clone();
            scalar_xor(&key, counter, &nonce, &mut want);
            let mut init = [0u32; 16];
            init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
            for i in 0..8 {
                init[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
            }
            init[12] = counter;
            for i in 0..3 {
                init[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
            }
            let mut got = plain.clone();
            batch(|| unsafe { chacha20_xor_avx2(&init, &mut got) });
            assert_eq!(got, want, "seed {seed}");
            // and through the public entry point, with a tail that is not a multiple of 512
            let mut odd = noise(seed + 7, blocks * 512 + 301);
            let mut want = odd.clone();
            scalar_xor(&key, counter, &nonce, &mut want);
            chacha20::apply(&key, counter, &nonce, &mut odd);
            assert_eq!(odd, want, "apply, seed {seed}");
        }
    }

    #[test]
    fn sha_extensions_equal_the_scalar_code() {
        let _g = super::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_unguarded();
        if !sha_ni() {
            std::eprintln!("no SHA extensions: skipped");
            return;
        }
        for (seed, n) in [(1u64, 0usize), (2, 55), (3, 64), (4, 4096), (5, 4096 + 63), (6, 100_000), (7, 1_000_000)] {
            let data = noise(seed, n);
            let via_public = sha256::hash(&data);
            // reference: force the scalar compression by feeding single 64-byte blocks through the scalar function
            set_disabled(true);
            let reference = sha256::hash(&data);
            set_disabled(false);
            assert_eq!(via_public, reference, "length {n}");
        }
        // the FIPS vector for a million 'a' goes through the vector path
        let million_a = std::vec![b'a'; 1_000_000];
        let d = sha256::hash(&million_a);
        let hex: std::string::String = d.iter().map(|b| std::format!("{b:02x}")).collect();
        assert_eq!(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn batches_nest() {
        install_unguarded();
        batch(|| {
            batch(|| assert!(in_batch()));
            assert!(in_batch());
        });
    }
}
