// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! RSASSA-PKCS1-v1_5 / SHA-256 signature VERIFICATION (RFC 8017 section 8.2.2).
//!
//! This is the loader's trust anchor, so it is deliberately small: public-key
//! operations only (e = 65537, nothing secret is ever handled, so no constant-time
//! requirement), moduli of 2048..4096 bits, Montgomery multiplication on 64-bit limbs.
//! Every length is checked before use; any irregularity is a failed verification.

const MAX_LIMBS: usize = 64; // 4096 bits
const MIN_BYTES: usize = 256;
const MAX_BYTES: usize = 512;

/// ASN.1 DigestInfo prefix of SHA-256 (RFC 8017 note 1).
const DIGEST_INFO: [u8; 19] =
    [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

type Limbs = [u64; MAX_LIMBS];

fn from_be(bytes: &[u8], l: usize) -> Limbs {
    let mut out = [0u64; MAX_LIMBS];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    let _ = l;
    out
}

/// a >= n over `l` limbs.
fn geq(a: &Limbs, n: &Limbs, l: usize) -> bool {
    for i in (0..l).rev() {
        if a[i] != n[i] {
            return a[i] > n[i];
        }
    }
    true
}

fn sub_in_place(a: &mut Limbs, n: &Limbs, l: usize) {
    let mut borrow = 0u64;
    for i in 0..l {
        let (d1, b1) = a[i].overflowing_sub(n[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 | b2) as u64;
    }
}

/// Montgomery product a*b*R^-1 mod n (CIOS), inputs < n.
fn mont_mul(a: &Limbs, b: &Limbs, n: &Limbs, ninv: u64, l: usize) -> Limbs {
    let mut t = [0u64; MAX_LIMBS + 2];
    for i in 0..l {
        let mut carry = 0u128;
        for j in 0..l {
            let v = t[j] as u128 + (a[j] as u128) * (b[i] as u128) + carry;
            t[j] = v as u64;
            carry = v >> 64;
        }
        let v = t[l] as u128 + carry;
        t[l] = v as u64;
        t[l + 1] = (v >> 64) as u64;
        let m = t[0].wrapping_mul(ninv);
        let mut carry = (t[0] as u128 + (m as u128) * (n[0] as u128)) >> 64;
        for j in 1..l {
            let v = t[j] as u128 + (m as u128) * (n[j] as u128) + carry;
            t[j - 1] = v as u64;
            carry = v >> 64;
        }
        let v = t[l] as u128 + carry;
        t[l - 1] = v as u64;
        t[l] = t[l + 1] + (v >> 64) as u64;
    }
    let mut r = [0u64; MAX_LIMBS];
    r[..l].copy_from_slice(&t[..l]);
    if t[l] != 0 || geq(&r, n, l) {
        sub_in_place(&mut r, n, l);
    }
    r
}

/// Verify `sig` over a SHA-256 `digest` with public key (modulus `n_be`, e = 65537).
pub fn verify_sha256(n_be: &[u8], sig: &[u8], digest: &[u8; 32]) -> bool {
    // The modulus may carry leading zero bytes (DER INTEGER); the signature length must equal it.
    let skip = n_be.iter().take_while(|&&b| b == 0).count();
    let n_be = &n_be[skip..];
    let k = n_be.len();
    if !(MIN_BYTES..=MAX_BYTES).contains(&k) || k % 8 != 0 || sig.len() != k || n_be[0] < 0x80 || n_be[k - 1] & 1 == 0 {
        return false;
    }
    let l = k / 8;
    let n = from_be(n_be, l);
    let s = from_be(sig, l);
    if geq(&s, &n, l) {
        return false;
    }
    // -n^-1 mod 2^64 by Newton iteration.
    let mut inv = n[0];
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
    }
    let ninv = inv.wrapping_neg();
    // R^2 mod n by 2*64*l modular doublings of 1.
    let mut x = [0u64; MAX_LIMBS];
    x[0] = 1;
    for _ in 0..2 * 64 * l {
        let mut carry = 0u64;
        for limb in x.iter_mut().take(l) {
            let nc = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = nc;
        }
        if carry != 0 || geq(&x, &n, l) {
            sub_in_place(&mut x, &n, l);
        }
    }
    let sm = mont_mul(&s, &x, &n, ninv, l);
    let mut acc = sm;
    for _ in 0..16 {
        acc = mont_mul(&acc, &acc, &n, ninv, l);
    }
    acc = mont_mul(&acc, &sm, &n, ninv, l);
    let mut one = [0u64; MAX_LIMBS];
    one[0] = 1;
    let m = mont_mul(&acc, &one, &n, ninv, l);

    // Compare against the expected encoded message 00 01 FF..FF 00 DigestInfo digest.
    let mut em = [0u8; MAX_BYTES];
    let em = &mut em[..k];
    em[1] = 1;
    let t = DIGEST_INFO.len() + 32;
    for b in em[2..k - t - 1].iter_mut() {
        *b = 0xff;
    }
    em[k - t..k - 32].copy_from_slice(&DIGEST_INFO);
    em[k - 32..].copy_from_slice(digest);
    let mut diff = 0u8;
    for (i, e) in em.iter().enumerate() {
        let limb = m[(k - 1 - i) / 8];
        diff |= e ^ (limb >> (8 * ((k - 1 - i) % 8))) as u8;
    }
    diff == 0
}
