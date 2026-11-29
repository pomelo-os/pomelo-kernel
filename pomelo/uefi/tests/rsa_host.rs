// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
// Host-side check of the loader's crypto: `rsa_host <modulus.hex> <sig> <message> | sha <file>`.
// Built and driven by tools/test-secboot-crypto.py against OpenSSL-made vectors.
#[path = "../src/rsa.rs"]
mod rsa;
#[path = "../src/sha256.rs"]
mod sha256;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "sha" {
        let d = sha256::sha256(&std::fs::read(&a[2]).unwrap());
        println!("{}", d.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        return;
    }
    let n = hex(std::fs::read_to_string(&a[1]).unwrap().trim());
    let sig = std::fs::read(&a[2]).unwrap();
    let d = sha256::sha256(&std::fs::read(&a[3]).unwrap());
    println!("{}", if rsa::verify_sha256(&n, &sig, &d) { "OK" } else { "BAD" });
}
