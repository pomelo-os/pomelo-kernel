// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Prints our results for a message given on stdin, for comparison with OpenSSL:
//!   diff <sha256|chacha|aead> <hexkey> <hexnonce_or_iv> [hexaad]   (data on stdin)
use pomelofs::crypto::*;
use std::io::{Read, Write};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    match args[1].as_str() {
        "sha256" => println!("{}", sha256::hash(&data).iter().map(|b| format!("{b:02x}")).collect::<String>()),
        "chacha" => {
            // OpenSSL's IV is a 32-bit little-endian counter followed by the 96-bit nonce.
            let key: [u8; 32] = hex(&args[2]).try_into().unwrap();
            let iv = hex(&args[3]);
            let counter = u32::from_le_bytes(iv[..4].try_into().unwrap());
            let nonce: [u8; 12] = iv[4..].try_into().unwrap();
            chacha20::apply(&key, counter, &nonce, &mut data);
            std::io::stdout().write_all(&data).unwrap();
        }
        "aead" => {
            let key: [u8; 32] = hex(&args[2]).try_into().unwrap();
            let nonce: [u8; 12] = hex(&args[3]).try_into().unwrap();
            let aad = args.get(4).map(|a| hex(a)).unwrap_or_default();
            let tag = aead::seal(&key, &nonce, &aad, &mut data);
            std::io::stdout().write_all(&data).unwrap();
            std::io::stdout().write_all(&tag).unwrap();
        }
        _ => panic!("usage"),
    }
}
