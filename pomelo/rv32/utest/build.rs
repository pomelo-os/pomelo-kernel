use std::{env, fs, path::PathBuf};
fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let chip = env::var("POMELO_CHIP").unwrap_or_else(|_| "qemu-virt".into());
    let map = dir.join("../chips").join(format!("{chip}.x"));
    fs::copy(&map, out.join("chip.x")).unwrap_or_else(|e| panic!("no memory map {}: {e}", map.display()));
    println!("cargo:rerun-if-changed={}", map.display());
    println!("cargo:rerun-if-env-changed=POMELO_CHIP");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg=-T{}", dir.join("linker.ld").display());
}
