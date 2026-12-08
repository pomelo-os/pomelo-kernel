// Selects the chip memory map (chips/<chip>.x -> OUT_DIR/chip.x, INCLUDEd by linker.ld) and embeds the user-mode
// test image (env POMELO_UTEST_BIN, produced by build-rv32.sh; empty when unset).
use std::{env, fs, path::PathBuf};

fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut chip = None;
    for (k, _) in env::vars() {
        if let Some(c) = k.strip_prefix("CARGO_FEATURE_CHIP_") {
            chip = Some(c.to_lowercase().replace('_', "-"));
        }
    }
    let chip = chip.expect("select exactly one chip-* feature");
    let map = dir.join("chips").join(format!("{chip}.x"));
    fs::copy(&map, out.join("chip.x")).unwrap_or_else(|e| panic!("no memory map {}: {e}", map.display()));
    println!("cargo:rerun-if-changed={}", map.display());
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg=-T{}", dir.join("linker.ld").display());
    println!("cargo:rerun-if-env-changed=POMELO_UTEST_BIN");
    let bin = match env::var("POMELO_UTEST_BIN") {
        Ok(p) if !p.is_empty() => {
            println!("cargo:rerun-if-changed={p}");
            fs::read(&p).unwrap()
        }
        _ => Vec::new(),
    };
    fs::write(out.join("utest.bin"), bin).unwrap();
}
