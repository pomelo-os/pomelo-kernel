#!/bin/sh
# Builds the RV64 test program, then the RV64 kernel (which embeds the program's ELF).  Runs cargo from outside the
# repository so that the repository-wide vendor/ source replacement (which lacks the sysroot crates build-std needs)
# is not in effect; the crates come from the offline cargo cache.  Target and flags are passed explicitly.
set -e
here=$(cd "$(dirname "$0")" && pwd)
cd "${TMPDIR:-/tmp}"
common="--release --offline -Zbuild-std=core --target riscv64gc-unknown-none-elf"
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C relocation-model=static -C link-arg=-T$here/user/linker.ld -C link-arg=-zmax-page-size=4096 -C link-arg=--no-relax" \
  cargo build $common --manifest-path "$here/user/Cargo.toml" --target-dir "$here/user/target"
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C relocation-model=static -C code-model=medium -C link-arg=-T$here/linker.ld" \
  exec cargo build $common --manifest-path "$here/Cargo.toml" --target-dir "$here/target" "$@"
