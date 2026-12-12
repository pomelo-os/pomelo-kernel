#!/bin/sh
# Builds the RV64 kernel.  Runs cargo from outside the repository so that the repository-wide vendor/ source
# replacement (which lacks the sysroot crates build-std needs) is not in effect; the crates come from the offline cargo cache.
# The target and flags are therefore passed explicitly here instead of through .cargo/config.toml.
set -e
here=$(cd "$(dirname "$0")" && pwd)
cd "${TMPDIR:-/tmp}"
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-C relocation-model=static -C code-model=medium -C link-arg=-T$here/linker.ld" \
  exec cargo build --release --offline -Zbuild-std=core --target riscv64gc-unknown-none-elf \
  --manifest-path "$here/Cargo.toml" --target-dir "$here/target" "$@"
