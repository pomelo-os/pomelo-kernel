#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the user-mode test programs of the aarch64 kernel (arm64/utest/*.rs) as static aarch64-unknown-linux-musl
# executables into build/arm64/user/.  Needs: rustup target add aarch64-unknown-linux-musl (rust-lld ships with rustc).
# rust-lld hangs now and then on a loaded machine: each compile is retried once.
set -e
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$here/build/arm64/user"
for src in "$@"; do
    name=$(basename "$src" .rs)
    out="$here/build/arm64/user/$name"
    [ -f "$out" ] && [ "$out" -nt "$here/arm64/utest/$name.rs" ] && continue
    for try in 1 2 3; do
        if timeout 300 rustc --edition 2021 --target aarch64-unknown-linux-musl -C linker=rust-lld -C link-self-contained=yes \
            -C opt-level=2 "$here/arm64/utest/$name.rs" -o "$out"; then
            break
        fi
        [ $try = 3 ] && { echo "arm64-build-utest: $name failed" >&2; exit 1; }
    done
done
# ktest-pie: the same program linked as a static-PIE executable (ET_DYN, no PT_INTERP, self-relocating musl rcrt1.o) to test
# the kernel's static-PIE path.  rustc 1.99 does not pick rcrt1.o with the rust-lld flavour by itself, so it is linked by hand.
pie_src="$here/arm64/utest/ktest.rs"; pie_out="$here/build/arm64/user/ktest-pie"
if [ -f "$pie_src" ] && { [ ! -f "$pie_out" ] || [ "$pie_src" -nt "$pie_out" ]; }; then
    sc=$(rustc --print sysroot)/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained
    for try in 1 2 3; do
        timeout 300 rustc --edition 2021 --target aarch64-unknown-linux-musl -C linker=rust-lld -C link-self-contained=no -C opt-level=2 \
            -C target-feature=+crt-static -C relocation-model=pic -C link-arg=-pie -C link-arg="$sc/rcrt1.o" -C link-arg=-L"$sc" \
            "$pie_src" -o "$pie_out" && break
        [ $try = 3 ] && { echo "arm64-build-utest: ktest-pie failed" >&2; exit 1; }
    done
fi
