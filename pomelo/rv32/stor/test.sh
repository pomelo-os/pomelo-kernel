#!/bin/bash
# Host tests of pomelo-stor (the parent .cargo/config.toml defaults to the riscv32imc target, so name the host explicitly).
set -e
cd "$(dirname "$0")"
host=$(rustc -vV | sed -n 's/^host: //p')
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(pwd)/../../../target-stor}"
exec cargo test --offline --target "$host" "$@"
