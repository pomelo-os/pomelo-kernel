#!/bin/sh
# Build both kernels offline: x86_64 (build-kernel.sh) and aarch64 (build-arm64.sh).  ./build-all.sh [--package]
# Env: CARGO_TARGET_DIR = base directory; the two builds use $CARGO_TARGET_DIR/x86 and $CARGO_TARGET_DIR/arm64 (default: inside the tree).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -n "${CARGO_TARGET_DIR:-}" ]; then B=$CARGO_TARGET_DIR; X="$B/x86"; A="$B/arm64"; else X=; A=; fi
echo "######## x86_64"; ( [ -n "$X" ] && export CARGO_TARGET_DIR=$X || unset CARGO_TARGET_DIR; "$HERE/build-kernel.sh" "$@" )
echo "######## aarch64"; ( [ -n "$A" ] && export CARGO_TARGET_DIR=$A || unset CARGO_TARGET_DIR; "$HERE/build-arm64.sh" "$@" )
echo "######## build-all: both kernels built"
