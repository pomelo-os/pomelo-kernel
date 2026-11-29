#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# Run qemu-system-aarch64 from PATH, or from the unprivileged copy unpacked
# under ~/.local/qemu-root (see docs/arm64.md, "Tooling").
# There is no KVM for aarch64 guests on an x86 host: always software emulation (TCG).
if command -v qemu-system-aarch64 >/dev/null 2>&1; then
    exec qemu-system-aarch64 "$@"
fi
ROOT="${QEMU_ROOT:-$HOME/.local/qemu-root}"
if [ ! -x "$ROOT/usr/bin/qemu-system-aarch64" ]; then
    echo "qemu-system-aarch64 not found (install qemu-system-arm, or see docs/arm64.md; QEMU_ROOT overrides the private copy)" >&2
    exit 127
fi
LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
QEMU_MODULE_DIR="$ROOT/usr/lib/x86_64-linux-gnu/qemu" \
    exec "$ROOT/usr/bin/qemu-system-aarch64" -L "$ROOT/usr/share/qemu" "$@"
