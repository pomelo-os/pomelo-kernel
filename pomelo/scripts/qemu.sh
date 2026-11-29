#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
# Run qemu-system-x86_64 from PATH, or from the unprivileged copy unpacked
# under ~/.local/qemu-root (see README).
# POMELO_ACCEL=kvm: run every guest under KVM with the host CPU model instead of
# software emulation (needs access to /dev/kvm, i.e. membership of group kvm).
# `-cpu max` in the arguments becomes `-cpu host`; nothing else changes.
if [ "${POMELO_ACCEL:-}" = kvm ]; then
    n=$#
    while [ "$n" -gt 0 ]; do
        a=$1; shift; n=$((n - 1))
        if [ "$a" = "-cpu" ] && [ "$n" -gt 0 ]; then
            b=$1; shift; n=$((n - 1))
            [ "$b" = max ] && b=host
            set -- "$@" "$a" "$b"
        else
            set -- "$@" "$a"
        fi
    done
    set -- "$@" -accel kvm
fi

if command -v qemu-system-x86_64 >/dev/null 2>&1; then
    exec qemu-system-x86_64 "$@"
fi
ROOT="${QEMU_ROOT:-$HOME/.local/qemu-root}"
if [ ! -x "$ROOT/usr/bin/qemu-system-x86_64" ]; then
    echo "qemu-system-x86_64 not found (install it, or set QEMU_ROOT)" >&2
    exit 127
fi
LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
QEMU_MODULE_DIR="$ROOT/usr/lib/x86_64-linux-gnu/qemu" \
    exec "$ROOT/usr/bin/qemu-system-x86_64" -L "$ROOT/usr/share/qemu" -L "$ROOT/usr/share/seabios" "$@"
