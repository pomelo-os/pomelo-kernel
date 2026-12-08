#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Turn the aarch64 kernel ELF into the flat Linux arm64 "Image" that QEMU's virt loader (-kernel) takes.

usage: arm64-mkimage.py <kernel.elf> <Image>

The PT_LOAD segments are laid out by virtual address, starting at the lowest one (the Image header that
arm64/src/boot.S puts first).  .bss is not written: the header's image_size field (filled in by the linker)
tells the loader how much memory the kernel needs.  No objcopy / cross binutils required.
"""
import struct
import sys


def main():
    src, dst = sys.argv[1], sys.argv[2]
    elf = open(src, "rb").read()
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        sys.exit(f"{src}: not a little-endian ELF64 file")
    machine = struct.unpack_from("<H", elf, 18)[0]
    if machine != 183:
        sys.exit(f"{src}: not an aarch64 ELF (e_machine {machine})")
    phoff, = struct.unpack_from("<Q", elf, 32)
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    segs = []
    for i in range(phnum):
        p_type, _flags, off, vaddr, _paddr, filesz, memsz, _align = struct.unpack_from("<IIQQQQQQ", elf, phoff + i * phentsize)
        if p_type == 1 and memsz:
            segs.append((vaddr, off, filesz, memsz))
    if not segs:
        sys.exit(f"{src}: no loadable segments")
    segs.sort()
    base = segs[0][0]
    image = bytearray()
    for vaddr, off, filesz, _memsz in segs:
        if not filesz:
            continue
        pos = vaddr - base
        if pos < len(image):
            sys.exit(f"{src}: overlapping segments")
        image += bytes(pos - len(image))
        image += elf[off:off + filesz]
    end = max(v + m for v, _o, _f, m in segs) - base
    # Sanity: the header the boot protocol wants.
    if image[56:60] != b"ARM\x64":
        sys.exit(f"{src}: no arm64 Image header at the start of the first segment")
    text_offset, image_size, flags = struct.unpack_from("<QQQ", image, 8)
    if image_size != end:
        sys.exit(f"{src}: header image_size {image_size:#x} != memory size of the segments {end:#x}")
    open(dst, "wb").write(image)
    print(f"{dst}: {len(image)} bytes on disk, {image_size} in memory, text_offset {text_offset:#x}, flags {flags:#x}")


if __name__ == "__main__":
    main()
