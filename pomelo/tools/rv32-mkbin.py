#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""ELF32 (little endian, RISC-V) -> flat binary of its PT_LOAD segments, starting at the lowest LMA.  Used for the U-mode test image
(GNU objcopy of this host does not know riscv32).  Usage: rv32-mkbin.py in.elf out.bin  -> prints "base=0x... size=N"."""
import struct, sys

def main():
    d = open(sys.argv[1], 'rb').read()
    assert d[:4] == b'\x7fELF' and d[4] == 1 and d[5] == 1, "not an ELF32 LE file"
    e_phoff, = struct.unpack_from('<I', d, 0x1c)
    e_phentsize, e_phnum = struct.unpack_from('<HH', d, 0x2a)
    segs = []
    for i in range(e_phnum):
        p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from('<8I', d, e_phoff + i * e_phentsize)
        if p_type == 1 and p_filesz:
            segs.append((p_paddr, d[p_off:p_off + p_filesz]))
        elif p_type == 1 and p_memsz:
            sys.exit("%s: PT_LOAD with bss only: user image must have no writable statics" % sys.argv[1])
    if not segs:
        sys.exit("no loadable segments")
    segs.sort()
    base = segs[0][0]
    out = bytearray()
    for a, b in segs:
        out += b'\0' * (a - base - len(out))
        out += b
    out += b'\0' * (-len(out) % 16)
    open(sys.argv[2], 'wb').write(out)
    print("base=%#x size=%d" % (base, len(out)))

main()
