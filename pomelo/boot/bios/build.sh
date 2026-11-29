#!/bin/sh
# Build the BIOS boot code: build/bios/{mbr.bin,stage2.bin}.  Needs only host gcc (-m32) and binutils.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../build/bios}
mkdir -p "$out"
CFLAGS="-m32 -ffreestanding -fno-pic -fno-pie -fno-stack-protector -mno-sse -mno-mmx -mgeneral-regs-only \
 -fcf-protection=none -fno-asynchronous-unwind-tables -Os -Wall -Wextra -nostdlib"
as --32 -o "$out/mbr.o" "$here/mbr.S"
ld -m elf_i386 -Ttext 0x7c00 --oformat binary -o "$out/mbr.bin" "$out/mbr.o"
[ "$(wc -c < "$out/mbr.bin")" -eq 446 ] || { echo "mbr.bin must be 446 bytes" >&2; exit 1; }
as --32 -o "$out/stage2s.o" "$here/stage2.S"
gcc $CFLAGS -c "$here/stage2.c" -o "$out/stage2c.o"
ld -m elf_i386 -T "$here/stage2.ld" -o "$out/stage2.elf" "$out/stage2s.o" "$out/stage2c.o"
objcopy -O binary "$out/stage2.elf" "$out/stage2.bin"
# pad to whole sectors
sz=$(wc -c < "$out/stage2.bin"); pad=$(( (512 - sz % 512) % 512 ))
[ "$pad" -eq 0 ] || dd if=/dev/zero bs=1 count=$pad >> "$out/stage2.bin" 2>/dev/null
echo "bios: mbr 446 bytes, stage2 $(wc -c < "$out/stage2.bin") bytes"
