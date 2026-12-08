#!/bin/bash
# Boot an rv32 kernel ELF on QEMU virt as an ESP32-C3-like core (RV32IMC, no A/F/D, no MMU).  Usage: run-qemu.sh ELF [extra qemu args]
# -icount shift=0,sleep=off deterministic instruction counts (minstret is exact) and idle time fast-forwarded.
elf=$1; shift
exec "${QEMU:-$HOME/.local/qemu-riscv/bin/qemu-system-riscv32}" -M virt -bios none -kernel "$elf" -nographic -m 8M -smp 1 \
  -cpu "${RV32_CPU:-rv32,a=false,f=false,d=false,zawrs=false,zfa=false,zfh=false,zfhmin=false,zcf=false,zcd=false,zve32f=false,mmu=false,c=true}" \
  -icount shift=0,sleep=off "$@"
