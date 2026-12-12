OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS {
  . = 0x80200000;            /* OpenSBI jumps here in S-mode on QEMU virt */
  .text : { KEEP(*(.text.boot)) *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .data : { *(.data .data.*) *(.sdata .sdata.*) }
  .bss : ALIGN(16) { __bss_start = .; *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON) __bss_end = .; }
  . = ALIGN(4096);
  __stack_bottom = .;
  . += 64K;
  __stack_top = .;
  /DISCARD/ : { *(.eh_frame*) *(.comment) }
}
