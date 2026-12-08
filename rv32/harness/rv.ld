ENTRY(_start)
MEMORY { RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 30M }
SECTIONS {
  . = ORIGIN(RAM);
  .text : { KEEP(*(.text._start)) *(.text .text.*) } > RAM
  .rodata : { *(.rodata .rodata.*) *(.srodata .srodata.*) } > RAM
  .data : { *(.data .data.*) *(.sdata .sdata.*) } > RAM
  .bss : { *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) } > RAM
  /DISCARD/ : { *(.eh_frame*) *(.comment) *(.riscv.attributes) }
}
