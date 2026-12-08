/* U-mode test image: everything (code + rodata) goes to UTEXT of the chip map; no writable statics are allowed
 * (tasks only get a stack and an arena; a second task running the same text would otherwise share them). */
INCLUDE chip.x
ENTRY(_start)
SECTIONS
{
  .text ORIGIN(UTEXT) : {
    KEEP(*(.text.entry))
    *(.text .text.*)
    . = ALIGN(4);
    *(.rodata .rodata.* .srodata .srodata.*)
  } > UTEXT
  .data (NOLOAD) : { *(.data .data.* .sdata .sdata.*) } > RAM
  .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.* COMMON) } > RAM
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
}
ASSERT(SIZEOF(.data) + SIZEOF(.bss) == 0, "user image must not have writable statics")
