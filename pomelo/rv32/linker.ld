/* Pomelo rv32 kernel linker script.  The memory map is chips/<chip>.x (copied by build.rs to chip.x). */
INCLUDE chip.x
ENTRY(_start)
PROVIDE(__boot_stack_size = 4K);
SECTIONS
{
  .text : ALIGN(16) {
    __ktext_start = .;
    KEEP(*(.text.entry))
    *(.text .text.*)
    . = ALIGN(8);
    *(.rodata .rodata.* .srodata .srodata.*)
    . = ALIGN(16);
    __ktext_end = .;
  } > KTEXT
  .user_text : ALIGN(16) {
    __utext_start = .;
    KEEP(*(.user_text))
    . = ALIGN(16);
    __utext_end = .;
  } > UTEXT
  /* LMA of .data: in place (RAM-only maps, e.g. qemu-virt) unless the chip map defines __data_in_flash, in which case the initial
   * values are stored in the flash image right behind the user image and copied to RAM by boot.S (docs/P4.md). */
  .data : AT(DEFINED(__data_in_flash) ? ALIGN(__utext_end, 16) : ADDR(.data)) ALIGN(16) {
    __data_start = .;
    *(.data .data.* .sdata .sdata.*)
    . = ALIGN(16);
    __data_end = .;
  } > RAM
  .bss (NOLOAD) : ALIGN(16) {
    __bss_start = .;
    *(.bss .bss.* .sbss .sbss.* COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } > RAM
  /* Boot stack: a 32-byte NAPOT guard (locked PMP entry 0, no access for anyone) right below it. */
  .bootstack (NOLOAD) : ALIGN(32) {
    __stack_guard = .;
    . += 32;
    __stack_bottom = .;
    . += __boot_stack_size;
    __stack_top = .;
  } > RAM
  .heap (NOLOAD) : ALIGN(16) {
    __heap_start = .;
  } > RAM
  __heap_end = ORIGIN(RAM) + LENGTH(RAM);
  __data_lma = LOADADDR(.data);
  /* Optional second RAM (PSRAM): the chip map has a PSRAM region (possibly empty).  Handed to the heap as a second arena. */
  __psram_start = ORIGIN(PSRAM);
  __psram_end = ORIGIN(PSRAM) + LENGTH(PSRAM);
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
}
ASSERT(SIZEOF(.data) == 0 || 1, "")
ASSERT(__heap_end - __heap_start >= 32K, "RAM too small: less than 32 KiB of heap")
