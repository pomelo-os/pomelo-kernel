/* SPDX-License-Identifier: GPL-2.0-only
 * Pomelo RV32 kernel linker script for ESP32-C3.
 * Confidence: memory map High; reserved-top size Medium.  FROM MEMORY, NOT CHECKED ON HARDWARE: see docs/ESP-UNVERIFIED.md.
 *
 * Image model: the ESP-IDF second-stage bootloader reads the app image written by `esp-mkimage image` and
 *   - maps the DROM/IROM segments from flash (XIP) at their link addresses (64 KiB page granularity),
 *   - copies the IRAM / DRAM segments straight to RAM at their link addresses.
 * Therefore NOTHING needs to be copied by the kernel start-up code: .iram.* and .data are already in place when `_start`
 * runs.  Only .bss (NOLOAD, not stored in the image) must be zeroed by the kernel: __bss_start .. __bss_end.
 *
 * IRAM 0x40380000 and DRAM 0x3FC80000 are two views of the same 384 KiB SRAM (DRAM = IRAM - 0x700000). The first 16 KiB at 0x4037C000 is the flash cache and is not listed. The kernel's IRAM region is 128 KiB (0x40380000..0x403A0000) and so shadows DRAM 0x3FC80000..0x3FCA0000, which is therefore NOT listed as DRAM.
 *
 * Why the 0x20: a flash-mapped segment must satisfy file_offset % 64K == vaddr % 64K, and the first segment's data starts at
 * image offset 0x20 (24 byte header + 8 byte segment header); linking at 0x...20 avoids a 64 KiB filler segment.
 * Section naming for the kernel:
 *   .flash.appdesc   esp_app_desc_t (esp_boot::image::AppDesc), first thing in DROM, ends up at image offset 0x20
 *   .text/.rodata    flash (XIP)
 *   .vectors         IRAM, 256 byte aligned (mtvec)
 *   .iram.text       interrupt handlers, flash-driver code that must run while the flash cache is off
 *   .data/.bss       DRAM
 */
OUTPUT_ARCH(riscv)
ENTRY(_start)

MEMORY
{
  DROM (r)   : ORIGIN = 0x3C000020, LENGTH = 0x7FFFE0
  IROM (rx)  : ORIGIN = 0x42000020, LENGTH = 0x7FFFE0
  IRAM (rwx) : ORIGIN = 0x40380000, LENGTH = 0x20000
  DRAM (rw)  : ORIGIN = 0x3FCA0000, LENGTH = 0x30000
}

/* Top of SRAM still used by the bootloader until the app takes over; the kernel may reclaim it after boot. */
__bootloader_reserved_start = 0x3FCD0000;
__bootloader_reserved_end   = 0x3FCD0000 + 0x10000;

SECTIONS
{
  .flash.appdesc : ALIGN(4)
  {
    KEEP(*(.flash.appdesc))
  } > DROM

  .rodata : ALIGN(4)
  {
    _rodata_start = .;
    *(.rodata .rodata.*)
    *(.srodata .srodata.*)
    . = ALIGN(4);
    _rodata_end = .;
  } > DROM

  .text : ALIGN(4)
  {
    _text_start = .;
    KEEP(*(.text.init))
    *(.text .text.*)
    . = ALIGN(4);
    _text_end = .;
  } > IROM

  .vectors : ALIGN(256)
  {
    _vector_table = .;
    KEEP(*(.vectors))
    . = ALIGN(4);
  } > IRAM

  .iram.text : ALIGN(4)
  {
    _iram_text_start = .;
    *(.iram.text .iram.text.*)
    . = ALIGN(4);
    _iram_text_end = .;
  } > IRAM

  /* Initialised data lives in DRAM and is loaded there by the bootloader (no copy needed). */
  .data : ALIGN(4)
  {
    _data_start = .;
    *(.data .data.*)
    . = ALIGN(8);
    __global_pointer$ = . + 0x800;
    *(.sdata .sdata.*)
    . = ALIGN(4);
    _data_end = .;
  } > DRAM

  .bss (NOLOAD) : ALIGN(16)
  {
    __bss_start = .;
    *(.sbss .sbss.*)
    *(.bss .bss.*)
    *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } > DRAM

  /* Boot stack at the top of the usable DRAM, heap in between. */
  _stack_size = 0x2000;
  _heap_start = ALIGN(16);
  _stack_top  = ORIGIN(DRAM) + LENGTH(DRAM);
  _stack_start = _stack_top - _stack_size;
  _heap_end   = _stack_start;

  /DISCARD/ : {
    *(.eh_frame .eh_frame_hdr .comment .riscv.attributes)
  }
}

ASSERT(_heap_start < _heap_end, "DRAM full: no room left for heap before the boot stack")
ASSERT(_vector_table % 256 == 0, "mtvec base must be 256-byte aligned")
