/* Stage 2 is a flat binary loaded at 0x8000.  .bss sits at 0x10000 (outside the image) so it is not
 * part of the file; everything the real-mode thunk touches (bregs, GDT) is in .data below 64 KiB. */
OUTPUT_FORMAT(elf32-i386)
ENTRY(_start)
SECTIONS
{
    . = 0x8000;
    .text : { *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    ASSERT(. <= 0xFE00, "stage 2 does not fit 62 sectors")
    . = 0x10000;
    .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) }
    /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame*) }
}
