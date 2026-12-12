/* Raspberry Pi 1 / Zero: the firmware loads kernel.img at 0x8000 and jumps there in ARM state, supervisor mode. */
ENTRY(_start)
/* One loadable segment from 0x8000 (flags RWX: phase 0 has no W^X yet); without it lld adds a read-only segment for the ELF headers at 0. */
PHDRS { image PT_LOAD FLAGS(7); }
SECTIONS
{
    . = 0x8000;
    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } :image
    .rodata : ALIGN(4) { *(.rodata .rodata.*) } :image
    .data : ALIGN(4) { *(.data .data.*) } :image
    .bss : ALIGN(16384) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :image
    . = ALIGN(16);
    . += 0x10000;          /* 64 KiB supervisor stack */
    __stack_top = .;
    . += 0x1000;
    __und_stack_top = .;
    . += 0x1000;
    __abt_stack_top = .;
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) }
}
