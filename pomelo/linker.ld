/* Pomelo kernel image layout.
 *
 * Physical load address: 1 MiB.  The tiny 32-bit boot stub runs at its
 * physical address; everything else is linked in the top 2 GiB
 * (KERNEL_VMA + phys) so the kernel code model can be used.
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start32)

KERNEL_VMA = 0xffffffff80000000;

PHDRS
{
    boot   PT_LOAD FLAGS(7);
    text   PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
    note   PT_NOTE FLAGS(4);
}

SECTIONS
{
    . = 0x100000;
    __kernel_phys_start = .;

    .note.pvh  : { KEEP(*(.note.pvh)) } :boot :note
    .note.pomelo : { KEEP(*(.note.pomelo)) } :boot :note
    .boot.text : { KEEP(*(.boot.text)) } :boot
    .boot.data : ALIGN(4096) { KEEP(*(.boot.data)) } :boot
    /* 32 KiB for a legacy ISA DMA controller (Sound Blaster 16): below 16 MiB and 64 KiB aligned when the image is
     * loaded at 1 MiB, which a loader that relocates it does not give; phys.rs checks. */
    .isadma : ALIGN(65536) { __isadma_start = .; BYTE(0); . += 32767; __isadma_end = .; } :boot

    . = ALIGN(4096);
    . += KERNEL_VMA;

    .text : AT(ADDR(.text) - KERNEL_VMA)
    {
        __text_start = .;
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    .rodata : AT(ADDR(.rodata) - KERNEL_VMA)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        *(.got .got.*)
    } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    .data : AT(ADDR(.data) - KERNEL_VMA)
    {
        __data_start = .;
        *(.data .data.*)
    } :data

    .bss : AT(ADDR(.bss) - KERNEL_VMA)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        /* One unmapped page below the boot/kernel stack: overflow => #DF, not corruption. */
        . = ALIGN(4096);
        __stack_guard = .;
        . += 4096;
        KEEP(*(.kstack))
        . = ALIGN(4096);
        __bss_end = .;
    } :data

    __kernel_end = .;

    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note.GNU-stack) *(.note.gnu.*) }
}
