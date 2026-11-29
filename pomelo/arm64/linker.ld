/* SPDX-License-Identifier: GPL-2.0-only */
/* Pomelo aarch64 kernel image.  Linked in the high half (TTBR1); loaded anywhere in RAM on a 2 MiB boundary.
 * tools/arm64-mkimage.py turns the ELF into the flat Linux arm64 "Image" QEMU's virt loader takes. */
ENTRY(_start)

KERNEL_VMA = 0xffffffff80000000;

PHDRS {
    text   PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
}

SECTIONS {
    . = KERNEL_VMA;
    __kernel_start = .;

    .text : {
        KEEP(*(.text.head))
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    .rodata : {
        *(.rodata .rodata.*)
    } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    .data : {
        *(.data .data.*)
        *(.got .got.*)
        . = ALIGN(16);
    } :data
    __data_end = .;

    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    } :data
    __kernel_end = .;

    __image_size = __kernel_end - __kernel_start;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.ARM.exidx*)
    }
}
