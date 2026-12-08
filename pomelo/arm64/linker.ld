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
        . = ALIGN(4096);                /* page 0: Image header, PE headers, primary_entry; .text of the PE file starts at 0x1000 */
        KEEP(*(.text.efi))
        /* The mem* routines in one block that cannot straddle a page: QEMU's TCG does not chain translation blocks across a page
         * boundary, so a copy loop that happens to sit on one runs about twice as slow (the 6 MiB initramfs unpack alone took +12 ms
         * in some builds).  Harmless on real hardware. */
        . = ALIGN(1024);
        *(.text.memcpy .text.memmove .text.memset .text.memcmp .text.bcmp)
        . = ALIGN(1024);
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    .rodata : {
        *(.rodata .rodata.*)
        /* Pointer-bearing constants (vtables, &str tables, GOT): relocated by boot.S while the early RWX mapping is
         * live, read-only afterwards (they sit before __rodata_end, which mm::paging maps R). */
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata
    /* The PIE's dynamic bits: only .rela.dyn is used (boot.S applies it); the rest is there because the linker makes it. */
    .dynsym   : { *(.dynsym) } :rodata
    .dynstr   : { *(.dynstr) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash     : { *(.hash) } :rodata
    .dynamic  : { *(.dynamic) } :rodata
    .rela.dyn : { __rela_start = .; *(.rela.dyn) __rela_end = .; } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    .data : {
        *(.data .data.*)
        . = ALIGN(4096);                /* file-backed part ends on a page: PE SizeOfRawData */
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

    /* PE/COFF section table of the EFI stub (boot.S): offsets from the start of the image */
    __pe_text_size   = __text_end - __kernel_start - 0x1000;
    __pe_rodata      = __text_end - __kernel_start;
    __pe_rodata_size = __rodata_end - __text_end;
    __pe_data        = __rodata_end - __kernel_start;
    __pe_data_size   = __data_end - __rodata_end;
    __pe_data_vsize  = __kernel_end - __rodata_end;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.ARM.exidx*)
    }
}
