/* Memory map of the "p4" chip: ESP32-P4 (dual-core RV32IMAFC HP, 768 KiB HP L2 SRAM, external 16 MB SPI NOR + 32 MB PSRAM).
 * *** EVERY ADDRESS HERE IS FROM THE AUTHOR'S MEMORY, UNVERIFIED, NEVER RUN ON HARDWARE (see esp32/docs/ESP-UNVERIFIED.md, item P4/Kernel*). ***
 * It follows esp32/ld/esp32p4.ld (same author, same beliefs) so that both stay consistent.
 *
 *   KTEXT  kernel code + rodata: executed in place from the flash cache window (XIP).  Needs the 2nd-stage bootloader (or ROM) to map
 *          the flash pages of the image there before `_start` runs.  0x20 = image header offset (64 KiB page rule, see esp32p4.ld).
 *   UTEXT  embedded U-mode image, also XIP; PMP grants R-X on this window.
 *   RAM    HP L2 SRAM (unified I/D at 0x4FF0_0000, 768 KiB).  Only the lower 640 KiB are ours: the top 128 KiB (0x4FFA_0000..) are left to the
 *          bootloader/ROM data (esp32p4.ld: __bootloader_reserved_*), reclaimable once the boot path is verified.
 *   PSRAM  external RAM window (32 MiB) as seen after the cache/MMU maps it.  Not mapped by this kernel: chip::psram() probes it and only
 *          hands it to the heap when a read/write pattern test works at both ends of the window.
 * .data: its load address is in flash behind the user image (`__data_in_flash`), boot.S copies it into RAM (a no-op if the bootloader
 * already loaded the segment at its link address, i.e. LMA == VMA: then the copy is skipped).  .bss is zeroed by boot.S.
 */
__data_in_flash = 1;
MEMORY
{
  KTEXT (rx) : ORIGIN = 0x40000020, LENGTH = 0x1FFFE0      /* 2 MiB flash window - 0x20 */
  UTEXT (rx) : ORIGIN = 0x40200000, LENGTH = 64K           /* the embedded user image (utest is ~14 KiB) */
  RAM   (rw) : ORIGIN = 0x4FF00000, LENGTH = 640K
  PSRAM (rw) : ORIGIN = 0x48000000, LENGTH = 32M
}
