/* Memory map of the "qemu-virt" chip (QEMU `-M virt`, RAM at 0x80000000).  Sized like an ESP32-C3 (about 400 KB) so that
 * memory pressure shows up in the tests.  A chip file defines three regions and nothing else:
 *   KTEXT  executable, read-only at run time: kernel code + rodata   (ESP: flash XIP window or IRAM)
 *   UTEXT  executable, read-only: the embedded user-mode image, linked at ORIGIN(UTEXT) (utest/linker.ld includes this file too)
 *   RAM    read/write: .data .bss, boot stack (with PMP guard), kernel heap (which also hosts task stacks/arenas)
 * Boundaries should be multiples of the chip's PMP granularity (4 bytes on the ESP cores, to be confirmed per chip).
 * LMA of .data: this map is RAM-only, so .data is loaded in place (no copy).  A flash chip needs `AT>` and a copy loop. */
MEMORY
{
  KTEXT (rx) : ORIGIN = 0x80000000, LENGTH = 128K
  UTEXT (rx) : ORIGIN = 0x80020000, LENGTH = 32K
  RAM   (rw) : ORIGIN = 0x80028000, LENGTH = 224K
}
