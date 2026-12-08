/* Memory map of the "qemu-virt" chip (QEMU `-M virt`, RAM at 0x80000000).  Sized like an ESP32-C3 (about 400 KB) so that
 * memory pressure shows up in the tests.  A chip file defines three regions and nothing else:
 *   KTEXT  executable, read-only at run time: kernel code + rodata   (ESP: flash XIP window or IRAM)
 *   UTEXT  executable, read-only: the embedded user-mode image, linked at ORIGIN(UTEXT) (utest/linker.ld includes this file too)
 *   RAM    read/write: .data .bss, boot stack (with PMP guard), kernel heap (which also hosts task stacks/arenas)
 * Boundaries should be multiples of the chip's PMP granularity (4 bytes on the ESP cores, to be confirmed per chip).
 * PSRAM: optional second RAM region (a chip without one declares LENGTH = 0).
 * LMA of .data: this map is RAM-only, so .data is loaded in place (no copy).  A flash chip needs `AT>` and a copy loop. */
MEMORY
{
  /* storage (BEGIN): KTEXT grew 128K -> 320K for the storage stack + its in-kernel self tests (the mock/test code is QEMU-only);
     UTEXT/RAM moved up by 192K, RAM size unchanged.  Board windows used by storage live at 0x80100000..0x803E0000 (above RAM end 0x80090000). */
  KTEXT (rx) : ORIGIN = 0x80000000, LENGTH = 320K
  UTEXT (rx) : ORIGIN = 0x80050000, LENGTH = 32K
  RAM   (rw) : ORIGIN = 0x80058000, LENGTH = 224K
  /* storage (END) */
  /* PSRAM stand-in for the `psram-sim` feature: a second RAM region (never used otherwise).  The storage board windows own
     0x80100000..0x803E0000 of the 4 MiB machine, so this region sits ABOVE it: 0x80400000, which needs `-m 8M` (merge fix). */
  PSRAM (rw) : ORIGIN = 0x80400000, LENGTH = 1M
}
