# NOR flash in Pomelo: how the pieces fit

```
 caller (bootloader / kernel / app)
   nor-part  : ESP partition table, A/B OTA (otadata), mandatory Verifier hook
   nor-log   : KV store + flat file layer (power-fail safe, wear levelled, bounded RAM)
        both written against  nor_core::NorFlash  (read / program / erase, bounds-checked)
   spi-nor   : SpiNor<B: SpiBus>  implements NorFlash          nor-sim: SimNor implements NorFlash AND SpiBus
   platform  : your SpiBus (ESP32 GP-SPI, Raspberry Pi SPI/QSPI, x86 SPI controller or bit-bang)
```
Use `nor_core::Region` (or `Table::open`) to hand a partition to nor-log: `Store::mount(region, Config{base: 0,
sectors: n, ..})`.  `&mut F` also implements `NorFlash`, so a flash can be lent to several users in turn.

## Implementing `SpiBus` (platform side)
`exec(Op)` is one chip-select assertion: opcode on one line, then the optional address (`addr_lines` lines, 3 or 4
bytes, MSB first), `dummy_clocks` clock cycles, then data on `data_lines` lines.  `delay_us` must really wait (it
drives the status polling; the driver's timeouts are sums of the delays it asked for).
* ESP32 RISC-V (C3/C6/H2): GP-SPI2 in "user command" mode maps 1:1 (cmd/addr/dummy/data phases, 1/2/4 lines).  The flash
  that holds the running firmware is accessed through the cache by SPI0/1; do not drive that same chip from
  `spi-nor` while code executes from it unless the code runs from IRAM and the cache is disabled around the access;
  use it for a second chip, or keep the bootloader/ROM path for the boot flash.  (Guidance, not tested on hardware.)
  riscv32imc has no atomics: all five crates build for `riscv32imc-unknown-none-elf` (checked); callers must serialise.
* Raspberry Pi / arm64 and x86: any controller that can do the phases above; a plain full-duplex SPI master can
  implement `Op` with single-line transfers only (set `Options::max_read = ReadKind::Fast`, no quad).
* Before handing the CPU to a ROM/boot ROM call `SpiNor::release()` (leaves 3-byte address mode).

## Boot / OTA flow (`nor-part`)
1. `Table::read(&mut flash, ParseOpts::default())` (validates MD5, overlaps, bounds, alignment, OTA slot numbering).
2. `Layout::from_table(&table, rollback)`.
3. `select_boot(&mut flash, &layout, &mut verifier)` -> `Boot`.  It rolls an unconfirmed image back, marks rejected
   images INVALID, falls back to factory.  A `Boot` only exists for a slot the verifier accepted.
4. Application, once healthy: `mark_valid`.
5. Update: `OtaWriter::begin(&layout, layout.next_update_slot(boot.slot().kind)?, len, Some(running))`, `write` chunks,
   `finish`, `verify_slot(..)` (-> `VerifiedSlot`), `set_boot(..)`.  Reboot.  `set_boot` is refused while the newest
   image is unconfirmed.
The verifier receives a read-only window on the slot; it must check length, hash and (if you have it) signature.
Anything it cannot check (I/O error) must be returned as `VerifyError::Io`, which aborts without marking the slot.

## Key-value / files (`nor-log`)
`Store::put/get/delete/batch`, `Fs::write/read/remove/list`.  Mount never writes; a first write after an unclean
shutdown may finish a GC.  `Store::audit()` recomputes the bookkeeping from flash (diagnostics, tests).
Size the store: one sector is the GC reserve; measured fill before `NoSpace` was 35 records of 68 bytes (2380 B) in 6
sectors of 512 (`(sectors-1) * (sector-16)` = 2480 B).  Near that limit every put triggers GC and relocates old data
(write amplification grows without bound as the live fraction approaches the limit); keep live data well below it.

## arm64 kernel glue (`glue/arm64_nor_blockdev.rs`)
Source only, not wired in (the kernel tree was not modified).  It was compiled and run against stand-ins for
`crate::drivers::BlockDev`, `errno`, `sync::Spinlock` and `phys_to_virt` (`nor-tests/tests/glue.rs`); it has NOT been
built inside the kernel.
* Read-only block device: `NorBlock` implements `BlockDev` with `writable() == false`, `write -> EROFS`,
  `raw_unaligned() == false`.  `register("mtdblock0", flash)` calls `drivers::register_disk`.  `fs/dev.rs` only allows
  raw writes for disks named `mmcblk*` that are `writable()`, so a NOR disk can never be raw-written through
  `/dev/<disk>` even by root.  Mount a read-only filesystem on it.
* `/dev/mtdN` raw erase/program/read: `NorMtd`, every call (not only `open`) goes through `require_rawio()`.  The kernel
  has no capability bits; its rule for raw/privacy-sensitive devices is `drivers::is_root()` (euid 0) plus a 0600 node.
  `require_rawio` is that rule and the single place to switch to a CAP_SYS_RAWIO-style check later.  Reads are gated as
  well because the array can contain keys and credentials.  Write opens need `O_WRONLY|O_RDWR` AND root.
* Wiring checklist (not done): `pub mod nor;` in `drivers/mod.rs`; path deps on `nor-core` and `spi-nor` in the kernel's
  Cargo.toml (zero external deps, no atomics, no `std`); a `SpiBus` for the Pi SPI block; create the `/dev/mtdN` nodes in
  `fs/dev.rs` next to the `CharDev::Blk` arm with root-only 0600 mode and an ioctl/`write` path calling `NorMtd`; swap
  the `Spinlock` for a sleeping lock around `NorMtd::erase/write` when one exists.
