# Pomelo rv32: storage (block devices, NOR/OTA, SD/MMC, PFS)

Status: everything below was exercised on the host and on QEMU `virt` against models written by the same author.  **Nothing has run on an
ESP32-P4, a real SPI NOR chip or a real SD card.**  Two chip files are compile-checked only and flagged UNVERIFIED
(esp32/docs/ESP-UNVERIFIED.md, section 7).

## 1. What was added

| Where | What |
|---|---|
| `pomelo/rv32/stor/` (crate `pomelo-stor`, own workspace, `no_std` + `alloc`) | block layer, NOR/OTA glue, SD/eMMC adapters, mocks, PFS, shared self tests, P4 chip files |
| `pomelo/rv32/src/storage.rs` | kernel glue: mount table, open-file slots, permission checks, syscall hooks, QEMU model board |
| `pomelo/rv32/src/stor_ktest.rs` | runs `pomelo_stor::selftest` inside the kernel on QEMU |
| shared files (small, delimited by `storage (BEGIN/END)`) | `abi.rs`, `main.rs`, `task.rs`, `vfs.rs`, `syscall.rs`, `ktest.rs`, `Cargo.toml`, `chips/qemu-virt.x`, `utest/src/main.rs`, `tools/rv32-test.py` |

Layers: `BlockDev` trait (sector size, read/write/erase/flush, capacity, write-protect, wear) -> `Cached<D>` (bounded LRU, write-through by
default) -> `Registry` (at most 4 devices).  Devices: `NorBlk` (a flash region as a block device, sector = erase unit, per-unit erase counters),
`SdBlk` (SD over the `sd_proto::Host` trait, SPI mode through `SpiSdHost<S: Spi>`), `EmmcBlk` (over `emmc_proto::Host`), `RamDisk`.
`NorSystem` reads the ESP partition table (nor-part) and hands out regions; `OtaService` wraps nor-part's A/B writer with a verifier.
`BlkNor` turns any block device back into a `NorFlash` so PFS can run on an SD card.

## 2. The file system: PFS (own design; pomelofs not used)

pomelofs wants megabytes of heap (`CACHE_NODES` = 8192 x 4 KiB nodes, batches up to 8 MiB) against 16 MB of flash behind a ~200 KiB kernel
heap on QEMU; its mount path is not meant for flash with erase blocks.  Forcing it would have meant rewriting it.  PFS is a log-structured
design, 960 lines, see the header of `pfs.rs`:

* sectors start with a 32-byte header (magic, sequence, erase count, CRC, one-word retire marker); 16-byte-aligned records carry a CRC over header and payload;
* records CREATE / DATA / UNLINK / RENAME / TRUNC, newest wins; recovery = the state after some prefix of operations plus possibly the one in flight;
* rename is one record (atomic, replaces the target); all-or-nothing file replace = write `x.tmp`, rename over `x`;
* wear levelling: dynamic (open the free sector with the lowest erase count) plus static (GC always takes the oldest sector, moving cold data);
* a torn record ends the scan of its sector; the retire word is a single program that may tear harmlessly;
* mount refuses (`NotFound`) a partition without a PFS header, so a foreign partition is never adopted; `Pfs::format` is explicit and never called automatically on hardware;
* GC that finds corrupt live data drops the file system to read-only instead of guessing; a sequence-number wrap is refused.

Limits (4 KiB sectors, `page` = 512): names 1..31 bytes, flat namespace; capacity = (good sectors - 3) x (4096 - 32 - 528) = about 86 % of
the partition (16 MiB: 14.5 MB); file size bounded by free space and `max_extents` (12 bytes RAM per extent, one per <= 512 bytes written;
a full 16 MiB device needs about 350 KiB of RAM, fine for PSRAM, impossible in the 200 KiB kernel heap, hence the QEMU board uses a 256 KiB
partition with 512 extents).  Mount reads every used sector once.  Deleted data stays on flash until its sector is reused (no secure delete).
No ECC: a bit that rots later is detected by CRC (read returns EIO) and not repaired.

## 3. Syscalls and permissions

`/flash/NAME` (PFS on the `pomelo` partition), `/sd/NAME` (PFS on the SD card), `/dev/blkN` (raw).  Existing `open/read/write/close/unlink`
work on them; new: `SYS_RENAME` (40, same mount only, EXDEV otherwise), `SYS_STORCTL` (41: seek, fsync, erase, sector size/count, WP, wear),
`SYS_INFO` values 200..212 (file counts, free bytes, erase total, device count, kernel-stack high-water per operation).

| Object | Rule (cred-core: `class_bits`, `dac_extra`, `Cap::Fowner`) | Denial |
|---|---|---|
| `/dev/blkN` | root only (0600 root); a device with a mounted file system cannot be opened for writing | EACCES + audit `Denied` code 20; EBUSY; write-protected: EROFS |
| `/flash` directory | 0755 root: only root creates | EACCES + audit code 21 |
| `/sd` directory | 0777, non-root users limited to 4 files each | ENOSPC + audit `Limit` |
| file | owner/group/mode as created (0644); read/write checked per open | EACCES + audit code 23 |
| unlink / rename | owner or `CAP_FOWNER` | EPERM + audit code 22 |

Writes are buffered per open file (512 bytes); `fsync`/`STOR_FSYNC`, seek, read of the same file by another fd, rename/unlink and close flush
(close is best effort: the error cannot reach the caller).  Storage syscalls are not preemptible while they hold the lock (spinlock =
interrupts masked, plus the amo lock word on A builds): latency is one flash erase or SD write.  Kernel stacks are 3 KiB: the steady-state paths measured 1532 bytes at most
(open 1516, read 1012, write incl. GC 1532, unlink 1356, rename 1484, ctl 1056; includes the trap frame).  Board bring-up (partition table, two mounts)
needs far more, so it runs once on a temporary 48 KiB heap block with interrupts masked (`on_big_stack`).  The OTA service and the
nor-log KV test path measured about 52 KiB in the self tests; they are library code, not reachable from a syscall, and must get their
own big stack if a task ever calls them.

## 4. Verified on host and QEMU (models only)

Run: `pomelo/rv32/stor/test.sh` (host), `./run-rv32-tests.sh` (QEMU matrix: plain, smepmp, aext, imafc, psram, smp; merged-tree totals in docs/P4.md section 1: the storage tests run in every mode, 26 cases each; stack probe after merging with the P4 work: 1612 of 3072 bytes, limit asserted 2600).

* Block layer: LRU bounds, write-through/write-back, registry of 4 (5th refused), bounds, write-protect.
* NOR: real program (AND) / erase semantics in `RamNor` and `nor_sim`; wear counters of the block layer equal the chip model (56 = 56 erases for 60 writes); `spi-nor` command driver on a simulated W25Q; table/partitions as raw block devices.
* Power fail: the model cuts after exactly N programmed bytes (optionally tearing the last one).  PFS: 40 cuts at random steps of a 160-op workload, half torn (host scale 4: 160 cuts); 25 chained cuts under constant GC on 8 sectors; the recovered state always equals "some prefix of operations" (or prefix + the one in flight), and the recovered fs keeps working.  OTA: 25 cuts during an A/B update, every boot selects a complete verified image, the running slot is never touched.  The same PFS runs on the real `SpiNor<SimNor>` stack and on a mock SD card whose 512-byte write can tear.
* SD: `sd_proto::init` against a bus-level mock (SDSC and SDHC), multi-block I/O, injected CRC errors (retried, then reported), command timeouts, stuck busy, write protect; SPI-mode card model (CRC7/CRC16, tokens, dropped commands, rejected writes).  eMMC bring-up on emmc-proto's mock.
* PFS: create/read/write/overwrite/rename/truncate/unlink, full device (ENOSPC, nothing acknowledged is lost, unlink frees space), wear levelling with cold data (spread of per-sector erase counts <= 3 asserted; 8..9 observed on 16 sectors), fuzz (random bit flips and noise images with valid-looking headers: no panic, no hang, error or consistent mount).
* Kernel: the same self tests run in the kernel on QEMU (`ktest stor-*`, 18 lines) and U-mode tests through the real syscalls (`TEST stor-*`, 8 lines): roundtrip on /flash and /sd, rename, unlink, raw reads by root, non-root denials (EACCES/EPERM/ENOSPC, audit records), 700 overwrites that force GC inside the syscall, stack high-water.

## 5. Compile-only / not verified

* `dev/p4_sdhost.rs`, `dev/p4_spiflash.rs`: register layouts from memory, never run.  The SDHCI-style response layout is an assumption.
* Real SD cards: behaviour of a torn 512-byte write, busy times, CRC error rate, SPI-mode quirks, card-specific init: unknown.  The mocks encode the spec as the author reads it.
* Real NOR: erase/program time, status polling edge cases, write-enable latch, 4-byte addressing above 16 MB, QSPI.  The boot flash of the P4 is behind XIP/cache and cannot be written from this code.
* Timing: nothing measured on hardware; QEMU numbers are instruction counts.
* PSRAM: not used by this code (the QEMU board is RAM only); sizing for 32 MB PSRAM is arithmetic, not a test.
* SD cards are formatted with PFS, not FAT: a card written here is not readable elsewhere and vice versa.
* Concurrency: on one hart the `STOR` spinlock is the interrupt mask.  With feature `smp` / chip p4 (merged with the P4 work) it is safe by construction: every storage entry is a syscall, and every trap holds the recursive big kernel lock (docs/P4.md section 5) before `STOR` is taken (fixed order BKL -> STOR); `sync::Spinlock` is additionally a real amo lock on A builds.  The in-kernel self tests (`stor_ktest.rs`) use `pomelo-stor` directly on private RAM windows and run before user tasks start.  The QEMU smp mode passes all 26 storage cases on two harts, but no test drives storage syscalls from both harts at the same instant; that is untested.

## 6. Cost in the shared tree

* `chips/qemu-virt.x` and the P4 merge: the PSRAM stand-in region of the P4 work (psram-sim) moved from 0x80100000 to 0x80400000 because this work's board windows use 0x80100000..0x803E0000; the QEMU machine is `-m 8M` (rv32-test.py, run-qemu.sh).  The utest task ids of the storage tests are 27 (child) and 28 (root); 24..26 are the P4 FP/PSRAM/SMP programs.  KTEXT 128K -> 320K (the kernel text is now 313 KB with all self tests, mocks and the PFS code; the self tests dominate), UTEXT/RAM moved up by 192K, RAM size unchanged (224K, heap 209 KiB); `utest` constant `RAM_BASE` follows.  Real chips are not affected.
* Boot instruction count unchanged (13656 plain); user context switch bench 384 -> 386 instructions (+2, layout noise, not investigated).
* The storage hooks are `#[inline(never)]`: inlining them into `vfs::read` grew its frame and overflowed the 4 KiB boot stack of init.

## 7. Real-board checklist (ESP32-P4, 16 MB NOR, SD slot)

1. Read first, write nothing: `esptool.py --chip esp32p4 read_flash 0 0x1000000 backup-16MB.bin`; keep two copies; check the partition table at 0x8000 (`gen_esp32part.py`).
2. Never touch eFuse (no `espefuse` write, no secure-boot/flash-encryption settings): irreversible.
3. Use a separate partition for our image and data (the table used here: otadata 0xd000, ota_0 0x10000, ota_1 0x30000, `pomelo` type 0x40 at 0x50000; adjust to the real layout, nothing overlapping the bootloader at 0x2000 or the factory app).  Never point PFS at a partition that holds anything else; it refuses a foreign partition, do not defeat that.
4. Never auto-format.  `Pfs::format` only from an explicit, human-triggered path, on the dedicated partition.
5. First boot: mount read-only, `audit()` the file system, compare with the backup before enabling writes.
6. SD: start with a card you can lose; confirm CMD/response decoding on a logic analyzer or UART trace before trusting `p4_sdhost.rs`; confirm clocks, pin routing, pull-ups and power GPIO yourself, the driver does none of it.
7. Run the power-pull test on the board (unplug during a write loop, remount, `audit`), and the wear counters after: the models cannot find hardware-specific torn-write behaviour.
8. Measure real kernel stack use (`INFO_STOR_STACK_OP`) and PSRAM use of `max_extents` before raising the partition size.
