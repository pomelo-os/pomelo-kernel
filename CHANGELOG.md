# Changelog

All results below were obtained on QEMU or on the host. Nothing was run on real hardware.
Dates are the dates the work was merged into this tree. Verified = re-run by the maintainer on the merged tree; "compile-checked" = builds, never executed.

## 2026-12-08

### Added
* **RISC-V / ESP32-P4** (`pomelo/rv32`, `docs/P4.md`): chip abstraction (UART, tick timer, interrupt controller), `p4` chip linker file and image build, lazy F-extension state save, dual-core SMP (big kernel lock, IPI, per-hart PMP), PSRAM allocation policy (kernel structures in SRAM, task arenas may use PSRAM). Fixes a real bug: `trap_entry` clobbered `t0`/`t1` before saving them.
* **RV32 storage** (`pomelo/rv32/stor`, `docs/RV32-STORAGE.md`): block-device layer with bounded LRU cache, SPI-NOR as block device (wear counters, partition table, A/B OTA), SD/MMC over `sd-proto`/`emmc-proto` (including SPI mode), PFS (log-structured file system: CRC per record, atomic rename, wear levelling), `/flash`, `/sd`, `/dev/blkN`, `SYS_RENAME`, `SYS_STORCTL`. Raw devices root only; non-root denial is tested and audited.
* **`jpeg-dec`**: baseline Huffman JPEG, integer-only, no alloc, no unsafe, row-streaming output (Gray8/RGB565/RGB888).
* **`h264-dec`**: H.264 Baseline/CAVLC I and P slices with deblocking, no alloc, no unsafe.
* **ARM64 hardening and drivers**: kernel KASLR (PIE, 26 bits) and kernel stack guard pages (group m37), assembly-level kernel PAC/BTI (`kprot`), Spectre v1/v2/BHB mitigations (`spec`), MTE detection, non-root denial tests for driver nodes (m34), more hardening tests (m35, m36). `/proc/hardening` lists what is still missing.
* **Lock scalability analysis** (`docs/lock-scaling/`): lock inventory and measurements, with a ranked improvement plan (analysis only, no kernel change).
* **x86** (compile-checked only, never booted): huge-page-lite for anonymous memory (512 contiguous 4 KiB frames, not real 2 MiB mappings), `MADV_HUGEPAGE`/`NOHUGEPAGE`/`FREE`, file-mapping readahead window up to 1 MiB, `move_pages` query, `/sys/kernel/mm/transparent_hugepage/*`; synthetic benchmarks in `pomelo/user-tests/` (`gemvbench.c`, `kvarena.c`, `thp_madvise_test.c`).
* `README.md`, `CHANGELOG.md`, `docs/INTEGRATION-TEST-2026-12-08.md`.

### Lock work (measured on QEMU TCG, ARM64 instruction counts with `-icount shift=0`)
* **ARM64 path resolution without heap allocations** (`fs::walk`/`resolve` rewritten around a `Walker`; `Arc<str>` cwd/root; stack I/O buffers; mount lookup without the mount-table lock for directories that are not mount points): `openat+close` 5667 -> 3822 instructions (-33%), `stat` 4708 -> 2672 (-43%); heap allocations per `openat+close` 14 -> 3, per `stat` 11 -> 0. Verified against the old resolver on 120,072 random paths with 0 differences.
* **ARM64 per-CPU free-block cache** in front of the global heap (`mm/shared`, `heap.pcpu=0` switches it off, `/proc/heapstat`): global heap lock acquisitions per `openat+close` 28 -> 0, per `stat` 22 -> 0, per `fork` 50 -> 16; `pomelo/src/mm/heap.rs` is not edited (a build script derives the heap module, so the ARM64 build now needs a host `cc`).
* Low-risk items: announced-waiter count so `fs::notify()` skips its lock with no pollers; per-CPU syscall and switch counters.
* Other syscalls move by about +-2% (inside noise); boot time unchanged (61.73 -> 61.84 ms instruction-count). With QEMU's ~350k exceptions/s ceiling the multi-CPU scaling is mostly hidden: `open` on 4 CPUs went 1.19x -> about 2.04x scaling in the benchmark but wall-clock results carry 5-15% layout noise. Not attempted: narrowing the address-space lock (`Mm.inner`), per-CPU run queues.
* **x86**: ten more system calls bypass the big kernel lock (`uname`, `clock_getres`, `getrlimit`, `getresuid`/`getresgid`, `getpgid(0)`, `getsid`, `set_tid_address`, `umask`, `set_robust_list`; `fastoff` switches each off). Verified by KVM boot at smp 1/2/4 and a 4-thread test; **no performance number was measured** and the common calls (`open`, `stat`, `mmap`, `clone`, `poll`) still take the big lock. Analysis: `docs/lock-scaling/X86-BKL.md`.

### Changed
* ARM64: `mmap`/`munmap` and `pwrite` fast paths (W^X tag no longer grows `Vma`; cached maximum file size); physical-frame initialisation sets whole words (about 5.7 ms less in instruction-count boot time, offsetting KASLR cost).
* ARM64 TCP: fixed a race in `passive_open` (half-open slot reserved atomically).
* RV32 QEMU test machine: memory raised from 4M to 8M; kernel text region 320K; PSRAM stand-in moved to `0x80400000`.

### Verified results
* ARM64: 80 user-level cases (3683 checks), 19 boot cases, 9 Cortex-A53 cases. Known: network DoS test (m30) fails about 3% of runs under load.
* RV32: 486/486 cases (plain 77, smepmp 76, aext 76, imafc 79, psram 80, smp 87, p4-image 11); host tests: nor-flash 50, sd-proto 35, emmc-proto 16, esp32 93, stor 31, jpeg-dec 14, h264-dec 15; cross-check 85/85.
* Performance (QEMU TCG, ARM64): system calls within about 3% of the pre-hardening baseline in instruction count; boot wall-clock unchanged (84.9 ms vs 84.7 ms median).

### Known limits
* ESP32-P4 register addresses and memory map are from memory (UNVERIFIED); there is no flashable P4 image (`esp-mkimage` lacks the user-image segment).
* RV32 storage is single-hart by design; no test drives storage syscalls from both harts at once.
* `h264-dec` is checked only against a self-written test encoder; real streams and conformance suites are untested.
* No tokens/second measurement exists.

## 2026-12-07

### Added
* ARM64 drivers: WiFi (incl. 5 GHz channels), Bluetooth HCI, touch, GPS (NMEA), NTFS read-only, FUSE/sshfs, IR decode, eMMC, SD, I2C, as protocol crates plus kernel glue and tests.
* ARM64 security: capability model (`cred-core`), audit ring, mount flags, rlimits, network DoS limits (`netlimit`: SYN cookies, RFC 5961, ARP/ICMP limits), PAN/BTI/PAC for user space, init protection, ChaCha20 DRBG.
* RISC-V no-MMU RV32 kernel (PMP isolation), `esp32/` chip support crates, `nor-flash/` (SPI-NOR, power-fail-safe log, OTA).
* Build and test infrastructure: `build-arm64.sh`, `run-arm64-tests.sh`, `build-rv32.sh`, `run-rv32-tests.sh`, `make-patch.sh`, `apply-patch.sh`, `tools/cross-check.sh`.

## Earlier

Earlier x86_64 and aarch64 work (boot, memory management, SMP, file systems, networking, drivers, Windows and macOS compatibility layers) is described in the project status report and is not itemised here.
