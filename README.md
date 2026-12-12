# Pomelo

Pomelo is an operating system kernel written from scratch in Rust (`no_std`, edition 2024), with a Linux system-call ABI on
x86_64 and aarch64, and a small no-MMU kernel for RISC-V microcontrollers (ESP32-C3/C5/C6/P4 class).

> **Status: everything here is verified only on QEMU (x86 on QEMU/KVM, ARM64 and RISC-V on QEMU TCG) or on the host.
> Nothing has been run on real hardware.** Treat it as research code. Known gaps are listed under *Not done*.

這是一個以 Rust 從零撰寫的作業系統核心:x86_64 與 aarch64 相容 Linux 系統呼叫 ABI,另有給 RISC-V 微控制器(ESP32 系列)用的無 MMU 小核心。
**所有結果只在 QEMU 或主機端驗證,沒有任何真機驗證。** 請當作研究用程式碼。

## What is in this repository

| Part | Where | State |
|---|---|---|
| x86_64 kernel (Linux ABI, SMP, ext4/FAT/NTFS, PomeloFS, IOMMU, TPM 2.0 ...) | `pomelo/src` | Builds. This tree is a snapshot **without** the x86 test suite and userland (see `BUILD.md`, "Not included"); the 2026-12-08 x86 changes were only compile-checked |
| aarch64 kernel (user mode, networking, drivers, hardening) | `pomelo/arm64` | QEMU: 80 user-level cases (3683 checks), 19 boot cases, 9 Cortex-A53 cases |
| ARMv6 32-bit boot test (Raspberry Pi 1 class, BCM2835), phase 0: serial, mailbox, timer, exceptions, MMU and caches; no processes | `pomelo/arm32`, `docs/ARM32.md` | QEMU `raspi1ap`: 10 checks x 6 runs; **never on a board** |
| arm64 on a Raspberry Pi 3 (B, B+, Zero 2 W): kernel + HDMI text console of the boot log, SD package `make-pi3-package.sh`, `docs/ARM64-PI3-SD.md` | `pomelo/arm64` | QEMU `raspi3b`: virt 19/19, packaged kernel boots to `/init`; **never on a board** |
| RV32 no-MMU kernel (PMP isolation) incl. ESP32-P4 bring-up, SMP, FPU, PSRAM policy | `pomelo/rv32` | QEMU `virt`: 486 cases in 7 modes. P4 register addresses are **unverified** |
| RV32 storage stack (block layer, NOR/OTA, SD/MMC, PFS file system) | `pomelo/rv32/stor`, `nor-flash` | Against mocks and simulators only |
| `jpeg-dec`, `h264-dec` (no_std, integer-only decoders) | top level | Host tests and fuzzing. `h264-dec` is Baseline/CAVLC only and **not conformance tested** |
| Protocol and filesystem crates (`fuse-proto`, `sd-proto`, `emmc-proto`, `nmea`, `ir-decode`, `bt-hci`, `i2c-core`, `touch-proto`, `wifi-fullmac`, `ntfs-ro`, `squashfs-ro`, `pomelofs`, `tpm2`, `cred-core`, `netlimit` ...) | top level | Host tests per crate |
| ESP32 register maps, drivers, image tools | `esp32` | Host tests; about 70 register items are marked UNVERIFIED (`esp32/docs/ESP-UNVERIFIED.md`) |

## Build and test

Toolchain: Rust 1.99.0 stable, offline cargo. Details, targets and the exact package list are in [`BUILD.md`](BUILD.md) and [`BUILD-rv32.md`](BUILD-rv32.md).

```sh
./build-kernel.sh            # x86_64 kernel
./build-arm64.sh             # aarch64 kernel -> out/arm64/Image
./build-arm32.sh             # ARMv6 boot test (Pi 1 class) -> out/arm32/kernel.img
./build-rv32.sh              # RV32 kernel (add: --chip p4 --target riscv32imafc)

./run-arm64-tests.sh all     # needs qemu-system-aarch64
./run-arm32-tests.sh         # needs qemu-system-arm
./run-rv32-tests.sh          # needs qemu-system-riscv32
(cd jpeg-dec && cargo test --release --offline)
tools/cross-check.sh         # every standalone crate for riscv32/aarch64/x86_64
```

ARM64 user-level tests: rebuild the test program first (it does not track included files) and keep parallelism at 3 or below
(the network DoS tests are load sensitive):

```sh
touch pomelo/arm64/utest/ktest.rs && pomelo/tools/arm64-build-utest.sh ktest
python3 -I pomelo/tools/arm64-user-test.py --image out/arm64/Image --jobs 3
```

## Design notes

* **Security first.** Capability model with a shared credential crate, audit ring, mount flags, rlimits, W^X everywhere,
  ASLR and kernel KASLR, kernel stack guard pages, PAC/BTI (assembly level), Spectre v1/v2 mitigations, SYN cookies and
  RFC 5961 handling, per-device node permissions (non-root denial is tested). `/proc/hardening` lists honestly what is **not** done.
* **Small trusted base.** The ARM64 and RV32 kernels have no crates.io dependencies. The x86 kernel depends only on `smoltcp`.
* **Locking.** The x86 kernel still serialises most system calls and all traps through one big kernel lock (BKL); the aarch64 kernel has per-subsystem locks, but its global heap lock is the next bottleneck. Lessons: every new subsystem must state in its module header which lock protects which data and the lock order, and must not rely on an outer big lock implicitly; lock-free fast paths (`pomelo/src/syscall/fast.rs`) are added only for calls whose data and lock order are written down (`docs/lock-scaling/X86-BKL.md`, `docs/lock-scaling/LOCKS.md`). Anything that touches locking needs a multi-CPU stress test and before/after measurements in the same change.
* **RV32 without an MMU.** Isolation by PMP, tasks are spawned (no `fork`), see [`docs/RV32.md`](docs/RV32.md).

More: [`docs/P4.md`](docs/P4.md) (ESP32-P4 bring-up and first-boot checklist), [`docs/RV32-STORAGE.md`](docs/RV32-STORAGE.md),
[`docs/MEDIA.md`](docs/MEDIA.md), [`docs/arm64-mte-design.md`](docs/arm64-mte-design.md), [`docs/lock-scaling/`](docs/lock-scaling/) (kernel lock inventory and scaling measurements),
[`docs/INTEGRATION-TEST-2026-12-08.md`](docs/INTEGRATION-TEST-2026-12-08.md) (what to test on a full environment).

## Not done (honest list)

* No real hardware of any kind (no ARM board, no Raspberry Pi 4/5, no ESP32). ESP32-P4 register addresses are from memory; there is no flashable P4 image yet.
* x86 changes of 2026-12-08 (huge-page-lite, madvise/readahead, `move_pages`) only compile; they have never booted.
* No tokens/second measurement for AI inference (no model and no x86 inference binary on the development host).
* ARM64: compiler-inserted kernel PAC/BTI, MTE enabling, KPTI, per-process SSBD, SVE/SME state.
* H.264: no CABAC, no B-frames, no conformance testing. JPEG: no progressive mode.
* Kernel lock scalability work is analysed (`docs/lock-scaling/`), not implemented.

## Security and secrets

Do not commit private keys, certificates or signing material. The repository's `.gitignore` excludes build outputs; the build bundle was scanned for key blocks before the first push.

## License

GPL-2.0-only, see [`pomelo/LICENSE`](pomelo/LICENSE).
