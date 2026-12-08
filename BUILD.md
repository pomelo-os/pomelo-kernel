# Pomelo OS, x86_64 + aarch64 (arm64): offline build bundle / 離線建置包 (snapshot 2026-12-07 22:32)

Replaces the x86-only bundle pomelo-src-build-2026-12-07.tar.zst. One tree, two kernels, one merge procedure.

## Layout / 目錄
```
pomelo-src/
  BUILD.md  SNAPSHOT  build-kernel.sh (x86)  build-arm64.sh  build-all.sh  make-pi-image.sh  run-arm64-tests.sh
  make-patch.sh  apply-patch.sh   BASELINE.sha256 (sha256 of every source file, 520 files)   baseline-src.tar.zst (pristine copy of them)
  .cargo/config.toml     crates.io -> ./vendor (x86 only needs it; the arm64 crates have NO dependencies)
  vendor/                cargo vendor of the x86 kernel's dependencies (18 crates, 8.5 MB). arm64: nothing to vendor (see below)
  initramfs/             x86 initramfs.cpio (slim, 10.8 MB, FROZEN) + font8x16.bin + SHA256SUMS  -> embedded by include_bytes! in the x86 kernel
  frozen/                a53-atomics (static aarch64 glibc test program, built from pomelo/tools/arm64-a53/a53-atomics.c), SHA256SUMS
  pomelo/ pomelofs/ lvm2/ tpm2/ partparse/ ntfs-ro/ hfsplus-ro/ btrfs-ro/ squashfs-ro/ iso9660-ro/    same ../ layout as <LIVE_ROOT>
  fuse-proto/ nmea/ ir-decode/ bt-hci/ i2c-core/ touch-proto/ wifi-fullmac/ sd-proto/ emmc-proto/ cred-core/ netlimit/    no_std protocol crates of the arm64 drivers (path dependencies of pomelo/arm64/Cargo.toml); each has host tests: `cd <crate> && cargo test --offline`
  jpeg-dec/ h264-dec/    no_std JPEG / H.264 decoders (docs/MEDIA.md): `cd <crate> && cargo test --release --offline` (14 / 15 tests); in tools/cross-check.sh; tools/rv32-bench = rv32 instruction-count harness for both
  esp32/ nor-flash/ rv32 (pomelo/rv32)   RISC-V (ESP32-C3/C5/C6/P4) work, all verified on QEMU `virt` or host mocks only, never on silicon:
      pomelo/rv32 = no-MMU RV32 kernel (PMP isolation); `./build-rv32.sh`, `./run-rv32-tests.sh` (needs qemu-system-riscv32 and the riscv32imc/imac/imafc Rust targets; see BUILD-rv32.md, docs/RV32.md)
      pomelo/rv32/stor = crate pomelo-stor (block layer, NOR/OTA glue, SD/eMMC adapters, mocks, PFS; own workspace, built by the kernel for riscv32imc/imac/imafc): host tests `pomelo/rv32/stor/test.sh` (31 tests), QEMU tests via run-rv32-tests.sh (docs/RV32-STORAGE.md)
      esp32/ = chip register maps, drivers, ESP image/partition tools (`cd esp32 && cargo test --offline`; see esp32/docs/ESP-UNVERIFIED.md before touching hardware)
      nor-flash/ = SPI-NOR driver, power-fail-safe log/FS, OTA slots (`cd nor-flash && cargo test --offline`; see nor-flash/docs)
      tools/cross-check.sh = builds every standalone crate for riscv32imc/imac/imafc, aarch64 and x86_64 (docs/RV32-PORTABILITY.md); rv32/ = host-side 32-bit test harness (rv32/run.sh)
    pomelo/src            x86_64 kernel (also supplies errno.rs and mm/heap.rs to the arm64 kernel by #[path])
    pomelo/arm64          aarch64 kernel crate (own package, own [workspace]; only path dependencies on the crates above, nothing from crates.io) + host tests: mmctest/ sdiotest/ fuzz/ + user test programs utest/
    pomelo/tools          ONLY the arm64 build/test subset (list below);  pomelo/scripts/qemu-aarch64.sh
```
Not included / 未包含: pomelo/build (76 GB), target*/, .git, logs, release/, keys/certs (scanned: no private-key blocks, no .key .pem .csr .crt files), docs/, the rest of tools/ (userland, desktop, Windows layer, AI, image builders), Pi firmware blobs.
tools/ files shipped (all under pomelo/tools/): arm64-mkimage.py (ELF -> Image, used by build-arm64.sh), arm64-test.py, arm64-a53-test.py, arm64-a53-scan.py, arm64-pi-test.py,
arm64-pi-fetch.sh, arm64-pi-firmware.sha256, arm64-initramfs.sh, arm64-cpio.py, arm64-dtb-patch.py, arm64-build-utest.sh, arm64-user-test.py, arm64-a53/a53-atomics.c.

## Toolchain / 工具鏈 (exact versions used for the proof)
* rustc 1.99.0 (b940084d7 2026-09-28), cargo 1.99.0 (5f94df478 2026-08-27), LLVM 23.1.1, **stable**, no nightly, no rust-src, no build-std. Edition 2024 needs >= 1.85.
* Targets (prebuilt rust-std; linking uses rustc's bundled rust-lld, no gcc, no cross binutils):
  * x86_64-unknown-none           (x86 kernel)
  * aarch64-unknown-none-softfloat (arm64 kernel; rustflags in pomelo/arm64/.cargo/config.toml: relocation-model=static, +fix-cortex-a53-835769, frame pointers, linker.ld, --no-pie)
  * aarch64-unknown-linux-musl     (ONLY for building the user-mode test programs pomelo/arm64/utest/*.rs, needed by run-arm64-tests.sh; not for the kernel)
  * host target (x86_64-unknown-linux-gnu) for the host tests mmctest/sdiotest/fuzz.
* GNU binutils 2.42 (`size`, `objcopy`), python3 3.12 (arm64-mkimage.py, test scripts), sha256sum, zstd 1.5.5, tar, GNU patch 2.7.6, diff. No cross objcopy: the Image is cut from the ELF by arm64-mkimage.py.
* Optional, tests/Pi only: QEMU 8.2.2 (qemu-system-aarch64: virt and raspi3b; raspi4b needs QEMU >= 9.0), mtools 4.0.43 + util-linux sfdisk (make-pi-image.sh), an aarch64-capable objdump for arm64-a53-scan.py
  (apt: binutils-aarch64-linux-gnu or gdb-multiarch/llvm; the script also takes --objdump PATH), curl (arm64-pi-fetch.sh), e2fsprogs mke2fs (arm64-pi-test.py pi3-sd cases).
```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99.0
. ~/.cargo/env && rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat --toolchain 1.99.0
rustup target add aarch64-unknown-linux-musl --toolchain 1.99.0     # only for run-arm64-tests.sh (utest programs)
sudo apt install binutils zstd patch python3 qemu-system-arm mtools fdisk    # Debian/Ubuntu; qemu/mtools/fdisk optional
```

## Build / 建置
```
tar --zstd -xf pomelo-src-build-x86-arm64-2026-12-07.tar.zst && cd pomelo-src
./build-all.sh --package      # both; or:
./build-kernel.sh --package   # x86_64  -> out/kernel.elf (debug stripped; ESP EFI/pomelo/kernel.elf), kernel.sha256, size.txt
./build-arm64.sh  --package   # aarch64 -> out/arm64/Image (QEMU -kernel), kernel8.img (same bytes, Pi), pomelo-arm64.elf, Image.sha256, size.txt
```
Env: CARGO_TARGET_DIR (build-all.sh puts $CARGO_TARGET_DIR/x86 and /arm64), JOBS. Offline: `cargo build --release --offline`.
x86 ~2 min, 1-3 GB target; arm64 ~25 s, ~100 MB. Everything the arm64 build needs besides the sources: rustc+cargo+target aarch64-unknown-none-softfloat, python3 (mkimage). That is all:
the arm64 kernel has no crates.io dependency (pomelo/arm64/Cargo.lock lists only pomelo-arm64; `cargo vendor` yields nothing, so no arm64 vendor dir), no include_bytes!/include_str! of a prebuilt blob
(only src/boot.S). One small build script, pomelo/arm64/build.rs (plain Rust, no dependencies), derives the kernel heap from pomelo/src/mm/heap.rs WITHOUT editing that file (it drops the `#[global_allocator]` line so that the arm64 per-CPU heap cache can be the crate's allocator, and appends src/mm/shared/heap_hooks.inc); it is compiled for the HOST, so a host C linker (`cc`) is needed in addition to rust-lld (any machine that builds the host tests has one). Initramfs, device tree and Pi firmware are supplied at boot time.
Reproducibility: the arm64 Image built here is byte-identical to the one built in the original tree from the same sources (sha256 in README-combined). The x86 ELF embeds absolute paths: compare `size` instead.

## Tests (QEMU only) / 測試
`./run-arm64-tests.sh [virt|a53|pi]` (needs qemu-system-aarch64 on PATH; builds utest programs with the musl target on first use; use `flock <lockfile>` yourself on a shared host):
* virt  = pomelo/tools/arm64-test.py  (phase-1 selftest matrix on QEMU virt, GICv2/v3, 1/4 CPUs)
* a53   = pomelo/tools/arm64-a53-test.py (-cpu cortex-a53 on virt and raspi3b; needs the real Pi 3 device tree: pomelo/tools/arm64-pi-fetch.sh)
* pi    = pomelo/tools/arm64-pi-test.py (raspi3b cases; pi3-sd/pi3-sdhost/pi3-image need a busybox userland (build/arm64-user/root) that is NOT in this bundle: those cases are expected to fail/skip here)
Nothing was ever run on real hardware.

## Raspberry Pi 3 boot files / SD image
make-pi-image.sh KERNEL8 INITRAMFS DTBDIR OUT.img [FWDIR]. The firmware is Broadcom's (LICENCE.broadcom): NOT in any delivered file. Get it with pomelo/tools/arm64-pi-fetch.sh
(raspberrypi/firmware tag 1.20260915, files verified against pomelo/tools/arm64-pi-firmware.sha256; output build/arm64-pi-dl/):
```
cd pomelo-src/pomelo && tools/arm64-pi-fetch.sh      # needs network once; sha256 pins:
  start4.elf 560ead37044d849325755d3684ac1f74654b3ce6450604a42df6dd832cda9ede   fixup4.dat d181d5055daebac22513d6904fa9ce21d1e99b852cc391af095ade6f0b45c400
  start.elf  32f990801e7765bae6fe5cb940ba5eeff02dd0dac8dc5474db5b3fd345281790   fixup.dat  7853f2b51e4489f8b3ce6f9c52fd0afdda38c7383961524e0883d34afcb4827b
  bootcode.bin 4245ec23b58158dc3e55f3e065eb4ecc0c0705d76c8db506e9f824941feee32e  LICENCE.broadcom c7283ff51f863d93a275c66e3b4cb08021a5dd4d8c1e7acc47d872fbe52d3d6b
```
The prebuilt package (pomelo-arm64-prebuilt-*.tar.gz) has a firmware-less SD image; add the 6 files: `mcopy -i pomelo-arm64-pi-nofw.img@@1048576 start4.elf fixup4.dat start.elf fixup.dat bootcode.bin LICENCE.broadcom ::/` (MTOOLS_SKIP_CHECK=1).

## Frozen / stale inputs / 固定（過期）輸入
* x86: initramfs/initramfs.cpio (slim, from the earlier snapshot; user programs not rebuilt from sources), font8x16.bin; sha256 in initramfs/SHA256SUMS.
* arm64 kernel: none (built from the snapshot sources). frozen/a53-atomics: built earlier on the host with aarch64 gcc from tools/arm64-a53/a53-atomics.c (test input only).
* Prebuilt package: initramfs.cpio of the Pi image is from 2026-12-04 16:15 (userland of build/arm64-user/root as of then, kernel-independent); its llama-server is the dotprod/LSE variant (SIGILL on Cortex-A53: 1178 unsupported instructions by tools/arm64-a53-scan.py).
  Use the baseline variant shipped beside it (llama-server-baseline, 0 unsupported). Pi 5 / A76 may use dotprod.
* Not in this bundle, needs the 76 GB host tree / network / toolchains: full 233 MB x86 initramfs, arm64 userland (busybox, bash, desktop, Windows layer, AI service), GRUB images, models.

## Merging changes back / 合併回主樹
Baseline = BASELINE.sha256 (520 source files: the 10 crates incl. pomelo/arm64, pomelo/tools subset, pomelo/scripts).
1. On the second machine: `./make-patch.sh /path/to/edited/pomelo-src [OUTDIR]` -> OUTDIR/{changes.patch, files.txt, parts/N.diff}. Binary changes are reported, not diffed. New dependencies: `cargo vendor` + Cargo.lock by hand.
2. On the main machine: `./apply-patch.sh --dry-run OUTDIR <LIVE_ROOT>`, then without --dry-run. Live file still equal to baseline (M/D) or absent (A) -> ok; otherwise `CONFLICT`, nothing is written (exit 1).
   `--partial` applies only conflict-free files; merge the rest by hand from OUTDIR/parts/N.diff. Scripts never overwrite and never commit.
   The live tree is changing (other agents edit src/fs/fuse.rs, src/net/*, arm64/ ...): expect CONFLICT for those files if the second machine touches them.

---
## 繁體中文摘要
* 一個包同時含 x86_64 與 aarch64（arm64）核心；解開後 `./build-all.sh --package`（離線）。單獨建置：`./build-kernel.sh`（x86）、`./build-arm64.sh`（arm64，約 25 秒，產生 out/arm64/Image 與 kernel8.img）。
* 需要：Rust stable 1.99.0、目標 x86_64-unknown-none 與 aarch64-unknown-none-softfloat（測試程式另需 aarch64-unknown-linux-musl）、binutils、python3、zstd、patch。不需 gcc、nightly。arm64 核心沒有任何 crates.io 相依，所以沒有 arm64 vendor 目錄，也沒有內嵌預建檔。
* 測試僅用 QEMU（virt、raspi3b、-cpu cortex-a53）：`./run-arm64-tests.sh virt|a53|pi`。從未在實體硬體上執行。
* 樹莓派：韌體（Broadcom）不在任何交付檔內；以 pomelo/tools/arm64-pi-fetch.sh 下載（已固定 tag 1.20260915 與 sha256，見上）。預建包內的 SD 映像不含韌體，需把 6 個檔案複製進第一分割區。
* 固定/過期：x86 精簡 initramfs；Pi 映像的 initramfs（2026-12-04 的使用者空間）；其中 llama-server 為 dotprod/LSE 版本，在 Cortex-A53 上會 SIGILL，請改用隨附的 baseline 版。
* 合併：第二台機器 `make-patch.sh 編輯後目錄`；主機 `apply-patch.sh --dry-run 差異目錄 <LIVE_ROOT>`。主樹該檔若自快照後已被改動則列為 CONFLICT，完全不寫入；`--partial` 只套用無衝突檔案。
