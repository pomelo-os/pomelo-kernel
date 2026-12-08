## RISC-V rv32 (no-MMU) kernel / RISC-V rv32 無 MMU 核心 (section to merge into BUILD.md)

Layout when merged into pomelo-src: `pomelo/rv32/` (kernel crate), `pomelo/rv32/utest/` (U-mode test image), `cred-core/` (copy with `acct` gated for targets without atomics),
`pomelo/tools/rv32-test.py`, `pomelo/tools/rv32-mkbin.py`, `build-rv32.sh`, `run-rv32-tests.sh`, `run-qemu.sh`, `docs/RV32.md`. `pomelo/rv32/src/errno.rs`-style sharing: `#[path = "../../src/errno.rs"]` (the x86 kernel's file, as arm64 does).
Targets (prebuilt rust-std, no nightly, no build-std): `riscv32imc-unknown-none-elf` (ESP32-C3 class, the reference build), `riscv32imac-unknown-none-elf` (C5/C6), `riscv32imafc-unknown-none-elf` (P4). No dependencies other than cred-core; `cargo build --offline`.
```
rustup target add riscv32imc-unknown-none-elf riscv32imac-unknown-none-elf riscv32imafc-unknown-none-elf --toolchain 1.99.0
./build-rv32.sh [--target riscv32imc|riscv32imac|riscv32imafc] [--chip qemu-virt] [--debug]   # -> out/rv32/pomelo-rv32-<target>.elf (+ utest.bin)
./run-qemu.sh out/rv32/pomelo-rv32-riscv32imc.elf          # boots on QEMU virt as RV32IMC without A/F/D and without MMU (needs qemu-system-riscv32 >= 8.2)
./run-rv32-tests.sh [--no-build] [--mode plain|smepmp|aext|imafc|all] [-v]
```
Build order inside build-rv32.sh: (1) utest is linked at ORIGIN(UTEXT) of the chip map, (2) `rv32-mkbin.py` cuts it to a flat binary (GNU objcopy here does not know riscv32), (3) the kernel embeds it
(`POMELO_UTEST_BIN` -> build.rs -> `include_bytes!` into section `.user_text`). Chip selection: cargo feature `chip-<name>` picks `chips/<name>.x` and `src/chip/<name>.rs`.
Tests (QEMU only; **never run on ESP hardware**): `rv32-test.py` boots 4 variants (plain RV32IMC, +Smepmp, RV32IMAC, RV32IMAFC) with `-icount shift=0,sleep=off` and checks ~47 cases each (kernel self-tests, U-mode driver, harness checks).
QEMU 8.2 quirks: needs `-m 4M` or more (the fdt would overlap RAM start), and `zawrs/zfa/zcf/...=false` when `a`/`f` are off (QEMU refuses inconsistent extension sets).
