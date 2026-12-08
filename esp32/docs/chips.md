# Chip comparison: ESP32-C3 / C5 / C6 / P4 (for the Pomelo RV32 port)

Every cell is from memory of Espressif material without access to the TRM.  **From memory, verify against the TRM** applies
to the whole table; cells marked `?` are ones I am notably unsure of.  Register-level doubts are in `ESP-UNVERIFIED.md`.

| Fact | C3 | C5 | C6 | P4 |
|---|---|---|---|---|
| Rust target | riscv32imc-unknown-none-elf | riscv32imac-unknown-none-elf | riscv32imac-unknown-none-elf | riscv32imafc-unknown-none-elf |
| ISA | RV32IMC, no A (no atomics!), no F | RV32IMAC | RV32IMAC | RV32IMAFC + Espressif PIE SIMD extension (not used) |
| Cores | 1 | 1 (+ LP core?) | 1 HP + 1 LP (RV32IMAC, ~20 MHz) | 2 HP + 1 LP (RV32IMAC, ~40 MHz) |
| Max CPU clock | 160 MHz | 240 MHz ? | 160 MHz | 360 or 400 MHz (silicon revision dependent) ? |
| Internal SRAM | 400 KiB (16 KiB doubles as cache) | 384 KiB ? | 512 KiB | 768 KiB HP L2 + 8 KiB TCM ? |
| LP / RTC RAM | 8 KiB | 16 KiB ? | 16 KiB | 32 KiB |
| ROM | 384 KiB | ? | ~320 KiB | 128 KiB ? |
| I/D SRAM address view | split alias (IRAM 0x4037C000 / DRAM 0x3FC7C000) | unified 0x4080_0000 ? | unified 0x4080_0000 | unified 0x4FF0_0000 ? |
| Flash mapping | IROM 0x42000000, DROM 0x3C000000 (8 MiB each) | single window 0x42000000 ? | single window 0x42000000 | cache window from 0x40000000 shared with PSRAM ? |
| External flash | SPI/QSPI NOR | SPI/QSPI NOR | SPI/QSPI NOR | SPI/QSPI NOR (code size via cache) |
| PSRAM | no | yes (quad/octal ?) | no | yes, up to 32 MiB, hex/octal ? |
| Wi-Fi | 802.11 b/g/n 2.4 GHz | 802.11ax (Wi-Fi 6) dual-band 2.4 + 5 GHz | 802.11ax 2.4 GHz | none on die (use an external C6 via ESP-Hosted) |
| Bluetooth | BLE 5 | BLE 5 | BLE 5 | none on die |
| 802.15.4 (Thread/Zigbee) | no | yes | yes | no |
| USB | USB-Serial-JTAG (FS) | USB-Serial-JTAG | USB-Serial-JTAG | USB 2.0 HS OTG + FS OTG + USB-Serial-JTAG |
| Ethernet MAC | no | no | no | yes (RMII) |
| Display / camera | LCD via GPIO only | -- | -- | MIPI-DSI, MIPI-CSI, parallel camera, ISP, PPA, 2D-DMA |
| Video / image codecs | -- | -- | -- | H.264 encoder (1080p30 class), JPEG codec |
| Crypto accelerators | AES, SHA, RSA, HMAC, DS, XTS-AES flash encryption | similar + ECC ? | AES, SHA, RSA, ECC, HMAC, DS | AES, SHA, RSA, ECC, HMAC, DS, ECDSA ? |
| RNG | TRNG only with RF/ADC noise on | same ? | same | same ? |
| System timer | 2x52-bit, 3 comparators, 16 MHz | same ? | same | same ? |
| Interrupt controller | INTMTX + 31 CPU lines, 15 priorities | INTMTX + PLIC_MX ? | INTMTX + PLIC_MX | INTMTX ? + CLIC |
| Bootloader flash offset | 0x0 | 0x2000 ? | 0x0 | 0x2000 ? |
| GPIO count | 22 | 29 ? | 31 | 55 |
| Supported by this repo | drivers + linker + image tool | image tool + Guess-level bases | drivers (Medium bases) + image tool | image tool + Low-level UART/GPIO/TIMG/SYSTIMER bases |

Practical notes for the kernel:
* The C3 has no atomic instructions: `core::sync::atomic` operations do not exist on `riscv32imc`.  Use IRQ-off critical
  sections (single core) or `cfg(target_has_atomic)` fallbacks.  C5/C6 are single HP core.  P4 is dual-core, so the kernel
  needs real atomics/IPI there; the kernel's two-hart support (big kernel lock, IPIs, per-hart PMP) is tested on QEMU virt only, the P4 side is compile-only (docs/P4.md).
* `riscv32imafc` for the P4 implies the hard-float ABI: the kernel must save/restore F registers on context switch for tasks
  that use floating point (or keep `mstatus.FS` off and trap).  The kernel does it lazily (FS Off until first use, save only if Dirty): `pomelo/rv32/src/fpu.rs`.
* Wi-Fi/BLE/802.15.4 need Espressif's closed-source radio blobs and are out of scope here.  The only radio-related item that
  matters now is that running the radio is also what makes the RNG a true RNG.
