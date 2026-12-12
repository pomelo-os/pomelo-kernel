# ESP-UNVERIFIED: everything a human must check before real hardware use

Origin of ALL content in `esp-regs`, `esp-drv`, `esp-boot`, `esp-mkimage`, `ld/*.ld`, `chips.md`: the author's memory of
Espressif TRMs, esp-idf headers and esptool.  No network, no datasheet, no hardware, no emulator.  Drivers were tested only
against mock register models written by the same author (`esp-drv/src/testutil.rs`); a passing test shows the code matches
the author's belief, not the chip.  Confidence words: High (clear memory, still unverified), Medium (probably right), Low
(could easily be wrong), Guess (copied from a sibling chip by resemblance; treat as wrong until checked), Unknown (not provided).

`esp_regs::Platform::new(chip)` refuses everything below Medium.  Lower the floor only after checking the entry here.
A unit test (`esp-regs: chip::tests::unverified_doc_covers_table`) fails if a non-High base address in `chip.rs` is not named
below as `Chip/Periph`.

## 1. Peripheral base addresses below High (key = `Chip/Periph`)

| Key | Address in table | Confidence | Check against |
|---|---|---|---|
| C3/Rng | 0x6002_60B0 (APB_CTRL 0x6002_6000 + 0xB0, WDEV_RND_REG) | Medium | C3 TRM RNG chapter, `soc/wdev_reg.h` |
| C3/IntCpu | 0x600C_2000 (CPU side of INTERRUPT_CORE0, same block as IntMtx) | Medium | C3 TRM Interrupt Matrix register list |
| C6/Spi1 | 0x6000_2000 | Medium | C6 TRM address map |
| C6/I2c0 | 0x6000_4000 | Medium | same |
| C6/Timg0 | 0x6000_8000 | Medium | same |
| C6/Timg1 | 0x6000_9000 | Medium | same |
| C6/SysTimer | 0x6000_A000 | Medium | same |
| C6/IntMtx | 0x6001_0000 | Medium | same |
| C6/Spi2 | 0x6008_1000 | Medium | same |
| C6/IoMux | 0x6009_0000 | Medium | same |
| C6/Gpio | 0x6009_1000 | Medium | same |
| C6/Efuse | 0x600B_0800 | Medium | same |
| C6/Rwdt | 0x600B_1C00 (LP_WDT) | Medium | same |
| C6/Rng | 0x600B_2808 (LP_PERI RNG_DATA) | Low | same |
| C6/IntCpu | 0x2000_1000 (PLIC_MX) | Medium | C6 TRM "Interrupt Matrix"/PLIC chapter |
| C5/Uart0 | 0x6000_0000 | Low | C5 TRM (a pre-release chip in my memory) |
| C5/Uart1 | 0x6000_1000 | Guess | C6 value reused |
| C5/Spi1 | 0x6000_2000 | Guess | C6 value reused |
| C5/I2c0 | 0x6000_4000 | Guess | C6 value reused |
| C5/Timg0 | 0x6000_8000 | Guess | C6 value reused |
| C5/Timg1 | 0x6000_9000 | Guess | C6 value reused |
| C5/SysTimer | 0x6000_A000 | Guess | C6 value reused |
| C5/IntMtx | 0x6001_0000 | Guess | C6 value reused |
| C5/Spi2 | 0x6008_1000 | Guess | C6 value reused |
| C5/IoMux | 0x6009_0000 | Guess | C6 value reused |
| C5/Gpio | 0x6009_1000 | Guess | C6 value reused |
| C5/Efuse | 0x600B_4800 | Guess | pure guess; C6 differs (0x600B_0800) |
| C5/Rwdt | 0x600B_1C00 | Guess | C6 value reused |
| C5/Rng | 0x600B_2808 | Guess | C6 value reused |
| C5/IntCpu | 0x2000_1000 | Guess | C6 value reused |
| P4/Uart0 | 0x500C_A000 | Low | P4 TRM address map (HP peripherals at 0x500x_xxxx) |
| P4/Uart1 | 0x500C_B000 | Low | same |
| P4/Timg0 | 0x500C_2000 | Low | same |
| P4/Timg1 | 0x500C_3000 | Low | same |
| P4/SysTimer | 0x500D_E000 | Low | same |
| P4/Gpio | 0x500E_0000 | Low | same |
| P4/IoMux | 0x500E_1000 | Low | same |
| P4/I2c0 | 0x500C_E000 | Guess | same |

Not provided (returns `None` / `Unsupported`): P4 eFuse, RNG, interrupt controller (P4 uses a CLIC, not driven), SPI1/SPI2,
RWDT, clock/reset; C5/C6/P4 clock+reset (PCR / HP_SYS_CLKRST); C3-only `SysClk`.  The drivers return `Error::Unsupported`
for these instead of guessing.

## 2. Memory maps (`Chip/MemMap`)

* C6/MemMap: HP SRAM 512 KiB at 0x4080_0000 (I and D unified), ROM 0x4000_0000 len 0x50000, flash window 0x4200_0000 (32 MiB used
  for both I and D), LP SRAM 16 KiB at 0x5000_0000.  Medium.
* C5/MemMap: same shape as C6 but 384 KiB HP SRAM (0x6_0000).  Low; the SRAM size in particular.
* P4/MemMap: HP L2 memory 768 KiB at 0x4FF0_0000, ROM 0x4FC0_0000 (128 KiB), external flash/PSRAM cache window starting 0x4000_0000
  (length 0xC00_0000 is a guess), LP SRAM 32 KiB at 0x5030_0000.  Low.
* C3 (High): IRAM 0x4037_C000.. / DRAM 0x3FC7_C000.. alias of the same 400 KiB SRAM (offset 0x70_0000), IROM 0x4200_0000,
  DROM 0x3C00_0000, 8 MiB windows, ROM 0x4000_0000 (384 KiB), RTC fast RAM 0x5000_0000 (8 KiB).  The second-stage bootloader
  keeps using the top of DRAM (about 0x3FCD_xxxx) until it jumps to the app; the linker scripts keep the kernel out of the last
  64 KiB of DRAM on the C3 for that reason.  Verify the exact bootloader reservation.

## 3. Register layouts / bits (module in `esp-regs/src/regs.rs`)

| Item | Confidence | Note |
|---|---|---|
| uart: FIFO/INT_*/CLKDIV/STATUS/CONF0/CONF1 offsets and bits | Medium-High | C3 layout; C6/C5/P4 assumed identical |
| uart: STATUS TXFIFO_CNT at [25:16], RXFIFO_CNT [9:0] | Medium | |
| uart: CLK_CONF at 0x78 and its SCLK_SEL/SCLK_EN/TX/RX_SCLK_EN/RST_CORE bits | Low | driver programs it on C3 only |
| uart: RX timeout enable = CONF1 bit 31, threshold CONF1 [30:24] | Low | may live in a separate TOUT_CONF register |
| uart: FIFO depth 128 (all chips) | Medium | P4/C5 may differ |
| uart: reading FIFO through APB address has a known silicon erratum on some chips (AHB alias 0x6C) | Low | not handled |
| gpio: OUT/ENABLE/IN/STATUS/PIN0/FUNC_IN_SEL/FUNC_OUT_SEL offsets | Medium-High | C6 assumed identical; P4 has 2 banks (only pins < 32 reachable) |
| gpio: PINn INT_TYPE [9:7], INT_ENA bit 13, PAD_DRIVER bit 2 | Medium | |
| gpio: FUNC_OUT_SEL 128 = simple GPIO out; IN_SEL bit 7 = matrix | Medium | |
| gpio: pin counts C3=22, C5=29, C6=31 | Medium / Low / Medium | |
| iomux: PAD0 at 0x04, bit positions (MCU_SEL [14:12], FUN_IE 9, FUN_WPU 8, FUN_WPD 7) | Medium-High | C6 same offset assumed |
| iomux: function 1 = GPIO matrix on every pad | Medium | |
| systimer: all offsets, CONF bits 31/30/24..22, OP bits 30/29, TARGETn_CONF bits | Medium-High | C6/P4 identical assumed; 16 MHz tick |
| systimer: whether an alarm with target already in the past fires | Unknown | driver keeps a 32-tick margin |
| timg: WDTCONFIG0..5 0x48..0x5C, FEED 0x60, WPROTECT 0x64, key 0x50D83AA1 | High | |
| timg: WDTCONFIG0 bit layout (EN 31, stage fields 30:23, FLASHBOOT_MOD_EN 14) | Medium-High | |
| timg: REGCLK at 0xFC (constant defined, unused) | Low | C6 needs the WDT clock enabled in REGCLK/PCR before access: NOT done |
| rwdt (C3): RTC_CNTL 0x90 config0, 0xA4 feed, 0xA8 wprotect, 0xAC SWD conf, 0xB0 SWD wprotect, SWD key 0x8F1D312A | Medium | |
| rwdt (C5/C6/P4): LP_WDT 0x00 config0 ... 0x14 feed, 0x18 wprotect, 0x1C/0x20 SWD; SWD key 0x50D83AA1 | Low | |
| wdt: SWD_AUTO_FEED_EN = bit 31 of SWD_CONF | Medium | |
| efuse: BLOCK1 words start at +0x44 (C3 and C6) | Medium-High | from esptool |
| efuse: MAC = pack(">II", word1, word0)[2:] | Medium-High | esptool |
| efuse: C3 revision: minor = (w3>>18)&7 | ((w5>>23)&1)<<3, major = (w5>>24)&3 | Medium | esptool; very new silicon may differ |
| efuse: C6 revision: minor = (w3>>18)&0xF, major = (w3>>22)&3 | Low | |
| intc (C3): map regs at +4*src, CPU_INT_ENABLE +0x104, TYPE +0x108, CLEAR +0x10C, EIP +0x110, PRI +0x114+4n, THRESH +0x194 | Medium-High | consistent with 62 sources |
| intc (C3): source numbers GPIO 16, SPI2 20, UART0 21, UART1 22, TG0_T0 32, TG0_WDT 33, TG1_T0 34, TG1_WDT 35, SYSTIMER 37..39 | Medium | |
| intc (C3): I2C_EXT0 = 29 | Low | |
| intc (C5/C6): PLIC_MX layout ENABLE +0, TYPE +4, CLEAR +8, EIP +0xC, PRI +0x10+4n, THRESH +0x90; 77 sources | Low | no source-number constants provided for C5/C6/P4 |
| intc: "map value 0" semantics (unrouted) | Unknown | `route` never writes 0 |
| i2c: all offsets, CTR/SR/INT/FIFO_CONF bits, command encoding (opcode<<11, RSTART 6, WRITE 1, READ 3, STOP 2, END 4) | Medium | C3 TRM; C6 assumed the same |
| i2c: SR RXFIFO_CNT [13:8], TXFIFO_CNT [23:18] | Low | |
| i2c: CLK_CONF (0x54) bit 21 SCLK_ACTIVE, bit 20 source select | Low | |
| i2c: FILTER_CFG/TO bit positions | Low | |
| i2c: behaviour of END then a new TRANS_START continuing a transaction | Medium | the key assumption of chunking |
| i2c: timing formulas (`compute_timing`) | Low | engineering approximation; measure SCL/SDA |
| i2c: NACK classification via TX FIFO fill (consumed <= 1 => address NACK) | Low | |
| spi2 (GP-SPI): CMD/CLOCK/USER/MS_DLEN/MISC/W0 offsets, UPDATE bit 23, USR bit 24, USER bits 27..31, MISC CK_IDLE_EDGE bit 29 | Medium | |
| spi2: CLOCK field positions (CNT_N [17:12], CNT_H [11:6], CNT_L [5:0], PRE [21:18], EQU_SYSCLK 31) and the H = N/2-1 rule | Low | |
| spi2: mode -> (CK_IDLE_EDGE, CK_OUT_EDGE) mapping | Medium | taken from how esp-hal does it |
| spi2: CLK_GATE (0xE8) bits 31/30 | Low | SPI2 clock enable in SYSTEM block is NOT done by the driver |
| spi2: TRANS_DONE interrupt bit 12 / DMA_INT_CLR offset | Low | driver polls the CMD.USR bit instead |
| spimem (SPI1): offsets CMD 0, ADDR 4, USER 0x18, USER1 0x1C, USER2 0x20, MOSI_DLEN 0x24, MISO_DLEN 0x28, W0 0x58; CMD.USR bit 18 | Low | |
| spimem: ADDR register left-aligned (<< 8 for 24-bit) | Low | |
| sysclk (C3): PERIP_CLK_EN0 0x10, PERIP_RST_EN0 0x18, bits UART 2, UART1 5, SPI2 6, I2C_EXT0 7, TIMERGROUP 13, TIMERGROUP1 15, SYSTIMER 29 | Medium | |
| UART/I2C/SPI source clock selected by bootloader (C5/C6/P4) | Unknown | callers pass `src_hz`; wrong value = wrong baud rate |

## 4. Boot image / partition table

| Item | Confidence | Note |
|---|---|---|
| Image header 24 bytes, field offsets, magic 0xE9, XOR checksum seed 0xEF, checksum in the last byte of a 16-byte block, SHA-256 appended after it | Medium-High | from esp_image_format.h and esptool |
| chip_id values C3=5, C6=13, P4=18 | Medium-High | C5=23 is Low |
| spi_speed nibble meaning differs per chip (C3: 0=40M, 1=26M, 2=20M, 0xF=80M; C6/C5/P4 differ) | Low | default 0; set with `--flash-speed` |
| Flash-mapped segments need `offset % 64K == vaddr % 64K` | Medium-High | MMU page = 64 KiB (P4/C5 may allow other page sizes) |
| Padding segments carry load address 0 and are ignored by the bootloader | Medium | esptool does this; unverified for C5/P4 |
| Max 16 segments | Medium | |
| App descriptor magic 0xABCD5432 at image offset 0x20, 256-byte struct, fields version @16, project_name @48 | Medium | optional for Pomelo; the bootloader reads it for version/rollback checks |
| Partition entry 32 bytes, magic AA 50, MD5 entry EB EB + 14x FF + MD5 of preceding entries, 95 entries max | High | |
| Types app 0 (factory 0x00, ota_0..15 = 0x10..0x1F, test 0x20), data 1 (ota 0, phy 1, nvs 2, coredump 3, nvs_keys 4, efuse_em 5, fat 0x81, spiffs 0x82, littlefs 0x83) | Medium-High | |
| Pomelo private type 0x40 (user range 0x40..0xFE) | Medium | |
| Bootloader flash offset C3/C6 = 0x0, C5/P4 = 0x2000; table at 0x8000 | Medium | |
| Alignment rule: app 64 KiB, others 4 KiB; min offset 0x9000 | Medium | |
| Unrecognised/secure-boot/flash-encryption variants (signed images, RSA/ECDSA blocks, encrypted partitions) | not implemented | an image with secure boot enabled will not be accepted by the chip |

## 5. Driver behaviour that no mock can confirm

* Real UART FIFO threshold/timeout interrupt timing; the mock fires "timeout" whenever data is idle in the FIFO.
* RNG: only a true RNG while RF or the SAR-ADC noise source is running.  The driver CANNOT see which; the kernel declares it.
  `Rng::fill_entropy` refuses until declared and applies only a 3-identical-words repetition check; it is NOT a certified
  health test, and its output needs conditioning before key use.  The default pacing of 2 us between reads is a guess.
* WDT disable sequence under real write-protect timing; C6/C5/P4 may also need clock-enable of the timer-group WDT first.
* SPI1 user commands while XIP is active (cache must be quiesced; owned by the flash-driver agent).
* Anything involving DMA, PSRAM, caches/MMU setup, power domains, sleep: not touched.

## 6. Kernel chip file for the P4 (`pomelo/rv32/chips/p4.x`, `pomelo/rv32/src/chip/{p4,intc,uart,timer,timer_systimer}.rs`, `boot.S`)

Added with the P4 port of the rv32 kernel (docs/P4.md).  The image builds (`./build-rv32.sh --chip p4 --target riscv32imafc`) and its ELF layout
is checked by `rv32-test.py --mode p4-image`; that proves only that the linker script and the Rust compile, NOT any item below.  Nothing here was
run on a P4, nor on any P4 emulator.  Keys follow the `Chip/Item` convention of section 1; every row is also commented UNVERIFIED in the source.

| Key | Value in the source | Confidence | Check against |
|---|---|---|---|
| P4/Kernel/Uart0 | base 0x500C_A000, FIFO +0x00, STATUS +0x1C (RXCNT [9:0], TXCNT [25:16]), TX depth 128 | Low (same as section 1) | P4 TRM UART chapter |
| P4/Kernel/UartInit | ROM/bootloader leaves UART0 configured (115200 8N1); the kernel does not touch baud/clock | Guess | what the 2nd-stage bootloader really does; esptool monitor baud |
| P4/Kernel/SysTimer | base 0x500D_E000, 16 MHz, UNIT0 value latch via UNIT0_OP.UPDATE/VALUE_VALID, TARGETn_HI/LO + COMP_LOAD, one-shot (TARGETn_CONF = 0), CONF.TARGETn_WORK_EN = 1<<(24-n), INT_ENA/INT_CLR bit n | Low | P4 TRM SYSTIMER chapter (offsets are the C3 ones) |
| P4/Kernel/TickPerHart | comparator 0 serves hart 0, comparator 1 serves hart 1 (alarm n -> core n) | Guess | the matrix routing decides this, not the comparator number |
| P4/Kernel/IntMtx | base 0x500D_6000, map register of source n at +4n | Guess | P4 TRM interrupt matrix |
| P4/Kernel/Clic | base 0x2080_0000, clicintie[line] at +0x1000+4*line+1 | Guess | P4 TRM CLIC chapter / RISC-V CLIC spec |
| P4/Kernel/IntSources | SYSTIMER target0 = 57, target1 = 58, CPU_INTR_FROM_CPU_0/1 = 77/78 | Guess | P4 TRM interrupt source table |
| P4/Kernel/IntLines | tick = CPU line 20, IPI = line 21, delivered as mcause code 16+line (CLIC) | Guess | P4 TRM; whether the core runs in CLIC mode at all after reset |
| P4/Kernel/MtvecMode | kernel installs `mtvec = trap_entry` (direct mode, MODE=0) and nothing else; a CLIC-mode core would need `mtvec |= 3`, `mtvt`, `mintthresh` set up | Unknown | P4 TRM / core manual: reset value of mtvec MODE |
| P4/Kernel/IpiReg | CPU_INTR_FROM_CPU_n at 0x500E_5000 + 4n, write 1 raises, write 0 clears | Guess | P4 TRM HP_SYS (SYSREG) chapter |
| P4/Kernel/Core1Release | HP_SYS_CLKRST at 0x500E_6000 + 0x20: bit0 clock enable, bit1 reset (clear to release) | Guess | P4 TRM; also whether core 1 then starts at the ROM reset vector (assumed) or at a programmable boot address |
| P4/Kernel/Core1Park | core 1 reaches `_start` (same image) and parks in `wfi` on `SMP_GO`; relies on core 1 having mhartid = 1 | Medium | |
| P4/Kernel/Wdt | TIMG0 at 0x500C_2000: write key 0x50D83AA1 to +0x64, clear WDTCONFIG0 (+0x48), relock; RWDT/SWD (LP_WDT) NOT disabled | Low | TRM; the bootloader may leave RWDT/SWD running: the board resets ~1 s after boot if so |
| P4/Kernel/Rng | no hardware RNG hook (returns None): the kernel PRNG gets only timer/jitter entropy | n/a | add the RNG register once verified |
| P4/Kernel/Counters | `instret()`/`cycles()` read SYSTIMER (mcycle/minstret may not exist or may be custom CSRs) | Unknown | core manual |
| P4/Kernel/Poweroff | no reset register known: `poweroff()` masks interrupts and loops in `wfi` | Unknown | RTC/LP reset register |
| P4/Kernel/MemMap | KTEXT = flash XIP window 0x4000_0020 (2 MiB), UTEXT = 0x4020_0000 (64 KiB), RAM = HP L2 SRAM 0x4FF0_0000 length 640 KiB, PSRAM window 0x4800_0000 length 32 MiB | Low (SRAM/flash as section 2), Guess (PSRAM) | P4 TRM memory map |
| P4/Kernel/SramReserve | top 128 KiB of the 768 KiB (0x4FFA_0000..) left to ROM/bootloader data | Guess | esp32p4.ld `__bootloader_reserved_*`; how much the 2nd-stage bootloader really occupies after jumping to the app |
| P4/Kernel/ImageLoad | 2nd-stage bootloader maps the flash image segments (text at 0x4000_0020, user image at 0x4020_0000) as XIP and either loads `.data` at its VMA (0x4FF0_0000, copy skipped) or leaves it at its LMA behind the user image (boot.S copies it) | Low | esp-mkimage must emit the right segments: 64 KiB alignment rule `file_off % 64K == vaddr % 64K` for the two flash segments; **the kernel ELF has a user-image segment at 0x4020_0000 that esp-mkimage has not been taught about** |
| P4/Kernel/Psram | PSRAM controller, MMU mapping and cache setup are NOT done by the kernel; it only probes pattern write/readback at both ends of the window with access faults tolerated, and keeps SRAM-only if the probe fails | Unknown | bootloader PSRAM init (`CONFIG_SPIRAM`) and its vaddr; cache line/write-back behaviour; whether PMP over the cached window needs extra care |
| P4/Kernel/Pmp | 16 PMP entries, 4-byte granule, TOR supported, no Smepmp: probed at boot but 16 is assumed in the data structures | Medium | detected values appear in the boot banner |
| P4/Kernel/PmpPerHart | each hart has its own PMP CSRs; the kernel programs both, the same locked entries, each its own stack guard | Medium | |
| P4/Kernel/Fpu | `mstatus.FS` at bits 14:13, FS=Off at reset assumed, illegal-instruction trap on FP use when Off (decoded from mtval; mtval = 0 falls back to retry-once) | Medium | core manual: does the core report the instruction in mtval; does it implement FS Dirty tracking |
| P4/Kernel/Cache | no cache maintenance anywhere (no `fence.i` needed after loading user text because it is XIP flash; no DMA in this port) | Unknown | data cache on SRAM? coherence between the two cores' L1 (assumed coherent, atomics + `fence` only) |
| P4/Kernel/Atomics | A extension present on both cores, LR/SC and AMOs work on SRAM (and PSRAM is not used for locks or kernel data) | Medium | core manual: AMO support in PSRAM/peripheral space is irrelevant here |

Quick consequence list for the first power-on: see docs/P4.md section 7.  The `rv32-test.py` modes `plain/smepmp/aext/imafc/psram/smp` test the portable
kernel logic on QEMU virt only.

## 7. Storage drivers (pomelo/rv32/stor/src/dev/): written from memory, COMPILE-CHECKED ONLY

Neither file has ever run, on silicon or in a register-level model.  Both are in the `pomelo-stor` crate, which builds for
riscv32imc/imac/imafc as part of the kernel; that proves only that they type-check.  Nothing in the QEMU test matrix touches them.

| File | Item | Confidence | Note |
|---|---|---|---|
| `p4_sdhost.rs` | register offsets and bit positions of CTRL/CLKDIV/CLKSRC/CLKENA/TMOUT/CTYPE/CMD/FIFOTH/RINTSTS/STATUS/RESP/FIFO | Low | CHECKED against the ESP32-P4 TRM v1.0 ch. 59 on 2026-12-12 (page images, not memory): all match; corrected: no register at 0x04 (PWREN write removed), RINTSTS bits 10/11 (HTO, FRUN) now count as errors.  Still no hardware.  Not covered by the TRM: WRTPRT polarity (pin level, board decides), FIFO depth behind the watermarks (7/8 are a guess), `USE_HOLE_REG` (CMD bit 29, reset 1) for high-speed modes |
| `p4_sdhost.rs` | response words use the SDHCI layout that `sd_proto` expects (register bit n = spec bit n+8, CRC dropped) | Low | ASSUMED; if wrong every R2/R3 decode is wrong |
| `p4_sdhost.rs` | PIO through the FIFO, no IDMAC; FIFO threshold, byte-count and block-size programming | Low | no DMA descriptors at all |
| `p4_sdhost.rs` | not handled (TRM facts now known: base 0x5008_3000; clock enable `HP_SYS_CLKRST_SDMMC_SYS_CLK_EN`, reset `LP_CLKRST_HP_SDMMC_EMAC_RST_CTRL_REG` bit `RST_EN_SDMMC`, but the driver does not touch them): base address, clock source/divider tree, system-register enable and reset bits, GPIO matrix routing, card power GPIO, slot delay/phase, 1.8 V switching, tuning | n/a | the caller must hand over a ready, clocked controller |
| `p4_spiflash.rs` | GP-SPI user-command registers (CMD 0x00, ADDR 0x04, USER 0x10/0x14/0x18, MS_DLEN 0x1C, W0 0x98) and bits (UPDATE 23, USR 24, MOSI 27, MISO 28, DUMMY 29, ADDR 30) | Low-Medium | memory of the C3/C6 `spi2` block; P4 version unchecked |
| `p4_spiflash.rs` | SPI2 (a second flash chip), NOT the boot flash: the boot flash is behind the cache/XIP and needs IRAM code and a quiesced cache, which is not done here | n/a | writing the boot chip from this driver is not supported and would crash the CPU |
| `p4_spiflash.rs` | single-line only, at most 64 bytes out per transaction (W0..W15), reads split in 64-byte pieces, no DMA | n/a | limit of the implementation, not of the chip |

Everything else in the storage stack (block layer, PFS, NOR/OTA integration, SD-bus and SD-SPI protocol logic) is tested against
mocks and the nor-flash simulator, see docs/RV32-STORAGE.md.  A mock only proves the code agrees with the mock's author.
