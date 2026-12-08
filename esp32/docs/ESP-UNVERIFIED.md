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
