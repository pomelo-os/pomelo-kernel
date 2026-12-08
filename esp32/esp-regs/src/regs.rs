// SPDX-License-Identifier: GPL-2.0-only
//! Register offsets (bytes from the peripheral base) and bit positions.  From memory of the C3 TRM / esp-idf `*_reg.h` /
//! esptool; C5/C6/P4 layouts are marked in the per-module comments.  Items the author is unsure of are listed in
//! `docs/ESP-UNVERIFIED.md` (section named after the module).  Offsets are plain `u32` consts so they can be `const`-folded.
use crate::chip::Chip;
use crate::mmio::Field;

/// UART (C3 "UART" IP; C6 uses the same data/interrupt/status layout, clock selection differs).
pub mod uart {
    use super::Field;
    pub const FIFO: u32 = 0x00;
    pub const INT_RAW: u32 = 0x04;
    pub const INT_ST: u32 = 0x08;
    pub const INT_ENA: u32 = 0x0C;
    pub const INT_CLR: u32 = 0x10;
    pub const CLKDIV: u32 = 0x14;
    pub const STATUS: u32 = 0x1C;
    pub const CONF0: u32 = 0x20;
    pub const CONF1: u32 = 0x24;
    // interrupt bits
    pub const INT_RXFIFO_FULL: u32 = 1 << 0;
    pub const INT_TXFIFO_EMPTY: u32 = 1 << 1;
    pub const INT_PARITY_ERR: u32 = 1 << 2;
    pub const INT_FRM_ERR: u32 = 1 << 3;
    pub const INT_RXFIFO_OVF: u32 = 1 << 4;
    pub const INT_BRK_DET: u32 = 1 << 7;
    pub const INT_RXFIFO_TOUT: u32 = 1 << 8;
    pub const INT_TX_DONE: u32 = 1 << 14;
    pub const INT_ALL_ERR: u32 = INT_PARITY_ERR | INT_FRM_ERR | INT_RXFIFO_OVF | INT_BRK_DET;
    // CLKDIV: [11:0] integer part, [23:20] fractional part in 1/16.
    pub const CLKDIV_INT: Field = Field::new(0, 12);
    pub const CLKDIV_FRAG: Field = Field::new(20, 4);
    // STATUS
    pub const ST_RXFIFO_CNT: Field = Field::new(0, 10);
    pub const ST_TXFIFO_CNT: Field = Field::new(16, 10);
    // CONF0: parity [0] even/odd, [1] enable, bit_num [3:2] (3 = 8 bits), stop_bit_num [5:4] (1 = 1 stop bit)
    pub const CONF0_PARITY_ODD: u32 = 1 << 0;
    pub const CONF0_PARITY_EN: u32 = 1 << 1;
    pub const CONF0_BIT_NUM: Field = Field::new(2, 2);
    pub const CONF0_STOP_BITS: Field = Field::new(4, 2);
    pub const CONF0_RXFIFO_RST: u32 = 1 << 17;
    pub const CONF0_TXFIFO_RST: u32 = 1 << 18;
    // CONF1: RXFIFO_FULL_THRHD [8:0], TXFIFO_EMPTY_THRHD [17:9]
    pub const CONF1_RXFULL_THRHD: Field = Field::new(0, 9);
    pub const CONF1_TXEMPTY_THRHD: Field = Field::new(9, 9);

    /// Per-chip differences.
    #[derive(Clone, Copy, Debug)]
    pub struct Layout {
        pub fifo_depth: u32,
        /// CLK_CONF register offset (C3 0x78).  `None`: leave the clock selection the bootloader made.
        pub clk_conf: Option<u32>,
        /// Receive-timeout enable bit and threshold field, both in `tout_reg`.
        pub tout_reg: u32,
        pub tout_en: u32,
        pub tout_thrhd: Field,
    }
    pub const CLK_CONF_SCLK_SEL: Field = Field::new(20, 2);
    pub const CLK_CONF_SCLK_EN: u32 = 1 << 22;
    pub const CLK_CONF_TX_SCLK_EN: u32 = 1 << 24;
    pub const CLK_CONF_RX_SCLK_EN: u32 = 1 << 25;
    pub const CLK_CONF_RST_CORE: u32 = 1 << 23;
    pub const CLK_CONF_DIV_NUM: Field = Field::new(12, 8);
    pub const CLK_SEL_APB: u32 = 1;

    pub const fn layout(chip: super::Chip) -> Layout {
        match chip {
            super::Chip::C3 => Layout { fifo_depth: 128, clk_conf: Some(0x78), tout_reg: CONF1, tout_en: 1 << 31, tout_thrhd: Field::new(24, 7) },
            // C5/C6/P4: FIFO depth 128 (P4 UART: 128 too, from memory); clock source left to the bootloader.
            _ => Layout { fifo_depth: 128, clk_conf: None, tout_reg: CONF1, tout_en: 1 << 31, tout_thrhd: Field::new(24, 7) },
        }
    }
}

/// GPIO matrix block (single 32-pin bank).
pub mod gpio {
    pub const OUT: u32 = 0x04;
    pub const OUT_W1TS: u32 = 0x08;
    pub const OUT_W1TC: u32 = 0x0C;
    pub const ENABLE: u32 = 0x20;
    pub const ENABLE_W1TS: u32 = 0x24;
    pub const ENABLE_W1TC: u32 = 0x28;
    pub const STRAP: u32 = 0x38;
    pub const IN: u32 = 0x3C;
    pub const STATUS: u32 = 0x44;
    pub const STATUS_W1TS: u32 = 0x48;
    pub const STATUS_W1TC: u32 = 0x4C;
    pub const PCPU_INT: u32 = 0x5C;
    pub const PIN0: u32 = 0x74;
    pub const FUNC_IN_SEL_CFG0: u32 = 0x154;
    pub const FUNC_OUT_SEL_CFG0: u32 = 0x554;
    // PINn: INT_TYPE [9:7], INT_ENA [17:13] (bit 13 = CPU interrupt, bit 14 = CPU NMI), PAD_DRIVER bit 2 (open drain)
    pub const PIN_PAD_DRIVER: u32 = 1 << 2;
    pub const PIN_INT_TYPE_SHIFT: u32 = 7;
    pub const PIN_INT_TYPE_MASK: u32 = 0x7 << 7;
    pub const PIN_INT_ENA_CPU: u32 = 1 << 13;
    pub const PIN_INT_ENA_MASK: u32 = 0x1F << 13;
    pub const INT_RISING: u32 = 1;
    pub const INT_FALLING: u32 = 2;
    pub const INT_ANY_EDGE: u32 = 3;
    pub const INT_LOW: u32 = 4;
    pub const INT_HIGH: u32 = 5;
    // FUNC_OUT_SEL_CFG: OUT_SEL [7:0]; 128 = simple GPIO output (SIG_GPIO_OUT_IDX); OEN_SEL bit 10 = use GPIO_ENABLE
    pub const OUT_SEL_SIMPLE_GPIO: u32 = 128;
    pub const OUT_SEL_OEN_SEL: u32 = 1 << 10;
    pub const OUT_SEL_INV: u32 = 1 << 9;
    // FUNC_IN_SEL_CFG: IN_SEL [5:0], IN_INV bit 6, SEL (route via matrix) bit 7; 0x38 = constant 0, 0x30 = constant 1 (C3)
    pub const IN_SEL_MATRIX: u32 = 1 << 7;
    pub const IN_INV: u32 = 1 << 6;
}

/// IO_MUX pad registers (GPIOn at 0x04 + 4n on C3; same on C6, from memory).
pub mod iomux {
    pub const PAD0: u32 = 0x04;
    pub const MCU_OE: u32 = 1 << 0;
    pub const SLP_SEL: u32 = 1 << 1;
    pub const MCU_WPD: u32 = 1 << 2;
    pub const MCU_WPU: u32 = 1 << 3;
    pub const MCU_IE: u32 = 1 << 4;
    pub const FUN_WPD: u32 = 1 << 7;
    pub const FUN_WPU: u32 = 1 << 8;
    pub const FUN_IE: u32 = 1 << 9;
    pub const FUN_DRV_SHIFT: u32 = 10;
    pub const MCU_SEL_SHIFT: u32 = 12;
    pub const MCU_SEL_MASK: u32 = 0x7 << 12;
    pub const FILTER_EN: u32 = 1 << 15;
    pub const FUNC_GPIO: u32 = 1; // MCU_SEL value for the GPIO matrix
}

/// SYSTIMER (two 52-bit counters, three comparators; 16 MHz).
pub mod systimer {
    pub const CONF: u32 = 0x00;
    pub const UNIT0_OP: u32 = 0x04;
    pub const UNIT1_OP: u32 = 0x08;
    pub const UNIT0_LOAD_HI: u32 = 0x0C;
    pub const UNIT0_LOAD_LO: u32 = 0x10;
    pub const TARGET0_HI: u32 = 0x1C;
    pub const TARGET0_LO: u32 = 0x20;
    pub const TARGET1_HI: u32 = 0x24;
    pub const TARGET1_LO: u32 = 0x28;
    pub const TARGET2_HI: u32 = 0x2C;
    pub const TARGET2_LO: u32 = 0x30;
    pub const TARGET0_CONF: u32 = 0x34;
    pub const TARGET1_CONF: u32 = 0x38;
    pub const TARGET2_CONF: u32 = 0x3C;
    pub const UNIT0_VALUE_HI: u32 = 0x40;
    pub const UNIT0_VALUE_LO: u32 = 0x44;
    pub const UNIT1_VALUE_HI: u32 = 0x48;
    pub const UNIT1_VALUE_LO: u32 = 0x4C;
    pub const COMP0_LOAD: u32 = 0x50;
    pub const COMP1_LOAD: u32 = 0x54;
    pub const COMP2_LOAD: u32 = 0x58;
    pub const UNIT0_LOAD: u32 = 0x5C;
    pub const INT_ENA: u32 = 0x64;
    pub const INT_RAW: u32 = 0x68;
    pub const INT_CLR: u32 = 0x6C;
    pub const INT_ST: u32 = 0x70;
    // CONF
    pub const CONF_CLK_EN: u32 = 1 << 31;
    pub const CONF_UNIT0_WORK_EN: u32 = 1 << 30;
    pub const CONF_UNIT1_WORK_EN: u32 = 1 << 29;
    pub const CONF_TARGET0_WORK_EN: u32 = 1 << 24;
    pub const CONF_TARGET1_WORK_EN: u32 = 1 << 23;
    pub const CONF_TARGET2_WORK_EN: u32 = 1 << 22;
    // UNITn_OP
    pub const OP_UPDATE: u32 = 1 << 30;
    pub const OP_VALUE_VALID: u32 = 1 << 29;
    // TARGETn_CONF: PERIOD [25:0], PERIOD_MODE bit 30, TIMER_UNIT_SEL bit 31
    pub const TCONF_PERIOD_MODE: u32 = 1 << 30;
    pub const TCONF_UNIT_SEL: u32 = 1 << 31;
    pub const HI_MASK: u32 = 0x000F_FFFF; // upper 20 bits of the 52-bit value
}

/// Timer group (MWDT lives here).
pub mod timg {
    pub const WDTCONFIG0: u32 = 0x48;
    pub const WDTCONFIG1: u32 = 0x4C;
    pub const WDTCONFIG2: u32 = 0x50;
    pub const WDTCONFIG3: u32 = 0x54;
    pub const WDTCONFIG4: u32 = 0x58;
    pub const WDTCONFIG5: u32 = 0x5C;
    pub const WDTFEED: u32 = 0x60;
    pub const WDTWPROTECT: u32 = 0x64;
    pub const REGCLK: u32 = 0xFC;
    pub const WDT_KEY: u32 = 0x50D8_3AA1;
    pub const WDT_EN: u32 = 1 << 31;
    pub const WDT_STG0_SHIFT: u32 = 29;
    pub const WDT_STG1_SHIFT: u32 = 27;
    pub const WDT_STG2_SHIFT: u32 = 25;
    pub const WDT_STG3_SHIFT: u32 = 23;
    pub const WDT_STG_MASK_ALL: u32 = (3 << 29) | (3 << 27) | (3 << 25) | (3 << 23);
    pub const WDT_FLASHBOOT_MOD_EN: u32 = 1 << 14;
    pub const STG_OFF: u32 = 0;
    pub const STG_INT: u32 = 1;
    pub const STG_RESET_CPU: u32 = 2;
    pub const STG_RESET_SYS: u32 = 3;
    pub const WDT_CLK_PRESCALE_SHIFT: u32 = 16;
}

/// RTC watchdog (RWDT) and super watchdog (SWD).  C3: inside RTC_CNTL at 0x90..; C5/C6/P4: LP_WDT block at 0x00...
pub mod rwdt {
    #[derive(Clone, Copy, Debug)]
    pub struct Layout {
        pub config0: u32,
        pub config1: u32,
        pub feed: u32,
        pub wprotect: u32,
        pub swd_conf: u32,
        pub swd_wprotect: u32,
        pub swd_key: u32,
        pub key: u32,
    }
    pub const WDT_EN: u32 = 1 << 31;
    pub const WDT_STG_MASK_ALL: u32 = (3 << 29) | (3 << 27) | (3 << 25) | (3 << 23);
    pub const SWD_AUTO_FEED_EN: u32 = 1 << 31;
    pub const SWD_DISABLE: u32 = 1 << 30;
    pub const SWD_FEED: u32 = 1 << 29;
    pub const fn layout(chip: super::Chip) -> Layout {
        match chip {
            super::Chip::C3 => Layout {
                config0: 0x90,
                config1: 0x94,
                feed: 0xA4,
                wprotect: 0xA8,
                swd_conf: 0xAC,
                swd_wprotect: 0xB0,
                swd_key: 0x8F1D_312A,
                key: 0x50D8_3AA1,
            },
            _ => Layout { config0: 0x00, config1: 0x04, feed: 0x14, wprotect: 0x18, swd_conf: 0x1C, swd_wprotect: 0x20, swd_key: 0x50D8_3AA1, key: 0x50D8_3AA1 },
        }
    }
}

/// eFuse read registers (words of BLOCK1 start at 0x44 on C3 and C6).
pub mod efuse {
    pub const BLOCK1: u32 = 0x44;
}

/// Interrupt controller layout.
pub mod intc {
    #[derive(Clone, Copy, Debug)]
    pub struct Layout {
        /// Number of interrupt sources whose map register exists.
        pub n_sources: u32,
        /// Offset of the first map register inside the INTMTX block (one u32 per source).
        pub map_off: u32,
        /// Offsets inside the IntCpu block.
        pub enable: u32,
        pub type_: u32,
        pub clear: u32,
        pub eip_status: u32,
        pub pri0: u32,
        pub thresh: u32,
    }
    pub const fn layout(chip: super::Chip) -> Option<Layout> {
        match chip {
            super::Chip::C3 => Some(Layout { n_sources: 62, map_off: 0, enable: 0x104, type_: 0x108, clear: 0x10C, eip_status: 0x110, pri0: 0x114, thresh: 0x194 }),
            super::Chip::C6 | super::Chip::C5 => {
                Some(Layout { n_sources: 77, map_off: 0, enable: 0x00, type_: 0x04, clear: 0x08, eip_status: 0x0C, pri0: 0x10, thresh: 0x90 })
            }
            super::Chip::P4 => None,
        }
    }
    /// C3 interrupt source numbers (INTMTX map index).  Confidence differs per item, see ESP-UNVERIFIED.md.
    pub mod c3_src {
        pub const GPIO: u32 = 16;
        pub const SPI2: u32 = 20;
        pub const UART0: u32 = 21;
        pub const UART1: u32 = 22;
        pub const I2C_EXT0: u32 = 29;
        pub const TG0_T0: u32 = 32;
        pub const TG0_WDT: u32 = 33;
        pub const TG1_T0: u32 = 34;
        pub const TG1_WDT: u32 = 35;
        pub const SYSTIMER_T0: u32 = 37;
        pub const SYSTIMER_T1: u32 = 38;
        pub const SYSTIMER_T2: u32 = 39;
    }
}

/// I2C controller (C3 layout; C6 is nearly identical, from memory).
pub mod i2c {
    pub const SCL_LOW_PERIOD: u32 = 0x00;
    pub const CTR: u32 = 0x04;
    pub const SR: u32 = 0x08;
    pub const TO: u32 = 0x0C;
    pub const FIFO_CONF: u32 = 0x18;
    pub const DATA: u32 = 0x1C;
    pub const INT_RAW: u32 = 0x20;
    pub const INT_CLR: u32 = 0x24;
    pub const INT_ENA: u32 = 0x28;
    pub const INT_ST: u32 = 0x2C;
    pub const SDA_HOLD: u32 = 0x30;
    pub const SDA_SAMPLE: u32 = 0x34;
    pub const SCL_HIGH_PERIOD: u32 = 0x38;
    pub const SCL_START_HOLD: u32 = 0x40;
    pub const SCL_RSTART_SETUP: u32 = 0x44;
    pub const SCL_STOP_HOLD: u32 = 0x48;
    pub const SCL_STOP_SETUP: u32 = 0x4C;
    pub const FILTER_CFG: u32 = 0x50;
    pub const CLK_CONF: u32 = 0x54;
    pub const COMD0: u32 = 0x58;
    pub const SCL_ST_TIME_OUT: u32 = 0x78;
    pub const SCL_MAIN_ST_TIME_OUT: u32 = 0x7C;
    pub const FIFO_DEPTH: u32 = 32;
    // CTR
    pub const CTR_MS_MODE: u32 = 1 << 4;
    pub const CTR_TRANS_START: u32 = 1 << 5;
    pub const CTR_CLK_EN: u32 = 1 << 8;
    pub const CTR_ARBITRATION_EN: u32 = 1 << 9;
    pub const CTR_FSM_RST: u32 = 1 << 10;
    pub const CTR_CONF_UPGATE: u32 = 1 << 11;
    pub const CTR_SDA_FORCE_OUT: u32 = 1 << 0;
    pub const CTR_SCL_FORCE_OUT: u32 = 1 << 1;
    // SR
    pub const SR_BUS_BUSY: u32 = 1 << 4;
    pub const SR_RXFIFO_SHIFT: u32 = 8;
    pub const SR_RXFIFO_MASK: u32 = 0x3F;
    pub const SR_TXFIFO_SHIFT: u32 = 18;
    pub const SR_TXFIFO_MASK: u32 = 0x3F;
    // FIFO_CONF
    pub const FC_NONFIFO_EN: u32 = 1 << 10;
    pub const FC_RX_FIFO_RST: u32 = 1 << 12;
    pub const FC_TX_FIFO_RST: u32 = 1 << 13;
    // interrupts
    pub const INT_END_DETECT: u32 = 1 << 3;
    pub const INT_ARBITRATION_LOST: u32 = 1 << 5;
    pub const INT_TRANS_COMPLETE: u32 = 1 << 7;
    pub const INT_TIME_OUT: u32 = 1 << 8;
    pub const INT_NACK: u32 = 1 << 10;
    pub const INT_SCL_ST_TO: u32 = 1 << 13;
    pub const INT_SCL_MAIN_ST_TO: u32 = 1 << 14;
    pub const INT_ALL: u32 = 0x0001_FFFF;
    // command words: byte_num [7:0], ack_check_en 8, ack_exp 9, ack_value 10, opcode [13:11], COMMAND_DONE 31
    pub const OP_RSTART: u32 = 6;
    pub const OP_WRITE: u32 = 1;
    pub const OP_READ: u32 = 3;
    pub const OP_STOP: u32 = 2;
    pub const OP_END: u32 = 4;
    pub const CMD_ACK_CHECK_EN: u32 = 1 << 8;
    pub const CMD_ACK_EXP: u32 = 1 << 9;
    pub const CMD_ACK_VALUE: u32 = 1 << 10;
    pub const CMD_DONE: u32 = 1 << 31;
    pub const fn cmd(op: u32, byte_num: u32, flags: u32) -> u32 {
        (op << 11) | (byte_num & 0xFF) | flags
    }
}

/// General-purpose SPI2 (GP-SPI master), C3 layout.
pub mod spi2 {
    pub const CMD: u32 = 0x00;
    pub const ADDR: u32 = 0x04;
    pub const CTRL: u32 = 0x08;
    pub const CLOCK: u32 = 0x0C;
    pub const USER: u32 = 0x10;
    pub const USER1: u32 = 0x14;
    pub const USER2: u32 = 0x18;
    pub const MS_DLEN: u32 = 0x1C;
    pub const MISC: u32 = 0x20;
    pub const DMA_INT_CLR: u32 = 0x38;
    pub const DMA_INT_RAW: u32 = 0x3C;
    pub const W0: u32 = 0x98;
    pub const CLK_GATE: u32 = 0xE8;
    pub const W_BYTES: usize = 64;
    pub const CMD_UPDATE: u32 = 1 << 23;
    pub const CMD_USR: u32 = 1 << 24;
    pub const USER_DOUTDIN: u32 = 1 << 0;
    pub const USER_CK_OUT_EDGE: u32 = 1 << 9;
    pub const USER_USR_MOSI: u32 = 1 << 27;
    pub const USER_USR_MISO: u32 = 1 << 28;
    pub const USER_USR_DUMMY: u32 = 1 << 29;
    pub const USER_USR_ADDR: u32 = 1 << 30;
    pub const USER_USR_COMMAND: u32 = 1 << 31;
    pub const MISC_CK_IDLE_EDGE: u32 = 1 << 29;
    pub const MISC_CS0_DIS: u32 = 1 << 0;
    pub const INT_TRANS_DONE: u32 = 1 << 12;
    pub const CLK_GATE_CLK_EN: u32 = 1 << 31;
    pub const CLK_GATE_MST_CLK_ACTIVE: u32 = 1 << 30;
    // CLOCK: CLKCNT_L [5:0], CLKCNT_H [11:6], CLKCNT_N [17:12], CLKDIV_PRE [21:18], CLK_EQU_SYSCLK bit 31
    pub const CLOCK_EQU_SYSCLK: u32 = 1 << 31;
}

/// SPI1 = flash controller ("SPI_MEM" IP).  User-command registers; C3 layout, from memory.
pub mod spimem {
    pub const CMD: u32 = 0x00;
    pub const ADDR: u32 = 0x04;
    pub const CTRL: u32 = 0x08;
    pub const CLOCK: u32 = 0x0C;
    pub const USER: u32 = 0x18;
    pub const USER1: u32 = 0x1C;
    pub const USER2: u32 = 0x20;
    pub const MOSI_DLEN: u32 = 0x24;
    pub const MISO_DLEN: u32 = 0x28;
    pub const RD_STATUS: u32 = 0x2C;
    pub const W0: u32 = 0x58;
    pub const W_BYTES: usize = 64;
    pub const CMD_USR: u32 = 1 << 18;
    pub const USER_USR_MISO: u32 = 1 << 28;
    pub const USER_USR_MOSI: u32 = 1 << 27;
    pub const USER_USR_DUMMY: u32 = 1 << 29;
    pub const USER_USR_ADDR: u32 = 1 << 30;
    pub const USER_USR_COMMAND: u32 = 1 << 31;
    // USER2: COMMAND_VALUE [15:0], COMMAND_BITLEN [31:28]
    pub const USER2_BITLEN_SHIFT: u32 = 28;
    // USER1: ADDR_BITLEN [31:26], DUMMY_CYCLELEN [5:0]
    pub const USER1_ADDR_BITLEN_SHIFT: u32 = 26;
}

/// C3 SYSTEM block clock gating and reset (bit positions of PERIP_CLK_EN0 / PERIP_RST_EN0).
pub mod sysclk {
    pub const PERIP_CLK_EN0: u32 = 0x10;
    pub const PERIP_RST_EN0: u32 = 0x18;
    pub const UART: u32 = 1 << 2;
    pub const SPI2: u32 = 1 << 6;
    pub const I2C_EXT0: u32 = 1 << 7;
    pub const UART1: u32 = 1 << 5;
    pub const TIMERGROUP: u32 = 1 << 13;
    pub const TIMERGROUP1: u32 = 1 << 15;
    pub const SYSTIMER: u32 = 1 << 29;
}

/// Standard SPI flash opcodes (JEDEC-ish; every NOR part used with ESP32 accepts these).
pub mod flashcmd {
    pub const RDID: u8 = 0x9F;
    pub const RDSR: u8 = 0x05;
    pub const WREN: u8 = 0x06;
    pub const READ: u8 = 0x03;
    pub const PP: u8 = 0x02;
    pub const SE_4K: u8 = 0x20;
    pub const BE_64K: u8 = 0xD8;
}
