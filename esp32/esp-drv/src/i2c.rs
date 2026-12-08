// SPDX-License-Identifier: GPL-2.0-only
//! ESP32 I2C master (command-list engine with 32-byte FIFO) implementing `i2c_core::I2cBus`, so message validation,
//! error classification, SMBus emulation and bus recovery come from the shared hardware-independent `i2c-core` crate.
//!
//! The controller executes up to 8 commands (RSTART / WRITE / READ / STOP / END) per start.  A message is split into
//! FIFO-sized chunks: chunks that are not the end of the whole transfer finish with END (clock held, no STOP), the very last
//! one with STOP.  The final byte of the final read is NACKed.  10-bit addressing is refused (`Invalid`).
//! Sequence, timing formulas and register layout are UNVERIFIED against silicon.
use crate::{Error, Mmio};
use esp_regs::regs::i2c as r;
use i2c_core::{Env, I2cBus, I2cError, Msg, Op, Pins, func, recover_bus, validate, wait_for};

const FIFO: usize = r::FIFO_DEPTH as usize;

/// Computed bus timing, all in source-clock cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub low: u32,
    pub high: u32,
    pub wait_high: u32,
    pub sda_hold: u32,
    pub sda_sample: u32,
    pub start_hold: u32,
    pub rstart_setup: u32,
    pub stop_hold: u32,
    pub stop_setup: u32,
}

/// Approximate timing from `src_hz` and `speed_hz`: 55% low, 45% high (of which a third is the clock-stretch wait window).
/// Returns `None` if a field would not fit its 9-bit register or the clock is too slow/fast.  This is an engineering
/// approximation (meets I2C-spec low time at 400 kHz on paper), not Espressif's calibration; check with a scope.
pub fn compute_timing(src_hz: u32, speed_hz: u32) -> Option<Timing> {
    if speed_hz == 0 || src_hz == 0 || speed_hz > 1_000_000 {
        return None;
    }
    let total = src_hz / speed_hz;
    if !(16..=900).contains(&total) {
        return None;
    }
    let low = total * 11 / 20;
    let high_total = total - low;
    let wait_high = high_total / 3;
    let high = high_total - wait_high;
    let t = Timing {
        low,
        high,
        wait_high,
        sda_hold: low / 2,
        sda_sample: low / 2,
        start_hold: high_total,
        rstart_setup: low,
        stop_hold: high_total,
        stop_setup: low,
    };
    if [t.low, t.high, t.wait_high, t.sda_hold, t.sda_sample, t.start_hold, t.rstart_setup, t.stop_hold, t.stop_setup].iter().any(|&v| v > 0x1FF) {
        return None;
    }
    Some(t)
}

pub struct EspI2c<M: Mmio, E: Env> {
    m: M,
    base: usize,
    env: E,
    speed: u32,
    src_hz: u32,
    pub timeout_us: u32,
    name: &'static str,
}

impl<M: Mmio, E: Env> EspI2c<M, E> {
    /// `src_hz`: frequency of the clock the I2C block uses (XTAL 40 MHz is what `init` selects on the C3).
    pub fn new(m: M, base: usize, env: E, src_hz: u32) -> Self {
        EspI2c { m, base, env, speed: 0, src_hz, timeout_us: 20_000, name: "esp-i2c" }
    }
    pub fn env_mut(&mut self) -> &mut E {
        &mut self.env
    }
    fn rd(&self, o: u32) -> u32 {
        self.m.read32(self.base + o as usize)
    }
    fn wr(&self, o: u32, v: u32) {
        self.m.write32(self.base + o as usize, v)
    }

    /// Master mode, FIFO mode, timing for `speed_hz` (snapped through `i2c_core::bus_speed`).
    pub fn init(&mut self, speed_hz: u32) -> Result<(), Error> {
        let speed = i2c_core::bus_speed(speed_hz);
        let t = compute_timing(self.src_hz, speed).ok_or(Error::InvalidArg)?;
        // module clock: source XTAL, active (CLK_CONF bit 21 = SCLK_ACTIVE; SEL bit 20 = 0), divider 1
        self.wr(r::CLK_CONF, 1 << 21);
        self.wr(r::CTR, r::CTR_MS_MODE | r::CTR_CLK_EN | r::CTR_SDA_FORCE_OUT | r::CTR_SCL_FORCE_OUT | r::CTR_ARBITRATION_EN);
        self.wr(r::FIFO_CONF, r::FC_RX_FIFO_RST | r::FC_TX_FIFO_RST);
        self.wr(r::FIFO_CONF, 0);
        self.wr(r::SCL_LOW_PERIOD, t.low);
        self.wr(r::SCL_HIGH_PERIOD, t.high | (t.wait_high << 9));
        self.wr(r::SDA_HOLD, t.sda_hold);
        self.wr(r::SDA_SAMPLE, t.sda_sample);
        self.wr(r::SCL_START_HOLD, t.start_hold);
        self.wr(r::SCL_RSTART_SETUP, t.rstart_setup);
        self.wr(r::SCL_STOP_HOLD, t.stop_hold);
        self.wr(r::SCL_STOP_SETUP, t.stop_setup);
        self.wr(r::FILTER_CFG, 0x3 | (0x3 << 4) | (1 << 8) | (1 << 9));
        self.wr(r::TO, 16 | (1 << 5)); // 2^16 cycles ~1.6 ms @ 40 MHz
        self.wr(r::INT_ENA, 0);
        self.wr(r::INT_CLR, r::INT_ALL);
        self.wr(r::CTR, self.rd(r::CTR) | r::CTR_CONF_UPGATE);
        self.speed = speed;
        Ok(())
    }

    fn abort(&mut self) {
        self.wr(r::CTR, self.rd(r::CTR) | r::CTR_FSM_RST);
        self.wr(r::CTR, self.rd(r::CTR) & !r::CTR_FSM_RST);
        self.wr(r::FIFO_CONF, r::FC_RX_FIFO_RST | r::FC_TX_FIFO_RST);
        self.wr(r::FIFO_CONF, 0);
        self.wr(r::INT_CLR, r::INT_ALL);
    }

    /// Run one programmed chunk.  `cmds` are already encoded; `tx` goes into the FIFO; `rx_expect` bytes are read back.
    fn run_chunk(&mut self, cmds: &[u32], tx: &[u8], rx: &mut [u8], has_addr: bool, ends_with_stop: bool) -> Result<(), I2cError> {
        debug_assert!(cmds.len() <= 8 && tx.len() <= FIFO && rx.len() <= FIFO);
        self.wr(r::INT_CLR, r::INT_ALL);
        for &b in tx {
            self.wr(r::DATA, b as u32);
        }
        for (i, &c) in cmds.iter().enumerate() {
            self.wr(r::COMD0 + 4 * i as u32, c);
        }
        let ctr = self.rd(r::CTR);
        self.wr(r::CTR, ctr | r::CTR_CONF_UPGATE | r::CTR_TRANS_START);
        let done_bit = if ends_with_stop { r::INT_TRANS_COMPLETE } else { r::INT_END_DETECT };
        let fail = r::INT_NACK | r::INT_ARBITRATION_LOST | r::INT_TIME_OUT | r::INT_SCL_ST_TO | r::INT_SCL_MAIN_ST_TO;
        let mut raw = 0;
        let ok = {
            let (m, base) = (&self.m, self.base);
            wait_for(&mut self.env, self.timeout_us, || {
                let v = m.read32(base + r::INT_RAW as usize);
                if v & (done_bit | fail) != 0 {
                    raw = v;
                    Some(())
                } else {
                    None
                }
            })
        };
        if ok.is_none() {
            self.abort();
            return Err(I2cError::Timeout);
        }
        if raw & fail != 0 {
            let consumed = tx.len().saturating_sub(((self.rd(r::SR) >> r::SR_TXFIFO_SHIFT) & r::SR_TXFIFO_MASK) as usize);
            self.abort();
            return Err(if raw & r::INT_ARBITRATION_LOST != 0 {
                I2cError::ArbLost
            } else if raw & r::INT_NACK != 0 {
                if has_addr && consumed <= 1 { I2cError::AddrNack } else { I2cError::DataNack }
            } else {
                I2cError::Timeout
            });
        }
        if !rx.is_empty() {
            let have = ((self.rd(r::SR) >> r::SR_RXFIFO_SHIFT) & r::SR_RXFIFO_MASK) as usize;
            if have != rx.len() {
                self.abort();
                return Err(I2cError::Bus);
            }
            for b in rx.iter_mut() {
                *b = self.rd(r::DATA) as u8;
            }
        }
        self.wr(r::INT_CLR, r::INT_ALL);
        Ok(())
    }

    /// Drive recovery on the pins (SCL/SDA as GPIOs), then reset the controller state.
    pub fn recover_with<P: Pins>(&mut self, pins: &mut P) -> Result<(), I2cError> {
        let half = (500_000 / self.speed.max(1_000)).max(1);
        let r = recover_bus(pins, half);
        self.abort();
        r
    }
}

impl<M: Mmio + Send, E: Env + Send> I2cBus for EspI2c<M, E> {
    fn transfer(&mut self, msgs: &mut [Msg]) -> Result<(), I2cError> {
        validate(msgs)?;
        if self.speed == 0 {
            return Err(I2cError::Invalid); // init() not called
        }
        if msgs.iter().any(|m| m.ten) {
            return Err(I2cError::Invalid);
        }
        let n = msgs.len();
        for (k, msg) in msgs.iter_mut().enumerate() {
            let last_msg = k + 1 == n;
            let addr = (msg.addr as u8) << 1;
            match &mut msg.op {
                Op::Write(data) => {
                    let data: &[u8] = data;
                    // bytes on the wire: address byte then data; chunks of <= FIFO bytes
                    let mut sent = 0usize; // data bytes sent
                    let mut first = true;
                    loop {
                        let room = if first { FIFO - 1 } else { FIFO };
                        let take = (data.len() - sent).min(room);
                        let mut buf = [0u8; FIFO];
                        let mut nb = 0;
                        if first {
                            buf[0] = addr;
                            nb = 1;
                        }
                        buf[nb..nb + take].copy_from_slice(&data[sent..sent + take]);
                        nb += take;
                        let fin = sent + take == data.len();
                        let mut cmds = [0u32; 3];
                        let mut nc = 0;
                        if first {
                            cmds[nc] = r::cmd(r::OP_RSTART, 0, 0);
                            nc += 1;
                        }
                        cmds[nc] = r::cmd(r::OP_WRITE, nb as u32, r::CMD_ACK_CHECK_EN);
                        nc += 1;
                        let stop = fin && last_msg;
                        cmds[nc] = r::cmd(if stop { r::OP_STOP } else { r::OP_END }, 0, 0);
                        nc += 1;
                        self.run_chunk(&cmds[..nc], &buf[..nb], &mut [], first, stop)?;
                        sent += take;
                        first = false;
                        if fin {
                            break;
                        }
                    }
                }
                Op::Read(buf) => {
                    let total = buf.len();
                    let mut got = 0usize;
                    let mut first = true;
                    while got < total {
                        let take = (total - got).min(FIFO);
                        let fin = got + take == total;
                        let stop = fin && last_msg;
                        let mut cmds = [0u32; 6];
                        let mut nc = 0;
                        let mut tx = [0u8; 1];
                        let mut ntx = 0;
                        if first {
                            cmds[nc] = r::cmd(r::OP_RSTART, 0, 0);
                            nc += 1;
                            cmds[nc] = r::cmd(r::OP_WRITE, 1, r::CMD_ACK_CHECK_EN);
                            nc += 1;
                            tx[0] = addr | 1;
                            ntx = 1;
                        }
                        // The last byte of a message is NACKed only when this message ends the transfer or is followed by
                        // a repeated start; both mean "no more bytes from this slave", so NACK at every message end.
                        if fin {
                            if take > 1 {
                                cmds[nc] = r::cmd(r::OP_READ, (take - 1) as u32, 0);
                                nc += 1;
                            }
                            cmds[nc] = r::cmd(r::OP_READ, 1, r::CMD_ACK_VALUE);
                            nc += 1;
                        } else {
                            cmds[nc] = r::cmd(r::OP_READ, take as u32, 0);
                            nc += 1;
                        }
                        cmds[nc] = r::cmd(if stop { r::OP_STOP } else { r::OP_END }, 0, 0);
                        nc += 1;
                        self.run_chunk(&cmds[..nc], &tx[..ntx], &mut buf[got..got + take], first, stop)?;
                        got += take;
                        first = false;
                    }
                }
            }
        }
        Ok(())
    }
    fn recover(&mut self) -> Result<(), I2cError> {
        // pins are not owned here: use `recover_with`; reset the engine at least.
        self.abort();
        Err(I2cError::Invalid)
    }
    fn speed_hz(&self) -> u32 {
        self.speed
    }
    fn functionality(&self) -> u32 {
        func::I2C | func::SMBUS_EMUL
    }
    fn name(&self) -> &str {
        self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use esp_regs::mock::MockMmio;
    use i2c_core::smbus;

    const B: usize = 0x6001_3000;

    struct TEnv(u64);
    impl Env for TEnv {
        fn now_us(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
        fn wait(&mut self, max_us: u32) {
            self.0 += max_us as u64;
        }
    }

    fn setup(slaves: std::vec::Vec<Slave>) -> (MockMmio, I2cHandle) {
        let (m, h) = I2cModel::new(B, slaves);
        (MockMmio::with_model(m), h)
    }
    fn bus(m: &MockMmio) -> EspI2c<SendMmio<'_>, TEnv> {
        let mut b = EspI2c::new(SendMmio(m), B, TEnv(0), 40_000_000);
        b.init(400_000).unwrap();
        b
    }

    #[test]
    fn timing_math() {
        let t = compute_timing(40_000_000, 100_000).unwrap();
        assert_eq!(t.low + t.high + t.wait_high, 400);
        assert_eq!(t.low, 220);
        let t4 = compute_timing(40_000_000, 400_000).unwrap();
        // low time at 400 kHz >= 1.3 us (spec)
        assert!(t4.low as f64 / 40.0 >= 1.3, "{:?}", t4);
        assert_eq!(compute_timing(40_000_000, 0), None);
        assert_eq!(compute_timing(40_000_000, 1_000), None); // 40000 cycles/period does not fit 9-bit fields
        assert_eq!(compute_timing(1_000_000, 900_000), None);
    }

    #[test]
    fn init_programs_timing_and_master_mode() {
        let (m, _h) = setup(vec![]);
        let b = bus(&m);
        assert_eq!(b.speed_hz(), 400_000);
        assert_ne!(m.peek(B + 4) & r::CTR_MS_MODE, 0);
        assert_eq!(m.peek(B), compute_timing(40_000_000, 400_000).unwrap().low);
        assert!(EspI2c::new(SendMmio(&m), B, TEnv(0), 40_000_000).init(0).is_ok()); // 0 -> 100 kHz
    }

    #[test]
    fn write_then_read_register() {
        let mut s = Slave::new(0x48, 0x20);
        s.mem[5] = 0xAB;
        s.mem[6] = 0xCD;
        let (m, h) = setup(vec![s]);
        let mut b = bus(&m);
        let mut rbuf = [0u8; 2];
        b.write_read(0x48, &[5], &mut rbuf).unwrap();
        assert_eq!(rbuf, [0xAB, 0xCD]);
        let ev = h.borrow().events.clone();
        use Ev::*;
        assert_eq!(ev, vec![Start, Addr(0x48, false), Wr(5), Start, Addr(0x48, true), Rd(0xAB, true), Rd(0xCD, false), Stop]);
        // ack_value: ACK for the first byte, NACK for the last
    }

    #[test]
    fn write_data_and_probe() {
        let (m, h) = setup(vec![Slave::new(0x50, 0x40)]);
        let mut b = bus(&m);
        b.transfer(&mut [Msg::write(0x50, &[2, 0x11, 0x22])]).unwrap();
        assert_eq!(&h.borrow().slaves[0].mem[2..4], &[0x11, 0x22]);
        // zero-length write = probe
        b.transfer(&mut [Msg::write(0x50, &[])]).unwrap();
        assert_eq!(b.transfer(&mut [Msg::write(0x51, &[])]), Err(I2cError::AddrNack));
    }

    #[test]
    fn long_transfers_are_chunked_through_the_fifo() {
        let mut s = Slave::new(0x10, 0x200);
        for i in 0..0x200 {
            s.mem[i] = (i as u8).wrapping_mul(3);
        }
        let (m, h) = setup(vec![s]);
        let mut b = bus(&m);
        // 100-byte read from address 0 (4 chunks), pointer write first
        let mut rd = [0u8; 100];
        b.write_read(0x10, &[0], &mut rd).unwrap();
        for (i, v) in rd.iter().enumerate() {
            assert_eq!(*v, (i as u8).wrapping_mul(3));
        }
        // exactly one STOP, exactly one NACK (the last byte), in a single transaction
        let ev = h.borrow().events.clone();
        assert_eq!(ev.iter().filter(|e| matches!(e, Ev::Stop)).count(), 1);
        assert_eq!(ev.iter().filter(|e| matches!(e, Ev::Rd(_, false))).count(), 1);
        assert_eq!(*ev.last().unwrap(), Ev::Stop);
        assert!(matches!(ev[ev.len() - 2], Ev::Rd(_, false)));
        // 100-byte write: pointer + data crosses chunk boundaries
        let data: std::vec::Vec<u8> = std::iter::once(0x80).chain((0..100u8).map(|i| i ^ 0x5A)).collect();
        // address 0x80 inside 0x200 memory
        b.transfer(&mut [Msg::write(0x10, &data)]).unwrap();
        for i in 0..100usize {
            assert_eq!(h.borrow().slaves[0].mem[0x80 + i], (i as u8) ^ 0x5A);
        }
        // read length exactly 32 and 33 (chunk boundary)
        for len in [1usize, 31, 32, 33, 64, 65] {
            let mut rd = std::vec![0u8; len];
            b.write_read(0x10, &[0x80], &mut rd).unwrap();
            for i in 0..len.min(100) {
                assert_eq!(rd[i], (i as u8) ^ 0x5A, "len {len} idx {i}");
            }
        }
    }

    #[test]
    fn data_nack_classified() {
        let mut s = Slave::new(0x20, 8);
        s.nack_write_byte = Some(2); // refuses the 3rd data byte (index counts after the address byte)
        let (m, _h) = setup(vec![s]);
        let mut b = bus(&m);
        assert_eq!(b.transfer(&mut [Msg::write(0x20, &[1, 2, 3, 4])]), Err(I2cError::DataNack));
        // controller recovered: next transfer works
        b.transfer(&mut [Msg::write(0x20, &[1, 2])]).unwrap();
    }

    #[test]
    fn timeout_when_controller_hangs_and_arb_loss() {
        let (m, h) = setup(vec![Slave::new(0x20, 8)]);
        let mut b = bus(&m);
        h.borrow_mut().hang = true;
        assert_eq!(b.transfer(&mut [Msg::write(0x20, &[1])]), Err(I2cError::Timeout));
        h.borrow_mut().hang = false;
        h.borrow_mut().arb_lost = true;
        assert_eq!(b.transfer(&mut [Msg::write(0x20, &[1])]), Err(I2cError::ArbLost));
        h.borrow_mut().arb_lost = false;
        b.transfer(&mut [Msg::write(0x20, &[1])]).unwrap();
        assert!(h.borrow().fsm_resets >= 2);
    }

    #[test]
    fn rejects_bad_requests_without_touching_hardware() {
        let (m, _h) = setup(vec![]);
        let mut b = bus(&m);
        m.clear_log();
        let mut e: [u8; 0] = [];
        assert_eq!(b.transfer(&mut [Msg::read(0x10, &mut e)]), Err(I2cError::Invalid));
        assert_eq!(b.transfer(&mut []), Err(I2cError::Invalid));
        assert_eq!(b.transfer(&mut [Msg::write(0x80, &[1])]), Err(I2cError::Invalid));
        let mut ten = Msg::write(0x100, &[1]);
        ten.ten = true;
        assert_eq!(b.transfer(&mut [ten]), Err(I2cError::Invalid));
        assert!(m.log().is_empty());
        let mut raw = EspI2c::new(SendMmio(&m), B, TEnv(0), 40_000_000);
        assert_eq!(raw.transfer(&mut [Msg::write(0x10, &[1])]), Err(I2cError::Invalid)); // not initialised
    }

    #[test]
    fn smbus_emulation_from_i2c_core_works_on_top() {
        let mut s = Slave::new(0x2A, 0x20);
        s.mem[3] = 0x77;
        let (m, _h) = setup(vec![s]);
        let mut b = bus(&m);
        let mut d = [0u8; 34];
        smbus::smbus_xfer(&mut b, 0x2A, false, 1, 3, smbus::BYTE_DATA, &mut d).unwrap();
        assert_eq!(d[0], 0x77);
        d[0] = 0x99;
        smbus::smbus_xfer(&mut b, 0x2A, false, 0, 4, smbus::BYTE_DATA, &mut d).unwrap();
        let mut d = [0u8; 34];
        smbus::smbus_xfer(&mut b, 0x2A, false, 1, 4, smbus::BYTE_DATA, &mut d).unwrap();
        assert_eq!(d[0], 0x99);
    }

    #[test]
    fn two_message_transaction_has_repeated_start_and_one_stop() {
        let (m, h) = setup(vec![Slave::new(0x30, 8), Slave::new(0x31, 8)]);
        let mut b = bus(&m);
        let mut r1 = [0u8; 1];
        let mut r2 = [0u8; 1];
        b.transfer(&mut [Msg::read(0x30, &mut r1), Msg::read(0x31, &mut r2)]).unwrap();
        let ev = h.borrow().events.clone();
        assert_eq!(ev.iter().filter(|e| matches!(e, Ev::Start)).count(), 2);
        assert_eq!(ev.iter().filter(|e| matches!(e, Ev::Stop)).count(), 1);
    }

    #[test]
    fn recover_with_pins() {
        struct P {
            sda_low_for: u32,
            clocks: u32,
            scl: bool,
        }
        impl Pins for P {
            fn set_scl(&mut self, h: bool) {
                if h && !self.scl {
                    self.clocks += 1;
                }
                self.scl = h;
            }
            fn set_sda(&mut self, _h: bool) {}
            fn sda(&mut self) -> bool {
                self.clocks >= self.sda_low_for
            }
            fn delay_us(&mut self, _us: u32) {}
        }
        let (m, _h) = setup(vec![]);
        let mut b = bus(&m);
        let mut p = P { sda_low_for: 3, clocks: 0, scl: true };
        assert_eq!(b.recover_with(&mut p), Ok(()));
        let mut p = P { sda_low_for: 100, clocks: 0, scl: true };
        assert_eq!(b.recover_with(&mut p), Err(I2cError::Bus));
    }
}
