// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Controller initialisation, sans-IO: the caller sends what [`Step::Send`] says, feeds back events, timeouts and the
//! end of delays, and applies [`Step::SetBaud`] to its UART.
//!
//! Sequence: Reset, Read_Local_Version, then (Broadcom/Cypress only) the patchram download when a firmware file was
//! given [Download_Minidriver, Write_RAM..., Launch_RAM, settle delay, Reset], Write_BD_ADDR when an address was
//! given, Update_UART_Baud_Rate when a rate was given; then Read_BD_ADDR, Read_Local_Features, Set_Event_Mask,
//! LE_Set_Event_Mask: ready.

use crate::event::{Event, LocalVersion};
use crate::{BdAddr, cmd, event, hcd};
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct Config {
    /// Contents of the `.hcd` patchram file.  Ignored (and `fw` becomes [`Fw::Invalid`]) when it does not validate,
    /// and unused on a controller that is not Broadcom/Cypress.
    pub firmware: Option<Vec<u8>>,
    /// Write_BD_ADDR after the firmware (Broadcom/Cypress only).
    pub bd_addr: Option<BdAddr>,
    /// Update_UART_Baud_Rate (Broadcom/Cypress only); the caller must switch its UART on [`Step::SetBaud`].
    pub baud: Option<u32>,
    pub event_mask: u64,
    pub le_event_mask: u64,
    /// Resends of a command that got no answer before the init fails.
    pub max_retries: u8,
    /// Time the controller needs to start the new firmware after Launch_RAM.
    pub settle_ms: u32,
}

impl Default for Config {
    fn default() -> Config {
        Config { firmware: None, bd_addr: None, baud: None, event_mask: cmd::DEFAULT_EVENT_MASK, le_event_mask: 0x1f, max_retries: 2, settle_ms: 250 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Reset,
    ReadVersion,
    FwMinidriver,
    FwPatch,
    FwLaunch,
    FwSettle,
    Reset2,
    WriteBdAddr,
    Baud,
    BaudApply,
    ReadBdAddr,
    ReadFeatures,
    SetEventMask,
    LeSetEventMask,
    Ready,
    Failed,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Idle => "idle",
            State::Reset => "reset",
            State::ReadVersion => "read-version",
            State::FwMinidriver => "fw-minidriver",
            State::FwPatch => "fw-patchram",
            State::FwLaunch => "fw-launch",
            State::FwSettle => "fw-settle",
            State::Reset2 => "reset-after-fw",
            State::WriteBdAddr => "write-bd-addr",
            State::Baud => "baud",
            State::BaudApply => "baud-apply",
            State::ReadBdAddr => "read-bd-addr",
            State::ReadFeatures => "read-features",
            State::SetEventMask => "set-event-mask",
            State::LeSetEventMask => "le-set-event-mask",
            State::Ready => "ready",
            State::Failed => "failed",
        }
    }
}

/// What happened to the firmware file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fw {
    /// None given, not needed (the controller is not Broadcom/Cypress), or not yet downloaded.
    NotUsed,
    Invalid,
    Loaded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// The command got no answer after the retries.
    Timeout(u16),
    /// Command Complete / Status with a non-zero HCI status.
    CommandFailed { opcode: u16, status: u8 },
    /// A return block too short or otherwise unusable.
    BadReply(u16),
}

/// What the caller does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Write these bytes (a full H4 command) to the controller, then wait for events (with a timeout).
    Send(Vec<u8>),
    /// Nothing to do until an event or a timeout.
    Wait,
    /// Sleep this many milliseconds, then call `resume`.
    Delay(u32),
    /// Switch the UART to this baud rate (the controller already has), then call `resume`.
    SetBaud(u32),
    Done,
    Failed(InitError),
}

#[derive(Clone, Debug, Default)]
pub struct Info {
    pub version: Option<LocalVersion>,
    pub bd_addr: Option<BdAddr>,
    pub features: Option<[u8; 8]>,
}

pub struct Init {
    cfg: Config,
    state: State,
    info: Info,
    fw: Fw,
    fw_pos: usize,
    pending: Option<(u16, Vec<u8>)>,
    retries: u8,
    err: Option<InitError>,
    /// Commands sent (retries included).
    pub sent: u32,
}

impl Init {
    pub fn new(mut cfg: Config) -> Init {
        let mut fw = Fw::NotUsed;
        if let Some(f) = &cfg.firmware {
            if hcd::validate(f).is_err() {
                fw = Fw::Invalid;
                cfg.firmware = None;
            }
        }
        Init { cfg, state: State::Idle, info: Info::default(), fw, fw_pos: 0, pending: None, retries: 0, err: None, sent: 0 }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn info(&self) -> &Info {
        &self.info
    }
    pub fn error(&self) -> Option<InitError> {
        self.err
    }
    /// `Loaded` once the patchram was actually downloaded and launched (not merely given).
    pub fn firmware(&self) -> Fw {
        self.fw
    }

    pub fn start(&mut self) -> Step {
        self.state = State::Reset;
        self.send(cmd::reset())
    }

    fn send(&mut self, pkt: Vec<u8>) -> Step {
        let op = u16::from_le_bytes([pkt[1], pkt[2]]);
        self.pending = Some((op, pkt.clone()));
        self.retries = 0;
        self.sent += 1;
        Step::Send(pkt)
    }

    fn fail(&mut self, e: InitError) -> Step {
        self.state = State::Failed;
        self.pending = None;
        self.err = Some(e);
        Step::Failed(e)
    }

    /// No answer within the caller's timeout: resend, or give up.
    pub fn on_timeout(&mut self) -> Step {
        let Some((op, pkt)) = self.pending.clone() else { return Step::Wait };
        if self.retries >= self.cfg.max_retries {
            return self.fail(InitError::Timeout(op));
        }
        self.retries += 1;
        self.sent += 1;
        Step::Send(pkt)
    }

    /// Events not meant for the command in flight (other opcodes, advertising, vendor noise) are ignored.
    pub fn on_event(&mut self, ev: &Event) -> Step {
        let Some((op, _)) = &self.pending else { return Step::Wait };
        let op = *op;
        if let Event::CommandStatus { status, opcode, .. } = ev
            && *opcode == op
            && *status != 0
        {
            return self.fail(InitError::CommandFailed { opcode: op, status: *status });
        }
        let Some((status, ret)) = ev.complete_for(op) else { return Step::Wait };
        if status != 0 {
            return self.fail(InitError::CommandFailed { opcode: op, status });
        }
        let ret = ret.to_vec();
        self.pending = None;
        self.completed(&ret, op)
    }

    /// After a `Delay` or a `SetBaud`.
    pub fn resume(&mut self) -> Step {
        match self.state {
            State::FwSettle => {
                self.state = State::Reset2;
                self.send(cmd::reset())
            }
            State::BaudApply => self.after_baud(),
            _ => Step::Wait,
        }
    }

    fn broadcom(&self) -> bool {
        self.info.version.is_some_and(|v| v.is_broadcom())
    }

    fn completed(&mut self, ret: &[u8], op: u16) -> Step {
        match self.state {
            State::Reset => {
                self.state = State::ReadVersion;
                self.send(cmd::read_local_version())
            }
            State::ReadVersion => {
                let Ok(v) = LocalVersion::parse(ret) else { return self.fail(InitError::BadReply(op)) };
                self.info.version = Some(v);
                if self.broadcom() && self.cfg.firmware.is_some() {
                    self.state = State::FwMinidriver;
                    self.send(cmd::bcm_download_minidriver())
                } else {
                    self.after_firmware()
                }
            }
            State::FwMinidriver => {
                self.state = State::FwPatch;
                self.next_patch()
            }
            State::FwPatch => self.next_patch(),
            State::FwLaunch => {
                self.fw = Fw::Loaded;
                self.state = State::FwSettle;
                Step::Delay(self.cfg.settle_ms)
            }
            State::Reset2 => self.after_firmware(),
            State::WriteBdAddr => self.after_bd_addr(),
            State::Baud => {
                self.state = State::BaudApply;
                Step::SetBaud(self.cfg.baud.unwrap_or(0))
            }
            State::ReadBdAddr => {
                let Ok(a) = event::parse_bd_addr(ret) else { return self.fail(InitError::BadReply(op)) };
                self.info.bd_addr = Some(a);
                self.state = State::ReadFeatures;
                self.send(cmd::read_local_features())
            }
            State::ReadFeatures => {
                let Some(f) = ret.get(..8) else { return self.fail(InitError::BadReply(op)) };
                let mut a = [0u8; 8];
                a.copy_from_slice(f);
                self.info.features = Some(a);
                self.state = State::SetEventMask;
                self.send(cmd::set_event_mask(self.cfg.event_mask))
            }
            State::SetEventMask => {
                self.state = State::LeSetEventMask;
                self.send(cmd::le_set_event_mask(self.cfg.le_event_mask))
            }
            State::LeSetEventMask => {
                self.state = State::Ready;
                Step::Done
            }
            _ => Step::Wait,
        }
    }

    /// The next Write_RAM / Launch_RAM record of the firmware file.
    fn next_patch(&mut self) -> Step {
        let fw = self.cfg.firmware.as_deref().unwrap_or(&[]);
        let rest = fw.get(self.fw_pos..).unwrap_or(&[]);
        let Some(Ok(rec)) = hcd::records(rest).next() else { return self.fail(InitError::BadReply(cmd::BCM_WRITE_RAM)) };
        let Ok(pkt) = rec.to_command() else { return self.fail(InitError::BadReply(rec.opcode)) };
        let opcode = rec.opcode;
        self.fw_pos += 3 + rec.data.len();
        if opcode == cmd::BCM_LAUNCH_RAM {
            self.state = State::FwLaunch;
        }
        self.send(pkt)
    }

    fn after_firmware(&mut self) -> Step {
        if self.broadcom()
            && let Some(a) = self.cfg.bd_addr
        {
            self.state = State::WriteBdAddr;
            return self.send(cmd::bcm_write_bd_addr(a));
        }
        self.after_bd_addr()
    }

    fn after_bd_addr(&mut self) -> Step {
        if self.broadcom()
            && let Some(b) = self.cfg.baud
            && let Ok(pkt) = cmd::bcm_update_uart_baud(b)
        {
            self.state = State::Baud;
            return self.send(pkt);
        }
        self.after_baud()
    }

    fn after_baud(&mut self) -> Step {
        self.state = State::ReadBdAddr;
        self.send(cmd::read_bd_addr())
    }
}
