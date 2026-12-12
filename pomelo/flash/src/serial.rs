// SPDX-License-Identifier: GPL-2.0-only
//! Linux serial port (termios, no libc crate): raw 8N1, read timeout, DTR/RTS reset sequences.
use crate::esp::{Port, Reset};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::time::Duration;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios { iflag: u32, oflag: u32, cflag: u32, lflag: u32, line: u8, cc: [u8; 32], ispeed: u32, ospeed: u32 }

unsafe extern "C" {
    fn tcgetattr(fd: i32, t: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, act: i32, t: *const Termios) -> i32;
    fn cfmakeraw(t: *mut Termios);
    fn cfsetspeed(t: *mut Termios, speed: u32) -> i32;
    fn tcflush(fd: i32, q: i32) -> i32;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}
const O_NOCTTY: i32 = 0o400; const O_NONBLOCK: i32 = 0o4000;
const TCSANOW: i32 = 0; const TCIFLUSH: i32 = 0;
const CLOCAL: u32 = 0o4000; const CREAD: u32 = 0o200; const CSTOPB: u32 = 0o2000; const CRTSCTS: u32 = 0o20000000000;
const VTIME: usize = 5; const VMIN: usize = 6;
const TIOCMBIS: u64 = 0x5416; const TIOCMBIC: u64 = 0x5417;
const TIOCM_DTR: i32 = 0x002; const TIOCM_RTS: i32 = 0x004;
const F_SETFL: i32 = 4;

pub struct Serial { f: File }

fn speed_const(baud: u32) -> io::Result<u32> {
    // Linux termios speed constants (B*): the low values are the classic table, the high ones start at 0o10001.
    Ok(match baud { 9600 => 0o15, 19200 => 0o16, 38400 => 0o17, 57600 => 0o10001, 115200 => 0o10002, 230400 => 0o10003, 460800 => 0o10004,
        500000 => 0o10005, 576000 => 0o10006, 921600 => 0o10007, 1000000 => 0o10010, 1500000 => 0o10012, 2000000 => 0o10013,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unsupported baud rate {baud}"))) })
}

impl Serial {
    pub fn open(path: &str, baud: u32) -> io::Result<Serial> {
        let f = OpenOptions::new().read(true).write(true).custom_flags(O_NOCTTY | O_NONBLOCK).open(path)?;
        let s = Serial { f };
        s.configure(baud)?;
        unsafe { fcntl(s.f.as_raw_fd(), F_SETFL, 0) }; // back to blocking; reads time out through VTIME
        Ok(s)
    }
    fn configure(&self, baud: u32) -> io::Result<()> {
        let fd = self.f.as_raw_fd();
        let mut t = Termios { iflag: 0, oflag: 0, cflag: 0, lflag: 0, line: 0, cc: [0; 32], ispeed: 0, ospeed: 0 };
        if unsafe { tcgetattr(fd, &mut t) } != 0 { return Err(io::Error::last_os_error()); }
        unsafe { cfmakeraw(&mut t) };
        t.cflag |= CLOCAL | CREAD; t.cflag &= !(CSTOPB | CRTSCTS);
        t.cc[VMIN] = 0; t.cc[VTIME] = 1; // return after 0.1 s without data
        if unsafe { cfsetspeed(&mut t, speed_const(baud)?) } != 0 { return Err(io::Error::last_os_error()); }
        if unsafe { tcsetattr(fd, TCSANOW, &t) } != 0 { return Err(io::Error::last_os_error()); }
        Ok(())
    }
    fn line(&self, bit: i32, on: bool) { let v = bit; unsafe { ioctl(self.f.as_raw_fd(), if on { TIOCMBIS } else { TIOCMBIC }, &v as *const i32) }; }
}
impl Read for Serial { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { self.f.read(b) } }
impl Write for Serial { fn write(&mut self, b: &[u8]) -> io::Result<usize> { self.f.write(b) } fn flush(&mut self) -> io::Result<()> { Ok(()) } }
impl Port for Serial {
    fn set_baud(&mut self, baud: u32) -> io::Result<()> { self.configure(baud) }
    fn flush_input(&mut self) { unsafe { tcflush(self.f.as_raw_fd(), TCIFLUSH) }; }
    fn reset(&mut self, mode: Reset) -> io::Result<()> {
        let ms = |n| std::thread::sleep(Duration::from_millis(n));
        // Sequences as used by esptool (DTR drives GPIO0 low = download mode, RTS drives EN/reset).  Unverified on hardware.
        match mode {
            Reset::None => {}
            Reset::Classic => { self.line(TIOCM_DTR, false); self.line(TIOCM_RTS, true); ms(100); self.line(TIOCM_DTR, true); self.line(TIOCM_RTS, false); ms(50); self.line(TIOCM_DTR, false); }
            Reset::UsbJtag => {
                self.line(TIOCM_RTS, false); self.line(TIOCM_DTR, false); ms(100);
                self.line(TIOCM_DTR, true); self.line(TIOCM_RTS, false); ms(100);
                self.line(TIOCM_RTS, true); self.line(TIOCM_DTR, false); self.line(TIOCM_RTS, true); ms(100);
                self.line(TIOCM_RTS, false); self.line(TIOCM_DTR, false);
            }
        }
        Ok(())
    }
}
