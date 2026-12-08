// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The KMS object model and the commit logic shared by the legacy and the
//! atomic interface: every request is turned into a complete new state,
//! validated as a whole and only then handed to the driver.
//!
//! Each output of a driver is one connector + encoder + CRTC + a primary and a
//! cursor plane.  Planes cannot scale or move: the primary plane covers the
//! whole CRTC (it may pan inside a larger framebuffer), like the planes of
//! simple virtual display hardware.

use super::modes::{self, Mode};
use super::*;

// Object ids.  Dynamic objects (framebuffers, blobs) are numbered from FIRST_DYNAMIC.
const CRTC_BASE: u32 = 40;
const PLANE_BASE: u32 = 60;
const ENCODER_BASE: u32 = 90;
const CONNECTOR_BASE: u32 = 110;
const MAX_OUTPUTS: usize = 16;
const FIRST_DYNAMIC: u32 = 200;

pub const OBJ_CRTC: u32 = 0xcccc_cccc;
pub const OBJ_CONNECTOR: u32 = 0xc0c0_c0c0;
pub const OBJ_ENCODER: u32 = 0xe0e0_e0e0;
pub const OBJ_MODE: u32 = 0xdede_dede;
pub const OBJ_PROPERTY: u32 = 0xb0b0_b0b0;
pub const OBJ_FB: u32 = 0xfbfb_fbfb;
pub const OBJ_BLOB: u32 = 0xbbbb_bbbb;
pub const OBJ_PLANE: u32 = 0xeeee_eeee;

pub fn crtc_id(i: usize) -> u32 {
    CRTC_BASE + i as u32
}
pub fn plane_id(i: usize, cursor: bool) -> u32 {
    PLANE_BASE + 2 * i as u32 + cursor as u32
}
pub fn encoder_id(i: usize) -> u32 {
    ENCODER_BASE + i as u32
}
pub fn connector_id(i: usize) -> u32 {
    CONNECTOR_BASE + i as u32
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Obj {
    Crtc(usize),
    Connector(usize),
    Encoder(usize),
    Plane(usize, bool),
    Fb(u32),
    Blob(u32),
}

impl Obj {
    pub fn kind(&self) -> u32 {
        match self {
            Obj::Crtc(_) => OBJ_CRTC,
            Obj::Connector(_) => OBJ_CONNECTOR,
            Obj::Encoder(_) => OBJ_ENCODER,
            Obj::Plane(..) => OBJ_PLANE,
            Obj::Fb(_) => OBJ_FB,
            Obj::Blob(_) => OBJ_BLOB,
        }
    }
}

// ---------------------------------------------------------------------------
// Properties (the same ids on every device).
// ---------------------------------------------------------------------------

pub const P_TYPE: u32 = 1;
pub const P_FB_ID: u32 = 2;
pub const P_CRTC_ID: u32 = 3;
pub const P_SRC_X: u32 = 4;
pub const P_SRC_Y: u32 = 5;
pub const P_SRC_W: u32 = 6;
pub const P_SRC_H: u32 = 7;
pub const P_CRTC_X: u32 = 8;
pub const P_CRTC_Y: u32 = 9;
pub const P_CRTC_W: u32 = 10;
pub const P_CRTC_H: u32 = 11;
pub const P_IN_FORMATS: u32 = 12;
pub const P_ACTIVE: u32 = 13;
pub const P_MODE_ID: u32 = 14;
pub const P_DPMS: u32 = 15;
pub const P_EDID: u32 = 16;
pub const P_NON_DESKTOP: u32 = 17;

const F_RANGE: u32 = 1 << 1;
const F_IMMUTABLE: u32 = 1 << 2;
const F_ENUM: u32 = 1 << 3;
const F_BLOB: u32 = 1 << 4;
const F_OBJECT: u32 = 1 << 6;
const F_SIGNED: u32 = 2 << 6;
const F_ATOMIC: u32 = 0x8000_0000;

pub struct PropDef {
    pub id: u32,
    pub name: &'static str,
    pub flags: u32,
    /// Range limits, or the object type for object properties.
    pub values: &'static [u64],
    pub enums: &'static [(u64, &'static str)],
}

const U32_MAX: u64 = u32::MAX as u64;
const I32_MIN: u64 = i32::MIN as i64 as u64;
const I32_MAX: u64 = i32::MAX as u64;

pub static PROPS: [PropDef; 17] = [
    PropDef { id: P_TYPE, name: "type", flags: F_ENUM | F_IMMUTABLE, values: &[], enums: &[(0, "Overlay"), (1, "Primary"), (2, "Cursor")] },
    PropDef { id: P_FB_ID, name: "FB_ID", flags: F_OBJECT | F_ATOMIC, values: &[OBJ_FB as u64], enums: &[] },
    PropDef { id: P_CRTC_ID, name: "CRTC_ID", flags: F_OBJECT | F_ATOMIC, values: &[OBJ_CRTC as u64], enums: &[] },
    PropDef { id: P_SRC_X, name: "SRC_X", flags: F_RANGE | F_ATOMIC, values: &[0, U32_MAX], enums: &[] },
    PropDef { id: P_SRC_Y, name: "SRC_Y", flags: F_RANGE | F_ATOMIC, values: &[0, U32_MAX], enums: &[] },
    PropDef { id: P_SRC_W, name: "SRC_W", flags: F_RANGE | F_ATOMIC, values: &[0, U32_MAX], enums: &[] },
    PropDef { id: P_SRC_H, name: "SRC_H", flags: F_RANGE | F_ATOMIC, values: &[0, U32_MAX], enums: &[] },
    PropDef { id: P_CRTC_X, name: "CRTC_X", flags: F_SIGNED | F_ATOMIC, values: &[I32_MIN, I32_MAX], enums: &[] },
    PropDef { id: P_CRTC_Y, name: "CRTC_Y", flags: F_SIGNED | F_ATOMIC, values: &[I32_MIN, I32_MAX], enums: &[] },
    PropDef { id: P_CRTC_W, name: "CRTC_W", flags: F_RANGE | F_ATOMIC, values: &[0, I32_MAX], enums: &[] },
    PropDef { id: P_CRTC_H, name: "CRTC_H", flags: F_RANGE | F_ATOMIC, values: &[0, I32_MAX], enums: &[] },
    PropDef { id: P_IN_FORMATS, name: "IN_FORMATS", flags: F_BLOB | F_IMMUTABLE, values: &[], enums: &[] },
    PropDef { id: P_ACTIVE, name: "ACTIVE", flags: F_RANGE | F_ATOMIC, values: &[0, 1], enums: &[] },
    PropDef { id: P_MODE_ID, name: "MODE_ID", flags: F_BLOB | F_ATOMIC, values: &[], enums: &[] },
    PropDef { id: P_DPMS, name: "DPMS", flags: F_ENUM, values: &[], enums: &[(0, "On"), (1, "Standby"), (2, "Suspend"), (3, "Off")] },
    PropDef { id: P_EDID, name: "EDID", flags: F_BLOB | F_IMMUTABLE, values: &[], enums: &[] },
    PropDef { id: P_NON_DESKTOP, name: "non-desktop", flags: F_RANGE | F_IMMUTABLE, values: &[0, 1], enums: &[] },
];

pub fn prop(id: u32) -> Option<&'static PropDef> {
    PROPS.iter().find(|p| p.id == id)
}

// ---------------------------------------------------------------------------
// State.
// ---------------------------------------------------------------------------

pub struct Fb {
    pub gem: Arc<Gem>,
    pub w: u32,
    pub h: u32,
    pub fourcc: u32,
    pub pitch: u32,
    pub offset: u32,
    /// Id of the file that created it (0: no owner any more, freed once unused).
    pub owner: u64,
}

pub struct Blob {
    pub data: Vec<u8>,
    /// Id of the creating file (0: the driver).
    pub owner: u64,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PlaneSt {
    pub crtc: u32,
    pub fb: u32,
    /// src x, y, w, h in 16.16 fixed point.
    pub src: [u32; 4],
    pub cx: i32,
    pub cy: i32,
    pub cw: u32,
    pub ch: u32,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct CrtcSt {
    pub active: bool,
    pub mode: Option<Mode>,
    pub mode_blob: u32,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConnSt {
    pub crtc: u32,
    pub dpms: u32,
}

#[derive(Clone, Default)]
pub struct Out {
    pub primary: PlaneSt,
    pub cursor: PlaneSt,
    pub crtc: CrtcSt,
    pub conn: ConnSt,
}

/// What the hardware is showing.
#[derive(Default)]
struct Hw {
    scan: Option<Scanout>,
    /// Framebuffer id and buffer id of the cursor image shown.
    cursor_img: Option<(u32, u64)>,
    cursor_pos: (i32, i32),
}

/// `touched` bits: the CRTC, connector or primary plane was addressed / the cursor image was (re)set.
pub const T_MAIN: u8 = 1;
pub const T_CURSOR: u8 = 2;
/// The CRTC is part of the request at all (events, busy check).
pub const T_ANY: u8 = 4;

pub struct Kms {
    pub outs: Vec<Out>,
    hw: Vec<Hw>,
    pub fbs: BTreeMap<u32, Fb>,
    pub blobs: BTreeMap<u32, Blob>,
    next_id: u32,
    /// Cursor hotspot per output (legacy CURSOR2).
    pub hot: Vec<(i32, i32)>,
    /// Framebuffer made by the legacy cursor ioctl, per output (0 = none).
    pub cursor_fb: Vec<u32>,
    edid_blob: Vec<u32>,
    formats_blob: [u32; 2],
    /// Time until which a requested flip event is outstanding, per output.
    flip_due: Vec<u64>,
    pub limits: (u32, u32, u32, u32),
    pub cursor_size: u32,
}

/// `struct drm_format_modifier_blob` with the linear modifier for all formats.
fn formats_blob(formats: &[u32]) -> Vec<u8> {
    let n = formats.len().min(64) as u32;
    let offset = 24u32;
    let moff = (offset + 4 * n + 7) & !7;
    let mut b = Vec::new();
    for v in [1u32, 0, n, offset, 1, moff] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for f in &formats[..n as usize] {
        b.extend_from_slice(&f.to_le_bytes());
    }
    b.resize(moff as usize, 0);
    let mask: u64 = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
    b.extend_from_slice(&mask.to_le_bytes()); // formats
    b.extend_from_slice(&0u32.to_le_bytes()); // offset
    b.extend_from_slice(&0u32.to_le_bytes()); // pad
    b.extend_from_slice(&0u64.to_le_bytes()); // DRM_FORMAT_MOD_LINEAR
    b
}

pub fn event_bytes(typ: u32, user_data: u64, due_ns: u64, seq: u32, crtc: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0..4].copy_from_slice(&typ.to_le_bytes());
    e[4..8].copy_from_slice(&32u32.to_le_bytes());
    e[8..16].copy_from_slice(&user_data.to_le_bytes());
    e[16..20].copy_from_slice(&((due_ns / 1_000_000_000) as u32).to_le_bytes());
    e[20..24].copy_from_slice(&((due_ns % 1_000_000_000 / 1000) as u32).to_le_bytes());
    e[24..28].copy_from_slice(&seq.to_le_bytes());
    e[28..32].copy_from_slice(&crtc.to_le_bytes());
    e
}

pub const EVENT_VBLANK: u32 = 1;
pub const EVENT_FLIP_COMPLETE: u32 = 2;

/// Options of a commit.
pub struct Commit {
    pub test_only: bool,
    pub allow_modeset: bool,
    /// Fail with EBUSY while an earlier flip event is outstanding (non-blocking commits).
    pub nonblocking: bool,
    /// `user_data` of the completion event to send for every touched CRTC.
    pub event: Option<u64>,
}

impl Kms {
    pub fn new(drv: &Arc<dyn Driver>) -> Result<Kms, Errno> {
        let n = drv.outputs();
        if n == 0 || n > MAX_OUTPUTS {
            return Err(EINVAL);
        }
        let mut k = Kms {
            outs: alloc::vec![Out::default(); n],
            hw: (0..n).map(|_| Hw::default()).collect(),
            fbs: BTreeMap::new(),
            blobs: BTreeMap::new(),
            next_id: FIRST_DYNAMIC,
            hot: alloc::vec![(0, 0); n],
            cursor_fb: alloc::vec![0; n],
            edid_blob: alloc::vec![0; n],
            formats_blob: [0; 2],
            flip_due: alloc::vec![0; n],
            limits: drv.limits(),
            cursor_size: drv.cursor_size(),
        };
        k.formats_blob[0] = k.new_blob(formats_blob(drv.formats()), 0)?;
        k.formats_blob[1] = k.new_blob(formats_blob(&[FOURCC_ARGB8888]), 0)?;
        for i in 0..n {
            k.refresh_edid(drv, i);
        }
        Ok(k)
    }

    pub fn new_blob(&mut self, data: Vec<u8>, owner: u64) -> Result<u32, Errno> {
        let id = self.alloc_id()?;
        self.blobs.insert(id, Blob { data, owner });
        Ok(id)
    }

    pub fn alloc_id(&mut self) -> Result<u32, Errno> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(ENOSPC)?;
        Ok(id)
    }

    /// Re-read the connector's EDID into its blob (replacing the old one).
    pub fn refresh_edid(&mut self, drv: &Arc<dyn Driver>, i: usize) {
        let edid = drv.probe(i).edid;
        let old = self.edid_blob[i];
        if old != 0 && edid.as_ref().is_some_and(|e| self.blobs.get(&old).is_some_and(|b| b.data == *e)) {
            return;
        }
        self.blobs.remove(&old);
        self.edid_blob[i] = match edid {
            Some(e) if !e.is_empty() && e.len() <= 4096 => self.new_blob(e, 0).unwrap_or(0),
            _ => 0,
        };
    }

    pub fn hw_scan(&self, i: usize) -> Option<Scanout> {
        self.hw[i].scan.clone()
    }

    pub fn edid_blob(&self, i: usize) -> u32 {
        self.edid_blob[i]
    }

    pub fn clear(&mut self) {
        self.outs.clear();
        self.hw.clear();
        self.fbs.clear();
        self.blobs.clear();
    }

    pub fn outputs(&self) -> usize {
        self.outs.len()
    }

    pub fn lookup(&self, id: u32) -> Option<Obj> {
        let n = self.outs.len() as u32;
        let rel = |base: u32, count: u32| id.checked_sub(base).filter(|r| *r < count).map(|r| r as usize);
        if let Some(i) = rel(CRTC_BASE, n) {
            return Some(Obj::Crtc(i));
        }
        if let Some(r) = rel(PLANE_BASE, 2 * n) {
            return Some(Obj::Plane(r / 2, r % 2 == 1));
        }
        if let Some(i) = rel(ENCODER_BASE, n) {
            return Some(Obj::Encoder(i));
        }
        if let Some(i) = rel(CONNECTOR_BASE, n) {
            return Some(Obj::Connector(i));
        }
        if self.fbs.contains_key(&id) {
            return Some(Obj::Fb(id));
        }
        if self.blobs.contains_key(&id) {
            return Some(Obj::Blob(id));
        }
        None
    }

    /// Properties of an object, in the order they are listed.
    pub fn props_of(&self, obj: Obj) -> Vec<u32> {
        match obj {
            Obj::Plane(..) => alloc::vec![P_TYPE, P_FB_ID, P_CRTC_ID, P_SRC_X, P_SRC_Y, P_SRC_W, P_SRC_H, P_CRTC_X, P_CRTC_Y, P_CRTC_W, P_CRTC_H, P_IN_FORMATS],
            Obj::Crtc(_) => alloc::vec![P_ACTIVE, P_MODE_ID],
            Obj::Connector(i) => {
                let mut v = alloc::vec![P_DPMS, P_CRTC_ID];
                if self.edid_blob[i] != 0 {
                    v.push(P_EDID);
                }
                v.push(P_NON_DESKTOP);
                v
            }
            _ => Vec::new(),
        }
    }

    pub fn value_of(&self, obj: Obj, p: u32) -> Option<u64> {
        let plane = |i: usize, c: bool| if c { &self.outs[i].cursor } else { &self.outs[i].primary };
        match (obj, p) {
            (Obj::Plane(_, c), P_TYPE) => Some(if c { 2 } else { 1 }),
            (Obj::Plane(i, c), P_FB_ID) => Some(plane(i, c).fb as u64),
            (Obj::Plane(i, c), P_CRTC_ID) => Some(plane(i, c).crtc as u64),
            (Obj::Plane(i, c), P_SRC_X) => Some(plane(i, c).src[0] as u64),
            (Obj::Plane(i, c), P_SRC_Y) => Some(plane(i, c).src[1] as u64),
            (Obj::Plane(i, c), P_SRC_W) => Some(plane(i, c).src[2] as u64),
            (Obj::Plane(i, c), P_SRC_H) => Some(plane(i, c).src[3] as u64),
            (Obj::Plane(i, c), P_CRTC_X) => Some(plane(i, c).cx as i64 as u64),
            (Obj::Plane(i, c), P_CRTC_Y) => Some(plane(i, c).cy as i64 as u64),
            (Obj::Plane(i, c), P_CRTC_W) => Some(plane(i, c).cw as u64),
            (Obj::Plane(i, c), P_CRTC_H) => Some(plane(i, c).ch as u64),
            (Obj::Plane(_, c), P_IN_FORMATS) => Some(self.formats_blob[c as usize] as u64),
            (Obj::Crtc(i), P_ACTIVE) => Some(self.outs[i].crtc.active as u64),
            (Obj::Crtc(i), P_MODE_ID) => Some(self.outs[i].crtc.mode_blob as u64),
            (Obj::Connector(i), P_DPMS) => Some(self.outs[i].conn.dpms as u64),
            (Obj::Connector(i), P_CRTC_ID) => Some(self.outs[i].conn.crtc as u64),
            (Obj::Connector(i), P_EDID) => Some(self.edid_blob[i] as u64),
            (Obj::Connector(_), P_NON_DESKTOP) => Some(0),
            _ => None,
        }
    }

    pub fn formats_blob_id(&self, cursor: bool) -> u32 {
        self.formats_blob[cursor as usize]
    }

    /// Apply one property change to `new` (a copy of the current state).
    /// Returns the output it touched.
    pub fn set_prop(&self, new: &mut [Out], obj: Obj, p: u32, v: u64) -> Result<usize, Errno> {
        let def = prop(p).ok_or(ENOENT)?;
        let u32v = |v: u64| u32::try_from(v).map_err(|_| EINVAL);
        let i32v = |v: u64| i32::try_from(v as i64).map_err(|_| EINVAL);
        match obj {
            Obj::Plane(i, c) => {
                let pl = if c { &mut new[i].cursor } else { &mut new[i].primary };
                match p {
                    P_FB_ID => {
                        let id = u32v(v)?;
                        if id != 0 && !self.fbs.contains_key(&id) {
                            return Err(ENOENT);
                        }
                        pl.fb = id;
                    }
                    P_CRTC_ID => {
                        let id = u32v(v)?;
                        if id != 0 && !matches!(self.lookup(id), Some(Obj::Crtc(_))) {
                            return Err(ENOENT);
                        }
                        pl.crtc = id;
                    }
                    P_SRC_X => pl.src[0] = u32v(v)?,
                    P_SRC_Y => pl.src[1] = u32v(v)?,
                    P_SRC_W => pl.src[2] = u32v(v)?,
                    P_SRC_H => pl.src[3] = u32v(v)?,
                    P_CRTC_X => pl.cx = i32v(v)?,
                    P_CRTC_Y => pl.cy = i32v(v)?,
                    P_CRTC_W => pl.cw = u32v(v).ok().filter(|w| *w <= i32::MAX as u32).ok_or(EINVAL)?,
                    P_CRTC_H => pl.ch = u32v(v).ok().filter(|w| *w <= i32::MAX as u32).ok_or(EINVAL)?,
                    _ => return Err(EINVAL),
                }
                Ok(i)
            }
            Obj::Crtc(i) => {
                let c = &mut new[i].crtc;
                match p {
                    P_ACTIVE => {
                        if v > 1 {
                            return Err(EINVAL);
                        }
                        c.active = v == 1;
                    }
                    P_MODE_ID => {
                        let id = u32v(v)?;
                        if id == 0 {
                            c.mode = None;
                            c.mode_blob = 0;
                        } else {
                            let b = self.blobs.get(&id).ok_or(ENOENT)?;
                            c.mode = Some(Mode::from_user(&b.data).ok_or(EINVAL)?);
                            c.mode_blob = id;
                        }
                    }
                    _ => return Err(EINVAL),
                }
                Ok(i)
            }
            Obj::Connector(i) => {
                match p {
                    P_CRTC_ID => {
                        let id = u32v(v)?;
                        if id != 0 && !matches!(self.lookup(id), Some(Obj::Crtc(_))) {
                            return Err(ENOENT);
                        }
                        new[i].conn.crtc = id;
                    }
                    P_DPMS => {
                        if v > 3 {
                            return Err(EINVAL);
                        }
                        new[i].conn.dpms = v as u32;
                    }
                    _ => return Err(EINVAL),
                }
                Ok(i)
            }
            _ => {
                let _ = def;
                Err(EINVAL)
            }
        }
    }

    // -- validation ---------------------------------------------------------

    fn check(&self, drv: &Arc<dyn Driver>, i: usize, o: &Out) -> Result<(), Errno> {
        let crtc = crtc_id(i);
        if o.conn.crtc != 0 && o.conn.crtc != crtc {
            return Err(EINVAL);
        }
        for pl in [&o.primary, &o.cursor] {
            if pl.crtc != 0 && pl.crtc != crtc {
                return Err(EINVAL);
            }
            if (pl.fb == 0) != (pl.crtc == 0) {
                return Err(EINVAL);
            }
        }
        let (min_w, max_w, min_h, max_h) = self.limits;
        let mode = o.crtc.mode;
        if o.crtc.active {
            let m = mode.ok_or(EINVAL)?;
            if o.conn.crtc != crtc {
                return Err(EINVAL);
            }
            let (w, h) = (m.hdisplay as u32, m.vdisplay as u32);
            if w < min_w || w > max_w || h < min_h || h > max_h || !drv.mode_valid(i, &m) {
                return Err(EINVAL);
            }
        }
        if o.primary.fb != 0 {
            let fb = self.fbs.get(&o.primary.fb).ok_or(ENOENT)?;
            if !drv.formats().contains(&fb.fourcc) {
                return Err(EINVAL);
            }
            if let (true, Some(m)) = (o.crtc.active, mode) {
                let pl = &o.primary;
                let (w, h) = (m.hdisplay as u32, m.vdisplay as u32);
                // No scaling and no positioning: the plane is the CRTC.
                if pl.src[0] & 0xffff != 0 || pl.src[1] & 0xffff != 0 || pl.src[2] != w << 16 || pl.src[3] != h << 16 {
                    return Err(EINVAL);
                }
                if pl.cx != 0 || pl.cy != 0 || pl.cw != w || pl.ch != h {
                    return Err(EINVAL);
                }
                let (sx, sy) = ((pl.src[0] >> 16) as u64, (pl.src[1] >> 16) as u64);
                if sx + w as u64 > fb.w as u64 || sy + h as u64 > fb.h as u64 {
                    return Err(EINVAL);
                }
                // The last pixel read must lie inside the buffer (the framebuffer was
                // checked against it when created; this guards the panned window).
                let last = fb.offset as u64 + (sy + h as u64 - 1) * fb.pitch as u64 + (sx + w as u64) * 4;
                if last > fb.gem.size {
                    return Err(EINVAL);
                }
            }
        }
        if o.cursor.fb != 0 {
            let fb = self.fbs.get(&o.cursor.fb).ok_or(ENOENT)?;
            if fb.fourcc != FOURCC_ARGB8888 || fb.w > self.cursor_size || fb.h > self.cursor_size || fb.w == 0 || fb.h == 0 {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    fn scanout_of(&self, o: &Out) -> Option<Scanout> {
        if !o.crtc.active || o.primary.fb == 0 {
            return None;
        }
        let fb = self.fbs.get(&o.primary.fb)?;
        Some(Scanout {
            gem: fb.gem.clone(),
            fourcc: fb.fourcc,
            pitch: fb.pitch,
            offset: fb.offset,
            src_x: o.primary.src[0] >> 16,
            src_y: o.primary.src[1] >> 16,
            mode: o.crtc.mode?,
        })
    }

    fn cursor_of(&self, i: usize, o: &Out) -> Option<Cursor> {
        if !o.crtc.active || o.cursor.fb == 0 {
            return None;
        }
        let fb = self.fbs.get(&o.cursor.fb)?;
        Some(Cursor {
            gem: fb.gem.clone(),
            pitch: fb.pitch,
            offset: fb.offset,
            w: fb.w,
            h: fb.h,
            x: o.cursor.cx,
            y: o.cursor.cy,
            hot_x: self.hot[i].0,
            hot_y: self.hot[i].1,
        })
    }

    /// Nominal vblank at or after `now`: `(due time, sequence number)`.
    pub fn next_vblank(&self, i: usize, now: u64) -> (u64, u32) {
        let period = self.outs[i].crtc.mode.map(|m| m.frame_ns()).unwrap_or(16_666_667);
        let seq = now / period + 1;
        (seq * period, seq as u32)
    }

    pub fn current_sequence(&self, i: usize, now: u64) -> (u64, u32) {
        let period = self.outs[i].crtc.mode.map(|m| m.frame_ns()).unwrap_or(16_666_667);
        let seq = now / period;
        (seq * period, seq as u32)
    }

    /// Validate `new` and, unless `test_only`, put it on the hardware.
    /// `touched[i]` marks outputs the request addressed (they are re-presented
    /// even if nothing changed, so that a flip to the same buffer shows its new content).
    pub fn commit(&mut self, file: &DrmFile, new: Vec<Out>, touched: &[u8], c: &Commit) -> Result<(), Errno> {
        let drv = file.dev.drv.clone();
        let now = pic::now_ns();
        for (i, o) in new.iter().enumerate() {
            self.check(&drv, i, o)?;
            if touched[i] == 0 {
                continue;
            }
            let old = &self.outs[i];
            let modeset = old.crtc.active != o.crtc.active
                || old.conn.crtc != o.conn.crtc
                || (o.crtc.active && old.crtc.mode.map(|m| (m.hdisplay, m.vdisplay, m.clock)) != o.crtc.mode.map(|m| (m.hdisplay, m.vdisplay, m.clock)));
            if modeset && !c.allow_modeset {
                return Err(EINVAL);
            }
            if c.nonblocking && c.event.is_some() && self.flip_due[i] > now {
                return Err(EBUSY);
            }
        }
        if c.test_only {
            return Ok(());
        }
        let events = if c.event.is_some() { touched.iter().zip(&new).filter(|(t, o)| **t != 0 && o.crtc.active).count() } else { 0 };
        if events > 0 && file.st.lock().events.len() + events > MAX_EVENTS {
            return Err(ENOMEM);
        }
        for (i, o) in new.iter().enumerate() {
            let want = self.scanout_of(o);
            let fresh = match (&self.hw[i].scan, &want) {
                (None, None) => false,
                (Some(_), None) => {
                    drv.set_scanout(i, None)?;
                    self.hw[i].scan = None;
                    continue;
                }
                (None, Some(_)) => true,
                (Some(a), Some(b)) => a.mode != b.mode,
            };
            if let Some(s) = want {
                if fresh {
                    drv.set_scanout(i, Some(&s))?;
                    self.hw[i].scan = Some(s);
                } else if touched[i] & T_MAIN != 0 {
                    let r = Rect { x: 0, y: 0, w: s.mode.hdisplay as u32, h: s.mode.vdisplay as u32 };
                    drv.flush(i, &s, r)?;
                    self.hw[i].scan = Some(s);
                }
            }
            // Cursor: a new image (or one the client rewrote) is installed, a move is cheap.
            match self.cursor_of(i, o) {
                Some(c) => {
                    let img = (o.cursor.fb, c.gem.id);
                    if self.hw[i].cursor_img != Some(img) || touched[i] & T_CURSOR != 0 {
                        drv.cursor(i, Some(&c))?;
                        self.hw[i].cursor_img = Some(img);
                    } else if self.hw[i].cursor_pos != (c.x, c.y) {
                        drv.cursor_move(i, c.x, c.y);
                    }
                    self.hw[i].cursor_pos = (c.x, c.y);
                }
                None => {
                    if self.hw[i].cursor_img.take().is_some() {
                        let _ = drv.cursor(i, None);
                    }
                }
            }
        }
        // Commit the state, then the events (their time comes from the new mode).
        for (slot, o) in self.outs.iter_mut().zip(new) {
            *slot = o;
        }
        if let Some(user_data) = c.event {
            for i in 0..self.outs.len() {
                if touched[i] != 0 && self.outs[i].crtc.active {
                    let (due, seq) = self.next_vblank(i, now);
                    let ev = event_bytes(EVENT_FLIP_COMPLETE, user_data, due, seq, crtc_id(i));
                    let _ = file.push_event(due, ev);
                    self.flip_due[i] = due;
                }
            }
        }
        self.gc_orphans();
        Ok(())
    }

    // -- framebuffers -------------------------------------------------------

    pub fn add_fb(&mut self, fb: Fb) -> Result<u32, Errno> {
        let id = self.alloc_id()?;
        self.fbs.insert(id, fb);
        Ok(id)
    }

    fn fb_in_use(&self, id: u32) -> bool {
        self.outs.iter().any(|o| o.primary.fb == id || o.cursor.fb == id)
    }

    /// Delete a framebuffer; whatever shows it is switched off.
    pub fn remove_fb(&mut self, drv: &Arc<dyn Driver>, id: u32) {
        for i in 0..self.outs.len() {
            if self.outs[i].primary.fb == id {
                let _ = drv.set_scanout(i, None);
                self.hw[i].scan = None;
                let o = &mut self.outs[i];
                o.primary = PlaneSt::default();
                o.crtc.active = false;
                o.conn.crtc = 0;
            }
            if self.outs[i].cursor.fb == id {
                let _ = drv.cursor(i, None);
                self.hw[i].cursor_img = None;
                self.outs[i].cursor = PlaneSt::default();
            }
        }
        self.fbs.remove(&id);
    }

    /// Free framebuffers that lost their owner and are not shown any more.
    pub fn gc_orphans(&mut self) {
        let dead: Vec<u32> = self.fbs.iter().filter(|(id, f)| f.owner == 0 && !self.fb_in_use(**id)).map(|(id, _)| *id).collect();
        for id in dead {
            self.fbs.remove(&id);
        }
    }

    /// The last file was closed: everything off, the console back.
    pub fn lastclose(&mut self, drv: &Arc<dyn Driver>) {
        let mut was_on = false;
        for i in 0..self.outs.len() {
            if self.hw[i].scan.is_some() || self.hw[i].cursor_img.is_some() {
                was_on = true;
                let _ = drv.cursor(i, None);
                let _ = drv.set_scanout(i, None);
            }
            self.hw[i] = Hw::default();
            self.outs[i] = Out::default();
        }
        self.fbs.clear();
        self.hot.iter_mut().for_each(|h| *h = (0, 0));
        self.cursor_fb.iter_mut().for_each(|c| *c = 0);
        if was_on {
            drv.restore_console();
        }
        crate::fbcon::set_graphics(false, 0);
    }

    /// The display went to graphics mode: the text console must stop drawing.
    pub fn note_graphics(&self) {
        crate::fbcon::set_graphics(true, 0);
    }

    pub fn fb_geometry_ok(fb: &Fb) -> bool {
        let need = (fb.offset as u64).saturating_add((fb.h as u64).saturating_sub(1).saturating_mul(fb.pitch as u64)).saturating_add(fb.w as u64 * 4);
        fb.pitch >= fb.w.saturating_mul(4) && fb.pitch % 4 == 0 && fb.offset % 4 == 0 && need <= fb.gem.size
    }

    /// Modes of `i` for the user: current probe results.
    pub fn probe(&mut self, drv: &Arc<dyn Driver>, i: usize) -> ConnectorInfo {
        self.refresh_edid(drv, i);
        let mut info = drv.probe(i);
        // A mode set by user space is listed too if the connector does not know it.
        if info.connected && info.modes.is_empty() {
            info.modes.push(Mode::cvt(1024, 768, 60, modes::TYPE_PREFERRED | modes::TYPE_DRIVER));
        }
        info
    }
}
