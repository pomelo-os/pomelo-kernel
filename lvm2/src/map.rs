//! Volume groups and the mapping of logical-volume sectors to physical ones.

use crate::text::{self, Value};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvDef {
    /// Name inside the metadata (`pv0`).
    pub name: String,
    /// UUID without dashes.
    pub uuid: String,
    /// First sector of the data area (physical extent 0).
    pub pe_start: u64,
    pub pe_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegKind {
    /// `stripe_size` sectors per stripe unit (0 for one stripe); each stripe is
    /// (PV index into `Vg::pvs`, first extent on that PV).
    Striped { stripe_size: u64, stripes: Vec<(usize, u64)> },
    /// A type this reader does not implement (mirror, raid1, thin, ...).
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub start_extent: u64,
    pub extent_count: u64,
    pub kind: SegKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv {
    pub name: String,
    pub visible: bool,
    pub writable: bool,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vg {
    pub name: String,
    pub uuid: String,
    pub seqno: u64,
    /// Sectors per extent.
    pub extent_size: u64,
    pub pvs: Vec<PvDef>,
    pub lvs: Vec<Lv>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VgError {
    Syntax,
    NoVolumeGroup,
    Invalid(&'static str),
}

fn strings(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| if let Value::Str(s) = x { Some(s.as_str()) } else { None }).collect(),
        _ => Vec::new(),
    }
}

impl Vg {
    pub fn parse(text: &str) -> Result<Vg, VgError> {
        let root = text::parse(text).map_err(|_| VgError::Syntax)?;
        // The volume group is the one top-level section.
        let (name, vg) = root.items().iter().find(|(_, v)| matches!(v, Value::Section(_))).ok_or(VgError::NoVolumeGroup)?;
        let extent_size = vg.int("extent_size").filter(|&e| e > 0).ok_or(VgError::Invalid("extent_size"))? as u64;
        let mut pvs = Vec::new();
        for (pname, pv) in vg.get("physical_volumes").map(|p| p.items()).unwrap_or(&[]) {
            let uuid: String = pv.str("id").ok_or(VgError::Invalid("pv id"))?.chars().filter(|c| *c != '-').collect();
            let pe_start = pv.int("pe_start").filter(|&v| v >= 0).ok_or(VgError::Invalid("pe_start"))? as u64;
            let pe_count = pv.int("pe_count").filter(|&v| v >= 0).ok_or(VgError::Invalid("pe_count"))? as u64;
            pvs.push(PvDef { name: pname.clone(), uuid, pe_start, pe_count });
        }
        let mut lvs = Vec::new();
        for (lname, lv) in vg.get("logical_volumes").map(|p| p.items()).unwrap_or(&[]) {
            let status = strings(lv.get("status"));
            let count = lv.int("segment_count").filter(|&c| (1..=4096).contains(&c)).ok_or(VgError::Invalid("segment_count"))?;
            let mut segments = Vec::new();
            for n in 1..=count {
                let seg = lv.get(&alloc::format!("segment{n}")).ok_or(VgError::Invalid("segment"))?;
                let start_extent = seg.int("start_extent").filter(|&v| v >= 0).ok_or(VgError::Invalid("start_extent"))? as u64;
                let extent_count = seg.int("extent_count").filter(|&v| v > 0).ok_or(VgError::Invalid("extent_count"))? as u64;
                let ty = seg.str("type").ok_or(VgError::Invalid("type"))?;
                let kind = if ty == "striped" {
                    let n_stripes = seg.int("stripe_count").filter(|&v| (1..=128).contains(&v)).ok_or(VgError::Invalid("stripe_count"))? as usize;
                    let stripe_size = if n_stripes > 1 { seg.int("stripe_size").filter(|&v| v > 0).ok_or(VgError::Invalid("stripe_size"))? as u64 } else { 0 };
                    let Some(Value::Array(a)) = seg.get("stripes") else { return Err(VgError::Invalid("stripes")) };
                    if a.len() != n_stripes * 2 || extent_count % n_stripes as u64 != 0 {
                        return Err(VgError::Invalid("stripes"));
                    }
                    let mut stripes = Vec::new();
                    for pair in a.chunks(2) {
                        let (Value::Str(pv), Value::Int(first)) = (&pair[0], &pair[1]) else { return Err(VgError::Invalid("stripes")) };
                        let index = pvs.iter().position(|p| p.name == *pv).ok_or(VgError::Invalid("stripe pv"))?;
                        if *first < 0 || *first as u64 + extent_count / n_stripes as u64 > pvs[index].pe_count {
                            return Err(VgError::Invalid("stripe range"));
                        }
                        stripes.push((index, *first as u64));
                    }
                    SegKind::Striped { stripe_size, stripes }
                } else {
                    SegKind::Unsupported(String::from(ty))
                };
                segments.push(Segment { start_extent, extent_count, kind });
            }
            // Segments must tile the LV without gaps.
            let mut next = 0;
            for s in &segments {
                if s.start_extent != next {
                    return Err(VgError::Invalid("segment gap"));
                }
                next += s.extent_count;
            }
            lvs.push(Lv { name: lname.clone(), visible: status.contains(&"VISIBLE"), writable: status.contains(&"WRITE"), segments });
        }
        Ok(Vg {
            name: name.clone(),
            uuid: vg.str("id").unwrap_or("").chars().filter(|c| *c != '-').collect(),
            seqno: vg.int("seqno").unwrap_or(0).max(0) as u64,
            extent_size,
            pvs,
            lvs,
        })
    }
}

/// A contiguous piece of an I/O request that lands on one physical volume.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece {
    /// Index into `Vg::pvs`.
    pub pv: usize,
    /// Sector on that PV.
    pub sector: u64,
    pub sectors: u64,
}

impl Lv {
    pub fn sectors(&self, vg: &Vg) -> u64 {
        self.segments.iter().map(|s| s.extent_count).sum::<u64>() * vg.extent_size
    }

    pub fn supported(&self) -> bool {
        self.segments.iter().all(|s| matches!(s.kind, SegKind::Striped { .. }))
    }

    /// Where `count` sectors starting at LV sector `sector` live, as pieces
    /// that are each contiguous on one PV.  `None` if the range runs past the end
    /// or touches an unsupported segment.
    pub fn map(&self, vg: &Vg, mut sector: u64, mut count: u64) -> Option<Vec<Piece>> {
        let mut out: Vec<Piece> = Vec::new();
        while count > 0 {
            let seg = self.segments.iter().find(|s| {
                let (a, b) = (s.start_extent * vg.extent_size, (s.start_extent + s.extent_count) * vg.extent_size);
                sector >= a && sector < b
            })?;
            let SegKind::Striped { stripe_size, stripes } = &seg.kind else { return None };
            let seg_start = seg.start_extent * vg.extent_size;
            let seg_end = (seg.start_extent + seg.extent_count) * vg.extent_size;
            let rel = sector - seg_start;
            let (pv, first_extent) = if stripes.len() == 1 {
                stripes[0]
            } else {
                stripes[((rel / stripe_size) % stripes.len() as u64) as usize]
            };
            let (within, run) = if stripes.len() == 1 {
                (rel, (seg_end - sector).min(count))
            } else {
                let chunk = rel / stripe_size;
                let row = chunk / stripes.len() as u64;
                let in_chunk = rel % stripe_size;
                (row * stripe_size + in_chunk, (stripe_size - in_chunk).min(count).min(seg_end - sector))
            };
            let phys = vg.pvs[pv].pe_start + first_extent * vg.extent_size + within;
            match out.last_mut() {
                Some(last) if last.pv == pv && last.sector + last.sectors == phys => last.sectors += run,
                _ => out.push(Piece { pv, sector: phys, sectors: run }),
            }
            sector += run;
            count -= run;
        }
        Some(out)
    }
}
