// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Term evaluation: the part that actually walks AML bytecode.

use super::conv::*;
use super::*;
use core::cmp::Ordering;

/// Deepest nesting of terms (expression arguments, package bodies) across all active methods.
const MAX_NEST: u32 = 120;
/// Largest buffer, string or package the AML may build.
const MAX_OBJ: usize = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Flow {
    Normal,
    Break,
    Continue,
    Return,
}

pub(crate) struct Frame {
    pub data: Rc<[u8]>,
    pub pos: usize,
    pub end: usize,
    pub scope: NodeId,
    pub method: NodeId,
    pub args: [Val; 7],
    pub locals: [Val; 8],
    pub temps: Vec<NodeId>,
    pub flow: Flow,
    pub ret: Val,
    /// Definition-block load: method bodies and `Name` initialisers are recorded, not run.
    pub loading: bool,
}

impl Frame {
    pub fn new(data: Rc<[u8]>, pos: usize, end: usize, scope: NodeId, method: NodeId) -> Frame {
        Frame {
            data,
            pos,
            end,
            scope,
            method,
            args: core::array::from_fn(|_| Val::Un),
            locals: core::array::from_fn(|_| Val::Un),
            temps: Vec::new(),
            flow: Flow::Normal,
            ret: Val::Un,
            loading: false,
        }
    }

    fn peek(&self) -> Res<u8> {
        if self.pos < self.end { self.data.get(self.pos).copied().ok_or(Error::Malformed("end of table")) } else { Err(Error::Malformed("end of block")) }
    }

    fn u8(&mut self) -> Res<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }

    fn le(&mut self, n: usize) -> Res<u64> {
        let end = self.pos.checked_add(n).ok_or(Error::Malformed("overflow"))?;
        if end > self.end {
            return Err(Error::Malformed("truncated constant"));
        }
        let b = self.data.get(self.pos..end).ok_or(Error::Malformed("truncated constant"))?;
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * i);
        }
        self.pos = end;
        Ok(v)
    }

    /// The numeric value of a PkgLength encoding (the length includes the encoding itself).
    fn pkg_val(&mut self) -> Res<usize> {
        let lead = self.u8()?;
        let n = (lead >> 6) as usize;
        if n == 0 {
            return Ok((lead & 0x3f) as usize);
        }
        let mut v = (lead & 0x0f) as usize;
        for i in 0..n {
            v |= (self.u8()? as usize) << (4 + 8 * i);
        }
        Ok(v)
    }

    /// Absolute end of the package whose PkgLength starts at the current position.
    fn pkg_end(&mut self) -> Res<usize> {
        let start = self.pos;
        let v = self.pkg_val()?;
        let end = start.checked_add(v).ok_or(Error::Malformed("package length overflow"))?;
        if end > self.end || end < self.pos {
            return Err(Error::Malformed("package length beyond its block"));
        }
        Ok(end)
    }

    fn seg(&mut self) -> Res<[u8; 4]> {
        let v = self.le(4)? as u32;
        Ok(v.to_le_bytes())
    }

    fn name_ref(&mut self) -> Res<NameRef> {
        let mut r = NameRef { root: false, up: 0, n: 0, segs: [[0; 4]; 16] };
        loop {
            match self.peek()? {
                0x5c => {
                    r.root = true;
                    self.pos += 1;
                    break;
                }
                0x5e => {
                    r.up += 1;
                    self.pos += 1;
                    if r.up > 64 {
                        return Err(Error::Malformed("too many parent prefixes"));
                    }
                }
                _ => break,
            }
        }
        let count = match self.u8()? {
            0x00 => 0,
            0x2e => 2,
            0x2f => self.u8()? as usize,
            b if b == b'_' || b.is_ascii_uppercase() => {
                self.pos -= 1;
                1
            }
            _ => return Err(Error::Malformed("bad name string")),
        };
        if count > 16 {
            return Err(Error::Malformed("name path too long"));
        }
        for i in 0..count {
            let s = self.seg()?;
            if !(s[0] == b'_' || s[0].is_ascii_uppercase()) {
                return Err(Error::Malformed("bad name segment"));
            }
            r.segs[i] = s;
        }
        r.n = count as u8;
        Ok(r)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct NameRef {
    root: bool,
    up: u32,
    n: u8,
    segs: [[u8; 4]; 16],
}

impl NameRef {
    fn show(&self) -> String {
        let mut s = String::new();
        if self.root {
            s.push('\\');
        }
        for _ in 0..self.up {
            s.push('^');
        }
        for i in 0..self.n as usize {
            if i > 0 {
                s.push('.');
            }
            s.push_str(&String::from_utf8_lossy(&self.segs[i]));
        }
        s
    }
}

fn is_name_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_uppercase() || matches!(b, 0x5c | 0x5e | 0x2e | 0x2f)
}

impl Interp {
    pub(crate) fn step(&mut self) -> Res<()> {
        self.steps += 1;
        if self.steps > self.limits.steps {
            return Err(Error::Budget("step limit"));
        }
        if self.steps & 0x3ff == 0 && self.host.now_ns() > self.deadline {
            return Err(Error::Budget("time limit"));
        }
        Ok(())
    }

    pub(crate) fn alloc(&mut self, n: usize) -> Res<()> {
        if n > MAX_OBJ {
            return Err(Error::Budget("object too large"));
        }
        self.mem = self.mem.saturating_add(n);
        if self.mem > self.limits.mem { Err(Error::Budget("memory")) } else { Ok(()) }
    }

    fn lookup(&self, scope: NodeId, r: &NameRef) -> Option<NodeId> {
        let mut cur = if r.root { ROOT } else { scope };
        if !r.root {
            for _ in 0..r.up {
                cur = self.parent_of(cur);
            }
        }
        if r.n == 0 {
            return Some(cur);
        }
        let first = r.segs[0];
        let mut at = if !r.root && r.up == 0 {
            // Single segment (and the head of longer paths): search the scope, then its parents.
            let mut s = cur;
            let mut guard = 0;
            loop {
                if let Some(&k) = self.nodes.get(s as usize)?.kids.get(&first) {
                    break k;
                }
                if s == ROOT || guard > 64 {
                    return None;
                }
                s = self.parent_of(s);
                guard += 1;
            }
        } else {
            *self.nodes.get(cur as usize)?.kids.get(&first)?
        };
        for i in 1..r.n as usize {
            at = self.follow_alias(at);
            at = *self.nodes.get(at as usize)?.kids.get(&r.segs[i])?;
        }
        Some(self.follow_alias(at))
    }

    fn follow_alias(&self, mut id: NodeId) -> NodeId {
        for _ in 0..8 {
            match self.kind(id) {
                Some(Kind::Alias(t)) => id = *t,
                _ => break,
            }
        }
        id
    }

    /// Parent node and last segment for a name being declared.
    fn decl_target(&self, f: &Frame, r: &NameRef) -> Res<(NodeId, [u8; 4])> {
        if r.n == 0 {
            return Err(Error::Malformed("declaration without a name"));
        }
        let last = r.segs[r.n as usize - 1];
        let mut parent = if r.root { ROOT } else { f.scope };
        if !r.root {
            for _ in 0..r.up {
                parent = self.parent_of(parent);
            }
        }
        for i in 0..r.n as usize - 1 {
            parent = *self.nodes.get(parent as usize).and_then(|n| n.kids.get(&r.segs[i])).ok_or_else(|| Error::NotFound(r.show()))?;
        }
        Ok((parent, last))
    }

    fn declare(&mut self, f: &mut Frame, r: &NameRef, kind: Kind) -> Res<NodeId> {
        let (parent, seg) = self.decl_target(f, r)?;
        let id = self.add_node(parent, seg, kind);
        if !f.loading && !f.temps.contains(&id) {
            f.temps.push(id);
        }
        Ok(id)
    }

    // ---- term lists ----

    pub(crate) fn run_terms(&mut self, f: &mut Frame, end: usize) -> Res<()> {
        while f.pos < end && f.flow == Flow::Normal {
            self.term(f)?;
        }
        Ok(())
    }

    /// Run a block that defines objects (Device, Scope, ...): errors cost the rest of that block only.
    fn run_scope(&mut self, f: &mut Frame, node: NodeId, end: usize) -> Res<()> {
        let saved = f.scope;
        f.scope = node;
        let r = self.run_terms(f, end);
        f.scope = saved;
        f.pos = end;
        match r {
            Ok(()) => Ok(()),
            Err(e) if f.loading && !matches!(e, Error::Budget(_)) => {
                self.note_error(node, "(load)", &e);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn term(&mut self, f: &mut Frame) -> Res<Val> {
        self.step()?;
        if self.nest >= MAX_NEST {
            return Err(Error::Depth);
        }
        self.nest += 1;
        let r = self.term_inner(f);
        self.nest -= 1;
        r
    }

    pub(crate) fn int(&mut self, f: &mut Frame) -> Res<u64> {
        let v = self.term(f)?;
        self.to_int(v)
    }

    pub(crate) fn to_int(&mut self, v: Val) -> Res<u64> {
        let v = self.resolve(v)?;
        match v {
            Val::Int(i) => Ok(i),
            Val::Str(s) => Ok(str_to_int(&s, true, self.int32)),
            Val::Buf(b) => Ok(buf_to_int(&b.borrow(), self.int32)),
            other => Err(Error::Type(match other {
                Val::Pkg(_) => "package used as integer",
                Val::Un => "uninitialised value used as integer",
                _ => "reference used as integer",
            })),
        }
    }

    /// Follow references down to the data they designate; objects without data stay references.
    pub(crate) fn resolve(&mut self, v: Val) -> Res<Val> {
        let mut v = v;
        for _ in 0..8 {
            let Val::Ref(t) = &v else { return Ok(v) };
            let t = t.clone();
            v = match &*t {
                Target::Node(n) => match self.kind(*n) {
                    Some(Kind::Data(_) | Kind::Lazy(..) | Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. } | Kind::BufField { .. }) => self.read_node(*n)?,
                    _ => return Ok(v),
                },
                Target::Index(c, i) => self.index_read(c, *i)?,
                Target::Cell(c) => c.borrow().clone(),
                _ => Val::Un,
            };
        }
        Ok(v)
    }

    fn index_read(&mut self, c: &Val, i: usize) -> Res<Val> {
        match c {
            Val::Pkg(p) => p.borrow().get(i).cloned().ok_or(Error::Malformed("package index out of range")),
            Val::Buf(b) => b.borrow().get(i).map(|x| Val::Int(*x as u64)).ok_or(Error::Malformed("buffer index out of range")),
            Val::Str(s) => s.get(i).map(|x| Val::Int(*x as u64)).ok_or(Error::Malformed("string index out of range")),
            _ => Err(Error::Type("index into a non-container")),
        }
    }

    pub(crate) fn read_node(&mut self, id: NodeId) -> Res<Val> {
        match self.kind(id) {
            Some(Kind::Data(v)) => Ok(v.clone()),
            Some(Kind::Lazy(code, scope)) => {
                let (code, scope) = (code.clone(), *scope);
                let mut f = Frame::new(code.data, code.start, code.end, scope, scope);
                let v = self.term(&mut f)?;
                if let Some(n) = self.nodes.get_mut(id as usize) {
                    n.kind = Kind::Data(v.clone());
                }
                Ok(v)
            }
            Some(Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. } | Kind::BufField { .. }) => self.field_read(id),
            Some(Kind::Method { .. } | Kind::Native(_)) => self.call_method(id, Vec::new()),
            Some(Kind::Alias(t)) => {
                let t = *t;
                self.read_node(t)
            }
            Some(_) => Ok(Val::node(id)),
            None => Err(Error::NotFound(format!("node {id}"))),
        }
    }

    fn skip_data(&mut self, f: &mut Frame) -> Res<()> {
        match f.u8()? {
            0x00 | 0x01 | 0xff => {}
            0x0a => f.pos += 1,
            0x0b => f.pos += 2,
            0x0c => f.pos += 4,
            0x0e => f.pos += 8,
            0x0d => {
                while f.u8()? != 0 {}
            }
            0x11..=0x13 => {
                f.pos -= 1;
                f.pos += 1;
                f.pos = f.pkg_end()?;
            }
            0x5b => {
                if f.u8()? != 0x30 {
                    return Err(Error::Malformed("unexpected object in Name"));
                }
            }
            b if is_name_start(b) => {
                f.pos -= 1;
                f.name_ref()?;
            }
            _ => return Err(Error::Malformed("unexpected object in Name")),
        }
        if f.pos > f.end {
            return Err(Error::Malformed("object runs past its block"));
        }
        Ok(())
    }

    // ---- targets and stores ----

    pub(crate) fn target(&mut self, f: &mut Frame) -> Res<Target> {
        let b = f.peek()?;
        match b {
            0x00 => {
                f.pos += 1;
                Ok(Target::Null)
            }
            0x60..=0x67 => {
                f.pos += 1;
                Ok(Target::Local(b - 0x60))
            }
            0x68..=0x6e => {
                f.pos += 1;
                Ok(Target::Arg(b - 0x68))
            }
            0x5b if f.data.get(f.pos + 1) == Some(&0x31) => {
                f.pos += 2;
                Ok(Target::Debug)
            }
            b if is_name_start(b) => {
                let r = f.name_ref()?;
                let id = self.lookup(f.scope, &r).ok_or_else(|| Error::NotFound(r.show()))?;
                Ok(Target::Node(id))
            }
            _ => match self.term(f)? {
                Val::Ref(t) => Ok((*t).clone()),
                _ => Err(Error::Type("operand is not a reference")),
            },
        }
    }

    fn read_target(&mut self, f: &mut Frame, t: &Target) -> Res<Val> {
        let v = match t {
            Target::Null | Target::Debug => Val::Un,
            Target::Node(n) => self.read_node(*n)?,
            Target::Local(n) => f.locals[*n as usize].clone(),
            Target::Arg(n) => f.args[*n as usize].clone(),
            Target::Index(c, i) => self.index_read(c, *i)?,
            Target::Cell(c) => c.borrow().clone(),
        };
        self.resolve(v)
    }

    fn copy_for_store(&mut self, v: Val) -> Res<Val> {
        Ok(match v {
            Val::Buf(b) => {
                let c = b.borrow().clone();
                self.alloc(c.len())?;
                Val::buf(c)
            }
            Val::Pkg(p) => {
                let c = p.borrow().clone();
                self.alloc(c.len() * 16)?;
                Val::pkg(c)
            }
            other => other,
        })
    }

    pub(crate) fn store(&mut self, f: &mut Frame, t: &Target, v: Val) -> Res<()> {
        match t {
            Target::Null => Ok(()),
            Target::Debug => {
                if self.debug > 0 {
                    let m = format!("acpi: AML Debug: {v}");
                    self.host.log(&m);
                }
                Ok(())
            }
            Target::Local(n) => {
                let v = self.copy_for_store(v)?;
                f.locals[*n as usize] = v;
                Ok(())
            }
            Target::Arg(n) => {
                let v = self.copy_for_store(v)?;
                if let Val::Ref(r) = f.args[*n as usize].clone() {
                    // An argument that holds a reference is written through.
                    let r = (*r).clone();
                    if !matches!(r, Target::Arg(_) | Target::Local(_)) {
                        return self.store(f, &r, v);
                    }
                }
                f.args[*n as usize] = v;
                Ok(())
            }
            Target::Node(id) => {
                let v = self.copy_for_store(v)?;
                self.store_node(*id, v)
            }
            Target::Index(c, i) => match c {
                Val::Pkg(p) => {
                    let v = self.copy_for_store(v)?;
                    *p.borrow_mut().get_mut(*i).ok_or(Error::Malformed("package index out of range"))? = v;
                    Ok(())
                }
                Val::Buf(b) => {
                    let x = self.to_int(v)? as u8;
                    *b.borrow_mut().get_mut(*i).ok_or(Error::Malformed("buffer index out of range"))? = x;
                    Ok(())
                }
                _ => Err(Error::Type("store into an immutable element")),
            },
            Target::Cell(c) => {
                *c.borrow_mut() = v;
                Ok(())
            }
        }
    }

    fn store_node(&mut self, id: NodeId, v: Val) -> Res<()> {
        // Materialise a lazy initialiser first so its type decides the conversion.
        if matches!(self.kind(id), Some(Kind::Lazy(..))) {
            self.read_node(id)?;
        }
        let v = match v {
            Val::Ref(_) => self.resolve(v)?,
            v => v,
        };
        match self.kind(id) {
            Some(Kind::Data(old)) => {
                let new = match (old, &v) {
                    (Val::Int(_), Val::Str(_) | Val::Buf(_)) => Val::Int(self.to_int(v.clone())?),
                    (Val::Buf(b), Val::Buf(src)) => {
                        let src = src.borrow().clone();
                        let mut d = b.borrow_mut();
                        let n = d.len();
                        for (i, x) in d.iter_mut().enumerate().take(n) {
                            *x = src.get(i).copied().unwrap_or(0);
                        }
                        drop(d);
                        return Ok(());
                    }
                    (Val::Buf(b), Val::Int(i)) => {
                        let mut d = b.borrow_mut();
                        for (k, x) in d.iter_mut().enumerate() {
                            *x = if k < 8 { (*i >> (8 * k)) as u8 } else { 0 };
                        }
                        drop(d);
                        return Ok(());
                    }
                    (Val::Int(_), Val::Int(i)) => Val::Int(mask(*i, self.int32)),
                    _ => v,
                };
                if let Some(n) = self.nodes.get_mut(id as usize) {
                    n.kind = Kind::Data(new);
                }
                Ok(())
            }
            Some(Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. } | Kind::BufField { .. }) => self.field_write(id, v),
            Some(Kind::Alias(t)) => {
                let t = *t;
                self.store_node(t, v)
            }
            Some(Kind::Mutex | Kind::Event(_) | Kind::Obj(_) | Kind::Region { .. } | Kind::Method { .. } | Kind::Native(_)) => Err(Error::Type("store into a non-data object")),
            _ => Err(Error::NotFound(format!("node {id}"))),
        }
    }

    // ---- method calls ----

    pub(crate) fn call_method(&mut self, id: NodeId, args: Vec<Val>) -> Res<Val> {
        if self.disabled.contains(&id) {
            return Err(Error::Disabled);
        }
        if self.depth >= self.limits.depth {
            return Err(Error::Depth);
        }
        self.stats.calls += 1;
        let (flags, code) = match self.kind(id) {
            Some(Kind::Native(1)) => return self.osi(args),
            Some(Kind::Method { flags, code }) => (*flags, code.clone()),
            _ => return Err(Error::Type("not a method")),
        };
        if self.debug > 0 {
            let ind = " ".repeat(self.depth as usize);
            let p = self.path_of(id);
            let a: Vec<String> = args.iter().map(|v| format!("{v}")).collect();
            let m = format!("acpi-aml: {ind}{p}({})", a.join(", "));
            self.host.log(&m);
        }
        let mut f = Frame::new(code.data, code.start, code.end, id, id);
        for (i, a) in args.into_iter().take(7).enumerate() {
            f.args[i] = a;
        }
        let _ = flags;
        self.depth += 1;
        self.call_stack.push(id);
        let r = self.run_terms(&mut f, code.end);
        self.call_stack.pop();
        self.depth -= 1;
        for t in core::mem::take(&mut f.temps) {
            self.remove_node(t);
        }
        match r {
            Ok(()) => {
                let v = if f.flow == Flow::Return { core::mem::replace(&mut f.ret, Val::Un) } else { Val::Un };
                if self.debug > 0 {
                    let ind = " ".repeat(self.depth as usize);
                    let m = format!("acpi-aml: {ind}-> {v}");
                    self.host.log(&m);
                }
                Ok(v)
            }
            Err(e) => {
                if !self.reported {
                    self.reported = true;
                    let n = self.err_counts.entry(id).or_insert(0);
                    *n += 1;
                    let slow = matches!(e, Error::Budget("time limit") | Error::Budget("total Sleep time")) && *n <= 3;
                    let transient = slow || matches!(e, Error::Host(_) | Error::Fatal(..) | Error::Disabled | Error::NotFound(_));
                    if !transient || *n <= 2 {
                        let stack: Vec<String> = self.call_stack.iter().map(|&c| self.path_of(c)).collect();
                        let what = format!("{}{}", self.path_of(id), if stack.is_empty() { String::new() } else { format!(" (called from {})", stack.join(" < ")) });
                        let m = format!("acpi: AML error in {what} at +{:#x}: {e}{}", f.pos.saturating_sub(code.start), if transient { "" } else { "; method disabled" });
                        self.stats.errors += 1;
                        if matches!(e, Error::Unsupported(_)) {
                            self.stats.unsupported += 1;
                        }
                        self.host.log(&m);
                    }
                    if !transient {
                        self.disabled.insert(id);
                    }
                }
                Err(e)
            }
        }
    }

    fn osi(&mut self, args: Vec<Val>) -> Res<Val> {
        let s = match args.first() {
            Some(Val::Str(s)) => String::from_utf8_lossy(s).into_owned(),
            _ => return Ok(Val::Int(0)),
        };
        let yes = self.osi.iter().any(|o| *o == s);
        if self.debug > 0 {
            let m = format!("acpi: _OSI(\"{s}\") -> {}", if yes { "yes" } else { "no" });
            self.host.log(&m);
        }
        Ok(Val::Int(if yes { ones(self.int32) } else { 0 }))
    }

    fn eval_name(&mut self, f: &mut Frame) -> Res<Val> {
        let r = f.name_ref()?;
        let id = self.lookup(f.scope, &r).ok_or_else(|| Error::NotFound(r.show()))?;
        match self.kind(id) {
            Some(Kind::Method { flags, .. }) => {
                let argc = (*flags & 7) as usize;
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    let v = self.term(f)?;
                    args.push(v);
                }
                self.call_method(id, args)
            }
            Some(Kind::Native(_)) => {
                let a = self.term(f)?;
                let a = self.resolve(a)?;
                self.call_method(id, alloc::vec![a])
            }
            _ => self.read_node(id),
        }
    }

    fn package(&mut self, f: &mut Frame, end: usize, n: usize) -> Res<Val> {
        self.alloc(n.saturating_mul(16))?;
        let mut v: Vec<Val> = Vec::with_capacity(n.min(4096));
        while f.pos < end {
            let b = f.peek()?;
            let el = if is_name_start(b) {
                let r = f.name_ref()?;
                match self.lookup(f.scope, &r) {
                    // Named data (including field units) is read when the package is built, as
                    // ACPICA does at method return; devices, methods and the like stay references.
                    Some(id) => match self.kind(id) {
                        Some(Kind::Data(_) | Kind::Lazy(..) | Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. } | Kind::BufField { .. }) => {
                            self.read_node(id).unwrap_or_else(|_| Val::node(id))
                        }
                        _ => Val::node(id),
                    },
                    None => Val::str(&r.show()),
                }
            } else {
                self.term(f)?
            };
            if v.len() < MAX_OBJ / 16 {
                v.push(el);
            }
        }
        if v.len() < n {
            v.resize(n, Val::Un);
        }
        Ok(Val::pkg(v))
    }

    fn compare(&mut self, a: Val, b: Val) -> Res<Ordering> {
        let a = self.resolve(a)?;
        let b = self.resolve(b)?;
        Ok(match &a {
            Val::Str(x) => {
                let y = self.to_str(&b)?;
                x.as_slice().cmp(y.as_slice())
            }
            Val::Buf(x) => {
                let y = self.to_buf(&b)?;
                x.borrow().as_slice().cmp(y.as_slice())
            }
            _ => {
                let x = self.to_int(a.clone())?;
                let y = self.to_int(b)?;
                x.cmp(&y)
            }
        })
    }

    pub(crate) fn to_str(&mut self, v: &Val) -> Res<Vec<u8>> {
        Ok(match v {
            Val::Str(s) => (**s).clone(),
            Val::Int(i) => int_to_hex(*i),
            Val::Buf(b) => buf_to_hex(&b.borrow()),
            _ => return Err(Error::Type("cannot convert to string")),
        })
    }

    pub(crate) fn to_buf(&mut self, v: &Val) -> Res<Vec<u8>> {
        Ok(match v {
            Val::Buf(b) => b.borrow().clone(),
            Val::Str(s) => s.to_vec(),
            Val::Int(i) => i.to_le_bytes()[..if self.int32 { 4 } else { 8 }].to_vec(),
            _ => return Err(Error::Type("cannot convert to buffer")),
        })
    }

    fn object_type(&mut self, t: &Target, f: &mut Frame) -> Res<u64> {
        let v = match t {
            Target::Node(n) => match self.kind(*n) {
                Some(Kind::Obj(DevKind::Device)) => return Ok(6),
                Some(Kind::Obj(DevKind::Processor)) => return Ok(12),
                Some(Kind::Obj(DevKind::Power)) => return Ok(11),
                Some(Kind::Obj(DevKind::Thermal)) => return Ok(13),
                Some(Kind::Obj(_)) => return Ok(0),
                Some(Kind::Method { .. } | Kind::Native(_)) => return Ok(8),
                Some(Kind::Mutex) => return Ok(9),
                Some(Kind::Event(_)) => return Ok(7),
                Some(Kind::Region { .. }) => return Ok(10),
                Some(Kind::Field { .. } | Kind::IndexField { .. } | Kind::BankField { .. }) => return Ok(5),
                Some(Kind::BufField { .. }) => return Ok(14),
                _ => self.read_node(*n)?,
            },
            Target::Debug => return Ok(16),
            _ => self.read_target(f, t)?,
        };
        Ok(match v {
            Val::Un => 0,
            Val::Int(_) => 1,
            Val::Str(_) => 2,
            Val::Buf(_) => 3,
            Val::Pkg(_) => 4,
            Val::Ref(_) => 0,
        })
    }

    fn term_inner(&mut self, f: &mut Frame) -> Res<Val> {
        let at = f.pos;
        let op = f.u8()?;
        let i32m = self.int32;
        match op {
            0x00 => Ok(Val::Int(0)),
            0x01 => Ok(Val::Int(1)),
            0xff => Ok(Val::Int(ones(i32m))),
            0x0a => Ok(Val::Int(f.le(1)?)),
            0x0b => Ok(Val::Int(f.le(2)?)),
            0x0c => Ok(Val::Int(f.le(4)?)),
            0x0e => Ok(Val::Int(mask(f.le(8)?, i32m))),
            0x0d => {
                let mut s = Vec::new();
                loop {
                    let b = f.u8()?;
                    if b == 0 {
                        break;
                    }
                    s.push(b);
                    if s.len() > MAX_OBJ {
                        return Err(Error::Budget("string too long"));
                    }
                }
                self.alloc(s.len())?;
                Ok(Val::Str(Rc::new(s)))
            }
            0x11 => {
                let end = f.pkg_end()?;
                let size = self.int(f)? as usize;
                self.alloc(size)?;
                let mut b = alloc::vec![0u8; size];
                let init = f.data.get(f.pos..end.max(f.pos)).unwrap_or(&[]);
                let n = init.len().min(size);
                b[..n].copy_from_slice(&init[..n]);
                f.pos = end;
                Ok(Val::buf(b))
            }
            0x12 => {
                let end = f.pkg_end()?;
                let n = f.u8()? as usize;
                let v = self.package(f, end, n)?;
                f.pos = end;
                Ok(v)
            }
            0x13 => {
                let end = f.pkg_end()?;
                let n = self.int(f)? as usize;
                if n > MAX_OBJ / 16 {
                    return Err(Error::Budget("package too large"));
                }
                let v = self.package(f, end, n)?;
                f.pos = end;
                Ok(v)
            }
            0x5c | 0x5e | 0x2e | 0x2f | b'_' | b'A'..=b'Z' => {
                f.pos = at;
                self.eval_name(f)
            }
            0x60..=0x67 => Ok(f.locals[(op - 0x60) as usize].clone()),
            0x68..=0x6e => Ok(f.args[(op - 0x68) as usize].clone()),
            0x70 => {
                let v = self.term(f)?;
                let v = match v {
                    Val::Ref(_) => v,
                    v => v,
                };
                let t = self.target(f)?;
                self.store(f, &t, v.clone())?;
                Ok(v)
            }
            0x71 => {
                let t = self.target(f)?;
                Ok(Val::Ref(Rc::new(match t {
                    Target::Local(n) => Target::Cell(Rc::new(RefCell::new(f.locals[n as usize].clone()))),
                    Target::Arg(n) => Target::Cell(Rc::new(RefCell::new(f.args[n as usize].clone()))),
                    t => t,
                })))
            }
            0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x85 => {
                let a = self.int(f)?;
                let b = self.int(f)?;
                let t = self.target(f)?;
                let bits = if i32m { 32 } else { 64 };
                let r = match op {
                    0x72 => a.wrapping_add(b),
                    0x74 => a.wrapping_sub(b),
                    0x77 => a.wrapping_mul(b),
                    0x79 => if b >= bits { 0 } else { a << b },
                    0x7a => if b >= bits { 0 } else { a >> b },
                    0x7b => a & b,
                    0x7c => !(a & b),
                    0x7d => a | b,
                    0x7e => !(a | b),
                    0x7f => a ^ b,
                    _ => {
                        if b == 0 {
                            return Err(Error::Type("division by zero"));
                        }
                        a % b
                    }
                };
                let r = mask(r, i32m);
                self.store(f, &t, Val::Int(r))?;
                Ok(Val::Int(r))
            }
            0x78 => {
                let a = self.int(f)?;
                let b = self.int(f)?;
                let rem = self.target(f)?;
                let quo = self.target(f)?;
                if b == 0 {
                    return Err(Error::Type("division by zero"));
                }
                self.store(f, &rem, Val::Int(a % b))?;
                self.store(f, &quo, Val::Int(a / b))?;
                Ok(Val::Int(a / b))
            }
            0x73 => {
                let a = self.term(f)?;
                let b = self.term(f)?;
                let t = self.target(f)?;
                let a = self.resolve(a)?;
                let b = self.resolve(b)?;
                let r = match &a {
                    Val::Str(x) => {
                        let mut s = (**x).clone();
                        s.extend(self.to_str(&b)?);
                        self.alloc(s.len())?;
                        Val::Str(Rc::new(s))
                    }
                    Val::Buf(x) => {
                        let mut s = x.borrow().clone();
                        s.extend(self.to_buf(&b)?);
                        self.alloc(s.len())?;
                        Val::buf(s)
                    }
                    _ => {
                        let x = self.to_int(a.clone())?;
                        let y = self.to_int(b)?;
                        let w = if i32m { 4 } else { 8 };
                        let mut s = x.to_le_bytes()[..w].to_vec();
                        s.extend_from_slice(&y.to_le_bytes()[..w]);
                        Val::buf(s)
                    }
                };
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x84 => {
                // ConcatenateResTemplate: drop the end tag of the first.
                let a = self.term(f)?;
                let b = self.term(f)?;
                let t = self.target(f)?;
                let (a, b) = (self.resolve(a)?, self.resolve(b)?);
                let mut x = self.to_buf(&a)?;
                if x.len() >= 2 && x[x.len() - 2] == 0x79 {
                    x.truncate(x.len() - 2);
                }
                x.extend(self.to_buf(&b)?);
                self.alloc(x.len())?;
                let r = Val::buf(x);
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x75 | 0x76 => {
                let t = self.target(f)?;
                let v = self.read_target(f, &t)?;
                let x = self.to_int(v)?;
                let r = mask(if op == 0x75 { x.wrapping_add(1) } else { x.wrapping_sub(1) }, i32m);
                self.store(f, &t, Val::Int(r))?;
                Ok(Val::Int(r))
            }
            0x80 | 0x81 | 0x82 => {
                let a = self.int(f)?;
                let t = self.target(f)?;
                let r = match op {
                    0x80 => mask(!a, i32m),
                    0x81 => {
                        let a = mask(a, i32m);
                        if a == 0 { 0 } else { 64 - a.leading_zeros() as u64 }
                    }
                    _ => {
                        let a = mask(a, i32m);
                        if a == 0 { 0 } else { a.trailing_zeros() as u64 + 1 }
                    }
                };
                self.store(f, &t, Val::Int(r))?;
                Ok(Val::Int(r))
            }
            0x83 => {
                let v = self.term(f)?;
                match v {
                    Val::Ref(_) => self.resolve(v),
                    other => Ok(other),
                }
            }
            0x86 => {
                let obj = self.term(f)?;
                let val = self.int(f)?;
                if let Some(n) = obj.as_node() {
                    self.host.notify(n, val as u32);
                }
                Ok(Val::Un)
            }
            0x87 => {
                let t = self.target(f)?;
                let v = self.read_target(f, &t)?;
                Ok(Val::Int(match v {
                    Val::Str(s) => s.len() as u64,
                    Val::Buf(b) => b.borrow().len() as u64,
                    Val::Pkg(p) => p.borrow().len() as u64,
                    _ => return Err(Error::Type("SizeOf of a non-container")),
                }))
            }
            0x88 => {
                let src = self.term(f)?;
                let idx = self.int(f)? as usize;
                let t = self.target(f)?;
                let src = self.resolve(src)?;
                let len = match &src {
                    Val::Pkg(p) => p.borrow().len(),
                    Val::Buf(b) => b.borrow().len(),
                    Val::Str(s) => s.len(),
                    _ => return Err(Error::Type("Index of a non-container")),
                };
                if idx >= len {
                    return Err(Error::Malformed("Index beyond the end"));
                }
                let r = Val::Ref(Rc::new(Target::Index(src, idx)));
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x89 => {
                let pkg = self.term(f)?;
                let pkg = self.resolve(pkg)?;
                let op1 = f.u8()?;
                let o1 = self.term(f)?;
                let op2 = f.u8()?;
                let o2 = self.term(f)?;
                let start = self.int(f)? as usize;
                let Val::Pkg(p) = pkg else { return Err(Error::Type("Match needs a package")) };
                let items = p.borrow().clone();
                for (i, el) in items.into_iter().enumerate().skip(start) {
                    self.step()?;
                    let el = self.resolve(el)?;
                    let test = |this: &mut Interp, op: u8, rhs: &Val| -> Res<bool> {
                        if op == 0 {
                            return Ok(true);
                        }
                        let c = this.compare(el.clone(), rhs.clone());
                        let Ok(c) = c else { return Ok(false) };
                        Ok(match op {
                            1 => c == Ordering::Equal,
                            2 => c != Ordering::Greater,
                            3 => c == Ordering::Less,
                            4 => c != Ordering::Less,
                            5 => c == Ordering::Greater,
                            6 => c != Ordering::Equal,
                            _ => false,
                        })
                    };
                    if test(self, op1, &o1)? && test(self, op2, &o2)? {
                        return Ok(Val::Int(i as u64));
                    }
                }
                Ok(Val::Int(ones(i32m)))
            }
            0x8a | 0x8b | 0x8c | 0x8d | 0x8f => {
                let src = self.term(f)?;
                let idx = self.int(f)?;
                let r = f.name_ref()?;
                let (bit_off, bit_len) = match op {
                    0x8a => (idx.saturating_mul(8), 32),
                    0x8b => (idx.saturating_mul(8), 16),
                    0x8c => (idx.saturating_mul(8), 8),
                    0x8d => (idx, 1),
                    _ => (idx.saturating_mul(8), 64),
                };
                self.create_bufield(f, src, bit_off, bit_len, &r)?;
                Ok(Val::Un)
            }
            0x8e => {
                let t = self.target(f)?;
                Ok(Val::Int(self.object_type(&t, f)?))
            }
            0x90 | 0x91 => {
                let a = self.int(f)?;
                let b = self.int(f)?;
                let r = if op == 0x90 { a != 0 && b != 0 } else { a != 0 || b != 0 };
                Ok(Val::Int(if r { ones(i32m) } else { 0 }))
            }
            0x92 => {
                let next = f.peek().unwrap_or(0);
                let t = |b: bool| Val::Int(if b { ones(i32m) } else { 0 });
                match next {
                    0x93 | 0x94 | 0x95 => {
                        f.pos += 1;
                        let a = self.term(f)?;
                        let b = self.term(f)?;
                        let c = self.compare(a, b)?;
                        Ok(t(match next {
                            0x93 => c != Ordering::Equal,
                            0x94 => c != Ordering::Greater,
                            _ => c != Ordering::Less,
                        }))
                    }
                    _ => {
                        let a = self.int(f)?;
                        Ok(t(a == 0))
                    }
                }
            }
            0x93 | 0x94 | 0x95 => {
                let a = self.term(f)?;
                let b = self.term(f)?;
                let c = self.compare(a, b)?;
                let r = match op {
                    0x93 => c == Ordering::Equal,
                    0x94 => c == Ordering::Greater,
                    _ => c == Ordering::Less,
                };
                Ok(Val::Int(if r { ones(i32m) } else { 0 }))
            }
            0x96..=0x99 => {
                let v = self.term(f)?;
                let t = self.target(f)?;
                let v = self.resolve(v)?;
                let r = match op {
                    0x96 => {
                        let mut b = self.to_buf(&v)?;
                        if let Val::Str(_) = v {
                            if !b.is_empty() {
                                b.push(0);
                            }
                        }
                        self.alloc(b.len())?;
                        Val::buf(b)
                    }
                    0x97 | 0x98 => Val::Str(Rc::new(match &v {
                        Val::Int(i) => if op == 0x97 { int_to_dec(*i) } else { format!("{:0w$X}", i, w = if i32m { 8 } else { 16 }).into_bytes() },
                        Val::Str(s) => (**s).clone(),
                        Val::Buf(b) => if op == 0x97 { buf_to_dec(&b.borrow()) } else { buf_to_hex(&b.borrow()) },
                        _ => return Err(Error::Type("cannot convert to string")),
                    })),
                    _ => Val::Int(match &v {
                        Val::Int(i) => *i,
                        Val::Str(s) => str_to_int(s, false, i32m),
                        Val::Buf(b) => buf_to_int(&b.borrow(), i32m),
                        _ => return Err(Error::Type("cannot convert to integer")),
                    }),
                };
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x9c => {
                let v = self.term(f)?;
                let len = self.int(f)?;
                let t = self.target(f)?;
                let v = self.resolve(v)?;
                let Val::Buf(b) = &v else { return Err(Error::Type("ToString needs a buffer")) };
                let b = b.borrow();
                let lim = if len == ones(i32m) || len == u64::MAX { usize::MAX } else { len as usize };
                let s: Vec<u8> = b.iter().copied().take_while(|&c| c != 0).take(lim).collect();
                drop(b);
                let r = Val::Str(Rc::new(s));
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x9d => {
                let v = self.term(f)?;
                let v = match v {
                    Val::Ref(_) => self.resolve(v)?,
                    v => v,
                };
                let t = self.target(f)?;
                match &t {
                    Target::Node(id) => {
                        let v = self.copy_for_store(v.clone())?;
                        if let Some(n) = self.nodes.get_mut(*id as usize) {
                            if matches!(n.kind, Kind::Data(_) | Kind::Lazy(..)) {
                                n.kind = Kind::Data(v);
                            } else {
                                self.store(f, &t, v.clone())?;
                                return Ok(v);
                            }
                        }
                    }
                    Target::Local(n) => f.locals[*n as usize] = v.clone(),
                    Target::Arg(n) => f.args[*n as usize] = v.clone(),
                    _ => self.store(f, &t, v.clone())?,
                }
                Ok(v)
            }
            0x9e => {
                let v = self.term(f)?;
                let idx = self.int(f)? as usize;
                let len = self.int(f)? as usize;
                let t = self.target(f)?;
                let v = self.resolve(v)?;
                let r = match &v {
                    Val::Str(s) => Val::Str(Rc::new(s.iter().copied().skip(idx).take(len).collect())),
                    other => {
                        let b = self.to_buf(other)?;
                        Val::buf(b.into_iter().skip(idx).take(len).collect())
                    }
                };
                self.store(f, &t, r.clone())?;
                Ok(r)
            }
            0x9f => {
                f.flow = Flow::Continue;
                Ok(Val::Un)
            }
            0xa0 => {
                let end = f.pkg_end()?;
                let cond = self.int(f)? != 0;
                if cond {
                    self.run_terms(f, end)?;
                }
                f.pos = end;
                if f.pos < f.end && f.data.get(f.pos) == Some(&0xa1) {
                    f.pos += 1;
                    let eend = f.pkg_end()?;
                    if !cond {
                        self.run_terms(f, eend)?;
                    }
                    f.pos = eend;
                }
                Ok(Val::Un)
            }
            0xa1 => Err(Error::Malformed("Else without If")),
            0xa2 => {
                let end = f.pkg_end()?;
                let cond_at = f.pos;
                loop {
                    f.pos = cond_at;
                    if self.int(f)? == 0 {
                        break;
                    }
                    self.run_terms(f, end)?;
                    match f.flow {
                        Flow::Break => {
                            f.flow = Flow::Normal;
                            break;
                        }
                        Flow::Continue => f.flow = Flow::Normal,
                        Flow::Return => break,
                        Flow::Normal => {}
                    }
                }
                f.pos = end;
                Ok(Val::Un)
            }
            0xa3 | 0xcc => Ok(Val::Un),
            0xa4 => {
                let v = self.term(f)?;
                f.ret = match v {
                    Val::Ref(ref t) if matches!(**t, Target::Local(_) | Target::Arg(_)) => Val::Un,
                    v => v,
                };
                f.flow = Flow::Return;
                Ok(Val::Un)
            }
            0xa5 => {
                f.flow = Flow::Break;
                Ok(Val::Un)
            }
            0x06 => {
                let src = f.name_ref()?;
                let dst = f.name_ref()?;
                let target = self.lookup(f.scope, &src).ok_or_else(|| Error::NotFound(src.show()))?;
                self.declare(f, &dst, Kind::Alias(target))?;
                Ok(Val::Un)
            }
            0x08 => {
                let r = f.name_ref()?;
                if f.loading {
                    let start = f.pos;
                    self.skip_data(f)?;
                    let code = Code { data: f.data.clone(), start, end: f.pos };
                    let scope = f.scope;
                    self.declare(f, &r, Kind::Lazy(code, scope))?;
                } else {
                    let v = self.term(f)?;
                    let v = self.copy_for_store(v)?;
                    self.declare(f, &r, Kind::Data(v))?;
                }
                Ok(Val::Un)
            }
            0x10 => {
                let end = f.pkg_end()?;
                let r = f.name_ref()?;
                match self.lookup(f.scope, &r) {
                    Some(id) => self.run_scope(f, id, end)?,
                    None => {
                        let m = format!("acpi: Scope({}) names an unknown object; its contents are skipped", r.show());
                        self.host.log(&m);
                        f.pos = end;
                    }
                }
                Ok(Val::Un)
            }
            0x14 => {
                let end = f.pkg_end()?;
                let r = f.name_ref()?;
                let flags = f.u8()?;
                let code = Code { data: f.data.clone(), start: f.pos, end };
                self.declare(f, &r, Kind::Method { flags, code })?;
                f.pos = end;
                Ok(Val::Un)
            }
            0x15 => {
                f.name_ref()?;
                f.u8()?;
                f.u8()?;
                Ok(Val::Un)
            }
            0x5b => self.ext_op(f, at),
            _ => Err(Error::Unsupported(format!("opcode {op:#04x} at +{at:#x}"))),
        }
    }

    fn create_bufield(&mut self, f: &mut Frame, src: Val, bit_off: u64, bit_len: u32, r: &NameRef) -> Res<()> {
        let src = self.resolve(src)?;
        let Val::Buf(buf) = src else { return Err(Error::Type("CreateField needs a buffer")) };
        self.declare(f, r, Kind::BufField { buf, bit_off, bit_len })?;
        Ok(())
    }

    fn field_list(&mut self, f: &mut Frame, end: usize, mut flags: u8, mk: &dyn Fn(FieldInfo) -> Kind) -> Res<()> {
        let mut bit_off: u64 = 0;
        let (mut attrib, mut acc_len) = (0u8, 0u8);
        let mut conn: Option<Rc<Vec<u8>>> = None;
        let mut conn_base = 0u64;
        while f.pos < end {
            match f.peek()? {
                0x00 => {
                    f.pos += 1;
                    bit_off = bit_off.saturating_add(f.pkg_val()? as u64);
                }
                0x01 => {
                    f.pos += 1;
                    let t = f.u8()?;
                    attrib = f.u8()?;
                    acc_len = 0;
                    flags = (flags & 0xf0) | (t & 0x0f);
                }
                0x02 => {
                    f.pos += 1;
                    conn_base = bit_off;
                    if f.peek()? == 0x11 {
                        // Inline `Buffer (n) { resource descriptor }`: skip the size term.
                        f.pos += 1;
                        let bend = f.pkg_end()?;
                        match f.peek()? {
                            0x0a => f.pos += 2,
                            0x0b => f.pos += 3,
                            0x0c => f.pos += 5,
                            0x00 | 0x01 | 0xff => f.pos += 1,
                            _ => {}
                        }
                        let b = f.data.get(f.pos..bend).ok_or(Error::Malformed("connection buffer"))?.to_vec();
                        f.pos = bend;
                        conn = Some(Rc::new(b));
                    } else {
                        let r = f.name_ref()?;
                        conn = self.lookup(f.scope, &r).and_then(|n| match self.read_node(n) {
                            Ok(Val::Buf(b)) => Some(Rc::new(b.borrow().clone())),
                            _ => None,
                        });
                    }
                }
                0x03 => {
                    f.pos += 1;
                    let t = f.u8()?;
                    attrib = f.u8()?;
                    acc_len = f.u8()?;
                    flags = (flags & 0xf0) | (t & 0x0f);
                }
                _ => {
                    let name = f.seg()?;
                    if !(name[0] == b'_' || name[0].is_ascii_uppercase()) {
                        return Err(Error::Malformed("bad field name"));
                    }
                    let len = f.pkg_val()?;
                    if len > u32::MAX as usize / 2 {
                        return Err(Error::Malformed("field too large"));
                    }
                    let kind = mk(FieldInfo { bit_off, bit_len: len as u32, flags, attrib, acc_len, conn: conn.clone(), conn_base });
                    let nr = NameRef { root: false, up: 0, n: 1, segs: {
                        let mut s = [[0u8; 4]; 16];
                        s[0] = name;
                        s
                    } };
                    self.declare(f, &nr, kind)?;
                    bit_off = bit_off.saturating_add(len as u64);
                }
            }
        }
        Ok(())
    }

    fn ext_op(&mut self, f: &mut Frame, at: usize) -> Res<Val> {
        let op = f.u8()?;
        let i32m = self.int32;
        match op {
            0x01 => {
                let r = f.name_ref()?;
                f.u8()?;
                self.declare(f, &r, Kind::Mutex)?;
                Ok(Val::Un)
            }
            0x02 => {
                let r = f.name_ref()?;
                self.declare(f, &r, Kind::Event(0))?;
                Ok(Val::Un)
            }
            0x12 => {
                let b = f.peek()?;
                let found = if is_name_start(b) {
                    let r = f.name_ref()?;
                    self.lookup(f.scope, &r)
                } else {
                    let t = self.target(f)?;
                    match t {
                        Target::Node(n) => Some(n),
                        _ => Some(ROOT),
                    }
                };
                let t = self.target(f)?;
                if let Some(n) = found {
                    self.store(f, &t, Val::node(n))?;
                }
                Ok(Val::Int(if found.is_some() { ones(i32m) } else { 0 }))
            }
            0x13 => {
                let src = self.term(f)?;
                let idx = self.int(f)?;
                let len = self.int(f)?;
                let r = f.name_ref()?;
                if len > u32::MAX as u64 / 2 {
                    return Err(Error::Malformed("field too large"));
                }
                self.create_bufield(f, src, idx, len as u32, &r)?;
                Ok(Val::Un)
            }
            0x20 | 0x1f => Err(Error::Unsupported("Load/LoadTable".to_string())),
            0x21 => {
                let us = self.int(f)?;
                self.host.stall_us(us.min(255));
                Ok(Val::Un)
            }
            0x22 => {
                let ms = self.int(f)?;
                self.slept += ms;
                if self.slept > self.limits.sleep_ms {
                    return Err(Error::Budget("total Sleep time"));
                }
                self.host.sleep_ms(ms.min(500));
                Ok(Val::Un)
            }
            0x23 => {
                self.term(f)?;
                f.le(2)?;
                Ok(Val::Int(0))
            }
            0x24 | 0x26 | 0x27 => {
                let ev = self.term(f)?;
                if let (0x24, Some(n)) = (op, ev.as_node()) {
                    *self.events.entry(n).or_insert(0) += 1;
                }
                if let (0x26, Some(n)) = (op, ev.as_node()) {
                    self.events.remove(&n);
                }
                Ok(Val::Un)
            }
            0x25 => {
                let ev = self.term(f)?;
                let _timeout = self.int(f)?;
                if let Some(n) = ev.as_node() {
                    if let Some(c) = self.events.get_mut(&n) {
                        if *c > 0 {
                            *c -= 1;
                            return Ok(Val::Int(0));
                        }
                    }
                }
                Ok(Val::Int(ones(i32m)))
            }
            0x28 => {
                let v = self.int(f)?;
                let t = self.target(f)?;
                let mut r = 0u64;
                let mut m = 1u64;
                let mut x = v;
                while x != 0 {
                    r = r.wrapping_add((x & 0xf).wrapping_mul(m));
                    m = m.wrapping_mul(10);
                    x >>= 4;
                }
                self.store(f, &t, Val::Int(r))?;
                Ok(Val::Int(r))
            }
            0x29 => {
                let v = self.int(f)?;
                let t = self.target(f)?;
                let mut r = 0u64;
                let mut x = v;
                let mut sh = 0;
                while x != 0 && sh < 64 {
                    r |= (x % 10) << sh;
                    x /= 10;
                    sh += 4;
                }
                self.store(f, &t, Val::Int(r))?;
                Ok(Val::Int(r))
            }
            0x30 => Ok(Val::Int(2)),
            0x31 => Ok(Val::Ref(Rc::new(Target::Debug))),
            0x32 => {
                let a = f.u8()? as u32;
                let b = f.le(4)? as u32;
                let c = self.int(f)?;
                Err(Error::Fatal(a, b, c))
            }
            0x33 => {
                let ns = self.host.now_ns();
                Ok(Val::Int(ns / 100))
            }
            0x80 => {
                let r = f.name_ref()?;
                let sp = f.u8()?;
                let base = self.int(f)?;
                let len = self.int(f)?;
                self.declare(f, &r, Kind::Region { space: sp, base, len, pci: None })?;
                Ok(Val::Un)
            }
            0x81 => {
                let end = f.pkg_end()?;
                let r = f.name_ref()?;
                let flags = f.u8()?;
                let region = self.lookup(f.scope, &r).ok_or_else(|| Error::NotFound(r.show()))?;
                self.field_list(f, end, flags, &|fi| Kind::Field { region, f: fi })?;
                f.pos = end;
                Ok(Val::Un)
            }
            0x82..=0x85 => {
                let end = f.pkg_end()?;
                let r = f.name_ref()?;
                let kind = match op {
                    0x82 => DevKind::Device,
                    0x83 => {
                        f.u8()?;
                        f.le(4)?;
                        f.u8()?;
                        DevKind::Processor
                    }
                    0x84 => {
                        f.u8()?;
                        f.le(2)?;
                        DevKind::Power
                    }
                    _ => DevKind::Thermal,
                };
                let id = self.declare(f, &r, Kind::Obj(kind))?;
                self.run_scope(f, id, end)?;
                Ok(Val::Un)
            }
            0x86 => {
                let end = f.pkg_end()?;
                let ir = f.name_ref()?;
                let dr = f.name_ref()?;
                let flags = f.u8()?;
                let index = self.lookup(f.scope, &ir).ok_or_else(|| Error::NotFound(ir.show()))?;
                let data = self.lookup(f.scope, &dr).ok_or_else(|| Error::NotFound(dr.show()))?;
                self.field_list(f, end, flags, &|fi| Kind::IndexField { index, data, f: fi })?;
                f.pos = end;
                Ok(Val::Un)
            }
            0x87 => {
                let end = f.pkg_end()?;
                let rr = f.name_ref()?;
                let br = f.name_ref()?;
                let bank_val = self.int(f)?;
                let flags = f.u8()?;
                let region = self.lookup(f.scope, &rr).ok_or_else(|| Error::NotFound(rr.show()))?;
                let bank = self.lookup(f.scope, &br).ok_or_else(|| Error::NotFound(br.show()))?;
                self.field_list(f, end, flags, &|fi| Kind::BankField { region, bank, bank_val, f: fi })?;
                f.pos = end;
                Ok(Val::Un)
            }
            _ => Err(Error::Unsupported(format!("extended opcode 5b {op:02x} at +{at:#x}"))),
        }
    }
}
