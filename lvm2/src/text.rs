//! LVM's configuration text syntax:  `name = value`, `name { ... }`, values are
//! integers, quoted strings and `[ ... ]` arrays; `#` starts a comment.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    Section(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Section(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn items(&self) -> &[(String, Value)] {
        match self {
            Value::Section(items) => items,
            _ => &[],
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub usize);

impl Parser<'_> {
    fn skip(&mut self) {
        while let Some(&c) = self.s.get(self.i) {
            if c == b'#' {
                while self.s.get(self.i).is_some_and(|&c| c != b'\n') {
                    self.i += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn ident(&mut self) -> Result<String, ParseError> {
        let start = self.i;
        while let Some(&c) = self.s.get(self.i) {
            if c.is_ascii_whitespace() || b"={}[]\",#".contains(&c) {
                break;
            }
            self.i += 1;
        }
        if self.i == start {
            return Err(ParseError(self.i));
        }
        core::str::from_utf8(&self.s[start..self.i]).map(String::from).map_err(|_| ParseError(start))
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        self.skip();
        match self.s.get(self.i) {
            Some(b'"') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    match self.s.get(self.i) {
                        None => return Err(ParseError(self.i)),
                        Some(b'"') => {
                            self.i += 1;
                            break;
                        }
                        Some(b'\\') => {
                            self.i += 1;
                            out.push(*self.s.get(self.i).ok_or(ParseError(self.i))?);
                            self.i += 1;
                        }
                        Some(&c) => {
                            out.push(c);
                            self.i += 1;
                        }
                    }
                }
                String::from_utf8(out).map(Value::Str).map_err(|_| ParseError(self.i))
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip();
                    match self.s.get(self.i) {
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        Some(b',') => self.i += 1,
                        None => return Err(ParseError(self.i)),
                        _ => items.push(self.value()?),
                    }
                }
                Ok(Value::Array(items))
            }
            Some(c) if c.is_ascii_digit() || *c == b'-' => {
                let start = self.i;
                self.i += 1;
                while self.s.get(self.i).is_some_and(|c| c.is_ascii_digit()) {
                    self.i += 1;
                }
                core::str::from_utf8(&self.s[start..self.i]).ok().and_then(|t| t.parse().ok()).map(Value::Int).ok_or(ParseError(start))
            }
            _ => Err(ParseError(self.i)),
        }
    }

    fn section(&mut self, top: bool) -> Result<Vec<(String, Value)>, ParseError> {
        self.depth += 1;
        if self.depth > 16 {
            return Err(ParseError(self.i));
        }
        let mut items = Vec::new();
        loop {
            self.skip();
            match self.s.get(self.i) {
                None if top => break,
                None => return Err(ParseError(self.i)),
                Some(b'}') if !top => {
                    self.i += 1;
                    break;
                }
                _ => {}
            }
            let name = self.ident()?;
            self.skip();
            match self.s.get(self.i) {
                Some(b'=') => {
                    self.i += 1;
                    let v = self.value()?;
                    items.push((name, v));
                }
                Some(b'{') => {
                    self.i += 1;
                    let inner = self.section(false)?;
                    items.push((name, Value::Section(inner)));
                }
                _ => return Err(ParseError(self.i)),
            }
        }
        self.depth -= 1;
        Ok(items)
    }
}

pub fn parse(text: &str) -> Result<Value, ParseError> {
    let mut p = Parser { s: text.as_bytes(), i: 0, depth: 0 };
    Ok(Value::Section(p.section(true)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lvm_metadata_shapes() {
        let t = parse("# c\nvg0 {\nid = \"a-b\"\nseqno = 3\nstatus = [\"RESIZEABLE\", \"READ\"]\nphysical_volumes {\npv0 {\nid = \"x\"\npe_start = 2048\n}\n}\nstripes = [\n\"pv0\", 0,\n\"pv1\", 8\n]\n}\n").unwrap();
        let vg = t.get("vg0").unwrap();
        assert_eq!(vg.int("seqno"), Some(3));
        assert_eq!(vg.get("physical_volumes").unwrap().get("pv0").unwrap().int("pe_start"), Some(2048));
        assert_eq!(vg.get("stripes"), Some(&Value::Array(alloc::vec![Value::Str("pv0".into()), Value::Int(0), Value::Str("pv1".into()), Value::Int(8)])));
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        for bad in ["a {", "a = ", "a = \"x", "= 3", "a { b = [ }", "a = [1, 2", "{{{{{{{{{{{{{{{{{{{{{{{{{"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
