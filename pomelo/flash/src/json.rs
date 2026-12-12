// SPDX-License-Identifier: GPL-2.0-only
//! Minimal JSON reader (for the browser interface's requests) and string escaper.
#[derive(Debug, Clone, PartialEq)]
pub enum Json { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<Json>), Obj(Vec<(String, Json)>) }

impl Json {
    pub fn get(&self, k: &str) -> Option<&Json> { if let Json::Obj(o) = self { o.iter().find(|(n, _)| n == k).map(|(_, v)| v) } else { None } }
    pub fn str(&self) -> Option<&str> { if let Json::Str(s) = self { Some(s) } else { None } }
    pub fn num(&self) -> Option<f64> { if let Json::Num(n) = self { Some(*n) } else { None } }
    pub fn bool(&self) -> Option<bool> { if let Json::Bool(b) = self { Some(*b) } else { None } }
    pub fn arr(&self) -> Option<&[Json]> { if let Json::Arr(a) = self { Some(a) } else { None } }
}

pub fn parse(s: &str) -> Option<Json> {
    let b = s.as_bytes(); let mut p = 0;
    let v = value(b, &mut p, 0)?;
    ws(b, &mut p);
    if p == b.len() { Some(v) } else { None }
}
fn ws(b: &[u8], p: &mut usize) { while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\n' | b'\r') { *p += 1; } }
fn value(b: &[u8], p: &mut usize, depth: u32) -> Option<Json> {
    if depth > 32 { return None; }
    ws(b, p);
    match *b.get(*p)? {
        b'n' if b[*p..].starts_with(b"null") => { *p += 4; Some(Json::Null) }
        b't' if b[*p..].starts_with(b"true") => { *p += 4; Some(Json::Bool(true)) }
        b'f' if b[*p..].starts_with(b"false") => { *p += 5; Some(Json::Bool(false)) }
        b'"' => string(b, p).map(Json::Str),
        b'[' => {
            *p += 1; let mut v = Vec::new(); ws(b, p);
            if b.get(*p) == Some(&b']') { *p += 1; return Some(Json::Arr(v)); }
            loop { v.push(value(b, p, depth + 1)?); ws(b, p); match b.get(*p)? { b',' => *p += 1, b']' => { *p += 1; return Some(Json::Arr(v)); } _ => return None } }
        }
        b'{' => {
            *p += 1; let mut v = Vec::new(); ws(b, p);
            if b.get(*p) == Some(&b'}') { *p += 1; return Some(Json::Obj(v)); }
            loop {
                ws(b, p); let k = string(b, p)?; ws(b, p);
                if b.get(*p)? != &b':' { return None; } *p += 1;
                v.push((k, value(b, p, depth + 1)?)); ws(b, p);
                match b.get(*p)? { b',' => *p += 1, b'}' => { *p += 1; return Some(Json::Obj(v)); } _ => return None }
            }
        }
        b'-' | b'0'..=b'9' => { let s = *p; while *p < b.len() && matches!(b[*p], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') { *p += 1; } std::str::from_utf8(&b[s..*p]).ok()?.parse().ok().map(Json::Num) }
        _ => None,
    }
}
fn string(b: &[u8], p: &mut usize) -> Option<String> {
    if b.get(*p)? != &b'"' { return None; } *p += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let c = *b.get(*p)?; *p += 1;
        match c {
            b'"' => return String::from_utf8(out).ok(),
            b'\\' => {
                let e = *b.get(*p)?; *p += 1;
                match e {
                    b'"' => out.push(b'"'), b'\\' => out.push(b'\\'), b'/' => out.push(b'/'), b'b' => out.push(8), b'f' => out.push(12), b'n' => out.push(b'\n'), b'r' => out.push(b'\r'), b't' => out.push(b'\t'),
                    b'u' => {
                        let h = std::str::from_utf8(b.get(*p..*p + 4)?).ok()?; *p += 4;
                        let mut cp = u32::from_str_radix(h, 16).ok()?;
                        if (0xd800..0xdc00).contains(&cp) && b.get(*p..*p + 2) == Some(b"\\u") {
                            let l = u32::from_str_radix(std::str::from_utf8(b.get(*p + 2..*p + 6)?).ok()?, 16).ok()?; *p += 6;
                            cp = 0x10000 + ((cp - 0xd800) << 10) + (l.wrapping_sub(0xdc00) & 0x3ff);
                        }
                        let mut t = [0u8; 4]; out.extend_from_slice(char::from_u32(cp)?.encode_utf8(&mut t).as_bytes());
                    }
                    _ => return None,
                }
            }
            0..=0x1f => return None,
            _ => out.push(c),
        }
    }
}

pub fn esc(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() { match c { '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"), c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)), c => o.push(c) } }
    o.push('"'); o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_requests() {
        let j = parse(r#"{"image":"/home/a b/x.img.xz","device":"/dev/sdb","n":[1,2.5,-3],"ok":true,"u":"\u00e9\ud83d\ude00\n"}"#).unwrap();
        assert_eq!(j.get("image").unwrap().str(), Some("/home/a b/x.img.xz"));
        assert_eq!(j.get("n").unwrap().arr().unwrap().len(), 3);
        assert_eq!(j.get("ok").unwrap().bool(), Some(true));
        assert_eq!(j.get("u").unwrap().str(), Some("é😀\n"));
    }
    #[test] fn rejects_bad_json() { for s in ["", "{", "{\"a\"}", "[1,]", "{\"a\":1} x", "\"\\q\"", "nul"] { assert!(parse(s).is_none(), "{s}"); } assert!(parse(&"[".repeat(100)).is_none()); }
    #[test] fn escapes() { assert_eq!(esc("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\""); }
}
