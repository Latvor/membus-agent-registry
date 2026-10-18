//! Small strict JSON codec. Input is bounded before parsing; nesting is capped.
use std::collections::BTreeMap;
#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}
impl J {
    pub fn get(&self, k: &str) -> &J {
        static N: J = J::Null;
        match self {
            J::Obj(o) => o.get(k).unwrap_or(&N),
            _ => &N,
        }
    }
    pub fn s(&self) -> &str {
        match self {
            J::Str(s) => s,
            _ => "",
        }
    }
    pub fn b(&self) -> bool {
        matches!(self, J::Bool(true))
    }
    pub fn truthy(&self) -> bool {
        match self {
            J::Null => false,
            J::Bool(v) => *v,
            J::Num(v) => v.parse::<f64>().map(|n| n != 0.0).unwrap_or(false),
            J::Str(v) => !v.is_empty(),
            J::Arr(v) => !v.is_empty(),
            J::Obj(v) => !v.is_empty(),
        }
    }
    pub fn n(&self) -> Option<u64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    pub fn f(&self) -> Option<f64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    pub fn a(&self) -> &[J] {
        match self {
            J::Arr(v) => v,
            _ => &[],
        }
    }
    pub fn put(&mut self, k: &str, v: J) {
        if let J::Obj(o) = self {
            o.insert(k.into(), v);
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, J::Null)
    }
    pub fn encode(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
    fn write(&self, s: &mut String) {
        match self {
            J::Null => s.push_str("null"),
            J::Bool(v) => s.push_str(if *v { "true" } else { "false" }),
            J::Num(v) => s.push_str(v),
            J::Str(v) => {
                s.push('"');
                for c in v.chars() {
                    match c {
                        '"' => s.push_str("\\\""),
                        '\\' => s.push_str("\\\\"),
                        '\n' => s.push_str("\\n"),
                        '\r' => s.push_str("\\r"),
                        '\t' => s.push_str("\\t"),
                        '\u{8}' => s.push_str("\\b"),
                        '\u{c}' => s.push_str("\\f"),
                        c if c < ' ' => s.push_str(&format!("\\u{:04x}", c as u32)),
                        c => s.push(c),
                    }
                }
                s.push('"');
            }
            J::Arr(v) => {
                s.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        s.push(',')
                    }
                    x.write(s)
                }
                s.push(']');
            }
            J::Obj(v) => {
                s.push('{');
                for (i, (k, x)) in v.iter().enumerate() {
                    if i > 0 {
                        s.push(',')
                    }
                    J::Str(k.clone()).write(s);
                    s.push(':');
                    x.write(s)
                }
                s.push('}');
            }
        }
    }
}
pub fn obj(v: Vec<(&str, J)>) -> J {
    J::Obj(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn st(v: impl Into<String>) -> J {
    J::Str(v.into())
}
pub fn num(v: impl ToString) -> J {
    J::Num(v.to_string())
}
pub fn arr(v: Vec<J>) -> J {
    J::Arr(v)
}
pub fn parse(s: &str) -> Result<J, String> {
    parse_at(s, 64)
}
pub fn parse_record(s: &str) -> Result<J, String> {
    parse_at(s, 67)
}
pub fn parse_response(s: &str) -> Result<J, String> {
    parse_at(s, 70)
}
fn parse_at(s: &str, limit: usize) -> Result<J, String> {
    let mut p = P {
        b: s.as_bytes(),
        i: 0,
        limit,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("trailing bytes".into());
    }
    Ok(v)
}
/// Preserve the source encoding of a top-level opaque tag value.
pub fn member_bytes<'a>(s: &'a str, name: &str) -> Result<Option<&'a str>, String> {
    if !matches!(parse(s)?, J::Obj(_)) {
        return Err("object required".into());
    }
    let mut p = P {
        b: s.as_bytes(),
        i: 0,
        limit: 64,
    };
    p.ws();
    p.i += 1;
    p.ws();
    if p.b.get(p.i) == Some(&b'}') {
        return Ok(None);
    }
    loop {
        p.ws();
        let key = p.string()?;
        p.ws();
        p.i += 1;
        p.ws();
        let start = p.i;
        p.value(1)?;
        let end = p.i;
        if key == name {
            return Ok(Some(&s[start..end]));
        }
        p.ws();
        if p.b.get(p.i) == Some(&b'}') {
            return Ok(None);
        }
        p.i += 1;
    }
}
struct P<'a> {
    b: &'a [u8],
    i: usize,
    limit: usize,
}
impl P<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1
        }
    }
    fn value(&mut self, d: usize) -> Result<J, String> {
        if d > self.limit {
            return Err("nesting limit".into());
        }
        self.ws();
        let c = *self.b.get(self.i).ok_or("unexpected end")?;
        match c {
            b'"' => Ok(J::Str(self.string()?)),
            b'n' => {
                self.literal(b"null")?;
                Ok(J::Null)
            }
            b't' => {
                self.literal(b"true")?;
                Ok(J::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(J::Bool(false))
            }
            b'[' => {
                self.i += 1;
                self.ws();
                let mut v = Vec::new();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(J::Arr(v));
                }
                loop {
                    v.push(self.value(d + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err("array separator".into()),
                    }
                }
                Ok(J::Arr(v))
            }
            b'{' => {
                self.i += 1;
                self.ws();
                let mut v = BTreeMap::new();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(J::Obj(v));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err("object colon".into());
                    }
                    self.i += 1;
                    let x = self.value(d + 1)?;
                    if v.insert(k, x).is_some() {
                        return Err("duplicate key".into());
                    }
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err("object separator".into()),
                    }
                }
                Ok(J::Obj(v))
            }
            b'-' | b'0'..=b'9' => {
                let begin = self.i;
                if c == b'-' {
                    self.i += 1
                }
                match self.b.get(self.i) {
                    Some(b'0') => self.i += 1,
                    Some(b'1'..=b'9') => {
                        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                            self.i += 1
                        }
                    }
                    _ => return Err("number".into()),
                }
                if self.b.get(self.i) == Some(&b'.') {
                    self.i += 1;
                    let j = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if j == self.i {
                        return Err("fraction".into());
                    }
                }
                if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                    self.i += 1;
                    if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                        self.i += 1
                    }
                    let j = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if j == self.i {
                        return Err("exponent".into());
                    }
                }
                let n = std::str::from_utf8(&self.b[begin..self.i]).unwrap();
                if !n.parse::<f64>().map(|v| v.is_finite()).unwrap_or(false) {
                    return Err("nonfinite number".into());
                }
                Ok(J::Num(n.into()))
            }
            _ => Err("invalid value".into()),
        }
    }
    fn literal(&mut self, s: &[u8]) -> Result<(), String> {
        if self.b.get(self.i..self.i + s.len()) != Some(s) {
            return Err("literal".into());
        }
        self.i += s.len();
        Ok(())
    }
    fn hex(&mut self) -> Result<u32, String> {
        let b = self.b.get(self.i..self.i + 4).ok_or("short unicode")?;
        self.i += 4;
        if !b.iter().all(|v| v.is_ascii_hexdigit()) {
            return Err("unicode".into());
        }
        let s = std::str::from_utf8(b).map_err(|_| "unicode")?;
        u32::from_str_radix(s, 16).map_err(|_| "unicode".into())
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err("string expected".into());
        }
        self.i += 1;
        let mut s = String::new();
        let mut begin = self.i;
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated string")?;
            if c == b'"' || c == b'\\' {
                s.push_str(std::str::from_utf8(&self.b[begin..self.i]).map_err(|_| "utf8")?);
                self.i += 1;
                if c == b'"' {
                    return Ok(s);
                }
                let e = *self.b.get(self.i).ok_or("escape")?;
                self.i += 1;
                match e {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'b' => s.push('\u{8}'),
                    b'f' => s.push('\u{c}'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    b'u' => {
                        let mut v = self.hex()?;
                        if (0xd800..=0xdbff).contains(&v) {
                            self.literal(b"\\u")?;
                            let w = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&w) {
                                return Err("surrogate pair".into());
                            }
                            v = 0x10000 + ((v - 0xd800) << 10) + (w - 0xdc00)
                        }
                        s.push(char::from_u32(v).ok_or("unicode scalar")?)
                    }
                    _ => return Err("escape".into()),
                }
                begin = self.i;
            } else {
                if c < 0x20 {
                    return Err("control character".into());
                }
                self.i += 1
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict() {
        for s in [
            "01",
            "[1,]",
            "{\"a\":1,\"a\":2}",
            "\"\\ud800\"",
            "1e",
            "true false",
        ] {
            assert!(parse(s).is_err(), "{s}")
        }
        let a = parse("{\"x\":\"\\ud83d\\ude00\",\"y\":[null,true,1.25]}").unwrap();
        assert_eq!(parse(&a.encode()).unwrap(), a)
    }
}
