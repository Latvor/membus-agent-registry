use crate::pipe_io::Pipe;
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub struct Kv {
    pipe: Pipe,
    request: u64,
}
pub fn lp(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_le_bytes());
    out.extend(s)
}
struct D<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> D<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .ok_or_else(|| io::Error::other("overflow"))?;
        if end > self.b.len() {
            return Err(io::Error::other("short kv reply"));
        }
        let x = &self.b[self.at..end];
        self.at = end;
        Ok(x)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}
impl Kv {
    pub fn connect(path: &str, timeout: u32) -> io::Result<Self> {
        let until = Instant::now() + Duration::from_millis(timeout as u64);
        let file = loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(0x40000000)
                .open(path)
            {
                Ok(f) => break f,
                Err(e) => {
                    if Instant::now() >= until {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        };
        let mut this = Self {
            pipe: Pipe::new(file, timeout.max(1)),
            request: 0,
        };
        let mut p = vec![];
        p.extend((16u32 * 1024 * 1024).to_le_bytes());
        p.push(0);
        lp(&mut p, b"registry-stdlib");
        this.exchange(1, &p)?;
        Ok(this)
    }
    fn exchange(&mut self, op: u8, p: &[u8]) -> io::Result<Vec<u8>> {
        self.request += 1;
        let mut b = vec![];
        b.extend(1u16.to_le_bytes());
        b.extend(0u16.to_le_bytes());
        b.push(op);
        b.extend(self.request.to_le_bytes());
        b.extend(p);
        self.pipe.write_all(&(b.len() as u32).to_le_bytes())?;
        self.pipe.write_all(&b)?;
        let mut h = [0; 4];
        self.pipe.read_exact(&mut h)?;
        let n = u32::from_le_bytes(h) as usize;
        if !(15..=256 * 1024).contains(&n) {
            return Err(io::Error::other("kv reply bound"));
        }
        let mut b = vec![0; n];
        self.pipe.read_exact(&mut b)?;
        if u16::from_le_bytes(b[0..2].try_into().unwrap()) != 1
            || u16::from_le_bytes(b[2..4].try_into().unwrap()) != 0
            || b[4] != op | 128
            || u64::from_le_bytes(b[5..13].try_into().unwrap()) != self.request
        {
            return Err(io::Error::other("kv association"));
        }
        let code = u16::from_le_bytes(b[13..15].try_into().unwrap());
        if code != 0 {
            return Err(io::Error::other(format!("kv_refusal:{code}")));
        }
        Ok(b[15..].to_vec())
    }
    fn payload(ns: &str, opid: &str, timeout: u32) -> Vec<u8> {
        let mut p = vec![];
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + timeout as u64;
        p.extend(deadline.to_le_bytes());
        lp(&mut p, opid.as_bytes());
        lp(&mut p, ns.as_bytes());
        p
    }
    pub fn get(&mut self, ns: &str, key: &str, timeout: u32) -> io::Result<Option<(u64, Vec<u8>)>> {
        let mut p = Self::payload(ns, "get", timeout);
        lp(&mut p, key.as_bytes());
        let b = self.exchange(2, &p)?;
        let mut d = D { b: &b, at: 0 };
        if d.u8()? == 0 {
            return Ok(None);
        }
        let version = d.u64()?;
        d.u8()?;
        let n = d.u32()? as usize;
        Ok(Some((version, d.take(n)?.to_vec())))
    }
    pub fn cas(
        &mut self,
        ns: &str,
        key: &str,
        value: &[u8],
        expected: u64,
        opid: &str,
        timeout: u32,
    ) -> io::Result<u64> {
        let mut p = Self::payload(ns, opid, timeout);
        lp(&mut p, key.as_bytes());
        p.push(1);
        p.extend(expected.to_le_bytes());
        lp(&mut p, value);
        let b = self.exchange(5, &p)?;
        let mut d = D { b: &b, at: 0 };
        d.u64()
    }
}
