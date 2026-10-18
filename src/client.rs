//! Reusable std-only Rust registry/1 client. One caller owns its connection.
use crate::{
    frame,
    json::{obj, st, J},
    pipe_io::Pipe,
    MAX_FRAME,
};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    os::windows::fs::OpenOptionsExt,
    time::{Duration, Instant},
};
trait Connection: Read + Write {
    fn timeout(&mut self, ms: u32) -> io::Result<()>;
}
impl Connection for TcpStream {
    fn timeout(&mut self, ms: u32) -> io::Result<()> {
        let d = Some(Duration::from_millis(ms as u64));
        self.set_read_timeout(d)?;
        self.set_write_timeout(d)
    }
}
impl Connection for Pipe {
    fn timeout(&mut self, ms: u32) -> io::Result<()> {
        self.timeout(ms);
        Ok(())
    }
}
struct Bounded {
    inner: Box<dyn Connection>,
    until: Instant,
}
impl Bounded {
    fn budget(&mut self) -> io::Result<()> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "client deadline"));
        }
        self.inner
            .timeout(left.as_millis().max(1).min(u32::MAX as u128) as u32)
    }
}
impl Read for Bounded {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.budget()?;
        self.inner.read(b)
    }
}
impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.budget()?;
        self.inner.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.budget()?;
        self.inner.flush()
    }
}
pub struct Client {
    stream: Bounded,
    request: u64,
    timeout_ms: u32,
}
impl Client {
    /// Caller owns/listens on endpoint before this call and buffers arriving hints.
    pub fn subscribe(&mut self, endpoint: &str) -> io::Result<J> {
        self.exchange(
            10,
            &obj(vec![("op", st("subscribe")), ("endpoint", st(endpoint))]),
        )
    }
    /// Hints carry no authority and never patch a cached record. Re-read current head.
    /// A foreign subscription/store epoch or daemon restart requires resubscription.
    pub fn reconcile_hint(
        &mut self,
        subscription: &J,
        hint: &membus::client::Change,
    ) -> io::Result<J> {
        let token: String = hint
            .subscription
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if subscription.get("subscription").s() != token
            || subscription.get("namespace").s() != hint.namespace
            || subscription.get("store_epoch").n()
                != Some(u64::from_le_bytes(hint.cursor[..8].try_into().unwrap()))
        {
            return Err(io::Error::other("subscription changed; reconnect required"));
        }
        let key = hint
            .key
            .strip_prefix("head/")
            .ok_or_else(|| io::Error::other("not a registry head hint"))?;
        if key.len() % 2 != 0
            || key.len() > 768
            || !key
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(io::Error::other("head hint key"));
        }
        let bytes: Vec<u8> = (0..key.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap())
            .collect();
        let id = String::from_utf8(bytes).map_err(io::Error::other)?;
        let answer = self.exchange(5, &obj(vec![("op", st("get")), ("id", st(id))]))?;
        if answer.get("epoch") != subscription.get("epoch") {
            return Err(io::Error::other("registry restarted; reconnect required"));
        }
        if answer.get("store_epoch") != subscription.get("store_epoch")
            || answer
                .get("kv_version")
                .n()
                .is_none_or(|v| v < hint.version)
        {
            return Err(io::Error::other(
                "committed hint version/epoch not reconciled",
            ));
        }
        Ok(answer)
    }
    pub fn connect(address: &str, timeout_ms: u32) -> io::Result<Self> {
        let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
        let until = Instant::now() + timeout;
        let stream: Box<dyn Connection> = if address.starts_with(r"\\.\pipe\") {
            let f = loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(0x40000000)
                    .open(address)
                {
                    Ok(f) => break f,
                    Err(e) => {
                        if Instant::now() >= until {
                            return Err(e);
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            };
            Box::new(Pipe::new(f, timeout_ms.max(1)))
        } else {
            let stream =
                TcpStream::connect_timeout(&address.parse().map_err(io::Error::other)?, timeout)?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            Box::new(stream)
        };
        let mut client = Self {
            stream: Bounded {
                inner: stream,
                until,
            },
            request: 0,
            timeout_ms: timeout_ms.max(1),
        };
        client.exchange_before(1, &obj(vec![("protocol", st("membus.registry/1"))]), until)?;
        Ok(client)
    }
    pub fn exchange(&mut self, opcode: u8, request: &J) -> io::Result<J> {
        let budget = request
            .get("deadline_ms")
            .n()
            .unwrap_or(self.timeout_ms as u64)
            .max(1)
            .min(self.timeout_ms as u64);
        self.exchange_before(
            opcode,
            request,
            Instant::now() + Duration::from_millis(budget),
        )
    }
    pub fn exchange_before(&mut self, opcode: u8, request: &J, until: Instant) -> io::Result<J> {
        self.stream.until = until;
        self.stream.budget()?;
        let mut request = request.clone();
        if opcode != 1 {
            request.put(
                "deadline_ms",
                crate::json::num(
                    until
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .max(1),
                ),
            );
        }
        self.request += 1;
        let encoded = frame(opcode, self.request, request.encode().as_bytes());
        if encoded.len() > MAX_FRAME + 4 {
            return Err(io::Error::other("frame bound"));
        }
        self.stream.write_all(&encoded)?;
        let mut head = [0; 4];
        self.stream.read_exact(&mut head)?;
        let n = u32::from_le_bytes(head) as usize;
        if !(15..=MAX_FRAME).contains(&n) {
            return Err(io::Error::other("reply bound"));
        }
        let mut body = vec![0; n];
        self.stream.read_exact(&mut body)?;
        if u16::from_le_bytes(body[..2].try_into().unwrap()) != 1
            || u16::from_le_bytes(body[2..4].try_into().unwrap()) != 0
            || body[4] != opcode | 128
            || u64::from_le_bytes(body[5..13].try_into().unwrap()) != self.request
        {
            return Err(io::Error::other("association"));
        }
        let code = u16::from_le_bytes(body[13..15].try_into().unwrap());
        let value = crate::json::parse_response(
            std::str::from_utf8(&body[15..]).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
        if code != 0 {
            return Err(io::Error::other(format!(
                "registry_refusal:{code}:{}",
                value.encode()
            )));
        }
        Ok(value)
    }
}
