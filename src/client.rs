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

#[cfg(test)]
mod framing_tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque, rc::Rc};

    enum Event {
        Bytes(VecDeque<u8>),
        Error(io::ErrorKind),
    }
    struct Scripted {
        events: VecDeque<Event>,
        sent: Rc<RefCell<Vec<u8>>>,
        fail_write: bool,
    }
    impl Connection for Scripted {
        fn timeout(&mut self, _: u32) -> io::Result<()> { Ok(()) }
    }
    impl Read for Scripted {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.events.front_mut() {
                Some(Event::Error(_)) => {
                    let Some(Event::Error(kind)) = self.events.pop_front() else { unreachable!() };
                    Err(io::Error::new(kind, "A scripted read failure"))
                }
                Some(Event::Bytes(bytes)) => {
                    let n = out.len().min(bytes.len());
                    for slot in &mut out[..n] { *slot = bytes.pop_front().unwrap(); }
                    if bytes.is_empty() { self.events.pop_front(); }
                    Ok(n)
                }
                None => Ok(0),
            }
        }
    }
    impl Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_write {
                let mut sent = self.sent.borrow_mut();
                if sent.is_empty() {
                    sent.extend_from_slice(&bytes[..3]);
                    return Ok(3);
                }
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "A scripted write failure"));
            }
            self.sent.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    fn bytes(value: &[u8]) -> Event { Event::Bytes(value.iter().copied().collect()) }
    fn response(op: u8, rid: u64, code: u16, value: &[u8]) -> Vec<u8> {
        let mut body = code.to_le_bytes().to_vec();
        body.extend_from_slice(value);
        frame(op | 128, rid, &body)
    }
    fn peer(events: Vec<Event>, fail_write: bool) -> (Client, Rc<RefCell<Vec<u8>>>) {
        let sent = Rc::new(RefCell::new(vec![]));
        let stream: Box<dyn Connection> = Box::new(Scripted {
            events: events.into(), sent: sent.clone(), fail_write,
        });
        let until = Instant::now() + Duration::from_secs(5);
        let timeout_ms: u32 = 5000;
        // Constructor fields follow the production connect initializer.
        let client = Client {
            stream: Bounded { inner: stream, until },
            request: 0,
            timeout_ms: timeout_ms.max(1),
            unusable: false,
        };
        (client, sent)
    }
    fn request() -> J { obj(vec![("op", st("register")), ("op_id", st("A"))]) }
    fn no_followup(client: &mut Client, sent: &Rc<RefCell<Vec<u8>>>) {
        let before = sent.borrow().clone();
        let error = client.exchange(3, &obj(vec![("op", st("unregister")), ("op_id", st("B"))])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(error.to_string().contains("unusable"));
        assert_eq!(*sent.borrow(), before, "B wrote bytes");
        assert_eq!(client.request, 1, "B allocated a request ID");
    }
    #[test]
    fn partial_header_timeout_prevents_b() {
        let wire = response(2, 1, 0, br#"{"result":"A"}"#);
        let (mut c, sent) = peer(vec![bytes(&wire[..2]), Event::Error(io::ErrorKind::TimedOut), bytes(&wire[2..])], false);
        let error = c.exchange(2, &request()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "A scripted read failure");
        no_followup(&mut c, &sent);
    }
    #[test]
    fn partial_body_timeout_prevents_b() {
        let wire = response(2, 1, 0, br#"{"result":"A"}"#);
        let (mut c, sent) = peer(vec![bytes(&wire[..9]), Event::Error(io::ErrorKind::TimedOut), bytes(&wire[9..])], false);
        assert_eq!(c.exchange(2, &request()).unwrap_err().kind(), io::ErrorKind::TimedOut);
        no_followup(&mut c, &sent);
    }
    #[test]
    fn partial_eof_prevents_b() {
        let wire = response(2, 1, 0, br#"{"result":"A"}"#);
        let (mut c, sent) = peer(vec![bytes(&wire[..9])], false);
        assert_eq!(c.exchange(2, &request()).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        no_followup(&mut c, &sent);
    }
    #[test]
    fn indeterminate_write_preserves_error_prevents_b() {
        let (mut c, sent) = peer(vec![], true);
        let error = c.exchange(2, &request()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "A scripted write failure");
        assert_eq!(sent.borrow().len(), 3);
        no_followup(&mut c, &sent);
    }
    #[test]
    fn complete_refusal_then_matching_positive() {
        let body = r#"{"result":"B é 🚀"}"#;
        let (mut c, _) = peer(vec![bytes(&response(2, 1, 12, br#"{"error":"conflict"}"#)), bytes(&response(5, 2, 0, body.as_bytes()))], false);
        assert_eq!(c.exchange(2, &request()).unwrap_err().to_string(), "registry_refusal:12:{\"error\":\"conflict\"}");
        assert_eq!(c.exchange(5, &obj(vec![("op", st("get"))])).unwrap().get("result").s(), "B é 🚀");
        assert_eq!(c.request, 2);
    }
    #[test]
    fn association_guard_prevents_b() {
        let (mut c, sent) = peer(vec![bytes(&response(2, 9, 0, b"{}"))], false);
        assert_eq!(c.exchange(2, &request()).unwrap_err().to_string(), "association");
        no_followup(&mut c, &sent);
    }
    #[test]
    fn bad_bound_prevents_b() {
        let (mut c, sent) = peer(vec![bytes(&((MAX_FRAME + 1) as u32).to_le_bytes())], false);
        assert_eq!(c.exchange(2, &request()).unwrap_err().to_string(), "reply bound");
        no_followup(&mut c, &sent);
    }
    #[test]
    fn invalid_json_prevents_b() {
        let (mut c, sent) = peer(vec![bytes(&response(2, 1, 0, b"{"))], false);
        assert!(c.exchange(2, &request()).is_err());
        no_followup(&mut c, &sent);
    }
    #[test]
    fn nonconforming_reply_encoding_prevents_b() {
        let bodies: &[&[u8]] = &[
            b"\xef\xbb\xbf{}",              // UTF-8 with BOM
            b"\xff\xfe{\x00}\x00",          // UTF-16LE with BOM
            b"\x00{\x00}",                  // UTF-16BE without BOM
            b"\x00\x00\xfe\xff\x00\x00\x00{\x00\x00\x00}", // UTF-32BE with BOM
            b"{\x00\x00\x00}\x00\x00\x00", // UTF-32LE without BOM
            b"{\"error\":\"\xff\"}",
            b"{\"error\":\"\xed\xa0\x80\"}", // UTF-8 encoding of a surrogate
        ];
        for body in bodies {
            let (mut c, sent) = peer(
                vec![bytes(&response(2, 1, 12, body)), bytes(&response(3, 2, 0, b"{}"))],
                false,
            );
            let error = c.exchange(2, &request()).unwrap_err();
            assert!(!error.to_string().starts_with("registry_refusal:"), "{body:?}");
            no_followup(&mut c, &sent);
        }
    }
    #[test]
    fn local_frame_refusal_does_not_poison() {
        let (mut c, sent) = peer(vec![bytes(&response(5, 2, 0, br#"{"result":"B"}"#))], false);
        assert_eq!(c.exchange(2, &obj(vec![("oversize", st("x".repeat(MAX_FRAME)))])).unwrap_err().to_string(), "frame bound");
        assert!(sent.borrow().is_empty());
        assert_eq!(c.exchange(5, &obj(vec![("op", st("get"))])).unwrap().get("result").s(), "B");
    }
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
    unusable: bool,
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
            unusable: false,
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
        if self.unusable {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "registry channel unusable; reconnect required",
            ));
        }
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
        // Any failed exchange may have sent a request or consumed a frame prefix.
        // Reuse requires a complete, associated, decoded reply, including refusals.
        self.unusable = true;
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
        self.unusable = false;
        if code != 0 {
            return Err(io::Error::other(format!(
                "registry_refusal:{code}:{}",
                value.encode()
            )));
        }
        Ok(value)
    }
}
