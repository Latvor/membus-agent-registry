//! Reusable std-only Rust registry/1 client. One caller owns its connection.
use crate::{
    frame,
    json::{obj, parse, st, J},
    pipe_io::Pipe,
    MAX_FRAME,
};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    os::windows::fs::OpenOptionsExt,
    time::Duration,
};
trait Connection: Read + Write {}
impl<T: Read + Write> Connection for T {}
pub struct Client {
    stream: Box<dyn Connection>,
    request: u64,
}
impl Client {
    pub fn connect(address: &str, timeout_ms: u32) -> io::Result<Self> {
        let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
        let stream: Box<dyn Connection> = if address.starts_with(r"\\.\pipe\") {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(0x40000000)
                .open(address)?;
            Box::new(Pipe::new(f, timeout_ms.max(1)))
        } else {
            let stream =
                TcpStream::connect_timeout(&address.parse().map_err(io::Error::other)?, timeout)?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            Box::new(stream)
        };
        let mut client = Self { stream, request: 0 };
        client.exchange(1, &obj(vec![("protocol", st("membus.registry/1"))]))?;
        Ok(client)
    }
    pub fn exchange(&mut self, opcode: u8, request: &J) -> io::Result<J> {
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
        let value = parse(std::str::from_utf8(&body[15..]).map_err(io::Error::other)?)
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
