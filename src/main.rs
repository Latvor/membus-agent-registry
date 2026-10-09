use membus_agent_registry::{
    frame,
    json::{num, obj, parse, st, J},
    native, Registry,
};
use std::{
    env,
    io::{self, Read, Write},
    net::TcpStream,
    time::Duration,
};
mod pipe_io;
mod transport;
fn exchange<S: Read + Write>(s: &mut S, op: u8, id: u64, p: &J) -> io::Result<J> {
    s.write_all(&frame(op, id, p.encode().as_bytes()))?;
    let mut h = [0; 4];
    s.read_exact(&mut h)?;
    let n = u32::from_le_bytes(h) as usize;
    if !(15..=membus_agent_registry::MAX_FRAME).contains(&n) {
        return Err(io::Error::other("frame bound"));
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    if b[0..4] != [1, 0, 0, 0]
        || b[4] != op | 128
        || u64::from_le_bytes(b[5..13].try_into().unwrap()) != id
    {
        return Err(io::Error::other("association"));
    }
    let code = u16::from_le_bytes(b[13..15].try_into().unwrap());
    let value = parse(std::str::from_utf8(&b[15..]).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    if code != 0 {
        return Err(io::Error::other(format!(
            "registry_refusal:{code}:{}",
            value.encode()
        )));
    }
    Ok(value)
}
fn client<S: Read + Write>(mut stream: S, opcode: u8, request: &J) -> io::Result<J> {
    exchange(
        &mut stream,
        1,
        1,
        &obj(vec![("protocol", st("membus.registry/1"))]),
    )?;
    exchange(&mut stream, opcode, 2, request)
}
fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    if cmd == "serve" {
        if args.len() != 7 {
            return Err(io::Error::other(
                "serve tcp|pipe ADDRESS --membus-pipe PIPE NAMESPACE",
            ));
        }
        let _single = native::Singleton::acquire()?;
        let registry = Registry::new(args[5].clone(), args[6].clone());
        eprintln!(
            "registry ready pid={} epoch={}",
            std::process::id(),
            registry.epoch
        );
        return match args[2].as_str() {
            "tcp" => transport::tcp(&args[3], registry, 5000),
            "pipe" => transport::pipes(&args[3], registry, 5000),
            _ => Err(io::Error::other("transport")),
        };
    }
    if cmd == "golden" {
        let value = parse(args.get(2).ok_or_else(|| io::Error::other("golden JSON"))?)
            .map_err(io::Error::other)?;
        let bytes = frame(2, 7, value.encode().as_bytes());
        println!(
            "{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        return Ok(());
    }
    let opcode = match cmd {
        "register" => 2,
        "unregister" => 3,
        "register_launcher" => 4,
        "get" => 5,
        "health" => 6,
        _ => {
            return Err(io::Error::other(
                "register|unregister|register_launcher|get|health",
            ))
        }
    };
    let mut request = obj(vec![
        ("op", st(cmd)),
        ("deadline_ms", num(250)),
        (
            "op_id",
            st(format!(
                "cli:{}:{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )),
        ),
    ]);
    let mut endpoint = r"\\.\pipe\LOCAL\membus-agent-registry-v1".to_string();
    let mut i = 2;
    if cmd != "health" {
        let id = args.get(i).ok_or_else(|| io::Error::other("id required"))?;
        request.put("id", st(id));
        i += 1;
    }
    if cmd == "register" || cmd == "register_launcher" {
        let pid = args
            .get(i)
            .ok_or_else(|| io::Error::other("pid required"))?
            .parse::<u32>()
            .map_err(io::Error::other)?;
        request.put("pid", num(pid));
        i += 1;
        if args.get(i).is_some_and(|x| !x.starts_with("--")) {
            request.put("socket", st(&args[i]));
            i += 1;
        }
    }
    while i < args.len() {
        let name = &args[i];
        let value = args
            .get(i + 1)
            .ok_or_else(|| io::Error::other("option value"))?;
        match name.as_str() {
            "--endpoint" => endpoint = value.clone(),
            "--pid" | "--creation-filetime" | "--deadline-ms" | "--expected-revision" => request
                .put(
                    &name[2..].replace('-', "_"),
                    num(value.parse::<u64>().map_err(io::Error::other)?),
                ),
            "--tags-json" => request.put("tags_bytes", st(value)),
            "--op-id" | "--registration-id" | "--codec-id" => {
                request.put(&name[2..].replace('-', "_"), st(value))
            }
            _ => return Err(io::Error::other("unknown option")),
        };
        i += 2;
    }
    if cmd == "unregister" && request.get("pid").is_null() {
        let pid = env::var("REGISTRY_CALLER_PID")
            .map_err(io::Error::other)?
            .parse::<u32>()
            .map_err(io::Error::other)?;
        request.put("pid", num(pid));
    }
    if cmd == "register_launcher" && request.get("registration_id").is_null() {
        request.put("registration_id", st("launcher"));
    }
    let timeout = request
        .get("deadline_ms")
        .n()
        .unwrap_or(250)
        .clamp(1, 30000) as u32;
    let result = if endpoint.starts_with(r"\\.\pipe\") {
        use std::os::windows::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x40000000)
            .open(&endpoint)?;
        client(pipe_io::Pipe::new(f, timeout), opcode, &request)?
    } else {
        let address = endpoint.parse().map_err(io::Error::other)?;
        let stream = TcpStream::connect_timeout(&address, Duration::from_millis(timeout as u64))?;
        stream.set_read_timeout(Some(Duration::from_millis(timeout as u64)))?;
        stream.set_write_timeout(Some(Duration::from_millis(timeout as u64)))?;
        client(stream, opcode, &request)?
    };
    println!("{}", result.encode());
    Ok(())
}
