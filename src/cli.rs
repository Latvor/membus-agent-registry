//! Registry CLI syntax admission and the existing application request policy.
use membus_agent_registry::{
    json::{num, obj, parse, st, J},
    native,
};
use std::{env, io, net::SocketAddr};

pub const USAGE: &str = "serve tcp|pipe ADDRESS --membus-pipe PIPE NAMESPACE; golden JSON; register|register_launcher ID PID [SOCKET]; unregister|get|inspect_host ID; by_process PID CREATION_FILETIME; list|counts|health; subscribe ENDPOINT; unsubscribe TOKEN";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Transport {
    Tcp,
    Pipe,
}
#[derive(Debug)]
pub enum Command {
    Serve {
        transport: Transport,
        address: String,
        membus_pipe: String,
        namespace: String,
    },
    Golden(J),
    Request {
        command: String,
        opcode: u8,
        endpoint: String,
        request: J,
    },
}

fn pipe_address(value: &str) -> io::Result<()> {
    if value.len() <= 9
        || !value
            .get(..9)
            .is_some_and(|s| s.eq_ignore_ascii_case(r"\\.\pipe\"))
        || value.contains('\0')
    {
        return Err(io::Error::other("named pipe address required"));
    }
    Ok(())
}
fn tcp_bind_address(value: &str) -> io::Result<()> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return if address.ip().is_loopback() {
            Ok(())
        } else {
            Err(io::Error::other("TCP must bind loopback"))
        };
    }
    // Preserve hostname binds; DNS resolution and availability remain transport work.
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other("TCP address must be HOST:PORT"))?;
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\0' | ':' | '[' | ']'))
    {
        return Err(io::Error::other("TCP address must be HOST:PORT"));
    }
    port.parse::<u16>().map_err(io::Error::other)?;
    Ok(())
}
fn client_address(value: &str) -> io::Result<()> {
    if value.starts_with(r"\\.\pipe\") {
        if !cfg!(windows) {
            return Err(io::Error::other("named pipes require Windows"));
        }
        pipe_address(value)
    } else {
        value.parse::<SocketAddr>().map_err(io::Error::other)?;
        Ok(())
    }
}

/// Consumes the whole grammar before process, connection or startup acquisition.
pub fn parse_command(args: &[String]) -> io::Result<Command> {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    if cmd == "serve" {
        if args.len() != 7 {
            return Err(io::Error::other(
                "serve tcp|pipe ADDRESS --membus-pipe PIPE NAMESPACE",
            ));
        }
        let transport = match args[2].as_str() {
            "tcp" => Transport::Tcp,
            "pipe" => Transport::Pipe,
            _ => return Err(io::Error::other("transport")),
        };
        if args[4] != "--membus-pipe" {
            return Err(io::Error::other("serve requires --membus-pipe"));
        }
        if !cfg!(windows) {
            return Err(io::Error::other("registry service requires Windows"));
        }
        match transport {
            Transport::Tcp => tcp_bind_address(&args[3])?,
            Transport::Pipe => pipe_address(&args[3])?,
        }
        // Match the pinned resident client's static admission before starting a worker.
        if !args[5].starts_with(r"\\.\pipe\") {
            return Err(io::Error::other(
                "explicit local membus named pipe required",
            ));
        }
        pipe_address(&args[5])?;
        if args[6].is_empty() || args[6].len() > 256 {
            return Err(io::Error::other("namespace required (1..=256 bytes)"));
        }
        return Ok(Command::Serve {
            transport,
            address: args[3].clone(),
            membus_pipe: args[5].clone(),
            namespace: args[6].clone(),
        });
    }
    if cmd == "golden" {
        if args.len() != 3 {
            return Err(io::Error::other("golden JSON"));
        }
        return Ok(Command::Golden(parse(&args[2]).map_err(io::Error::other)?));
    }

    let opcode = match cmd {
        "register" => 2,
        "unregister" => 3,
        "register_launcher" => 4,
        "get" => 5,
        "health" => 6,
        "inspect_host" => 5,
        "by_process" => 7,
        "list" => 8,
        "counts" => 9,
        "subscribe" => 10,
        "unsubscribe" => 11,
        _ => return Err(io::Error::other(USAGE)),
    };
    let mut request = obj(vec![("op", st(cmd)), ("deadline_ms", num(250))]);
    let mut endpoint = r"\\.\pipe\LOCAL\membus-agent-registry-v1".to_string();
    let mut i = 2;
    if matches!(
        cmd,
        "register" | "unregister" | "register_launcher" | "get" | "inspect_host"
    ) {
        let id = args.get(i).ok_or_else(|| io::Error::other("id required"))?;
        request.put("id", st(id));
        i += 1;
    }
    if cmd == "by_process" {
        for field in ["pid", "creation_filetime"] {
            let value = args
                .get(i)
                .ok_or_else(|| io::Error::other("exact process identity required"))?
                .parse::<u64>()
                .map_err(io::Error::other)?;
            request.put(field, num(value));
            i += 1;
        }
    }
    if cmd == "subscribe" || cmd == "unsubscribe" {
        request.put(
            if cmd == "subscribe" {
                "endpoint"
            } else {
                "subscription"
            },
            st(args
                .get(i)
                .ok_or_else(|| io::Error::other("endpoint/token required"))?),
        );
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
            "--pid"
            | "--creation-filetime"
            | "--deadline-ms"
            | "--expected-revision"
            | "--limit" => request.put(
                &name[2..].replace('-', "_"),
                num(value.parse::<u64>().map_err(io::Error::other)?),
            ),
            "--tags-json" => request.put("tags_bytes", st(value)),
            "--op-id" | "--registration-id" | "--codec-id" => {
                request.put(&name[2..].replace('-', "_"), st(value))
            }
            "--cursor" | "--state" | "--tag-key" | "--tag-value-bytes" => {
                request.put(&name[2..].replace('-', "_"), st(value));
            }
            _ => return Err(io::Error::other("unknown option")),
        };
        i += 2;
    }
    client_address(&endpoint)?;
    Ok(Command::Request {
        command: cmd.into(),
        opcode,
        endpoint,
        request,
    })
}

/// Syntax has already been admitted; retain caller identity and auto-ID semantics.
pub fn build_request(cmd: &str, mut request: J) -> io::Result<J> {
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
    if request.get("op_id").is_null() {
        if request.get("creation_filetime").is_null() {
            if let Some(pid) = request
                .get("pid")
                .n()
                .filter(|&p| p > 0 && p <= u32::MAX as u64)
            {
                if let Ok(p) = native::Process::open(pid as u32, None) {
                    request.put("creation_filetime", num(p.created));
                }
            }
        }
        let mut normalized = request.clone();
        if let J::Obj(ref mut o) = normalized {
            o.remove("deadline_ms");
        }
        let digest = membus_agent_registry::sha256_hex(normalized.encode().as_bytes());
        request.put("op_id", st(format!("auto:{}", &digest[..16])));
    }
    Ok(request)
}
