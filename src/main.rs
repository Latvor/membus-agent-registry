use membus_agent_registry::{
    frame,
    json::{num, obj, parse, st, J},
    native, Registry,
};
use std::{env, io};
mod pipe_io;
mod transport;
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
        "inspect_host" => 5,
        "by_process" => 7,
        "list" => 8,
        "counts" => 9,
        "subscribe" => 10,
        "unsubscribe" => 11,
        _ => {
            return Err(io::Error::other(
                "register|unregister|register_launcher|get|health",
            ))
        }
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
        use std::hash::{Hash, Hasher};
        if request.get("creation_filetime").is_null() && request.get("pid").n().is_some() {
            if let Ok(p) = native::Process::open(request.get("pid").n().unwrap() as u32, None) {
                request.put("creation_filetime", num(p.created));
            }
        }
        let mut normalized = request.clone();
        if let J::Obj(ref mut o) = normalized {
            o.remove("deadline_ms");
        }
        let mut digest = std::collections::hash_map::DefaultHasher::new();
        normalized.encode().hash(&mut digest);
        request.put("op_id", st(format!("auto:{:016x}", digest.finish())));
    }
    let timeout = request
        .get("deadline_ms")
        .n()
        .unwrap_or(250)
        .clamp(1, 30000) as u32;
    let until = std::time::Instant::now() + std::time::Duration::from_millis(timeout as u64);
    let mut peer = membus_agent_registry::client::Client::connect(&endpoint, timeout)?;
    let result = peer.exchange_before(opcode, &request, until)?;
    println!("{}", result.encode());
    Ok(())
}
