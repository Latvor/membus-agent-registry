//! Thin CLI client talking directly to a `membus` v2 endpoint via [`AgentRegistryV2`].
//!
//! The `membus-agent-registry` binary is only an entry point that calls [`main`]. Keeping the
//! command parsing and dispatch in this library module gives the CLI explicit, crate-qualified
//! dependencies on the registry, platform and types modules it drives.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use membus::{Client, Endpoint};

use crate::platform::inspect_live_pid;
use crate::registry::AgentRegistryV2;
use crate::roster::RosterPolicy;
use crate::types::{
    AgentState, ProcessIdentity, RegisterRequest, UnregisterRequest, DEFAULT_NAMESPACE,
    DEFAULT_PAGE_LIMIT,
};

const USAGE: &str = "\
membus-agent-registry CLI (membus v2 direct client)

Usage:
  membus-agent-registry --endpoint tcp://HOST:PORT | --pipe PIPE [--namespace NS] <command> ...

Commands:
  register <id> <pid> [registration options]
  register-launcher <id> <pid> [registration options]
  unregister <id> <pid> [--creation-filetime U64] [--registration-id ID]
  get <id>
  by-process <pid> [--creation-filetime U64] [--limit N]
  list [--state up|pending|down] [--limit N]
  by-tag <key> [--value V] [--limit N]
  counts
  inspect-lease <resource>
  roster-health --heartbeat-ttl-ms MS [--idle-after-ms MS]
  evict-stale --heartbeat-ttl-ms MS [--idle-after-ms MS]

Registration options:
  --creation-filetime U64  --registration-id ID  --socket S  --codec-id C  --tags-json JSON
  --compute-continuation-json JSON  --caller-exit-custody-json JSON
";

#[derive(Debug)]
struct CliArgs {
    endpoint: Endpoint,
    namespace: String,
    command: Vec<String>,
}

fn validate_local_pipe_name(raw: &str) -> Result<String, String> {
    let leaf = raw.strip_prefix(r"\\.\pipe\").ok_or_else(|| {
        format!(
            "named pipe '{raw}' must use local device prefix '\\\\.\\pipe\\<name>' (remote UNC paths are refused)"
        )
    })?;
    if leaf.is_empty() {
        return Err("named pipe leaf name must not be empty".to_owned());
    }
    if leaf.contains('/') || leaf.contains('\\') || leaf.contains("..") || leaf.contains('\0') {
        return Err(format!(
            "named pipe leaf '{leaf}' contains forbidden path characters"
        ));
    }
    Ok(raw.to_owned())
}

fn parse_endpoint(raw: &str) -> Result<Endpoint, String> {
    if let Some(addr_str) = raw.strip_prefix("tcp://") {
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid tcp endpoint '{raw}': {e}"))?;
        Ok(Endpoint::Tcp(addr))
    } else {
        Ok(Endpoint::NamedPipe(validate_local_pipe_name(raw)?))
    }
}

fn parse_global(args: &[String]) -> Result<CliArgs, String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        return Err(USAGE.to_owned());
    }
    let mut endpoint: Option<Endpoint> = None;
    let mut namespace = DEFAULT_NAMESPACE.to_owned();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => {
                i += 1;
                let v = args.get(i).ok_or("--endpoint requires a value")?;
                endpoint = Some(parse_endpoint(v)?);
            }
            "--pipe" => {
                i += 1;
                let v = args.get(i).ok_or("--pipe requires a value")?;
                endpoint = Some(Endpoint::NamedPipe(validate_local_pipe_name(v)?));
            }
            "--namespace" => {
                i += 1;
                namespace = args
                    .get(i)
                    .ok_or("--namespace requires a value")?
                    .clone();
            }
            _ => {
                rest.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }
    let endpoint = endpoint.ok_or("missing --endpoint or --pipe")?;
    if rest.is_empty() {
        return Err("missing command".to_owned());
    }
    Ok(CliArgs {
        endpoint,
        namespace,
        command: rest,
    })
}

fn resolve_process(pid: u32, creation_opt: Option<u64>) -> Result<ProcessIdentity, String> {
    if let Some(created) = creation_opt {
        Ok(ProcessIdentity::new(pid, created))
    } else {
        inspect_live_pid(pid).map_err(|e| format!("unable to inspect pid {pid}: {e:?}"))
    }
}

fn parse_tags_json(raw: &str) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid --tags-json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or("--tags-json must be a JSON object")?;
    Ok(obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

async fn register(
    reg: &AgentRegistryV2,
    cmd: &str,
    tail: &[String],
) -> Result<serde_json::Value, String> {
    if tail.len() < 2 {
        return Err(format!("{cmd} requires <id> <pid>"));
    }
    let id = tail[0].clone();
    let pid: u32 = tail[1]
        .parse()
        .map_err(|_| "pid must be an unsigned 32-bit integer")?;
    let mut creation = None;
    let mut req_id = None;
    let mut socket = None;
    let mut codec_id = None;
    let mut tags = BTreeMap::new();
    let mut compute_continuation = None;
    let mut caller_exit_custody = None;
    let mut i = 2;
    while i < tail.len() {
        let flag = tail[i].as_str();
        i += 1;
        let val = tail
            .get(i)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag {
            "--creation-filetime" => {
                creation = Some(val.parse::<u64>().map_err(|_| "invalid creation-filetime")?);
            }
            "--registration-id" => req_id = Some(val.clone()),
            "--socket" => socket = Some(val.clone()),
            "--codec-id" => codec_id = Some(val.clone()),
            "--tags-json" => tags = parse_tags_json(val)?,
            "--compute-continuation-json" => {
                compute_continuation =
                    Some(serde_json::from_str(val).map_err(|e| format!("invalid {flag}: {e}"))?);
            }
            "--caller-exit-custody-json" => {
                caller_exit_custody =
                    Some(serde_json::from_str(val).map_err(|e| format!("invalid {flag}: {e}"))?);
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let proc_id = resolve_process(pid, creation)?;
    let mut req = RegisterRequest::new(id, proc_id);
    req.registration_id = req_id;
    req.socket = socket;
    req.codec_id = codec_id;
    req.tags = tags;
    req.compute_continuation = compute_continuation;
    req.caller_exit_custody = caller_exit_custody;
    let res = if cmd == "register-launcher" {
        reg.register_launcher(req).await
    } else {
        reg.register_host(req).await
    }
    .map_err(|e| e.to_string())?;
    serde_json::to_value(res).map_err(|e| e.to_string())
}

fn parse_roster_policy(tail: &[String]) -> Result<RosterPolicy, String> {
    let mut ttl = None;
    let mut idle_after = None;
    let mut i = 0;
    while i < tail.len() {
        let flag = tail[i].as_str();
        let val = tail
            .get(i + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        let ms = val
            .parse::<u64>()
            .map_err(|_| format!("{flag} must be an unsigned integer"))?;
        match flag {
            "--heartbeat-ttl-ms" => ttl = Some(ms),
            "--idle-after-ms" => idle_after = Some(ms),
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 2;
    }
    let mut policy = RosterPolicy::new(ttl.ok_or("--heartbeat-ttl-ms is required")?);
    if let Some(ms) = idle_after {
        policy.idle_after_ms = ms;
    }
    policy.validate().map_err(|e| e.to_string())?;
    Ok(policy)
}

async fn roster(
    reg: &AgentRegistryV2,
    cmd: &str,
    tail: &[String],
) -> Result<serde_json::Value, String> {
    let policy = parse_roster_policy(tail)?;
    if cmd == "evict-stale" {
        let eviction = reg.evict_stale(policy).await.map_err(|e| e.to_string())?;
        serde_json::to_value(eviction).map_err(|e| e.to_string())
    } else {
        let health = reg.roster_health(policy).await.map_err(|e| e.to_string())?;
        serde_json::to_value(health).map_err(|e| e.to_string())
    }
}

async fn run(cli: CliArgs) -> Result<serde_json::Value, String> {
    let client = Client::connect(&cli.endpoint)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let reg = AgentRegistryV2::new(client, cli.namespace);

    let cmd = cli.command[0].as_str();
    let tail = &cli.command[1..];

    match cmd {
        "register" | "register-launcher" => register(&reg, cmd, tail).await,
        "roster-health" | "evict-stale" => roster(&reg, cmd, tail).await,
        "unregister" => {
            if tail.len() < 2 {
                return Err("unregister requires <id> <pid>".to_owned());
            }
            let id = tail[0].clone();
            let pid: u32 = tail[1]
                .parse()
                .map_err(|_| "pid must be an unsigned 32-bit integer")?;
            let mut creation = None;
            let mut req_id = None;
            let mut i = 2;
            while i < tail.len() {
                let flag = tail[i].as_str();
                i += 1;
                let val = tail
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                match flag {
                    "--creation-filetime" => {
                        creation = Some(val.parse::<u64>().map_err(|_| "invalid creation-filetime")?);
                    }
                    "--registration-id" => req_id = Some(val.clone()),
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }
            let proc_id = resolve_process(pid, creation)?;
            let mut req = UnregisterRequest::new(id, proc_id);
            req.registration_id = req_id;
            let res = reg.unregister(req).await.map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "get" => {
            let id = tail.first().ok_or("get requires <id>")?;
            let res = reg.get(id).await.map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "by-process" => {
            let pid: u32 = tail
                .first()
                .ok_or("by-process requires <pid>")?
                .parse()
                .map_err(|_| "pid must be an unsigned 32-bit integer")?;
            let mut creation = None;
            let mut limit = DEFAULT_PAGE_LIMIT;
            let mut i = 1;
            while i < tail.len() {
                let flag = tail[i].as_str();
                i += 1;
                let val = tail
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                match flag {
                    "--creation-filetime" => {
                        creation = Some(val.parse::<u64>().map_err(|_| "invalid creation-filetime")?);
                    }
                    "--limit" => limit = val.parse().map_err(|_| "invalid limit")?,
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }
            let page = reg
                .by_process(pid, creation, None, limit)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(page).map_err(|e| e.to_string())
        }
        "list" => {
            let mut state = None;
            let mut limit = DEFAULT_PAGE_LIMIT;
            let mut i = 0;
            while i < tail.len() {
                let flag = tail[i].as_str();
                i += 1;
                let val = tail
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                match flag {
                    "--state" => {
                        state = Some(match val.as_str() {
                            "up" => AgentState::Up,
                            "pending" => AgentState::Pending,
                            "down" => AgentState::Down,
                            other => return Err(format!("invalid state '{other}'")),
                        });
                    }
                    "--limit" => limit = val.parse().map_err(|_| "invalid limit")?,
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }
            let page = reg
                .list_by_state(state, None, limit)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(page).map_err(|e| e.to_string())
        }
        "by-tag" => {
            let key = tail.first().ok_or("by-tag requires <key>")?;
            let mut value = None;
            let mut limit = DEFAULT_PAGE_LIMIT;
            let mut i = 1;
            while i < tail.len() {
                let flag = tail[i].as_str();
                i += 1;
                let val = tail
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                match flag {
                    "--value" => value = Some(val.as_str()),
                    "--limit" => limit = val.parse().map_err(|_| "invalid limit")?,
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }
            let page = reg
                .by_tag(key, value, None, limit)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(page).map_err(|e| e.to_string())
        }
        "counts" => {
            let counts = reg.counts().await.map_err(|e| e.to_string())?;
            serde_json::to_value(counts).map_err(|e| e.to_string())
        }
        "inspect-lease" => {
            let resource = tail.first().ok_or("inspect-lease requires <resource>")?;
            let info = reg
                .inspect_lease(resource)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(info).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown command '{other}'\n{USAGE}")),
    }
}

/// Run the CLI with the process arguments, print the JSON result and exit non-zero on failure.
pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_global(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to initialize async runtime: {e}");
            std::process::exit(1);
        }
    };
    match rt.block_on(run(parsed)) {
        Ok(val) => {
            if let Ok(text) = serde_json::to_string(&val) {
                println!("{text}");
            }
        }
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn roster_policy_requires_ttl_and_bounds_idle_threshold() {
        let parse = |items: &[&str]| parse_roster_policy(&s(items));
        let policy = parse(&["--heartbeat-ttl-ms", "3000"]).unwrap();
        assert_eq!(policy.heartbeat_ttl_ms, 3000);
        assert_eq!(policy.idle_after_ms, 1500);
        let policy = parse(&["--heartbeat-ttl-ms", "3000", "--idle-after-ms", "900"]).unwrap();
        assert_eq!(policy.idle_after_ms, 900);
        assert!(parse(&[]).is_err());
        assert!(parse(&["--heartbeat-ttl-ms", "0"]).is_err());
        assert!(parse(&["--heartbeat-ttl-ms", "10", "--idle-after-ms", "11"]).is_err());
        assert!(parse(&["--heartbeat-ttl-ms"]).is_err());
        assert!(parse(&["--bogus", "1"]).is_err());
    }

    #[test]
    fn accepts_valid_local_pipe_and_tcp_endpoints() {
        let pipe = parse_global(&s(&["--pipe", r"\\.\pipe\membus-local", "counts"]))
            .expect("valid local pipe");
        assert_eq!(
            pipe.endpoint,
            Endpoint::NamedPipe(r"\\.\pipe\membus-local".to_owned())
        );

        let tcp = parse_global(&s(&["--endpoint", "tcp://127.0.0.1:4321", "counts"]))
            .expect("valid tcp");
        assert_eq!(
            tcp.endpoint,
            Endpoint::Tcp("127.0.0.1:4321".parse().expect("addr"))
        );
    }

    #[test]
    fn rejects_remote_unc_and_malformed_named_pipes() {
        let bad_pipes = [
            r"\\attacker\pipe\evil",
            r"\\192.168.1.5\pipe\membus",
            r"\\?\pipe\membus",
            r"\\.\pipe\",
            r"\\.\pipe\foo/bar",
            r"\\.\pipe\foo\bar",
            r"\\.\pipe\..",
            r"\\.\pipe\a..b",
            "\\\\.\\pipe\\bad\0leaf",
            "relative-pipe",
        ];
        for bad in bad_pipes {
            assert!(
                parse_global(&s(&["--pipe", bad, "counts"])).is_err(),
                "--pipe must reject '{bad}'"
            );
            assert!(
                parse_global(&s(&["--endpoint", bad, "counts"])).is_err(),
                "--endpoint must reject '{bad}'"
            );
        }
    }
}
