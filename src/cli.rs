//! Thin CLI client talking directly to a `membus` v2 endpoint via [`AgentRegistryV2`].
//!
//! The `membus-agent-registry` binary is only an entry point that calls [`main`]. Keeping the
//! command parsing and dispatch in this library module gives the CLI explicit, crate-qualified
//! dependencies on the registry, platform and types modules it drives.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use membus::{Client, Endpoint};

mod locality;

use crate::platform::inspect_live_pid;
use crate::registry::AgentRegistryV2;
use crate::roster::RosterPolicy;
use crate::types::{
    AgentScope, AgentState, CallerExitCustody, ComputeContinuation, PageCursor, ProcessIdentity,
    RegisterRequest, RegistryError, UnregisterRequest, DEFAULT_NAMESPACE, DEFAULT_PAGE_LIMIT,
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
  by-process <pid> [--creation-filetime U64] [paging]
  list [--state up|pending|down] [paging]
  by-tag <key> [--value V] [paging]
  by-node [<node_id>] [paging]          (no node_id: every machine, ordered by node_id)
  counts
  inspect-lease <resource>
  roster-health --heartbeat-ttl-ms MS [--idle-after-ms MS]
  evict-stale --heartbeat-ttl-ms MS [--idle-after-ms MS]

Paging (listing commands):
  --limit N        page size (default 64, max 256)
  --cursor TOKEN   resume at the page after a previous result's next_cursor
  --all            traverse every page at one snapshot (complete coverage)
  Every result reports scope, covered_count, total_or_more, truncated and next_cursor.
  truncated=true means more rows exist: the page is NOT complete coverage.

Registration options:
  --creation-filetime U64  --registration-id ID  --socket S  --codec-id C  --tags-json JSON
  --logical-id ID  --canonical-harness HARNESS  --headless-capable [true|false]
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
        return Err(format!("{USAGE}\n{}", locality::LOCALITY_USAGE));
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

#[derive(Debug)]
struct ParsedRegisterArgs {
    id: String,
    pid: u32,
    creation: Option<u64>,
    registration_id: Option<String>,
    socket: Option<String>,
    codec_id: Option<String>,
    logical_id: Option<String>,
    canonical_harness: Option<String>,
    headless_capable: bool,
    tags: BTreeMap<String, serde_json::Value>,
    compute_continuation: Option<ComputeContinuation>,
    caller_exit_custody: Option<CallerExitCustody>,
}

fn parse_bool_flag_value(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("invalid {flag} value '{other}': expected true or false")),
    }
}

fn parse_register_args(cmd: &str, tail: &[String]) -> Result<ParsedRegisterArgs, String> {
    if tail.len() < 2 {
        return Err(format!("{cmd} requires <id> <pid>"));
    }
    let id = tail[0].clone();
    let pid: u32 = tail[1]
        .parse()
        .map_err(|_| "pid must be an unsigned 32-bit integer")?;
    let mut parsed = ParsedRegisterArgs {
        id,
        pid,
        creation: None,
        registration_id: None,
        socket: None,
        codec_id: None,
        logical_id: None,
        canonical_harness: None,
        headless_capable: false,
        tags: BTreeMap::new(),
        compute_continuation: None,
        caller_exit_custody: None,
    };
    let mut i = 2;
    while i < tail.len() {
        let flag = tail[i].as_str();
        if let Some(raw) = flag.strip_prefix("--headless-capable=") {
            parsed.headless_capable = parse_bool_flag_value("--headless-capable", raw)?;
            i += 1;
            continue;
        }
        if flag == "--headless-capable" {
            match tail.get(i + 1).map(String::as_str) {
                Some(next) if !next.starts_with("--") => {
                    parsed.headless_capable = parse_bool_flag_value("--headless-capable", next)?;
                    i += 2;
                }
                _ => {
                    parsed.headless_capable = true;
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
        let val = tail
            .get(i)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag {
            "--creation-filetime" => {
                parsed.creation = Some(val.parse::<u64>().map_err(|_| "invalid creation-filetime")?);
            }
            "--registration-id" => parsed.registration_id = Some(val.clone()),
            "--socket" => parsed.socket = Some(val.clone()),
            "--codec-id" => parsed.codec_id = Some(val.clone()),
            "--logical-id" => parsed.logical_id = Some(val.clone()),
            "--canonical-harness" => parsed.canonical_harness = Some(val.clone()),
            "--tags-json" => parsed.tags = parse_tags_json(val)?,
            "--compute-continuation-json" => {
                parsed.compute_continuation =
                    Some(serde_json::from_str(val).map_err(|e| format!("invalid {flag}: {e}"))?);
            }
            "--caller-exit-custody-json" => {
                parsed.caller_exit_custody =
                    Some(serde_json::from_str(val).map_err(|e| format!("invalid {flag}: {e}"))?);
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    Ok(parsed)
}

async fn register(
    reg: &AgentRegistryV2,
    cmd: &str,
    tail: &[String],
) -> Result<serde_json::Value, String> {
    let parsed = parse_register_args(cmd, tail)?;
    let proc_id = resolve_process(parsed.pid, parsed.creation)?;
    let mut req = RegisterRequest::new(parsed.id, proc_id);
    req.registration_id = parsed.registration_id;
    req.socket = parsed.socket;
    req.codec_id = parsed.codec_id;
    req.logical_id = parsed.logical_id;
    req.canonical_harness = parsed.canonical_harness;
    req.headless_capable = parsed.headless_capable;
    req.tags = parsed.tags;
    req.compute_continuation = parsed.compute_continuation;
    req.caller_exit_custody = parsed.caller_exit_custody;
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

/// Paging flags shared by every listing command plus command-specific value flags.
#[derive(Debug, Default)]
struct ListFlags {
    values: BTreeMap<String, String>,
    cursor: Option<PageCursor>,
    limit: usize,
    all: bool,
}

impl ListFlags {
    fn value(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }
}

fn parse_flags(tail: &[String], value_flags: &[&str]) -> Result<ListFlags, String> {
    let mut flags = ListFlags {
        limit: DEFAULT_PAGE_LIMIT,
        ..ListFlags::default()
    };
    let mut i = 0;
    while i < tail.len() {
        let flag = tail[i].as_str();
        i += 1;
        if flag == "--all" {
            flags.all = true;
            continue;
        }
        let val = tail
            .get(i)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        i += 1;
        match flag {
            "--limit" => flags.limit = val.parse().map_err(|_| "invalid limit")?,
            "--cursor" => flags.cursor = Some(val.parse().map_err(|e: RegistryError| e.to_string())?),
            known if value_flags.contains(&known) => {
                flags.values.insert(known.to_owned(), val.clone());
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if flags.all && flags.cursor.is_some() {
        return Err("--all traverses every page; it cannot resume from --cursor".to_owned());
    }
    Ok(flags)
}

/// Read one resumable page (or, with `--all`, every page) of `scope` with explicit coverage.
async fn read_scope(
    reg: &AgentRegistryV2,
    scope: &AgentScope,
    flags: &ListFlags,
) -> Result<serde_json::Value, String> {
    let page = if flags.all {
        reg.collect(scope).await
    } else {
        reg.page(scope, flags.cursor.as_ref(), flags.limit).await
    }
    .map_err(|e| e.to_string())?;
    serde_json::to_value(page).map_err(|e| e.to_string())
}

async fn run(cli: CliArgs) -> Result<serde_json::Value, String> {
    let client = Client::connect(&cli.endpoint)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let reg = AgentRegistryV2::new(client, cli.namespace);

    let cmd = cli.command[0].as_str();
    let tail = &cli.command[1..];

    if locality::handles(cmd) {
        return locality::run(&reg, cmd, tail).await;
    }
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
            let flags = parse_flags(&tail[1..], &["--creation-filetime"])?;
            let creation_filetime = flags
                .value("--creation-filetime")
                .map(|v| v.parse::<u64>().map_err(|_| "invalid creation-filetime"))
                .transpose()?;
            let scope = AgentScope::Process {
                pid,
                creation_filetime,
            };
            read_scope(&reg, &scope, &flags).await
        }
        "list" => {
            let flags = parse_flags(tail, &["--state"])?;
            let state = flags
                .value("--state")
                .map(|v| match v {
                    "up" => Ok(AgentState::Up),
                    "pending" => Ok(AgentState::Pending),
                    "down" => Ok(AgentState::Down),
                    other => Err(format!("invalid state '{other}'")),
                })
                .transpose()?;
            read_scope(&reg, &AgentScope::State(state), &flags).await
        }
        "by-tag" => {
            let key = tail.first().ok_or("by-tag requires <key>")?;
            let flags = parse_flags(&tail[1..], &["--value"])?;
            let scope = AgentScope::Tag {
                key: key.clone(),
                value: flags.value("--value").map(str::to_owned),
            };
            read_scope(&reg, &scope, &flags).await
        }
        "by-node" => {
            let (scope, rest) = match tail.first() {
                Some(node) if !node.starts_with("--") => (
                    AgentScope::node(node).map_err(|e| e.to_string())?,
                    &tail[1..],
                ),
                _ => (AgentScope::all_nodes(), tail),
            };
            let flags = parse_flags(rest, &[])?;
            read_scope(&reg, &scope, &flags).await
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
        other => Err(format!(
            "unknown command '{other}'\n{USAGE}\n{}",
            locality::LOCALITY_USAGE
        )),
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
    fn listing_flags_parse_cursor_all_and_command_values() {
        let flags = parse_flags(&s(&["--state", "up", "--limit", "50"]), &["--state"]).unwrap();
        assert_eq!(flags.value("--state"), Some("up"));
        assert_eq!(flags.limit, 50);
        assert!(!flags.all && flags.cursor.is_none());

        let defaults = parse_flags(&[], &[]).unwrap();
        assert_eq!(defaults.limit, DEFAULT_PAGE_LIMIT);

        let cursor = "pc1-0123456789abcdef-50-1f00";
        let flags = parse_flags(&s(&["--cursor", cursor, "--limit", "50"]), &[]).unwrap();
        let parsed = flags.cursor.expect("cursor");
        assert_eq!(parsed.covered_count(), 50);
        assert_eq!(parsed.to_string(), cursor);

        let flags = parse_flags(&s(&["--all", "--value", "m"]), &["--value"]).unwrap();
        assert!(flags.all);
        assert_eq!(flags.value("--value"), Some("m"));
    }

    #[test]
    fn listing_flags_reject_conflicts_and_garbage() {
        let parse = |items: &[&str]| parse_flags(&s(items), &["--state"]);
        assert!(parse(&["--all", "--cursor", "pc1-0123456789abcdef-50-1f00"]).is_err());
        assert!(parse(&["--cursor", "not-a-cursor"]).is_err());
        assert!(parse(&["--cursor"]).is_err());
        assert!(parse(&["--limit", "x"]).is_err());
        assert!(parse(&["--value", "v"]).is_err());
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

    #[test]
    fn register_args_parse_identity_and_headless_flags() {
        let bare = parse_register_args(
            "register",
            &s(&[
                "agent-1",
                "42",
                "--logical-id",
                "worker-1",
                "--canonical-harness",
                "Codex_CLI",
                "--headless-capable",
                "--tags-json",
                r#"{"node_id":"m2"}"#,
            ]),
        )
        .expect("bare --headless-capable");
        assert_eq!(bare.id, "agent-1");
        assert_eq!(bare.pid, 42);
        assert_eq!(bare.logical_id.as_deref(), Some("worker-1"));
        assert_eq!(bare.canonical_harness.as_deref(), Some("Codex_CLI"));
        assert!(bare.headless_capable);
        assert_eq!(bare.tags.get("node_id"), Some(&serde_json::json!("m2")));

        let explicit_false = parse_register_args(
            "register-launcher",
            &s(&[
                "agent-2",
                "43",
                "--canonical-harness",
                "antigravity",
                "--headless-capable",
                "false",
            ]),
        )
        .expect("explicit false");
        assert!(!explicit_false.headless_capable);
        assert_eq!(
            explicit_false.canonical_harness.as_deref(),
            Some("antigravity")
        );

        let eq_true = parse_register_args(
            "register",
            &s(&["agent-3", "44", "--headless-capable=true"]),
        )
        .expect("equals true");
        assert!(eq_true.headless_capable);

        let trailing_bare = parse_register_args(
            "register",
            &s(&["agent-4", "45", "--headless-capable"]),
        )
        .expect("trailing bare flag");
        assert!(trailing_bare.headless_capable);

        assert!(parse_register_args(
            "register",
            &s(&["agent-5", "46", "--headless-capable", "maybe"]),
        )
        .is_err());
        assert!(parse_register_args(
            "register",
            &s(&["agent-6", "47", "--headless-capable=yes"]),
        )
        .is_err());
        assert!(parse_register_args("register", &s(&["agent-7", "48", "--logical-id"])).is_err());
        assert!(parse_register_args(
            "register",
            &s(&["agent-8", "49", "--canonical-harness"]),
        )
        .is_err());
    }
}
