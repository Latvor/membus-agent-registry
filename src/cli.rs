//! Thin CLI client talking directly to a `membus` v2 endpoint via [`AgentRegistryV2`].
//!
//! The `membus-agent-registry` binary is only an entry point that calls [`main`]. Keeping the
//! command parsing and dispatch in this library module gives the CLI explicit, crate-qualified
//! dependencies on the registry, platform and types modules it drives.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;

use membus::{Client, Endpoint, TlsClientConfig};

mod locality;

use crate::platform::inspect_live_pid;
use crate::registry::AgentRegistryV2;
use crate::roster::RosterPolicy;
use crate::types::{
    AgentScope, AgentState, CallerExitCustody, ComputeContinuation, PageCursor, ProcessIdentity,
    RegisterRequest, RegistryError, UnregisterRequest, DEFAULT_NAMESPACE, DEFAULT_PAGE_LIMIT,
};

const DEFAULT_TOKEN_ENV: &str = "MEMBUS_TOKEN";

const USAGE: &str = "\
membus-agent-registry CLI (membus v2 direct client)

Usage:
  membus-agent-registry (--endpoint tcp://HOST:PORT | --endpoint tls://HOST:PORT | --pipe PIPE)
                        [--namespace NS] [--token-env VAR]
                        [--tls-ca PATH [--tls-server-name NAME] [--tls-cert PATH --tls-key PATH]]
                        <command> ...

Transport & Auth:
  --pipe PIPE            local Windows named pipe (\\\\.\\pipe\\<name> or \\\\.\\pipe\\LOCAL\\<name>)
  --endpoint EP          loopback tcp://HOST:PORT, tls://HOST:PORT (with --tls-ca), or local pipe
  --token-env VAR        read auth bearer token from env var VAR (default: MEMBUS_TOKEN if set;
                         --token on argv is refused so secrets never leak in process listings)
  --tls-ca PATH          CA certificate PEM for binary TCP/TLS (required for tls:// or remote TCP)
  --tls-server-name NAME override TLS SNI/verification server name (default: endpoint host)
  --tls-cert/--tls-key   optional client certificate and key PEM paths for mTLS (must be paired)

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

#[derive(Debug, PartialEq, Eq)]
enum CliTransport {
    NamedPipe(String),
    Tcp {
        addrs: Vec<SocketAddr>,
        tls: Option<TlsClientConfig>,
    },
}

#[derive(Debug)]
struct CliArgs {
    transport: CliTransport,
    token: Option<String>,
    namespace: String,
    command: Vec<String>,
}

enum RawEndpoint {
    NamedPipe(String),
    Tcp {
        raw: String,
        host: String,
        port: u16,
        require_tls: bool,
    },
}

#[derive(Default)]
struct RawTlsFlags {
    ca: Option<PathBuf>,
    server_name: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

impl RawTlsFlags {
    fn any_set(&self) -> bool {
        self.ca.is_some()
            || self.server_name.is_some()
            || self.cert.is_some()
            || self.key.is_some()
    }
}

fn validate_local_pipe_name(raw: &str) -> Result<String, String> {
    let rest = raw.strip_prefix(r"\\.\pipe\").ok_or_else(|| {
        format!(
            "named pipe '{raw}' must use local device prefix '\\\\.\\pipe\\<name>' (remote UNC paths are refused)"
        )
    })?;
    let leaf = rest
        .strip_prefix(r"LOCAL\")
        .or_else(|| rest.strip_prefix(r"Local\"))
        .unwrap_or(rest);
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

fn parse_host_port(raw: &str, host_port: &str) -> Result<(String, u16), String> {
    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid endpoint '{raw}': missing closing ']'"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("invalid endpoint '{raw}': missing ':PORT'"))?;
        (h, port_str)
    } else {
        let (h, p) = host_port
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid endpoint '{raw}': expected HOST:PORT"))?;
        if h.contains(':') {
            return Err(format!(
                "invalid endpoint '{raw}': wrap IPv6 addresses in brackets like [::1]:PORT"
            ));
        }
        (h, p)
    };
    if host.is_empty() || host.contains('/') || host.contains('\\') || host.contains('\0') {
        return Err(format!("invalid endpoint host in '{raw}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid endpoint port in '{raw}': {e}"))?;
    if port == 0 {
        return Err(format!("invalid endpoint '{raw}': port must be non-zero"));
    }
    Ok((host.to_owned(), port))
}

fn parse_raw_endpoint(raw: &str) -> Result<RawEndpoint, String> {
    if let Some(host_port) = raw.strip_prefix("tcp://") {
        let (host, port) = parse_host_port(raw, host_port)?;
        Ok(RawEndpoint::Tcp {
            raw: raw.to_owned(),
            host,
            port,
            require_tls: false,
        })
    } else if let Some(host_port) = raw.strip_prefix("tls://") {
        let (host, port) = parse_host_port(raw, host_port)?;
        Ok(RawEndpoint::Tcp {
            raw: raw.to_owned(),
            host,
            port,
            require_tls: true,
        })
    } else {
        Ok(RawEndpoint::NamedPipe(validate_local_pipe_name(raw)?))
    }
}

fn resolve_tcp_addrs(
    raw: &str,
    host: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !allow_non_loopback && !ip.is_loopback() {
            return Err(format!(
                "plaintext tcp:// endpoint '{raw}' must target a loopback address (use tls:// with --tls-ca for remote hosts)"
            ));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve endpoint '{raw}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("endpoint '{raw}' resolved to no addresses"));
    }
    if !allow_non_loopback && !addrs.iter().all(|addr| addr.ip().is_loopback()) {
        return Err(format!(
            "plaintext tcp:// endpoint '{raw}' resolved to a non-loopback address (use tls:// with --tls-ca for remote hosts)"
        ));
    }
    Ok(addrs)
}

fn build_transport(endpoint: RawEndpoint, tls: RawTlsFlags) -> Result<CliTransport, String> {
    match endpoint {
        RawEndpoint::NamedPipe(pipe) => {
            if tls.any_set() {
                return Err(
                    "--tls-ca/--tls-server-name/--tls-cert/--tls-key cannot be used with a named pipe"
                        .to_owned(),
                );
            }
            Ok(CliTransport::NamedPipe(pipe))
        }
        RawEndpoint::Tcp {
            raw,
            host,
            port,
            require_tls,
        } => {
            if tls.cert.is_some() != tls.key.is_some() {
                return Err("--tls-cert and --tls-key must be provided together".to_owned());
            }
            let tls_cfg = if require_tls || tls.any_set() {
                let ca_pem_path = tls
                    .ca
                    .ok_or_else(|| format!("--tls-ca is required for TLS endpoint '{raw}'"))?;
                let server_name = tls.server_name.unwrap_or_else(|| host.clone());
                if server_name.is_empty() {
                    return Err("--tls-server-name must not be empty".to_owned());
                }
                Some(TlsClientConfig {
                    ca_pem_path,
                    server_name,
                    client_cert_pem_path: tls.cert,
                    client_key_pem_path: tls.key,
                })
            } else {
                None
            };
            let addrs = resolve_tcp_addrs(&raw, &host, port, tls_cfg.is_some())?;
            Ok(CliTransport::Tcp {
                addrs,
                tls: tls_cfg,
            })
        }
    }
}

fn resolve_token<F>(token_env: Option<&str>, env_lookup: F) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(var) = token_env {
        if var.is_empty() {
            return Err("--token-env requires a non-empty environment variable name".to_owned());
        }
        let val = env_lookup(var).unwrap_or_default();
        if val.is_empty() {
            return Err(format!(
                "auth token environment variable '{var}' is unset or empty"
            ));
        }
        Ok(Some(val))
    } else {
        Ok(env_lookup(DEFAULT_TOKEN_ENV).filter(|v| !v.is_empty()))
    }
}

fn parse_global(args: &[String]) -> Result<CliArgs, String> {
    parse_global_with_env(args, |k| std::env::var(k).ok())
}

fn parse_global_with_env<F>(args: &[String], env_lookup: F) -> Result<CliArgs, String>
where
    F: Fn(&str) -> Option<String>,
{
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        return Err(format!("{USAGE}\n{}", locality::LOCALITY_USAGE));
    }
    let mut endpoint: Option<RawEndpoint> = None;
    let mut tls = RawTlsFlags::default();
    let mut token_env: Option<String> = None;
    let mut namespace = DEFAULT_NAMESPACE.to_owned();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => {
                i += 1;
                let v = args.get(i).ok_or("--endpoint requires a value")?;
                endpoint = Some(parse_raw_endpoint(v)?);
            }
            "--pipe" => {
                i += 1;
                let v = args.get(i).ok_or("--pipe requires a value")?;
                endpoint = Some(RawEndpoint::NamedPipe(validate_local_pipe_name(v)?));
            }
            "--namespace" => {
                i += 1;
                namespace = args
                    .get(i)
                    .ok_or("--namespace requires a value")?
                    .clone();
            }
            "--token" => {
                return Err(format!(
                    "--token is not accepted on the command line; set {DEFAULT_TOKEN_ENV} or pass --token-env VAR"
                ));
            }
            "--token-env" => {
                i += 1;
                token_env = Some(
                    args.get(i)
                        .ok_or("--token-env requires an environment variable name")?
                        .clone(),
                );
            }
            "--tls-ca" => {
                i += 1;
                tls.ca = Some(PathBuf::from(
                    args.get(i).ok_or("--tls-ca requires a PEM path")?,
                ));
            }
            "--tls-server-name" => {
                i += 1;
                tls.server_name = Some(
                    args.get(i)
                        .ok_or("--tls-server-name requires a value")?
                        .clone(),
                );
            }
            "--tls-cert" => {
                i += 1;
                tls.cert = Some(PathBuf::from(
                    args.get(i).ok_or("--tls-cert requires a PEM path")?,
                ));
            }
            "--tls-key" => {
                i += 1;
                tls.key = Some(PathBuf::from(
                    args.get(i).ok_or("--tls-key requires a PEM path")?,
                ));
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
    let transport = build_transport(endpoint, tls)?;
    let token = resolve_token(token_env.as_deref(), env_lookup)?;
    Ok(CliArgs {
        transport,
        token,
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

async fn connect_client(cli: &CliArgs) -> Result<Client, String> {
    let client = match &cli.transport {
        CliTransport::NamedPipe(pipe) => Client::connect(&Endpoint::NamedPipe(pipe.clone()))
            .await
            .map_err(|e| format!("connect failed: {e}"))?,
        CliTransport::Tcp { addrs, tls } => {
            let mut last_err = None;
            let mut connected = None;
            for addr in addrs {
                let res = match tls {
                    None => Client::connect(&Endpoint::Tcp(*addr)).await,
                    Some(tls_cfg) => Client::connect_tcp_tls(*addr, tls_cfg).await,
                };
                match res {
                    Ok(c) => {
                        connected = Some(c);
                        break;
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            connected.ok_or_else(|| {
                format!(
                    "connect failed: {}",
                    last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string())
                )
            })?
        }
    };
    if let Some(token) = &cli.token {
        client
            .authenticate(token)
            .await
            .map_err(|e| format!("authenticate failed: {e}"))?;
    }
    Ok(client)
}

async fn run(cli: CliArgs) -> Result<serde_json::Value, String> {
    let client = connect_client(&cli).await?;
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
        let no_env = |_: &str| None;
        for valid_pipe in [
            r"\\.\pipe\membus-local",
            r"\\.\pipe\LOCAL\membus-v2",
            r"\\.\pipe\Local\membus-v2",
        ] {
            let pipe = parse_global_with_env(&s(&["--pipe", valid_pipe, "counts"]), no_env)
                .expect("valid local pipe");
            assert_eq!(pipe.transport, CliTransport::NamedPipe(valid_pipe.to_owned()));
            let via_ep = parse_global_with_env(&s(&["--endpoint", valid_pipe, "counts"]), no_env)
                .expect("valid local pipe via --endpoint");
            assert_eq!(
                via_ep.transport,
                CliTransport::NamedPipe(valid_pipe.to_owned())
            );
        }

        let tcp = parse_global_with_env(
            &s(&["--endpoint", "tcp://127.0.0.1:4321", "counts"]),
            no_env,
        )
        .expect("valid loopback tcp");
        assert_eq!(
            tcp.transport,
            CliTransport::Tcp {
                addrs: vec!["127.0.0.1:4321".parse().expect("addr")],
                tls: None,
            }
        );

        let ipv6 = parse_global_with_env(
            &s(&["--endpoint", "tcp://[::1]:4321", "counts"]),
            no_env,
        )
        .expect("valid ipv6 loopback tcp");
        assert_eq!(
            ipv6.transport,
            CliTransport::Tcp {
                addrs: vec!["[::1]:4321".parse().expect("addr")],
                tls: None,
            }
        );

        let localhost = parse_global_with_env(
            &s(&["--endpoint", "tcp://localhost:4321", "counts"]),
            no_env,
        )
        .expect("localhost hostname must resolve to loopback");
        match localhost.transport {
            CliTransport::Tcp { addrs, tls } => {
                assert!(!addrs.is_empty());
                assert!(addrs.iter().all(|a| a.ip().is_loopback() && a.port() == 4321));
                assert!(tls.is_none());
            }
            CliTransport::NamedPipe(_) => panic!("expected TCP transport"),
        }
    }

    #[test]
    fn rejects_remote_unc_and_malformed_named_pipes() {
        let no_env = |_: &str| None;
        let bad_pipes = [
            r"\\?\pipe\membus",
            r"\\.\pipe\",
            r"\\.\pipe\LOCAL\",
            r"\\.\pipe\Local\",
            r"\\.\pipe\LOCAL\a\b",
            r"\\.\pipe\LOCAL\..",
            r"\\.\pipe\Global\membus-v2",
            r"\\.\pipe\foo/bar",
            r"\\.\pipe\foo\bar",
            r"\\.\pipe\..",
            r"\\.\pipe\a..b",
            "\\\\.\\pipe\\bad\0leaf",
            "relative-pipe",
        ];
        // Remote UNC pipes are composed from a host part so the fixture names no literal server.
        let remote_unc_pipes = [
            format!(r"\\{}\pipe\evil", "attacker"),
            format!(r"\\{}\pipe\membus", "192.168.1.5"),
        ];
        for bad in remote_unc_pipes.iter().map(String::as_str).chain(bad_pipes) {
            assert!(
                parse_global_with_env(&s(&["--pipe", bad, "counts"]), no_env).is_err(),
                "--pipe must reject '{bad}'"
            );
            assert!(
                parse_global_with_env(&s(&["--endpoint", bad, "counts"]), no_env).is_err(),
                "--endpoint must reject '{bad}'"
            );
        }
    }

    #[test]
    fn enforces_loopback_plaintext_tls_options_and_env_only_tokens() {
        let no_env = |_: &str| None;
        // Non-loopback plaintext tcp:// is refused.
        for bad in [
            "tcp://192.168.1.5:4321",
            "tcp://0.0.0.0:4321",
            "tcp://[::]:4321",
        ] {
            assert!(
                parse_global_with_env(&s(&["--endpoint", bad, "counts"]), no_env).is_err(),
                "plaintext must reject non-loopback '{bad}'"
            );
        }

        // TLS allows remote IP with --tls-ca and optional mTLS cert+key.
        let tls_remote = parse_global_with_env(
            &s(&[
                "--endpoint",
                "tls://192.168.1.5:4321",
                "--tls-ca",
                "ca.pem",
                "--tls-server-name",
                "membus.internal",
                "--tls-cert",
                "client.pem",
                "--tls-key",
                "client.key",
                "counts",
            ]),
            no_env,
        )
        .expect("remote TLS endpoint with CA and mTLS");
        assert_eq!(
            tls_remote.transport,
            CliTransport::Tcp {
                addrs: vec!["192.168.1.5:4321".parse().unwrap()],
                tls: Some(TlsClientConfig {
                    ca_pem_path: PathBuf::from("ca.pem"),
                    server_name: "membus.internal".to_owned(),
                    client_cert_pem_path: Some(PathBuf::from("client.pem")),
                    client_key_pem_path: Some(PathBuf::from("client.key")),
                }),
            }
        );

        // tls:// without --tls-ca, unpaired cert/key, or TLS on named pipe are refused.
        assert!(parse_global_with_env(
            &s(&["--endpoint", "tls://127.0.0.1:4321", "counts"]),
            no_env
        )
        .is_err());
        assert!(parse_global_with_env(
            &s(&[
                "--endpoint",
                "tls://127.0.0.1:4321",
                "--tls-ca",
                "ca.pem",
                "--tls-cert",
                "client.pem",
                "counts",
            ]),
            no_env
        )
        .is_err());
        assert!(parse_global_with_env(
            &s(&[
                "--pipe",
                r"\\.\pipe\LOCAL\membus-v2",
                "--tls-ca",
                "ca.pem",
                "counts",
            ]),
            no_env
        )
        .is_err());

        // --token in argv is refused; tokens come only from env vars.
        assert!(parse_global_with_env(
            &s(&[
                "--endpoint",
                "tcp://127.0.0.1:4321",
                "--token",
                "argv-fixture-val",
                "counts",
            ]),
            no_env
        )
        .is_err());
        let default_env = parse_global_with_env(
            &s(&["--endpoint", "tcp://127.0.0.1:4321", "counts"]),
            |k| (k == DEFAULT_TOKEN_ENV).then(|| "env-fixture-val".to_owned()),
        )
        .expect("default MEMBUS_TOKEN env");
        assert_eq!(default_env.token.as_deref(), Some("env-fixture-val"));

        let custom_env = parse_global_with_env(
            &s(&[
                "--endpoint",
                "tcp://127.0.0.1:4321",
                "--token-env",
                "CUSTOM_TOK",
                "counts",
            ]),
            |k| (k == "CUSTOM_TOK").then(|| "custom-fixture-val".to_owned()),
        )
        .expect("custom --token-env");
        assert_eq!(custom_env.token.as_deref(), Some("custom-fixture-val"));

        assert!(parse_global_with_env(
            &s(&[
                "--endpoint",
                "tcp://127.0.0.1:4321",
                "--token-env",
                "MISSING_TOK",
                "counts",
            ]),
            no_env
        )
        .is_err());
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
