#[path = "../src/daemon/cli.rs"]
mod cli;
use cli::{Command, Transport};
use membus_agent_registry::json::J;

fn argv(values: &[&str]) -> Vec<String> {
    std::iter::once("registry")
        .chain(values.iter().copied())
        .map(String::from)
        .collect()
}
fn request(values: &[&str]) -> (String, u8, String, J) {
    match cli::parse_command(&argv(values)).unwrap() {
        Command::Request {
            command,
            opcode,
            endpoint,
            request,
        } => (command, opcode, endpoint, request),
        _ => panic!("request required"),
    }
}
#[test]
#[cfg(windows)]
fn serve_retains_supported_tcp_hostname_ipv6_and_pipe_forms() {
    for (kind, address) in [
        ("tcp", "127.0.0.1:0"),
        ("tcp", "[::1]:321"),
        ("tcp", "localhost:321"),
        ("pipe", r"\\.\pipe\LOCAL\registry-test"),
    ] {
        match cli::parse_command(&argv(&[
            "serve",
            kind,
            address,
            "--membus-pipe",
            r"\\.\pipe\LOCAL\store",
            "ns",
        ]))
        .unwrap()
        {
            Command::Serve {
                transport,
                address: got,
                membus_pipe,
                namespace,
            } => {
                assert_eq!(
                    transport,
                    if kind == "tcp" {
                        Transport::Tcp
                    } else {
                        Transport::Pipe
                    }
                );
                assert_eq!(got, address);
                assert_eq!(membus_pipe, r"\\.\pipe\LOCAL\store");
                assert_eq!(namespace, "ns");
            }
            _ => panic!("serve required"),
        }
    }
}
#[test]
fn serve_checks_transport_sentinel_and_whole_arity() {
    for tokens in [
        vec![
            "serve",
            "invalid",
            "127.0.0.1:0",
            "--membus-pipe",
            r"\\.\pipe\s",
            "ns",
        ],
        vec![
            "serve",
            "tcp",
            "127.0.0.1:0",
            "--wrong",
            r"\\.\pipe\s",
            "ns",
        ],
        vec![
            "serve",
            "tcp",
            "127.0.0.1:0",
            "--MEMBUS-PIPE",
            r"\\.\pipe\s",
            "ns",
        ],
        vec![
            "serve",
            "tcp",
            "127.0.0.1:0",
            "--membus-pipe",
            r"\\.\pipe\s",
        ],
        vec![
            "serve",
            "tcp",
            "127.0.0.1:0",
            "--membus-pipe",
            r"\\.\pipe\s",
            "ns",
            "extra",
        ],
    ] {
        assert!(cli::parse_command(&argv(&tokens)).is_err(), "{tokens:?}");
    }
}
#[test]
fn serve_rejects_statically_invalid_values() {
    for (kind, address, store, ns) in [
        ("tcp", "0.0.0.0:100", r"\\.\pipe\s", "ns"),
        ("tcp", "127.0.0.1:no", r"\\.\pipe\s", "ns"),
        ("tcp", "localhost:65536", r"\\.\pipe\s", "ns"),
        ("tcp", ":123", r"\\.\pipe\s", "ns"),
        ("tcp", "bad host:123", r"\\.\pipe\s", "ns"),
        ("pipe", "", r"\\.\pipe\s", "ns"),
        ("pipe", r"C:\ordinary-file", r"\\.\pipe\s", "ns"),
        ("pipe", r"\\.\pipe\", r"\\.\pipe\s", "ns"),
        ("pipe", "\\\\.\\pipe\\bad\0suffix", r"\\.\pipe\s", "ns"),
        ("tcp", "127.0.0.1:0", "", "ns"),
        ("tcp", "127.0.0.1:0", r"C:\ordinary-file", "ns"),
        ("tcp", "127.0.0.1:0", r"\\.\PIPE\store", "ns"),
        ("tcp", "127.0.0.1:0", r"\\.\pipe\s", ""),
    ] {
        assert!(
            cli::parse_command(&argv(&["serve", kind, address, "--membus-pipe", store, ns]))
                .is_err()
        );
    }
}
#[test]
fn all_existing_client_verbs_keep_opcodes_and_positionals() {
    for (tokens, opcode) in [
        (vec!["register", "id", "42", "socket"], 2),
        (vec!["unregister", "id", "--pid", "42"], 3),
        (vec!["register_launcher", "id", "42"], 4),
        (vec!["get", "id"], 5),
        (vec!["inspect_host", "id"], 5),
        (vec!["health"], 6),
        (vec!["by_process", "42", "9007199254740993"], 7),
        (vec!["list"], 8),
        (vec!["counts"], 9),
        (vec!["subscribe", r"\\.\pipe\listener"], 10),
        (vec!["unsubscribe", "token"], 11),
    ] {
        let (command, actual, _, fields) = request(&tokens);
        assert_eq!(command, tokens[0]);
        assert_eq!(actual, opcode);
        assert_eq!(fields.get("op").s(), tokens[0]);
        assert_eq!(fields.get("deadline_ms").n(), Some(250));
        if opcode == 7 {
            assert_eq!(fields.get("creation_filetime").n(), Some(9007199254740993));
        }
    }
}
#[test]
fn all_option_forms_and_last_wins_remain_literal() {
    let raw = " {\"number\":1.00e2} ";
    let (_, _, endpoint, fields) = request(&[
        "get",
        "id",
        "--endpoint",
        "127.0.0.1:12",
        "--endpoint",
        "127.0.0.1:13",
        "--pid",
        "42",
        "--creation-filetime",
        "18446744073709551615",
        "--deadline-ms",
        "1",
        "--deadline-ms",
        "40000",
        "--expected-revision",
        "0",
        "--limit",
        "128",
        "--tags-json",
        "{}",
        "--tags-json",
        raw,
        "--op-id",
        "op",
        "--registration-id",
        "runtime",
        "--codec-id",
        "codec",
        "--cursor",
        "cursor",
        "--state",
        "up",
        "--tag-key",
        "key",
        "--tag-value-bytes",
        "1.00e2",
    ]);
    assert_eq!(endpoint, "127.0.0.1:13");
    assert_eq!(fields.get("deadline_ms").n(), Some(40000));
    assert_eq!(fields.get("creation_filetime").n(), Some(u64::MAX));
    assert_eq!(fields.get("tags_bytes").s(), raw);
    for (field, value) in [
        ("op_id", "op"),
        ("registration_id", "runtime"),
        ("codec_id", "codec"),
        ("cursor", "cursor"),
        ("state", "up"),
        ("tag_key", "key"),
        ("tag_value_bytes", "1.00e2"),
    ] {
        assert_eq!(fields.get(field).s(), value);
    }
}
#[test]
fn malformed_request_tokens_fail_during_syntax_admission() {
    for tokens in [
        vec![],
        vec!["unknown"],
        vec!["get"],
        vec!["register", "id"],
        vec!["register", "id", "4294967296"],
        vec!["by_process", "42"],
        vec!["by_process", "-1", "2"],
        vec!["subscribe"],
        vec!["unsubscribe"],
        vec!["get", "id", "--unknown", "x"],
        vec!["get", "id", "--pid"],
        vec!["get", "id", "--pid", "no"],
        vec!["health", "trailing"],
        vec!["get", "id", "--endpoint", "not-an-endpoint"],
    ] {
        assert!(cli::parse_command(&argv(&tokens)).is_err(), "{tokens:?}");
    }
}
#[test]
fn golden_consumes_exactly_one_json_value() {
    match cli::parse_command(&argv(&["golden", r#"{"n":1.00e2}"#])).unwrap() {
        Command::Golden(value) => assert_eq!(value.encode(), r#"{"n":1.00e2}"#),
        _ => panic!("golden required"),
    }
    for tokens in [
        vec!["golden"],
        vec!["golden", "{} trailing"],
        vec!["golden", "{}", "extra"],
    ] {
        assert!(cli::parse_command(&argv(&tokens)).is_err());
    }
}
#[test]
fn builder_keeps_explicit_identity_and_launcher_default() {
    let (cmd, _, _, fields) = request(&[
        "register_launcher",
        "id",
        "42",
        "--creation-filetime",
        "9007199254740993",
    ]);
    let one = cli::build_request(&cmd, fields.clone()).unwrap();
    assert_eq!(one.get("registration_id").s(), "launcher");
    assert_eq!(one.get("creation_filetime").n(), Some(9007199254740993));
    assert!(one.get("op_id").s().starts_with("auto:"));
    let mut later = fields;
    later.put("deadline_ms", membus_agent_registry::json::num(5000));
    assert_eq!(
        one.get("op_id"),
        cli::build_request(&cmd, later).unwrap().get("op_id")
    );
}
#[test]
fn builder_keeps_explicit_operation_and_registration_ids() {
    let (cmd, _, _, fields) = request(&[
        "register_launcher",
        "id",
        "42",
        "--op-id",
        "explicit",
        "--registration-id",
        "runtime",
    ]);
    let built = cli::build_request(&cmd, fields).unwrap();
    assert_eq!(built.get("op_id").s(), "explicit");
    assert_eq!(built.get("registration_id").s(), "runtime");
    assert!(built.get("creation_filetime").is_null());
}
#[test]
fn usage_names_every_supported_operation() {
    for name in [
        "serve",
        "golden",
        "register",
        "unregister",
        "register_launcher",
        "get",
        "inspect_host",
        "by_process",
        "list",
        "counts",
        "health",
        "subscribe",
        "unsubscribe",
        "--membus-pipe",
    ] {
        assert!(cli::USAGE.contains(name), "{name}");
    }
}
