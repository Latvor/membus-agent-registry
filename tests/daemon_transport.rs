//! Offline daemon transport disconnect-resilience tests (TCP loopback and Windows named pipe).
#[path = "../src/daemon/transport.rs"]
mod transport;

use membus_agent_registry::{
    json::{obj, st},
    Registry,
};
use std::{
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

#[test]
fn tcp_server_survives_immediate_client_disconnect() {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let registry = Registry::new(
        r"\\.\pipe\membus-agent-registry-nonexistent-tcp-test".into(),
        "test".into(),
    );
    let addr_str = addr.to_string();
    let server_addr = addr_str.clone();
    thread::spawn(move || {
        let _ = transport::tcp(&server_addr, registry, 1000);
    });
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(s) = TcpStream::connect(addr) {
            drop(s);
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "tcp server did not start");
    for _ in 0..5 {
        if let Ok(s) = TcpStream::connect(addr) {
            drop(s);
        }
    }
    let mut client = membus_agent_registry::client::Client::connect(&addr_str, 2000).unwrap();
    let res = client
        .exchange(6, &obj(vec![("op", st("health"))]))
        .unwrap();
    assert!(res.get("epoch").n().is_some());
}

#[cfg(windows)]
#[test]
fn pipe_server_survives_immediate_client_disconnect() {
    use std::os::windows::fs::OpenOptionsExt;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pipe_name = format!(
        r"\\.\pipe\membus-agent-registry-disconnect-test-{}-{nonce}",
        std::process::id()
    );
    let registry = Registry::new(
        r"\\.\pipe\membus-agent-registry-nonexistent-pipe-test".into(),
        "test".into(),
    );
    let server_pipe = pipe_name.clone();
    thread::spawn(move || {
        let _ = transport::pipes(&server_pipe, registry, 1000);
    });
    let mut connected = false;
    for _ in 0..40 {
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x40000000)
            .open(&pipe_name)
        {
            drop(f);
            connected = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(connected, "pipe server did not start");
    for _ in 0..5 {
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x40000000)
            .open(&pipe_name)
        {
            drop(f);
        }
    }
    let mut client = membus_agent_registry::client::Client::connect(&pipe_name, 2000).unwrap();
    let res = client
        .exchange(6, &obj(vec![("op", st("health"))]))
        .unwrap();
    assert!(res.get("epoch").n().is_some());
}
