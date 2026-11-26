mod daemon;

use daemon::{cli, transport};
use membus_agent_registry::{frame, native, Registry};
use std::{env, io};

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    match cli::parse_command(&args)? {
        cli::Command::Serve {
            transport,
            address,
            membus_pipe,
            namespace,
        } => {
            let _single = native::Singleton::acquire()?;
            let registry = Registry::new(membus_pipe, namespace);
            eprintln!(
                "registry ready pid={} epoch={}",
                std::process::id(),
                registry.epoch
            );
            match transport {
                cli::Transport::Tcp => transport::tcp(&address, registry, 5000),
                cli::Transport::Pipe => transport::pipes(&address, registry, 5000),
            }
        }
        cli::Command::Golden(value) => {
            let bytes = frame(2, 7, value.encode().as_bytes());
            println!(
                "{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            Ok(())
        }
        cli::Command::Request {
            command,
            opcode,
            endpoint,
            request,
        } => {
            let request = cli::build_request(&command, request)?;
            let timeout = request
                .get("deadline_ms")
                .n()
                .unwrap_or(250)
                .clamp(1, 30000) as u32;
            let until =
                std::time::Instant::now() + std::time::Duration::from_millis(timeout as u64);
            let mut peer = membus_agent_registry::client::Client::connect(&endpoint, timeout)?;
            let result = peer.exchange_before(opcode, &request, until)?;
            println!("{}", result.encode());
            Ok(())
        }
    }
}
