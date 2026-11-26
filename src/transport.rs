use membus_agent_registry::{
    json::{obj, st},
    reply, Registry, MAX_FRAME,
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
};
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Budget(Arc<AtomicUsize>, usize);
impl Drop for Budget {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}
fn serve<S: Read + Write>(
    mut stream: S,
    registry: Arc<Registry>,
    ingress: Arc<AtomicUsize>,
) -> io::Result<()> {
    let mut hello = false;
    loop {
        let mut head = [0; 4];
        stream.read_exact(&mut head)?;
        let n = u32::from_le_bytes(head) as usize;
        if !(13..=MAX_FRAME).contains(&n) {
            stream.write_all(&reply(
                0,
                0,
                if n < 13 { 3 } else { 4 },
                &obj(vec![("error", st("frame_bound"))]),
            ))?;
            return Ok(());
        }
        if ingress
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n).filter(|v| *v <= 16 * 1024 * 1024)
            })
            .is_err()
        {
            return Err(io::Error::other("ingress budget"));
        }
        let _budget = Budget(ingress.clone(), n);
        let mut b = vec![0; n];
        stream.read_exact(&mut b)?;
        let major = u16::from_le_bytes(b[..2].try_into().unwrap());
        let minor = u16::from_le_bytes(b[2..4].try_into().unwrap());
        let op = b[4];
        let id = u64::from_le_bytes(b[5..13].try_into().unwrap());
        let (code, payload, handoff) = if major != 1 || minor != 0 || (!hello && op != 1) {
            (1, obj(vec![("error", st("incompatible_version"))]), None)
        } else {
            registry.dispatch_for_transport(op, &b[13..])
        };
        if op == 1 && code == 0 {
            hello = true
        }
        let encoded = reply(op, id, code, &payload);
        if encoded.len() > MAX_FRAME + 4 {
            return Err(io::Error::other("reply bound"));
        }
        if op == 10 && code == 0 {
            registry.m3_reply_ready()?;
        }
        stream.write_all(&encoded)?;
        if let Some(guard) = handoff {
            registry.m3_reply_written()?;
            guard.sent();
        }
    }
}
#[cfg(windows)]
pub fn pipes(address: &str, store: Arc<Registry>, idle_ms: u32) -> io::Result<()> {
    use std::{ffi::c_void, fs::File, os::windows::io::FromRawHandle};
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            n: *const u16,
            mode: u32,
            flags: u32,
            instances: u32,
            out: u32,
            input: u32,
            timeout: u32,
            security: *mut c_void,
        ) -> Handle;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            version: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }
    struct Descriptor(*mut c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let sid_string = membus_agent_registry::native::sid()?;
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid_string})(A;;GA;;;SY)")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _descriptor = Descriptor(descriptor);
    let mut security = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit: 0,
    };
    let active = Arc::new(AtomicUsize::new(0));
    let ingress = Arc::new(AtomicUsize::new(0));
    let mut first = true;
    let wide: Vec<u16> = address.encode_utf16().chain(Some(0)).collect();
    loop {
        while active.load(Ordering::Acquire) >= 64 {
            thread::sleep(std::time::Duration::from_millis(5));
        }
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                if first {
                    3 | 0x80000 | 0x40000000
                } else {
                    3 | 0x40000000
                },
                8,
                255,
                65536,
                65536,
                1000,
                (&mut security as *mut SecurityAttributes).cast(),
            )
        };
        if h as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        first = false;
        let mut f =
            membus_agent_registry::pipe_io::Pipe::new(unsafe { File::from_raw_handle(h) }, idle_ms);
        if let Err(error) = f.connect() {
            if matches!(error.raw_os_error(), Some(109 | 232 | 233)) {
                continue;
            }
            return Err(error);
        }
        let s = store.clone();
        active.fetch_add(1, Ordering::AcqRel);
        let permit = Permit(active.clone());
        let budget = ingress.clone();
        thread::spawn(move || {
            let _permit = permit;
            let _ = serve(f, s, budget);
        });
    }
}
pub fn tcp(address: &str, store: Arc<Registry>, idle_ms: u32) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::other("TCP must bind loopback"));
    }
    let active = Arc::new(AtomicUsize::new(0));
    let ingress = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let stream: TcpStream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        if active.load(Ordering::Acquire) >= 64 {
            drop(stream);
            continue;
        }
        let idle = Some(std::time::Duration::from_millis(idle_ms as u64));
        if stream.set_nodelay(true).is_err()
            || stream.set_read_timeout(idle).is_err()
            || stream.set_write_timeout(idle).is_err()
        {
            drop(stream);
            continue;
        }
        let s = store.clone();
        active.fetch_add(1, Ordering::AcqRel);
        let permit = Permit(active.clone());
        let budget = ingress.clone();
        thread::spawn(move || {
            let _permit = permit;
            let _ = serve(stream, s, budget);
        });
    }
    Ok(())
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::time::Duration;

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
            let _ = tcp(&server_addr, registry, 1000);
        });
        // Wait for listener bind
        let mut ready = false;
        for _ in 0..40 {
            if let Ok(s) = TcpStream::connect(addr) {
                // Immediately drop/reset without sending Hello
                drop(s);
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(ready, "tcp server did not start");
        // Drop several immediate connections in a row
        for _ in 0..5 {
            if let Ok(s) = TcpStream::connect(addr) {
                drop(s);
            }
        }
        // Server must still accept a real client and serve health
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
            let _ = pipes(&server_pipe, registry, 1000);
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
}
