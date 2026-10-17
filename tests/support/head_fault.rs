//! Test-only transparent pipe encounter: corrupt exactly one committed head reply.
//! Requests and resident replies otherwise pass unchanged; there is no replay API.
use membus::{pipe_io::Pipe, Cursor, CONDITIONAL_PUT, GET};
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::windows::{fs::OpenOptionsExt, io::FromRawHandle},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Debug)]
pub struct Seen {
    pub connection: usize,
    pub opcode: u8,
    pub operation_id: String,
    pub key: String,
}
pub struct HeadFault {
    address: String,
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<Vec<Seen>>>,
}
fn peer(address: &str) -> io::Result<Pipe> {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x40000000)
            .open(address)
        {
            Ok(file) => return Ok(Pipe::new(file, 3000)),
            Err(error) if Instant::now() >= until => return Err(error),
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
fn listener(address: &str, first: bool) -> Pipe {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            mode: u32,
            flags: u32,
            instances: u32,
            output: u32,
            input: u32,
            timeout: u32,
            security: *mut c_void,
        ) -> *mut c_void;
    }
    let wide: Vec<u16> = address.encode_utf16().chain(Some(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            3 | 0x40000000 | if first { 0x80000 } else { 0 },
            8,
            1,
            65536,
            65536,
            1000,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(handle as isize, -1, "{}", io::Error::last_os_error());
    Pipe::new(unsafe { File::from_raw_handle(handle) }, 3000)
}
fn pass(pipe: &mut Pipe, body: &[u8]) -> io::Result<()> {
    pipe.write_all(&(body.len() as u32).to_le_bytes())?;
    pipe.write_all(body)
}
impl HeadFault {
    pub fn start(resident: String, address: String, readback_available: bool) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let path = address.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut seen = vec![];
            let mut poisoned = false;
            // load, normal register, unregister with lost association, fresh GET.
            for connection in 0..4 {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut front = listener(&path, connection == 0);
                if connection == 0 {
                    ready_tx.send(()).unwrap();
                }
                front.connect().unwrap();
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut back = peer(&resident).unwrap();
                while let Ok(request) = membus::read_frame_limit(&mut front, 512 * 1024) {
                    let opcode = request[4];
                    let mut operation_id = String::new();
                    let mut key = String::new();
                    if opcode == GET || opcode == CONDITIONAL_PUT {
                        let mut fields = Cursor::new(&request[13..]);
                        fields.u64().unwrap();
                        operation_id = fields.text().unwrap();
                        fields.text().unwrap(); // namespace
                        key = fields.text().unwrap();
                    }
                    seen.push(Seen {
                        connection,
                        opcode,
                        operation_id: operation_id.clone(),
                        key: key.clone(),
                    });
                    if poisoned && opcode == GET && !readback_available {
                        // Observe the fresh GET, then make its readback unavailable.
                        break;
                    }
                    pass(&mut back, &request).unwrap();
                    let mut response = membus::read_frame_limit(&mut back, 512 * 1024).unwrap();
                    if opcode == CONDITIONAL_PUT && operation_id == "fault-unregister:head" {
                        assert!(!poisoned, "head mutation must never be resent");
                        assert_eq!(u16::from_le_bytes(response[13..15].try_into().unwrap()), 0);
                        assert!(key.starts_with("head/"));
                        // Actual resident success has arrived; break only reply association.
                        response[5] ^= 1;
                        pass(&mut front, &response).unwrap();
                        poisoned = true;
                        break;
                    }
                    pass(&mut front, &response).unwrap();
                    if poisoned && opcode == GET {
                        break;
                    }
                }
            }
            assert!(poisoned || stop.load(Ordering::Acquire));
            seen
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        Self {
            address,
            cancel,
            worker: Some(worker),
        }
    }
    pub fn finish(mut self) -> Vec<Seen> {
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for HeadFault {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.cancel.store(true, Ordering::Release);
            // Wake only this fixture's pending accept before joining its thread.
            let _ = peer(&self.address);
            let _ = worker.join();
        }
    }
}
