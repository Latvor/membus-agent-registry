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
        mpsc, Arc, Mutex,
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
    pub after_poison: bool,
}
pub struct HeadFault {
    address: String,
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    poisoned: Arc<AtomicBool>,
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
            255,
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
        let seen = Arc::new(Mutex::new(vec![]));
        let observations = seen.clone();
        let poisoned = Arc::new(AtomicBool::new(false));
        let faulted = poisoned.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut handlers = vec![];
            let mut connection = 0;
            // Accept until the actual operation returns. Concurrent transparent
            // handlers permit reconstruction and foreground connections to coexist.
            loop {
                let mut front = listener(&path, connection == 0);
                if connection == 0 {
                    ready_tx.send(()).unwrap();
                }
                front.connect().unwrap();
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let target = resident.clone();
                let trace = observations.clone();
                let poison = faulted.clone();
                let stopped = stop.clone();
                let current = connection;
                handlers.push(thread::spawn(move || {
                    let mut back = peer(&target).unwrap();
                    while !stopped.load(Ordering::Acquire) {
                        let Ok(request) = membus::read_frame_limit(&mut front, 512 * 1024) else {
                            break;
                        };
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
                        let after_poison = poison.load(Ordering::Acquire);
                        trace.lock().unwrap().push(Seen {
                            connection: current,
                            opcode,
                            operation_id: operation_id.clone(),
                            key: key.clone(),
                            after_poison,
                        });
                        if after_poison && opcode == GET && !readback_available {
                            // All post-fault head readbacks are unavailable in this
                            // encounter; no scheduling-dependent connection index.
                            break;
                        }
                        if pass(&mut back, &request).is_err() {
                            break;
                        }
                        let Ok(mut response) = membus::read_frame_limit(&mut back, 512 * 1024)
                        else {
                            break;
                        };
                        if opcode == CONDITIONAL_PUT && operation_id == "fault-unregister:head" {
                            assert_eq!(u16::from_le_bytes(response[13..15].try_into().unwrap()), 0);
                            assert!(key.starts_with("head/"));
                            assert!(
                                !poison.swap(true, Ordering::AcqRel),
                                "head mutation must never be resent"
                            );
                            // Actual resident success precedes corruption of this
                            // one reply. Recovery traffic can now be identified.
                            response[5] ^= 1;
                            pass(&mut front, &response).unwrap();
                            break;
                        }
                        if pass(&mut front, &response).is_err() {
                            break;
                        }
                    }
                }));
                connection += 1;
            }
            for handler in handlers {
                handler.join().unwrap();
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        Self {
            address,
            cancel,
            worker: Some(worker),
            seen,
            poisoned,
        }
    }
    fn settle(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.cancel.store(true, Ordering::Release);
            // Wake only this fixture's accept, then directly join every handler.
            let _ = peer(&self.address);
            worker.join().unwrap();
        }
    }
    pub fn finish(mut self) -> Vec<Seen> {
        self.settle();
        assert!(
            self.poisoned.load(Ordering::Acquire),
            "selected actual resident success was not corrupted"
        );
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}
impl Drop for HeadFault {
    fn drop(&mut self) {
        self.settle();
    }
}
