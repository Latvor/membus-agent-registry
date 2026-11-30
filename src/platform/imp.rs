//! Windows process handles and kernel waits.

use super::*;
use std::ffi::c_void;

type Handle = *mut c_void;

const SYNCHRONIZE: u32 = 0x0010_0000;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const INFINITE: u32 = 0xFFFF_FFFF;
const ERROR_INVALID_PARAMETER: i32 = 87;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn GetProcessTimes(
        h: Handle,
        created: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn WaitForMultipleObjects(count: u32, handles: *const Handle, wait_all: i32, ms: u32) -> u32;
    fn CreateEventW(sa: Handle, manual_reset: i32, initial_state: i32, name: *const u16) -> Handle;
    fn SetEvent(h: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetProcessHandleCount(h: Handle, count: *mut u32) -> i32;
}

/// Owned Windows process handle bound to an exact `(pid, creation_filetime)`.
/// Closes the kernel handle unconditionally on `Drop`.
#[derive(Debug)]
pub struct ProcessHandle {
    raw: usize,
    identity: ProcessIdentity,
}

// SAFETY: Win32 kernel process handles are valid across threads; exclusive
// ownership guarantees `CloseHandle` runs exactly once on drop.
unsafe impl Send for ProcessHandle {}

impl ProcessHandle {
    /// Open a process handle verifying its creation FILETIME if `expected_created` is `Some`.
    pub fn open(pid: u32, expected_created: Option<u64>) -> Result<Self, OpenProcessError> {
        if pid == 0 {
            return Err(OpenProcessError::Absent);
        }
        let h = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
                return Err(OpenProcessError::Absent);
            }
            return Err(OpenProcessError::Inaccessible(err));
        }

        let mut created = 0u64;
        let mut exit = 0u64;
        let mut kernel = 0u64;
        let mut user = 0u64;
        let ok = unsafe { GetProcessTimes(h, &mut created, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe {
                CloseHandle(h);
            }
            return Err(OpenProcessError::Inaccessible(err));
        }

        if let Some(expected) = expected_created {
            if created != expected {
                unsafe {
                    CloseHandle(h);
                }
                return Err(OpenProcessError::CreationMismatch {
                    expected,
                    actual: created,
                });
            }
        }

        Ok(Self {
            raw: h as usize,
            identity: ProcessIdentity::new(pid, created),
        })
    }

    pub fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    /// Non-blocking check whether the process has already exited.
    pub fn has_exited(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.raw as Handle, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) fn raw_handle(&self) -> Handle {
        self.raw as Handle
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.raw as Handle);
        }
    }
}

/// Owned auto-reset Windows kernel event used to wake a blocking watcher shard.
pub struct WakeEvent {
    raw: usize,
}

// SAFETY: Win32 event handles can be signaled from any thread via `SetEvent`
// while another thread waits on them. The `WakeEvent` outlives its shard thread.
unsafe impl Send for WakeEvent {}
unsafe impl Sync for WakeEvent {}

impl WakeEvent {
    pub fn new() -> io::Result<Self> {
        let h = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { raw: h as usize })
    }

    pub fn signal(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.raw as Handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn raw_handle(&self) -> Handle {
        self.raw as Handle
    }
}

impl Drop for WakeEvent {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.raw as Handle);
        }
    }
}

/// Block natively in the Windows kernel until either `wake` is signaled or one of
/// `processes` exits. Zero polling, zero CPU when idle.
pub fn wait_for_any(wake: &WakeEvent, processes: &[ProcessHandle]) -> io::Result<WaitResult> {
    if processes.len() > MAX_PROCESSES_PER_SHARD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "process count {} exceeds MAX_PROCESSES_PER_SHARD ({MAX_PROCESSES_PER_SHARD})",
                processes.len()
            ),
        ));
    }
    let mut handles = [std::ptr::null_mut::<c_void>(); MAX_PROCESSES_PER_SHARD + 1];
    handles[0] = wake.raw_handle();
    for (i, proc_h) in processes.iter().enumerate() {
        handles[i + 1] = proc_h.raw_handle();
    }
    let count = (processes.len() + 1) as u32;
    let res = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, INFINITE) };
    if res == WAIT_FAILED {
        return Err(io::Error::last_os_error());
    }
    if res == WAIT_OBJECT_0 {
        return Ok(WaitResult::Woken);
    }
    if res > WAIT_OBJECT_0 && (res - WAIT_OBJECT_0) < count {
        return Ok(WaitResult::ProcessExited(
            (res - WAIT_OBJECT_0 - 1) as usize,
        ));
    }
    Err(io::Error::other(format!(
        "unexpected WaitForMultipleObjects status: 0x{res:08x}"
    )))
}

/// Query the current process's exact `(pid, creation_filetime)`.
pub fn current_process_identity() -> io::Result<ProcessIdentity> {
    let pid = unsafe { GetCurrentProcessId() };
    let mut created = 0u64;
    let mut exit = 0u64;
    let mut kernel = 0u64;
    let mut user = 0u64;
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcessIdentity::new(pid, created))
}

/// Current Win32 open handle count for this process (diagnostic for leak verification).
pub fn native_handle_count() -> u32 {
    let mut count = 0u32;
    unsafe {
        GetProcessHandleCount(GetCurrentProcess(), &mut count);
    }
    count
}

/// Windows uses Job Objects rather than POSIX child subreaper; no-op success.
pub fn enable_child_subreaper() -> io::Result<()> {
    Ok(())
}
