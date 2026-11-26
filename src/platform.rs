//! Slim OS kernel process identity & blocking wait primitives.
//!
//! On Windows, uses `OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)`,
//! `GetProcessTimes` (anti-PID-reuse creation FILETIME), and blocking
//! `WaitForMultipleObjects` with an auto-reset wake event (zero busy-polling,
//! zero leaked handles). On non-Windows hosts, provides a safe fallback stub.

use std::io;

use crate::types::{DownBasis, ProcessIdentity};

/// Maximum OS process handles a single Win32 `WaitForMultipleObjects` shard can watch
/// (Win32 `MAXIMUM_WAIT_OBJECTS` is 64; slot 0 is reserved for the wake/shutdown event).
pub const MAX_PROCESSES_PER_SHARD: usize = 63;

/// Result of a point-in-time kernel liveness probe for an exact [`ProcessIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessProbe {
    /// Process handle opened, creation timestamp matches, and process has not exited.
    Up,
    /// Process is proven dead with an exact kernel basis.
    Down(DownBasis),
    /// Process could not be inspected (e.g., access denied); never treated as down.
    Unknown,
}

/// Result of a blocking kernel wait over `[wake_event, process_0, ..., process_n]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitResult {
    /// Control wake event fired (new command or shutdown).
    Woken,
    /// Process at index `idx` inside the shard's handle list exited.
    ProcessExited(usize),
}

#[cfg(windows)]
mod imp {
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
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const Handle,
            wait_all: i32,
            ms: u32,
        ) -> u32;
        fn CreateEventW(
            sa: Handle,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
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
            return Ok(WaitResult::ProcessExited((res - WAIT_OBJECT_0 - 1) as usize));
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
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::sync::{Condvar, Mutex};

    #[derive(Debug)]
    pub struct ProcessHandle {
        identity: ProcessIdentity,
    }

    impl ProcessHandle {
        pub fn open(pid: u32, expected_created: Option<u64>) -> Result<Self, OpenProcessError> {
            if pid == 0 {
                return Err(OpenProcessError::Absent);
            }
            Ok(Self {
                identity: ProcessIdentity::new(pid, expected_created.unwrap_or(1)),
            })
        }

        pub fn identity(&self) -> ProcessIdentity {
            self.identity
        }

        pub fn has_exited(&self) -> io::Result<bool> {
            Ok(false)
        }
    }

    pub struct WakeEvent {
        flag: Mutex<bool>,
        cv: Condvar,
    }

    impl WakeEvent {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                flag: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        pub fn signal(&self) -> io::Result<()> {
            let mut g = self
                .flag
                .lock()
                .map_err(|_| io::Error::other("wake lock poisoned"))?;
            *g = true;
            self.cv.notify_one();
            Ok(())
        }
    }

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
        let mut g = wake
            .flag
            .lock()
            .map_err(|_| io::Error::other("wake lock poisoned"))?;
        while !*g {
            g = wake
                .cv
                .wait(g)
                .map_err(|_| io::Error::other("wake lock poisoned"))?;
        }
        *g = false;
        Ok(WaitResult::Woken)
    }

    pub fn current_process_identity() -> io::Result<ProcessIdentity> {
        Ok(ProcessIdentity::new(std::process::id(), 1))
    }

    pub fn native_handle_count() -> u32 {
        0
    }
}

/// Reason why opening an exact kernel process handle failed.
#[derive(Debug)]
pub enum OpenProcessError {
    /// OS confirmed the PID does not exist (`ERROR_INVALID_PARAMETER` on Windows).
    Absent,
    /// PID exists, but its kernel creation timestamp does not match (PID reuse).
    CreationMismatch { expected: u64, actual: u64 },
    /// Handle could not be opened or queried (e.g., access denied). Never treated as down.
    Inaccessible(io::Error),
}

pub use imp::{
    current_process_identity, native_handle_count, wait_for_any, ProcessHandle, WakeEvent,
};

/// Point-in-time kernel probe for an exact [`ProcessIdentity`].
///
/// Access-denied or transient OS errors return [`ProcessProbe::Unknown`] and are
/// never promoted to an authoritative down proof.
pub fn probe_process(identity: ProcessIdentity) -> ProcessProbe {
    match ProcessHandle::open(identity.pid, Some(identity.creation_filetime)) {
        Ok(proc_handle) => match proc_handle.has_exited() {
            Ok(true) => ProcessProbe::Down(DownBasis::KernelWaitExactIdentity),
            Ok(false) => ProcessProbe::Up,
            Err(_) => ProcessProbe::Unknown,
        },
        Err(OpenProcessError::Absent) => ProcessProbe::Down(DownBasis::KernelProcessAbsent),
        Err(OpenProcessError::CreationMismatch { .. }) => {
            ProcessProbe::Down(DownBasis::KernelCreationTimeMismatch)
        }
        Err(OpenProcessError::Inaccessible(_)) => ProcessProbe::Unknown,
    }
}

/// Resolve the exact [`ProcessIdentity`] for a currently live PID.
pub fn inspect_live_pid(pid: u32) -> Result<ProcessIdentity, OpenProcessError> {
    let handle = ProcessHandle::open(pid, None)?;
    if matches!(handle.has_exited(), Ok(true)) {
        return Err(OpenProcessError::Absent);
    }
    Ok(handle.identity())
}
