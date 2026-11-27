//! Slim OS kernel process identity & blocking wait primitives.
//!
//! - On Windows, uses `OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)`,
//!   `GetProcessTimes` (anti-PID-reuse creation FILETIME), and blocking
//!   `WaitForMultipleObjects` with an auto-reset wake event.
//! - On Linux, uses `pidfd_open`, `/proc/<pid>/stat` `starttime` ticks (anti-PID-reuse),
//!   blocking `epoll_wait` + `eventfd`, and `PR_SET_CHILD_SUBREAPER` custody (fail-closed
//!   under `ENOSYS`, `hidepid`, or inaccessible `/proc`).
//! - On other platforms, fails closed (`OpenProcessError::Inaccessible` / `ProcessProbe::Unknown`).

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

    /// Windows uses Job Objects rather than POSIX child subreaper; no-op success.
    pub fn enable_child_subreaper() -> io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::fd::RawFd;

    fn close_fd(fd: RawFd) {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }

    fn poll_pidfd_exited(fd: RawFd) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = loop {
            let r = unsafe { libc::poll(&mut pfd, 1, 0) };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            return Ok(true);
        }
        if (pfd.revents & libc::POLLERR) != 0 {
            return Err(io::Error::other("pidfd poll returned POLLERR"));
        }
        Ok(false)
    }

    fn read_proc_stat(pid: u32) -> Result<(char, u64), OpenProcessError> {
        let path = format!("/proc/{pid}/stat");
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(OpenProcessError::Absent);
            }
            Err(e) => return Err(OpenProcessError::Inaccessible(e)),
        };
        parse_proc_stat_fields(&raw).ok_or_else(|| {
            OpenProcessError::Inaccessible(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed {path}"),
            ))
        })
    }

    /// Owned Linux `pidfd` handle bound to an exact `(pid, proc_starttime_ticks)`.
    /// Closes the kernel file descriptor unconditionally on `Drop`.
    #[derive(Debug)]
    pub struct ProcessHandle {
        pidfd: RawFd,
        identity: ProcessIdentity,
    }

    impl ProcessHandle {
        /// Open a Linux `pidfd` and verify `/proc/<pid>/stat` `starttime` (anti-PID-reuse).
        /// Fails closed (`OpenProcessError::Inaccessible`) if `pidfd_open` or `/proc` is
        /// unavailable or restricted (e.g., `hidepid=2`).
        pub fn open(pid: u32, expected_created: Option<u64>) -> Result<Self, OpenProcessError> {
            if pid == 0 || pid > i32::MAX as u32 {
                return Err(OpenProcessError::Absent);
            }
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_open,
                    pid as libc::c_int,
                    0 as libc::c_uint,
                ) as RawFd
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    return Err(OpenProcessError::Absent);
                }
                return Err(OpenProcessError::Inaccessible(err));
            }

            let (_state, starttime) = match read_proc_stat(pid) {
                Ok(parsed) => parsed,
                Err(OpenProcessError::Absent) => {
                    // Under `/proc` unmounted or `hidepid=2`, `/proc/<pid>/stat` returns ENOENT
                    // even for live processes. Only report Absent if pidfd itself signals exit.
                    let exited = poll_pidfd_exited(fd);
                    close_fd(fd);
                    return match exited {
                        Ok(true) => Err(OpenProcessError::Absent),
                        Ok(false) => Err(OpenProcessError::Inaccessible(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("/proc/{pid}/stat unavailable while pidfd is live"),
                        ))),
                        Err(e) => Err(OpenProcessError::Inaccessible(e)),
                    };
                }
                Err(err) => {
                    close_fd(fd);
                    return Err(err);
                }
            };

            // Guard against the race where Process A exited and was reaped between pidfd_open
            // and read_proc_stat while Process B reused the same PID.
            if expected_created.is_none() {
                match poll_pidfd_exited(fd) {
                    Ok(true) => {
                        close_fd(fd);
                        return Err(OpenProcessError::Absent);
                    }
                    Ok(false) => {}
                    Err(e) => {
                        close_fd(fd);
                        return Err(OpenProcessError::Inaccessible(e));
                    }
                }
            }

            if let Some(expected) = expected_created {
                if starttime != expected {
                    close_fd(fd);
                    return Err(OpenProcessError::CreationMismatch {
                        expected,
                        actual: starttime,
                    });
                }
            }

            Ok(Self {
                pidfd: fd,
                identity: ProcessIdentity::new(pid, starttime),
            })
        }

        pub fn identity(&self) -> ProcessIdentity {
            self.identity
        }

        /// Non-blocking check whether the process has exited (`pidfd` readable or zombie/dead state).
        pub fn has_exited(&self) -> io::Result<bool> {
            if poll_pidfd_exited(self.pidfd)? {
                return Ok(true);
            }
            match read_proc_stat(self.identity.pid) {
                Ok((state, starttime)) => {
                    if starttime != self.identity.creation_filetime || is_zombie_or_dead_state(state)
                    {
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
                Err(OpenProcessError::Absent) => {
                    // Fail closed if `/proc/<pid>/stat` disappeared while pidfd is still live.
                    if poll_pidfd_exited(self.pidfd)? {
                        Ok(true)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "/proc/{}/stat unavailable while pidfd is live",
                                self.identity.pid
                            ),
                        ))
                    }
                }
                Err(OpenProcessError::CreationMismatch { .. }) => Ok(true),
                Err(OpenProcessError::Inaccessible(e)) => Err(e),
            }
        }

        pub(super) fn raw_fd(&self) -> RawFd {
            self.pidfd
        }
    }

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            close_fd(self.pidfd);
        }
    }

    /// Owned Linux `eventfd` used to wake a blocking `epoll_wait` watcher shard.
    pub struct WakeEvent {
        fd: RawFd,
    }

    impl WakeEvent {
        pub fn new() -> io::Result<Self> {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { fd })
        }

        pub fn signal(&self) -> io::Result<()> {
            let val: u64 = 1;
            let n = unsafe {
                libc::write(
                    self.fd,
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    return Ok(());
                }
                return Err(err);
            }
            Ok(())
        }

        pub(super) fn drain(&self) {
            let mut buf: u64 = 0;
            loop {
                let n = unsafe {
                    libc::read(
                        self.fd,
                        (&mut buf as *mut u64).cast::<libc::c_void>(),
                        std::mem::size_of::<u64>(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }

        pub(super) fn raw_fd(&self) -> RawFd {
            self.fd
        }
    }

    impl Drop for WakeEvent {
        fn drop(&mut self) {
            close_fd(self.fd);
        }
    }

    /// Block natively in the Linux kernel via `epoll_wait` until either `wake` (`eventfd`)
    /// is signaled or one of `processes` (`pidfd`) exits. Zero polling, zero leaked FDs.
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

        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }
        struct EpollGuard(RawFd);
        impl Drop for EpollGuard {
            fn drop(&mut self) {
                close_fd(self.0);
            }
        }
        let _guard = EpollGuard(epfd);

        let mut wake_ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: u64::MAX,
        };
        if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, wake.raw_fd(), &mut wake_ev) } < 0 {
            return Err(io::Error::last_os_error());
        }

        for (i, proc_h) in processes.iter().enumerate() {
            let mut ev = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: i as u64,
            };
            if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, proc_h.raw_fd(), &mut ev) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        let mut ready = [libc::epoll_event { events: 0, u64: 0 }; 16];
        let n = loop {
            let r = unsafe { libc::epoll_wait(epfd, ready.as_mut_ptr(), ready.len() as i32, -1) };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut saw_wake = false;
        for ev in &ready[..(n as usize)] {
            if ev.u64 == u64::MAX {
                wake.drain();
                saw_wake = true;
            } else {
                return Ok(WaitResult::ProcessExited(ev.u64 as usize));
            }
        }
        if saw_wake {
            return Ok(WaitResult::Woken);
        }
        Err(io::Error::other("epoll_wait returned zero events"))
    }

    /// Query the current process's exact `(pid, proc_starttime_ticks)`.
    pub fn current_process_identity() -> io::Result<ProcessIdentity> {
        let pid = std::process::id();
        let raw = std::fs::read_to_string("/proc/self/stat")?;
        let (_state, starttime) = parse_proc_stat_fields(&raw).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed /proc/self/stat")
        })?;
        Ok(ProcessIdentity::new(pid, starttime))
    }

    /// Current open file descriptor count for this process (diagnostic for leak verification).
    pub fn native_handle_count() -> u32 {
        std::fs::read_dir("/proc/self/fd")
            .map(|iter| iter.count() as u32)
            .unwrap_or(0)
    }

    /// Opt the current process into Linux child subreaper custody (`PR_SET_CHILD_SUBREAPER`)
    /// so orphaned descendants are reparented to this custodian instead of PID 1.
    pub fn enable_child_subreaper() -> io::Result<()> {
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_CHILD_SUBREAPER,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
mod imp {
    use super::*;
    use std::sync::{Condvar, Mutex};

    #[derive(Debug)]
    pub struct ProcessHandle {
        identity: ProcessIdentity,
    }

    impl ProcessHandle {
        /// Fail-closed: unsupported platforms cannot attest kernel process liveness.
        pub fn open(pid: u32, _expected_created: Option<u64>) -> Result<Self, OpenProcessError> {
            if pid == 0 {
                return Err(OpenProcessError::Absent);
            }
            Err(OpenProcessError::Inaccessible(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel process custody is unsupported on this platform",
            )))
        }

        pub fn identity(&self) -> ProcessIdentity {
            self.identity
        }

        pub fn has_exited(&self) -> io::Result<bool> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel process custody is unsupported on this platform",
            ))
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
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel process identity is unsupported on this platform",
        ))
    }

    pub fn native_handle_count() -> u32 {
        0
    }

    pub fn enable_child_subreaper() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "child subreaper is unsupported on this platform",
        ))
    }
}

/// Parse Linux `/proc/<pid>/stat` extracting `(state_char, starttime_ticks)` safely
/// even when `comm` contains spaces or nested parentheses.
pub fn parse_proc_stat_fields(stat: &str) -> Option<(char, u64)> {
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    // Field 3 (1-based) in proc(5) is `state` (index 0 after `)`).
    let state = fields.next()?.chars().next()?;
    // Field 22 (1-based) in proc(5) is `starttime` (index 19 after `)`, i.e. skip 18 more).
    let starttime: u64 = fields.nth(18)?.parse().ok()?;
    Some((state, starttime))
}

/// Returns true when a Linux `/proc/<pid>/stat` state indicates a zombie or dead task.
pub const fn is_zombie_or_dead_state(state: char) -> bool {
    matches!(state, 'Z' | 'X' | 'x')
}

/// Reason why opening an exact kernel process handle failed.
#[derive(Debug)]
pub enum OpenProcessError {
    /// OS confirmed the PID does not exist (`ERROR_INVALID_PARAMETER` on Windows, `ESRCH` on Linux).
    Absent,
    /// PID exists, but its kernel creation timestamp does not match (PID reuse).
    CreationMismatch { expected: u64, actual: u64 },
    /// Handle could not be opened or queried (e.g., access denied or unsupported). Never treated as down.
    Inaccessible(io::Error),
}

pub use imp::{
    current_process_identity, enable_child_subreaper, native_handle_count, wait_for_any,
    ProcessHandle, WakeEvent,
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
/// Fails closed with [`OpenProcessError::Inaccessible`] if exit-state probing fails.
pub fn inspect_live_pid(pid: u32) -> Result<ProcessIdentity, OpenProcessError> {
    let handle = ProcessHandle::open(pid, None)?;
    match handle.has_exited() {
        Ok(true) => Err(OpenProcessError::Absent),
        Ok(false) => Ok(handle.identity()),
        Err(err) => Err(OpenProcessError::Inaccessible(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_parser_handles_spaces_parens_and_zombie_states() {
        // Real Linux proc(5) format: pid (comm) state ppid(4) ... starttime(22)
        let normal = "1234 (codex (app server) v2) S 1 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 987654321 100000 500";
        assert_eq!(parse_proc_stat_fields(normal), Some(('S', 987_654_321)));
        assert!(!is_zombie_or_dead_state('S'));

        let zombie = "4321 (claude-worker) Z 1 4321 4321 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 424242 0 0";
        assert_eq!(parse_proc_stat_fields(zombie), Some(('Z', 424_242)));
        assert!(is_zombie_or_dead_state('Z'));
        assert!(is_zombie_or_dead_state('X'));
        assert!(is_zombie_or_dead_state('x'));

        assert_eq!(parse_proc_stat_fields("no-paren-here"), None);
        assert_eq!(parse_proc_stat_fields("1 (short) S 1 2"), None);
        assert_eq!(
            parse_proc_stat_fields("1 (bad) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 not_u64"),
            None
        );
    }

    #[test]
    fn inspect_live_pid_rejects_zero_and_resolves_self() {
        assert!(matches!(inspect_live_pid(0), Err(OpenProcessError::Absent)));
        #[cfg(any(windows, target_os = "linux"))]
        {
            let me = current_process_identity().expect("self identity");
            let inspected = inspect_live_pid(me.pid).expect("inspect self");
            assert_eq!(inspected, me);
        }
    }
}
