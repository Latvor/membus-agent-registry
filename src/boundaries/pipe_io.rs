//! Windows overlapped pipe I/O: timeout cancellation always drains completion.
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
};
type Handle = *mut c_void;
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}
#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(attributes: Handle, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn CloseHandle(h: H) -> i32;
    fn ReadFile(
        h: Handle,
        buffer: Handle,
        count: u32,
        done: *mut u32,
        operation: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        h: Handle,
        buffer: Handle,
        count: u32,
        done: *mut u32,
        operation: *mut Overlapped,
    ) -> i32;
    fn ConnectNamedPipe(h: Handle, operation: *mut Overlapped) -> i32;
    fn WaitForSingleObject(h: Handle, timeout: u32) -> u32;
    fn GetOverlappedResult(h: Handle, operation: *mut Overlapped, done: *mut u32, wait: i32)
        -> i32;
    fn CancelIoEx(h: Handle, operation: *mut Overlapped) -> i32;
}
type H = Handle;
const ERROR_IO_INCOMPLETE: i32 = 996;
const ERROR_IO_PENDING: i32 = 997;
const ERROR_OPERATION_ABORTED: i32 = 995;
const ERROR_PIPE_CONNECTED: i32 = 535;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;

trait Completion {
    fn wait(&mut self, timeout_ms: u32) -> (u32, Option<io::Error>);
    fn cancel(&mut self);
    fn result(&mut self, wait: bool) -> io::Result<usize>;
}

struct NativeCompletion<'a> {
    handle: Handle,
    event: Handle,
    operation: &'a mut Overlapped,
}

impl Completion for NativeCompletion<'_> {
    fn wait(&mut self, timeout_ms: u32) -> (u32, Option<io::Error>) {
        let waited = unsafe { WaitForSingleObject(self.event, timeout_ms) };
        let wait_err = if waited == WAIT_FAILED {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        (waited, wait_err)
    }

    fn cancel(&mut self) {
        unsafe {
            CancelIoEx(self.handle, self.operation);
        }
    }

    fn result(&mut self, wait: bool) -> io::Result<usize> {
        let mut done = 0u32;
        if unsafe { GetOverlappedResult(self.handle, self.operation, &mut done, i32::from(wait)) }
            != 0
        {
            Ok(done as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Keep event, OVERLAPPED and caller buffer alive until the kernel finishes.
fn drain_incomplete(io: &mut impl Completion) -> io::Result<usize> {
    loop {
        match io.result(true) {
            Err(err) if err.raw_os_error() == Some(ERROR_IO_INCOMPLETE) => continue,
            outcome => return outcome,
        }
    }
}

fn cancel_and_drain(io: &mut impl Completion) -> io::Result<usize> {
    io.cancel();
    drain_incomplete(io)
}

fn finish_signaled(io: &mut impl Completion) -> io::Result<usize> {
    match io.result(false) {
        Err(err) if err.raw_os_error() == Some(ERROR_IO_INCOMPLETE) => drain_incomplete(io),
        outcome => outcome,
    }
}

fn complete_pending(io: &mut impl Completion, timeout_ms: u32) -> io::Result<usize> {
    let (wait, wait_err) = io.wait(timeout_ms);
    if wait == WAIT_OBJECT_0 {
        return finish_signaled(io);
    }
    let drained = cancel_and_drain(io);
    if let Some(err) = wait_err {
        return Err(err);
    }
    if wait == WAIT_TIMEOUT {
        return match drained {
            Ok(done) => Ok(done),
            Err(err) if err.raw_os_error() == Some(ERROR_OPERATION_ABORTED) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, "pipe idle timeout"))
            }
            Err(err) => Err(err),
        };
    }
    Err(io::Error::other(format!(
        "unexpected pipe wait result: {wait}"
    )))
}

struct Event(Handle);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub struct Pipe {
    file: File,
    idle_ms: u32,
}
impl Pipe {
    pub fn timeout(&mut self, ms: u32) {
        self.idle_ms = ms.max(1);
    }
    pub fn new(file: File, idle_ms: u32) -> Self {
        Self { file, idle_ms }
    }
    fn operation(&mut self, buffer: Handle, count: usize, kind: u8) -> io::Result<usize> {
        let event = Event(unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) });
        if event.0.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut operation = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: event.0,
        };
        let h = self.file.as_raw_handle();
        let ok = unsafe {
            match kind {
                0 => ReadFile(
                    h,
                    buffer,
                    count.min(65536) as u32,
                    std::ptr::null_mut(),
                    &mut operation,
                ),
                1 => WriteFile(
                    h,
                    buffer,
                    count.min(65536) as u32,
                    std::ptr::null_mut(),
                    &mut operation,
                ),
                _ => ConnectNamedPipe(h, &mut operation),
            }
        };
        let mut completion = NativeCompletion {
            handle: h,
            event: event.0,
            operation: &mut operation,
        };
        if ok != 0 {
            if kind == 2 {
                return Ok(0);
            }
            return finish_signaled(&mut completion);
        }
        let error = io::Error::last_os_error();
        if kind == 2 && error.raw_os_error() == Some(ERROR_PIPE_CONNECTED) {
            return Ok(0);
        }
        if error.raw_os_error() != Some(ERROR_IO_PENDING) {
            return Err(error);
        }
        complete_pending(
            &mut completion,
            if kind == 2 { u32::MAX } else { self.idle_ms },
        )
    }
    pub fn connect(&mut self) -> io::Result<()> {
        self.operation(std::ptr::null_mut(), 0, 2).map(|_| ())
    }
}
impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.operation(buffer.as_mut_ptr().cast(), buffer.len(), 0)
    }
}
impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.operation(buffer.as_ptr().cast_mut().cast(), buffer.len(), 1)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// White-box Win32 FFI-mock unit tests for private `Completion` / `complete_pending`.
// This is the sole home for overlapped cancel-drain tests (no overlapping suite under `tests/`).
#[cfg(test)]
mod cancel_drain_tests {
    use super::*;
    use std::collections::VecDeque;

    struct ScriptedCompletion {
        wait_result: (u32, Option<i32>),
        results: VecDeque<io::Result<usize>>,
        canceled: usize,
        wait_calls: Vec<bool>,
    }

    impl ScriptedCompletion {
        fn new(wait_code: u32, wait_os_err: Option<i32>, results: Vec<io::Result<usize>>) -> Self {
            Self {
                wait_result: (wait_code, wait_os_err),
                results: results.into(),
                canceled: 0,
                wait_calls: Vec::new(),
            }
        }
    }

    impl Completion for ScriptedCompletion {
        fn wait(&mut self, _timeout_ms: u32) -> (u32, Option<io::Error>) {
            (
                self.wait_result.0,
                self.wait_result.1.map(io::Error::from_raw_os_error),
            )
        }

        fn cancel(&mut self) {
            self.canceled += 1;
        }

        fn result(&mut self, wait: bool) -> io::Result<usize> {
            self.wait_calls.push(wait);
            self.results
                .pop_front()
                .expect("unexpected extra GetOverlappedResult call")
        }
    }

    #[test]
    fn timeout_drains_error_io_incomplete_until_aborted() {
        let mut io = ScriptedCompletion::new(
            WAIT_TIMEOUT,
            None,
            vec![
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Err(io::Error::from_raw_os_error(ERROR_OPERATION_ABORTED)),
            ],
        );
        let err = complete_pending(&mut io, 50).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(io.canceled, 1);
        assert_eq!(io.wait_calls, vec![true, true, true]);
    }

    #[test]
    fn timeout_drains_error_io_incomplete_and_returns_raced_completion() {
        let mut io = ScriptedCompletion::new(
            WAIT_TIMEOUT,
            None,
            vec![
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Ok(64),
            ],
        );
        assert_eq!(complete_pending(&mut io, 50).unwrap(), 64);
        assert_eq!(io.canceled, 1);
        assert_eq!(io.wait_calls, vec![true, true]);
    }

    #[test]
    fn failed_wait_drains_incomplete_and_keeps_original_wait_error() {
        let mut io = ScriptedCompletion::new(
            WAIT_FAILED,
            Some(6),
            vec![
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Err(io::Error::from_raw_os_error(ERROR_OPERATION_ABORTED)),
            ],
        );
        let err = complete_pending(&mut io, 50).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(6));
        assert_eq!(io.canceled, 1);
        assert_eq!(io.wait_calls, vec![true, true]);
    }

    #[test]
    fn unexpected_wait_drains_incomplete_and_reports_non_timeout_error() {
        let mut io = ScriptedCompletion::new(
            128,
            None,
            vec![
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Ok(0),
            ],
        );
        let err = complete_pending(&mut io, 50).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("unexpected pipe wait result: 128"));
        assert_eq!(io.canceled, 1);
        assert_eq!(io.wait_calls, vec![true, true]);
    }

    #[test]
    fn signaled_wait_drains_incomplete_non_waiting_lookup() {
        let mut io = ScriptedCompletion::new(
            WAIT_OBJECT_0,
            None,
            vec![
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Err(io::Error::from_raw_os_error(ERROR_IO_INCOMPLETE)),
                Ok(19),
            ],
        );
        assert_eq!(complete_pending(&mut io, 50).unwrap(), 19);
        assert_eq!(io.canceled, 0);
        assert_eq!(io.wait_calls, vec![false, true, true]);
    }
}
