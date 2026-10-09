//! Exact Windows process identities; each owned handle closes on drop.
use std::{ffi::c_void, io};
type H = *mut c_void;
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> H;
    fn CloseHandle(h: H) -> i32;
    fn GetProcessTimes(
        h: H,
        created: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn WaitForSingleObject(h: H, ms: u32) -> u32;
    fn GetCurrentProcess() -> H;
    fn GetProcessHandleCount(h: H, count: *mut u32) -> i32;
    fn CreateMutexW(sa: H, owner: i32, name: *const u16) -> H;
    fn ReleaseMutex(h: H) -> i32;
    fn GetLastError() -> u32;
    fn LocalFree(h: H) -> H;
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: H, access: u32, token: *mut H) -> i32;
    fn GetTokenInformation(token: H, class: u32, buffer: H, len: u32, needed: *mut u32) -> i32;
    fn ConvertSidToStringSidW(sid: H, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut H,
        size: *mut u32,
    ) -> i32;
}
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: H,
    inherit: i32,
}
#[derive(Debug)]
pub struct Process {
    h: usize,
    pub pid: u32,
    pub created: u64,
}
impl Process {
    pub fn open(pid: u32, expected: Option<u64>) -> io::Result<Self> {
        let h = unsafe { OpenProcess(0x100000 | 0x1000, 0, pid) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut created = 0;
        let (mut exit, mut kernel, mut user) = (0, 0, 0);
        if unsafe { GetProcessTimes(h, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
            let e = io::Error::last_os_error();
            unsafe {
                CloseHandle(h);
            }
            return Err(e);
        }
        if expected.is_some_and(|x| x != created) {
            unsafe {
                CloseHandle(h);
            }
            return Err(io::Error::other("creation mismatch"));
        }
        Ok(Self {
            h: h as usize,
            pid,
            created,
        })
    }
    pub fn ended(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.h as H, 0) } {
            0 => Ok(true),
            258 => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.h as H);
        }
    }
}
pub fn handles() -> u32 {
    let mut n = 0;
    unsafe {
        GetProcessHandleCount(GetCurrentProcess(), &mut n);
    }
    n
}
pub fn sid() -> io::Result<String> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 8, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut size = 0;
    unsafe {
        GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut size);
    }
    if size == 0 || size > 65536 {
        unsafe {
            CloseHandle(token);
        }
        return Err(io::Error::other("token size"));
    }
    let mut bytes = vec![0u8; size as usize];
    let ok = unsafe { GetTokenInformation(token, 1, bytes.as_mut_ptr().cast(), size, &mut size) };
    let err = io::Error::last_os_error();
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return Err(err);
    }
    let ptr = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<H>()) };
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(ptr, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0;
    while unsafe { *text.add(len) } != 0 {
        len += 1
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text.cast());
    }
    Ok(s)
}
pub struct Singleton(usize);
impl Singleton {
    pub fn acquire() -> io::Result<Self> {
        let user_sid = sid()?;
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)")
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
        let mut security = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor,
            inherit: 0,
        };
        let name: Vec<u16> = format!("Global\\membus.agent.registry.{}", user_sid)
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let h = unsafe {
            CreateMutexW(
                (&mut security as *mut SecurityAttributes).cast(),
                1,
                name.as_ptr(),
            )
        };
        let existed = unsafe { GetLastError() } == 183;
        let create_error = io::Error::last_os_error();
        unsafe {
            LocalFree(descriptor);
        }
        if h.is_null() {
            return Err(create_error);
        }
        if existed {
            let wait = unsafe { WaitForSingleObject(h, 0) };
            if wait != 0 && wait != 128 {
                unsafe {
                    CloseHandle(h);
                }
                return Err(io::Error::other(
                    "registry singleton already owned or inaccessible",
                ));
            }
        }
        Ok(Self(h as usize))
    }
}
impl Drop for Singleton {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0 as H);
            CloseHandle(self.0 as H);
        }
    }
}
