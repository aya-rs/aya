use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    io,
    path::PathBuf,
    ptr,
};

use super::{SysResult, Syscall};

type SyscallFn = unsafe fn(Syscall<'_>) -> SysResult;

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_SYSCALL: RefCell<SyscallFn> = RefCell::new(test_syscall);
    pub(crate) static TEST_MMAP_RET: RefCell<*mut c_void> = const { RefCell::new(ptr::null_mut()) };
    // Mocked file descriptors have no entry in procfs.
    pub(crate) static TEST_FD_LINK: Cell<fn() -> io::Result<PathBuf>> =
        const { Cell::new(|| Ok(PathBuf::from("anon_inode:bpf-map"))) };
}

#[cfg(test)]
unsafe fn test_syscall(_call: Syscall<'_>) -> SysResult {
    Err((-1, io::Error::from_raw_os_error(libc::EINVAL)))
}

#[cfg(test)]
pub(crate) fn override_syscall(call: unsafe fn(Syscall<'_>) -> SysResult) {
    TEST_SYSCALL.with(|test_impl| *test_impl.borrow_mut() = call);
}
