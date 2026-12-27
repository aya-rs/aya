//! Pinning BPF objects to the BPF filesystem.

use std::{
    ffi::{CStr, CString},
    io,
};

use thiserror::Error;

use crate::sys::SyscallError;

/// An error occurred working with a pinned BPF object.
#[derive(Error, Debug)]
pub enum PinError {
    /// The object FD is not known by Aya.
    #[error("the BPF object `{}`'s FD is not known", name.to_bytes().escape_ascii())]
    NoFd {
        /// Object name.
        name: CString,
    },
    /// An error occurred making a syscall.
    #[error(transparent)]
    SyscallError(#[from] SyscallError),
}

pub(crate) fn unpin(path: &CStr) -> io::Result<()> {
    // SAFETY: path points to a NUL-terminated string for the duration of unlink.
    if unsafe { libc::unlink(path.as_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
