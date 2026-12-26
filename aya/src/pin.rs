//! Pinning BPF objects to the BPF filesystem.

use std::ffi::CString;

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
    /// The path for the BPF object is not valid.
    #[error("invalid pin path `{}`", path.display())]
    InvalidPinPath {
        /// The path.
        path: std::path::PathBuf,

        #[source]
        /// The source error.
        error: std::ffi::NulError,
    },
    /// An error occurred making a syscall.
    #[error(transparent)]
    SyscallError(#[from] SyscallError),
}
