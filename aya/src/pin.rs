//! Pinning BPF objects to the BPF filesystem.

use thiserror::Error;

use crate::sys::SyscallError;

/// An error occurred working with a pinned BPF object.
#[derive(Error, Debug)]
pub enum PinError {
    /// The object FD is not known by Aya.
    #[error("the BPF object `{name}`'s FD is not known")]
    NoFd {
        /// Object name.
        name: String,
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

/// An error that occurs when checking the kind of an object that was opened from
/// a path or received as a file descriptor.
#[derive(Error, Debug)]
pub enum PinnedObjectError {
    /// Failed to read the kind of the object from procfs.
    #[error("failed to read the kind of the object, which requires procfs at /proc")]
    ReadKind(#[source] std::io::Error),
    /// The object is not of the expected kind.
    ///
    /// Contains the name that the kernel gives to the open file, such as
    /// `anon_inode:bpf-map`.
    #[error("unexpected kind of object `{}`", .0.display())]
    UnexpectedKind(std::path::PathBuf),
}
