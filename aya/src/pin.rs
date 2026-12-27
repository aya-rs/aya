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

/// An error that occurs when checking what kind of object is pinned at a path.
#[derive(Error, Debug)]
pub enum PinnedObjectError {
    /// Failed to read the kind of the object from procfs.
    #[error("failed to read the kind of the pinned object, which requires procfs at /proc")]
    ReadKind(#[source] std::io::Error),
    /// Aya does not know this kind of object.
    #[error("unknown kind of pinned object `{}`", .0.display())]
    UnknownKind(std::path::PathBuf),
    /// A program or link is pinned where a map was expected.
    #[error("the pinned object is not a map")]
    NotAMap,
    /// A map or link is pinned where a program was expected.
    #[error("the pinned object is not a program")]
    NotAProgram,
    /// A map or program is pinned where a link was expected.
    #[error("the pinned object is not a link")]
    NotALink,
}
