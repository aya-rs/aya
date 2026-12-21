//! Struct ops programs.

use aya_obj::generated::bpf_prog_type::BPF_PROG_TYPE_STRUCT_OPS;

use crate::programs::{
    FdLink, FdLinkId, ProgramData, ProgramError, ProgramType, define_link_wrapper, load_program_raw,
};

/// A program that implements a kernel struct ops interface.
///
/// Struct ops programs are used to implement kernel-defined structures
/// containing function pointers, such as `sched_ext_ops` for custom
/// schedulers. Individual struct ops programs correspond to methods
/// in the kernel struct.
///
/// Unlike most program types, struct ops programs are not individually
/// attached. Instead, they are associated with a struct ops map that
/// is created and attached as a unit. Use [`Ebpf::attach_struct_ops`]
/// to attach the struct ops map after loading. The returned [`StructOpsLink`]
/// owns the attachment independently of individual callback programs. Detach it
/// using [`Link::detach`](crate::programs::Link::detach) or by dropping the link.
///
/// [`Ebpf::attach_struct_ops`]: crate::Ebpf::attach_struct_ops
///
/// # Minimum kernel version
///
/// Struct ops programs require Linux 5.6 or later. Attaching them with
/// [`Ebpf::attach_struct_ops`] requires Linux 6.4 or later because it uses
/// link-based attachment (`BPF_F_LINK`).
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_STRUCT_OPS")]
pub struct StructOps {
    pub(crate) data: ProgramData<StructOpsLink>,
    // Record only successful loads. The same FD cannot implement another member.
    pub(crate) binding: Option<(u32, u32)>,
}

impl StructOps {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::StructOps;

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links are not populated. The callback binding is unknown, so a
    /// program restored this way cannot be reused by `Ebpf::attach_struct_ops`.
    pub fn from_pin<P: AsRef<std::path::Path>>(path: P) -> Result<Self, ProgramError> {
        Ok(Self {
            data: ProgramData::from_pinned_path(path, crate::VerifierLogLevel::default())?,
            binding: None,
        })
    }

    /// Loads the program inside the kernel.
    ///
    /// Struct ops programs use `attach_btf_id` to identify the implementing
    /// struct in the kernel BTF. `member_index` identifies the callback
    /// within the kernel struct.
    pub fn load(&mut self, attach_btf_id: u32, member_index: u32) -> Result<(), ProgramError> {
        if self.data.fd.is_some() {
            return Err(ProgramError::AlreadyLoaded);
        }
        self.data.attach_btf_id = Some(attach_btf_id);
        load_program_raw(BPF_PROG_TYPE_STRUCT_OPS, Some(member_index), &mut self.data)?;
        self.binding = Some((attach_btf_id, member_index));
        Ok(())
    }
}

define_link_wrapper!(
    @link StructOpsLink,
    StructOpsLinkId,
    FdLink,
    FdLinkId,
    crate::Ebpf::attach_struct_ops,
);

impl StructOpsLink {
    pub(crate) const fn wrap(base: FdLink) -> Self {
        Self(Some(base))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{ErrorKind, Read as _},
        os::fd::{FromRawFd as _, OwnedFd},
    };

    use super::StructOpsLink;
    use crate::{
        MockableFd,
        programs::{FdLink, Link},
    };

    fn pipe_link() -> (File, FdLink) {
        let mut fds = [-1; 2];
        // SAFETY: fds has room for both descriptors returned by pipe2.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        // SAFETY: pipe2 succeeded and returned two distinct, owned descriptors.
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: ownership of the write descriptor has not been claimed yet.
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (File::from(reader), FdLink::new(MockableFd::from_fd(writer)))
    }

    // Observe the pipe itself rather than probing a closed descriptor number,
    // which another concurrently running test could have already reused.
    fn assert_writer_open(reader: &mut File) {
        assert_eq!(
            reader.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn assert_writer_closed(reader: &mut File) {
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn owned_link_drop_closes_fd() {
        let (mut reader, fd_link) = pipe_link();
        let link = StructOpsLink::from(fd_link);
        assert_writer_open(&mut reader);

        drop(link);

        assert_writer_closed(&mut reader);
    }

    #[test]
    fn owned_link_detach_closes_fd() {
        let (mut reader, fd_link) = pipe_link();
        let link = StructOpsLink::from(fd_link);
        assert_writer_open(&mut reader);

        Link::detach(link).unwrap();

        assert_writer_closed(&mut reader);
    }

    #[test]
    fn owned_link_into_fd_link_transfers_ownership() {
        let (mut reader, fd_link) = pipe_link();
        let link = StructOpsLink::from(fd_link);
        assert_writer_open(&mut reader);

        let fd_link: FdLink = link.into();
        assert_writer_open(&mut reader);

        drop(fd_link);

        assert_writer_closed(&mut reader);
    }
}
