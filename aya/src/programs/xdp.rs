//! eXpress Data Path (XDP) programs.

use std::{
    convert::Infallible,
    hash::Hash,
    io,
    num::NonZeroU32,
    os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, RawFd},
    path::Path,
};

use aya_obj::{
    generated::{
        XDP_FLAGS_DRV_MODE, XDP_FLAGS_HW_MODE, XDP_FLAGS_SKB_MODE, bpf_attach_type, bpf_link_type,
        bpf_prog_type::BPF_PROG_TYPE_XDP,
    },
    programs::XdpAttachType,
};
use thiserror::Error;

use crate::{
    VerifierLogLevel,
    programs::{
        FdLink, Link, NetworkInterface, ProgramData, ProgramError, ProgramType,
        define_link_wrapper, id_as_key, impl_try_from_fdlink, impl_try_into_fdlink, load_program,
    },
    sys::{
        LinkTarget, NetlinkError, SyscallError, bpf_link_create, bpf_link_update,
        netlink_set_xdp_fd,
    },
    util::KernelVersion,
};

/// An error that occurred while working with an XDP program.
#[derive(Debug, Error)]
pub enum XdpError {
    /// A netlink error occurred.
    #[error(transparent)]
    NetlinkError(#[from] NetlinkError),
}

/// XDP attachment mode.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum XdpMode {
    /// Let the kernel choose the mode.
    #[default]
    Default,
    /// Generic XDP, executed by the kernel network stack.
    Skb,
    /// Native XDP, executed by the network driver.
    Driver,
    /// Hardware offload, executed by the network device.
    Hardware,
}

impl XdpMode {
    pub(crate) const fn flags(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Skb => XDP_FLAGS_SKB_MODE,
            Self::Driver => XDP_FLAGS_DRV_MODE,
            Self::Hardware => XDP_FLAGS_HW_MODE,
        }
    }
}

/// An XDP program.
///
/// eXpress Data Path (XDP) programs can be attached to the very early stages of network
/// processing, where they can apply custom packet processing logic.  When supported by the
/// underlying network driver, XDP programs can execute directly on network cards, greatly
/// reducing CPU load.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.8.
///
/// # Examples
///
/// ```no_run
/// # let mut bpf = Ebpf::load_file("ebpf_programs.o")?;
/// use aya::{Ebpf, programs::{Xdp, XdpMode}};
///
/// let program: &mut Xdp = bpf.program_mut("intercept_packets").unwrap().try_into()?;
/// program.attach(c"eth0", XdpMode::default())?;
/// # Ok::<(), aya::EbpfError>(())
/// ```
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_XDP")]
pub struct Xdp {
    pub(crate) data: ProgramData<XdpLink>,
    pub(crate) attach_type: XdpAttachType,
}

impl Xdp {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::Xdp;

    /// Loads the program inside the kernel.
    ///
    /// Pass `None` for a regular load. Pass `Some(interface)` to bind the
    /// program to a device, which lets the verifier accept calls to XDP
    /// metadata kfuncs (e.g. `bpf_xdp_metadata_rx_timestamp`). The interface
    /// can be a name such as `c"eth0"`, an interface index, or a
    /// [`NetworkInterface`], for example `Some(c"eth0".into())`.
    ///
    /// A device-bound program is still executed by the kernel; the binding
    /// only associates it with the device. To offload the program to the
    /// device instead, attach with [`XdpMode::Hardware`].
    ///
    /// # Errors
    ///
    /// If no interface with the given name exists,
    /// [`ProgramError::UnknownInterface`] is returned. An explicit interface
    /// index of zero returns [`ProgramError::IOError`].
    ///
    /// # Minimum kernel version
    ///
    /// Binding to a device requires Linux 6.3, or Linux 6.7 for a program
    /// that supports XDP fragments.
    pub fn load(&mut self, dev_bound: Option<NetworkInterface<'_>>) -> Result<(), ProgramError> {
        let Self { data, attach_type } = self;
        let prog_ifindex = match dev_bound {
            Some(interface) => {
                let index = interface.if_index_for_program()?;
                // Linux derives dev_bound from prog_ifindex and skips device lookup when
                // it is zero, so a requested binding could silently become an unbound load.
                // https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/syscall.c#L2771-L2805
                let Some(index) = NonZeroU32::new(index) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot bind an XDP program to interface index zero",
                    )
                    .into());
                };
                Some(index)
            }
            None => None,
        };
        load_program(
            BPF_PROG_TYPE_XDP,
            Some(bpf_attach_type::from(*attach_type)),
            data,
            prog_ifindex,
        )
    }

    /// Attaches the program to an interface specified by name or index.
    ///
    /// Pass a name such as `c"eth0"`, an interface index, or a [`NetworkInterface`].
    ///
    /// Names are resolved in the calling thread's network namespace at the time of
    /// this call. Indices are used without an interface lookup and must refer to an
    /// interface in the same namespace.
    ///
    /// The returned value can be used to detach, see [`Xdp::detach`].
    ///
    /// # Errors
    ///
    /// If no interface with the given name exists,
    /// [`ProgramError::UnknownInterface`] is returned.
    ///
    /// Other interface lookup failures return [`ProgramError::IOError`].
    ///
    /// When `bpf_link_create` is unavailable or rejects the request, the call
    /// transparently falls back to the legacy netlink-based attach path.
    pub fn attach<'a>(
        &mut self,
        interface: impl Into<NetworkInterface<'a>>,
        mode: XdpMode,
    ) -> Result<XdpLinkId, ProgramError> {
        let if_index = interface.into().if_index_for_program()?;
        let Self { data, attach_type } = self;
        let prog_fd = data.fd()?;
        let prog_fd = prog_fd.as_fd();
        // TODO: Remove this hook when CI runs XDP netlink tests on kernels older than 5.9.
        let force_netlink = cfg_select! {
            feature = "test-helpers" => crate::test_helpers::FORCE_NETLINK_XDP.get(),
            _ => false,
        };
        let flags = mode.flags();
        let link_fd = if force_netlink {
            None
        } else {
            match bpf_link_create(
                prog_fd,
                LinkTarget::IfIndex(if_index),
                *attach_type,
                flags,
                None,
            ) {
                Ok(link_fd) => Some(link_fd),
                Err(io_error) => {
                    if io_error.raw_os_error() != Some(libc::EINVAL) {
                        return Err(ProgramError::SyscallError(SyscallError {
                            call: "bpf_link_create",
                            io_error,
                        }));
                    }
                    None
                }
            }
        };
        let link = if let Some(link_fd) = link_fd {
            XdpLinkInner::Fd(FdLink::new(link_fd))
        } else {
            let if_index = if_index as i32;
            netlink_set_xdp_fd(if_index, Some(prog_fd), None, mode)
                .map_err(XdpError::NetlinkError)?;

            XdpLinkInner::NlLink(NlLink {
                if_index,
                prog_fd: prog_fd.as_raw_fd(),
                mode,
            })
        };
        data.links.insert(XdpLink::new(link))
    }

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links will not be populated. To work with existing links you should use [`crate::programs::links::PinnedLink`].
    ///
    /// On drop, any managed links are detached and the program is unloaded. This will not result in
    /// the program being unloaded from the kernel if it is still pinned.
    pub fn from_pin<P: AsRef<Path>>(
        path: P,
        attach_type: XdpAttachType,
    ) -> Result<Self, ProgramError> {
        let data = ProgramData::from_pinned_path(path, VerifierLogLevel::default())?;
        Ok(Self { data, attach_type })
    }

    /// Atomically replaces the program referenced by the provided link.
    ///
    /// Ownership of the link will transfer to this program.
    pub fn attach_to_link(&mut self, link: XdpLink) -> Result<XdpLinkId, ProgramError> {
        let prog_fd = self.fd()?;
        let prog_fd = prog_fd.as_fd();
        match link.into_inner() {
            XdpLinkInner::Fd(fd_link) => {
                let link_fd = fd_link.fd;
                bpf_link_update(link_fd.as_fd(), prog_fd, None, 0).map_err(|io_error| {
                    SyscallError {
                        call: "bpf_link_update",
                        io_error,
                    }
                })?;

                self.data
                    .links
                    .insert(XdpLink::new(XdpLinkInner::Fd(FdLink::new(link_fd))))
            }
            XdpLinkInner::NlLink(NlLink {
                if_index,
                prog_fd: old_prog_fd,
                mode,
            }) => {
                // SAFETY: TODO(https://github.com/aya-rs/aya/issues/612): make this safe by not holding `RawFd`s.
                let old_prog_fd = unsafe { BorrowedFd::borrow_raw(old_prog_fd) };
                // Preserve the atomic replacement contract for netlink
                // links: only replace the current XDP program if it still
                // matches the program fd recorded in this link. The
                // netlink API expresses that compare-and-replace operation
                // with XDP_FLAGS_REPLACE and IFLA_XDP_EXPECTED_FD, which
                // were added in Linux 5.7. On older kernels this request
                // is expected to fail in the kernel instead of degrading to
                // an unconditional replacement.
                netlink_set_xdp_fd(if_index, Some(prog_fd), Some(old_prog_fd), mode)
                    .map_err(XdpError::NetlinkError)?;

                let prog_fd = prog_fd.as_raw_fd();
                self.data
                    .links
                    .insert(XdpLink::new(XdpLinkInner::NlLink(NlLink {
                        if_index,
                        prog_fd,
                        mode,
                    })))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct NlLink {
    if_index: i32,
    prog_fd: RawFd,
    mode: XdpMode,
}

#[derive(Debug, Hash, Eq, PartialEq)]
pub(crate) struct NlLinkId(i32, RawFd);

impl Link for NlLink {
    type Id = NlLinkId;
    type Error = Infallible;

    fn id(&self) -> Self::Id {
        let Self {
            if_index,
            prog_fd,
            mode: _,
        } = self;
        NlLinkId(*if_index, *prog_fd)
    }

    fn detach(self) -> Result<(), Self::Error> {
        let Self {
            if_index,
            prog_fd,
            mode,
        } = self;
        // IFLA_XDP_EXPECTED_FD and XDP_FLAGS_REPLACE were added in Linux 5.7;
        // see https://github.com/torvalds/linux/commit/92234c8f1. Use them
        // when available so detach only clears the program represented by this
        // link. On older kernels, skip the expected fd so detach keeps the
        // legacy best-effort behavior instead of failing because the kernel
        // does not understand the replacement attributes.
        let prog_fd = KernelVersion::at_least(5, 7, 0).then(|| {
            // SAFETY: TODO(https://github.com/aya-rs/aya/issues/612): make this safe by not holding `RawFd`s.
            unsafe { BorrowedFd::borrow_raw(prog_fd) }
        });
        let _unused: Result<(), NetlinkError> = netlink_set_xdp_fd(if_index, None, prog_fd, mode);
        Ok(())
    }
}

id_as_key!(NlLink, NlLinkId);

#[derive(Debug, Hash, Eq, PartialEq)]
pub(crate) enum XdpLinkIdInner {
    FdLinkId(<FdLink as Link>::Id),
    NlLinkId(<NlLink as Link>::Id),
}

#[derive(Debug)]
pub(crate) enum XdpLinkInner {
    Fd(FdLink),
    NlLink(NlLink),
}

impl Link for XdpLinkInner {
    type Id = XdpLinkIdInner;
    type Error = Infallible;

    fn id(&self) -> Self::Id {
        match self {
            Self::Fd(link) => XdpLinkIdInner::FdLinkId(link.id()),
            Self::NlLink(link) => XdpLinkIdInner::NlLinkId(link.id()),
        }
    }

    fn detach(self) -> Result<(), Self::Error> {
        match self {
            Self::Fd(link) => link.detach(),
            Self::NlLink(link) => link.detach(),
        }
    }
}

id_as_key!(XdpLinkInner, XdpLinkIdInner);

impl_try_into_fdlink!(XdpLink, XdpLinkInner);
impl_try_from_fdlink!(XdpLink, XdpLinkInner, bpf_link_type::BPF_LINK_TYPE_XDP);

define_link_wrapper!(XdpLink, XdpLinkId, XdpLinkInner, XdpLinkIdInner, Xdp);
