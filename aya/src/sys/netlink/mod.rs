use std::{
    ffi::{CStr, CString, FromBytesWithNulError},
    io, iter, mem,
    num::{NonZeroU16, NonZeroU32},
    os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _},
    ptr,
};

use aya_obj::generated::{
    TC_H_CLSACT, TC_H_INGRESS, TC_H_MAJ_MASK, TC_H_MIN_MASK, TC_H_UNSPEC, TCA_BPF_FLAG_ACT_DIRECT,
    TCA_BPF_NAME, TCA_CHAIN, TCA_KIND, TCA_OPTIONS, XDP_FLAGS_REPLACE, XDP_FLAGS_UPDATE_IF_NOEXIST,
    ifinfomsg, nlmsgerr_attrs::NLMSGERR_ATTR_MSG, tcmsg,
};
use libc::{
    AF_NETLINK, AF_UNSPEC, ETH_P_ALL, MSG_PEEK, MSG_TRUNC, NETLINK_CAP_ACK, NETLINK_EXT_ACK,
    NETLINK_ROUTE, NLA_ALIGNTO, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_ECHO, NLM_F_EXCL, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR,
    RTM_NEWTFILTER, SOCK_RAW, SOL_NETLINK, UIO_MAXIOV, iovec, nlattr, nlmsghdr, recv, setsockopt,
    socket, writev,
};
use thiserror::Error;

use crate::{
    Pod,
    programs::{TcHandle, XdpMode},
    util::tc_handler_make,
};

mod request;
// `doctest` lets rustdoc collect the tests without type-checking the intentionally
// invalid fixture bodies; each doctest compiles its fixture separately.
// `rust_analyzer` includes the fixtures for IDE navigation and diagnostics.
#[cfg(any(doctest, rust_analyzer))]
mod request_tests;

#[cfg(feature = "test-helpers")]
mod veth;

#[cfg(feature = "test-helpers")]
pub(crate) use veth::{assign as netlink_assign_veth, create as netlink_create_veth};

const NLMSG_HDR_LEN: usize = size_of::<nlmsghdr>();
const NLMSG_HDR_ALIGN_LEN: usize = NLMSG_HDR_LEN.next_multiple_of(NLA_ALIGNTO as usize);
const NLA_HDR_LEN: usize = size_of::<nlattr>();

/// `CLS_BPF_NAME_LEN` from the Linux kernel, plus the trailing NUL.
/// The kernel's `NLA_NUL_STRING` limit excludes the terminator.
/// <https://github.com/torvalds/linux/blob/05f7e89ab/net/sched/cls_bpf.c#L28>
const CLS_BPF_NAME_LEN: usize = 256 + 1;

/// The protocol of the filters that Aya attaches, as in `tcmsg::tcm_info`.
const TC_PROTOCOL: u32 = (ETH_P_ALL as u16).to_be() as u32;

// These wire structures contain only integers, with all padding represented by
// explicit fields in the kernel headers.
unsafe impl Pod for nlmsghdr {}
unsafe impl Pod for ifinfomsg {}
unsafe impl Pod for tcmsg {}
unsafe impl Pod for nlattr {}

/// A private error type for internal use in this module.
#[derive(Error, Debug)]
pub(crate) enum NetlinkErrorInternal {
    #[error("netlink error: {messages:?}")]
    Error {
        messages: Vec<CString>,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[error(transparent)]
    NlAttrError(#[from] NlAttrError),
    #[error("the dumped objects changed during the dump")]
    DumpInterrupted,
}

/// An error occurred during a netlink operation.
#[derive(Error, Debug)]
#[error(transparent)]
pub struct NetlinkError(#[from] NetlinkErrorInternal);

impl NetlinkError {
    /// Returns the raw OS error code, if one is available.
    ///
    /// Returns `None` if the error does not wrap an OS error (e.g. buffer
    /// length or header length errors from the netlink attribute parser).
    pub fn raw_os_error(&self) -> Option<i32> {
        let Self(inner) = self;
        match inner {
            NetlinkErrorInternal::Error { source, .. } => source.raw_os_error(),
            NetlinkErrorInternal::IoError(err) => err.raw_os_error(),
            NetlinkErrorInternal::NlAttrError(err) => match err {
                NlAttrError::BufferLength { .. }
                | NlAttrError::HeaderLength { .. }
                | NlAttrError::Duplicate { .. }
                | NlAttrError::CStrFromBytesWithNul { .. } => None,
            },
            NetlinkErrorInternal::DumpInterrupted => None,
        }
    }
}

/// Returns the error that the kernel reported with the given status and attributes.
fn kernel_error(errno: NonZeroU16, attrs: &[u8]) -> Result<NetlinkErrorInternal, NlAttrError> {
    let mut messages = Vec::new();
    for attr in NlAttrsIterator::new(attrs) {
        let NlAttr { header, data } = attr?;
        if header.nla_type & NLA_TYPE_MASK as u16 == NLMSGERR_ATTR_MSG as u16 {
            let message = CStr::from_bytes_with_nul(data)?;
            messages.push(message.to_owned());
        }
    }
    Ok(NetlinkErrorInternal::Error {
        messages,
        source: io::Error::from_raw_os_error(errno.get().into()),
    })
}

pub(crate) fn netlink_set_xdp_fd(
    if_index: NonZeroU32,
    fd: Option<BorrowedFd<'_>>,
    expected_fd: Option<BorrowedFd<'_>>,
    mode: XdpMode,
) -> Result<(), NetlinkError> {
    let sock = NetlinkSocket::open()?;

    let flags = mode.flags();
    let (flags, expected_fd) = match expected_fd {
        // Initial attachment must not overwrite a program already installed in this mode.
        None => (flags | XDP_FLAGS_UPDATE_IF_NOEXIST, None),
        // REPLACE requires the attached program to match the program referenced by
        // IFLA_XDP_EXPECTED_FD before replacing or detaching it:
        // https://github.com/torvalds/linux/blob/adc218676/net/core/dev.c#L9544-L9547
        // Do not also set UPDATE_IF_NOEXIST: when installing the replacement,
        // the kernel would return EBUSY because a program is already attached
        // in this mode, even if the expected-program check above succeeded:
        // https://github.com/torvalds/linux/blob/adc218676/net/core/dev.c#L9553-L9560
        Some(fd) => (flags | XDP_FLAGS_REPLACE, Some(fd.as_raw_fd())),
    };

    request::Link::new(ifinfomsg {
        ifi_family: AF_UNSPEC as u8,
        __ifi_pad: 0,
        ifi_type: 0,
        ifi_index: if_index.get() as i32,
        ifi_flags: 0,
        ifi_change: 0,
    })
    .xdp(request::Xdp::new(fd.map_or(-1, |fd| fd.as_raw_fd()), flags).expected_fd(expected_fd))
    .send(&sock, (NLM_F_REQUEST | NLM_F_ACK) as u16)?;
    for msg in sock.recv() {
        msg?;
    }
    Ok(())
}

pub(crate) fn netlink_qdisc_add_clsact(if_index: NonZeroU32) -> Result<(), NetlinkError> {
    let sock = NetlinkSocket::open()?;

    request::Tc::add_clsact(tcmsg {
        tcm_family: AF_UNSPEC as u8,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: if_index.get() as i32,
        tcm_handle: tc_handler_make(TC_H_CLSACT, TC_H_UNSPEC),
        tcm_parent: tc_handler_make(TC_H_CLSACT, TC_H_INGRESS),
        tcm_info: 0,
    })
    .send(
        &sock,
        (NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE) as u16,
    )?;
    for msg in sock.recv() {
        msg?;
    }

    Ok(())
}

#[expect(clippy::too_many_arguments, reason = "internal netlink helper")]
pub(crate) fn netlink_qdisc_attach(
    if_index: NonZeroU32,
    parent: TcHandle,
    prog_fd: BorrowedFd<'_>,
    prog_name: &CStr,
    priority: u16,
    handle: TcHandle,
    classid: Option<TcHandle>,
    create: bool,
) -> Result<(u16, TcHandle), NetlinkError> {
    let sock = NetlinkSocket::open()?;

    // When create=true, we're creating a new attachment so we must set NLM_F_CREATE. Then we also
    // set NLM_F_EXCL so that attaching fails if there's already a program attached to the given
    // handle.
    //
    // When create=false we're replacing an existing attachment so we must not set either flags.
    //
    // See https://github.com/torvalds/linux/blob/3a8749886/net/sched/cls_api.c#L2304
    let request_flags = if create {
        NLM_F_CREATE | NLM_F_EXCL
    } else {
        // NLM_F_REPLACE exists, but seems unused by cls_bpf
        0
    };
    if prog_name.to_bytes_with_nul().len() > CLS_BPF_NAME_LEN {
        return Err(NetlinkError(NetlinkErrorInternal::IoError(io::Error::new(
            io::ErrorKind::InvalidInput,
            "program name exceeds CLS_BPF_NAME_LEN",
        ))));
    }
    request::Tc::new_filter(
        tcmsg {
            tcm_family: AF_UNSPEC as u8,
            tcm__pad1: 0,
            tcm__pad2: 0,
            tcm_ifindex: if_index.get() as i32,
            tcm_handle: handle.into(),
            tcm_parent: parent.into(),
            tcm_info: tc_handler_make(u32::from(priority) << 16, TC_PROTOCOL),
        },
        request::Bpf::new(
            prog_fd.as_raw_fd() as u32,
            prog_name,
            TCA_BPF_FLAG_ACT_DIRECT,
        )
        .classid(classid.map(u32::from)),
    )
    .send(
        &sock,
        (NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO | request_flags) as u16,
    )?;

    // find the RTM_NEWTFILTER reply and read the tcm_info and tcm_handle fields
    // which we'll need to detach
    //
    // always parse the entire response to ensure we don't miss any replies
    let mut tc_msg: Vec<tcmsg> = Vec::new();
    for msg in sock.recv() {
        let msg = msg?;
        if msg.header.nlmsg_type == RTM_NEWTFILTER {
            let (msg, _attrs) = msg.tcmsg()?;
            tc_msg.push(msg);
        }
    }
    match tc_msg.as_slice() {
        [] => Err(NetlinkError(NetlinkErrorInternal::IoError(
            io::Error::other("no RTM_NEWTFILTER reply received, this is a bug in the kernel"),
        ))),
        [tc_msg] => {
            let priority = ((tc_msg.tcm_info & TC_H_MAJ_MASK) >> 16) as u16;
            Ok((priority, tc_msg.tcm_handle.into()))
        }
        _tc_msg => Err(NetlinkError(NetlinkErrorInternal::IoError(
            io::Error::other(
                "multiple RTM_NEWTFILTER replies received, this is a bug in the kernel",
            ),
        ))),
    }
}

pub(crate) fn netlink_qdisc_detach(
    if_index: NonZeroU32,
    parent: TcHandle,
    priority: u16,
    handle: TcHandle,
) -> Result<(), NetlinkError> {
    let sock = NetlinkSocket::open()?;

    request::Tc::delete_filter(tcmsg {
        tcm_family: AF_UNSPEC as u8,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: if_index.get() as i32,
        tcm_handle: handle.into(),
        tcm_parent: parent.into(),
        tcm_info: tc_handler_make(u32::from(priority) << 16, TC_PROTOCOL),
    })
    .send(&sock, (NLM_F_REQUEST | NLM_F_ACK) as u16)?;

    for msg in sock.recv() {
        msg?;
    }

    Ok(())
}

/// A filter to pass to [`netlink_qdisc_detach`].
pub(crate) struct BpfFilter {
    pub(crate) priority: u16,
    pub(crate) handle: TcHandle,
    #[cfg(feature = "test-helpers")]
    pub(crate) classid: Option<TcHandle>,
}

/// Stores the value of an attribute that a message contains at most once.
fn set_once<T>(slot: &mut Option<T>, value: T, nla_type: u32) -> Result<(), NlAttrError> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(NlAttrError::Duplicate(nla_type)),
    }
}

/// Returns the filter in `message` if [`netlink_qdisc_attach`] could have created
/// it with the given name.
fn matching_bpf_filter(
    message: &NetlinkMessage,
    name: &CStr,
) -> Result<Option<BpfFilter>, NetlinkErrorInternal> {
    if message.header.nlmsg_type != RTM_NEWTFILTER {
        return Ok(None);
    }
    let (tc_msg, attrs) = message.tcmsg()?;
    let mut kind = None;
    let mut chain = None;
    let mut options = None;
    for attr in NlAttrsIterator::new(attrs) {
        let NlAttr { header, data } = attr?;
        let nla_type = u32::from(header.nla_type & NLA_TYPE_MASK as u16);
        match nla_type {
            TCA_KIND => set_once(&mut kind, data, nla_type)?,
            TCA_CHAIN => set_once(&mut chain, data, nla_type)?,
            TCA_OPTIONS => set_once(&mut options, data, nla_type)?,
            _ => {}
        }
    }
    // The kind determines the meaning of the options.
    if kind != Some(c"bpf".to_bytes_with_nul()) {
        return Ok(None);
    }
    // Priorities and handles are only unique within a chain. Aya attaches and
    // detaches on the default one [1], for all protocols. Kernels before 4.13 have
    // no chains.
    //
    // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/net/sched/cls_api.c#L2534
    if chain.is_some_and(|chain| chain != 0u32.to_ne_bytes())
        || tc_msg.tcm_info & TC_H_MIN_MASK != TC_PROTOCOL
    {
        return Ok(None);
    }
    let Some(options) = options else {
        return Ok(None);
    };

    let mut filter_name = None;
    #[cfg(feature = "test-helpers")]
    let mut classid = None;
    for option in NlAttrsIterator::new(options) {
        let NlAttr { header, data } = option?;
        let nla_type = u32::from(header.nla_type & NLA_TYPE_MASK as u16);
        match nla_type {
            TCA_BPF_NAME => {
                let data = CStr::from_bytes_with_nul(data).map_err(NlAttrError::from)?;
                set_once(&mut filter_name, data, nla_type)?;
            }
            #[cfg(feature = "test-helpers")]
            aya_obj::generated::TCA_BPF_CLASSID => {
                let data =
                    data.try_into()
                        .map_err(|std::array::TryFromSliceError { .. }| {
                            NlAttrError::BufferLength {
                                size: data.len(),
                                expected: size_of::<u32>(),
                            }
                        })?;
                let data = u32::from_ne_bytes(data).into();
                set_once(&mut classid, data, nla_type)?;
            }
            _ => {}
        }
    }
    Ok((filter_name == Some(name)).then(|| BpfFilter {
        priority: (tc_msg.tcm_info >> 16) as u16,
        handle: tc_msg.tcm_handle.into(),
        #[cfg(feature = "test-helpers")]
        classid,
    }))
}

pub(crate) fn netlink_find_filter_with_name(
    sock: &NetlinkSocket,
    if_index: NonZeroU32,
    parent: TcHandle,
    name: &CStr,
) -> Result<impl Iterator<Item = Result<BpfFilter, NetlinkError>>, NetlinkError> {
    request::Tc::get_filter(tcmsg {
        tcm_family: AF_UNSPEC as u8,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: if_index.get() as i32,
        tcm_handle: 0,
        tcm_parent: parent.into(),
        tcm_info: 0,
    })
    .send(sock, (NLM_F_REQUEST | NLM_F_DUMP) as u16)?;

    Ok(sock.recv().filter_map(|message| {
        message
            .and_then(|message| matching_bpf_filter(&message, name))
            .map_err(NetlinkError)
            .transpose()
    }))
}

#[cfg(feature = "test-helpers")]
pub(crate) fn netlink_set_link_up(
    sock: &NetlinkSocket,
    if_index: NonZeroU32,
) -> Result<(), NetlinkError> {
    request::Link::new(ifinfomsg {
        ifi_family: AF_UNSPEC as u8,
        __ifi_pad: 0,
        ifi_type: 0,
        ifi_index: if_index.get() as i32,
        ifi_flags: libc::IFF_UP as u32,
        ifi_change: libc::IFF_UP as u32,
    })
    .send(sock, (NLM_F_REQUEST | NLM_F_ACK) as u16)?;
    for msg in sock.recv() {
        msg?;
    }

    Ok(())
}

pub(crate) struct NetlinkSocket {
    sock: crate::MockableFd,
}

impl NetlinkSocket {
    pub(crate) fn open() -> Result<Self, NetlinkErrorInternal> {
        // Safety: libc wrapper
        let sock = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if sock < 0 {
            return Err(NetlinkErrorInternal::IoError(io::Error::last_os_error()));
        }
        // SAFETY: `socket` returns a file descriptor.
        let sock = unsafe { crate::MockableFd::from_raw_fd(sock) };

        let enable = 1i32;
        // Safety: libc wrapper
        unsafe {
            // Set NETLINK_EXT_ACK to get extended attributes.
            if setsockopt(
                sock.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_EXT_ACK,
                ptr::from_ref(&enable).cast(),
                size_of_val(&enable) as u32,
            ) < 0
            {
                return Err(NetlinkErrorInternal::IoError(io::Error::last_os_error()));
            }

            // Set NETLINK_CAP_ACK to avoid getting copies of request payload.
            if setsockopt(
                sock.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_CAP_ACK,
                ptr::from_ref(&enable).cast(),
                size_of_val(&enable) as u32,
            ) < 0
            {
                return Err(NetlinkErrorInternal::IoError(io::Error::last_os_error()));
            }
        }

        Ok(Self { sock })
    }

    // Each row holds a header, payload and alignment padding:
    // - The netlink header is followed by the family header (ifinfomsg or tcmsg).
    // - A nested attribute may have a prefix before its children in subsequent rows.
    // - A regular attribute has a header and payload, followed by zero padding.
    // - An absent optional attribute has three empty slices.
    // Arrays keep the iovec count known at compile time. Empty slices contribute
    // no bytes to the single datagram sent by writev.
    fn send<const N: usize>(&self, bufs: [[&[u8]; 3]; N]) -> Result<(), NetlinkErrorInternal> {
        let Self { sock } = self;
        const { assert!(N * 3 <= UIO_MAXIOV as usize) };
        let iovs = bufs.map(|bufs| {
            bufs.map(|buf| iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: buf.len(),
            })
        });
        let iovs = iovs.as_flattened();
        // SAFETY: every iovec borrows a live slice, and writev only reads them.
        // Netlink sends one complete datagram or returns an error.
        if unsafe { writev(sock.as_raw_fd(), iovs.as_ptr(), iovs.len() as i32) } < 0 {
            return Err(NetlinkErrorInternal::IoError(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Replaces the contents of `buf` with the next datagram.
    fn recv_datagram(&self, buf: &mut Vec<u8>) -> io::Result<()> {
        let Self { sock } = self;
        // MSG_TRUNC returns the length of the whole datagram, even if it is longer
        // than the buffer.
        let recv = |buf: &mut [u8], flags| {
            loop {
                // SAFETY: the kernel writes at most `buf.len()` bytes to `buf`.
                let len = unsafe {
                    recv(
                        sock.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        MSG_TRUNC | flags,
                    )
                };
                let len = usize::try_from(len)
                    .map_err(|std::num::TryFromIntError { .. }| io::Error::last_os_error());
                match len {
                    Ok(len) => return Ok(len),
                    Err(error) => {
                        if error.kind() != io::ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                }
            }
        };
        let expected = recv(&mut [], MSG_PEEK)?;
        buf.resize(expected, 0);
        let len = recv(buf, 0)?;
        if len != expected {
            return Err(io::Error::other(format!(
                "received a netlink datagram of {len} bytes, expected {expected}"
            )));
        }
        Ok(())
    }

    fn recv(&self) -> impl Iterator<Item = Result<NetlinkMessage, NetlinkErrorInternal>> {
        let mut datagram = Vec::new();
        let mut offset = 0;
        let mut multipart = true;
        iter::from_fn(move || {
            (|| {
                loop {
                    while offset < datagram.len() {
                        let message = NetlinkMessage::read(&datagram[offset..])?;
                        offset += (message.header.nlmsg_len as usize)
                            .next_multiple_of(NLA_ALIGNTO as usize);
                        multipart = message.header.nlmsg_flags & NLM_F_MULTI as u16 != 0;
                        if message.header.nlmsg_flags & NLM_F_DUMP_INTR as u16 != 0 {
                            return Err(NetlinkErrorInternal::DumpInterrupted);
                        }
                        return match i32::from(message.header.nlmsg_type) {
                            NLMSG_ERROR => {
                                let (errno, rest) = message.status()?;
                                let Some(errno) = errno else {
                                    // this is an ACK
                                    continue;
                                };
                                // The header of the request precedes the attributes. The rest
                                // of the request is absent because of NETLINK_CAP_ACK.
                                let attrs = rest.get(NLMSG_HDR_LEN..).ok_or_else(|| {
                                    io::Error::other("NLMSG_ERROR payload smaller than nlmsgerr")
                                })?;
                                let error = kernel_error(errno, attrs)?;
                                Err(error)
                            }
                            NLMSG_DONE => {
                                // The kernel ends a dump with its status [1].
                                //
                                // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/net/netlink/af_netlink.c#L2234-L2240
                                let (errno, attrs) = message.status()?;
                                let Some(errno) = errno else {
                                    return Ok(None);
                                };
                                let error = kernel_error(errno, attrs)?;
                                Err(error)
                            }
                            _ => Ok(Some(message)),
                        };
                    }
                    if !multipart {
                        return Ok(None);
                    }
                    self.recv_datagram(&mut datagram)?;
                    if datagram.is_empty() {
                        return Ok(None);
                    }
                    offset = 0;
                }
            })()
            .transpose()
        })
    }
}

struct NetlinkMessage {
    header: nlmsghdr,
    data: Vec<u8>,
}

impl NetlinkMessage {
    fn tcmsg(&self) -> Result<(tcmsg, &[u8]), NetlinkErrorInternal> {
        let Self { header: _, data } = self;
        let (header, attrs) = data
            .split_at_checked(size_of::<tcmsg>())
            .ok_or_else(|| io::Error::other("RTM_NEWTFILTER payload smaller than tcmsg"))?;
        // SAFETY: the checked prefix contains a complete tcmsg, whose integer fields
        // accept any bit pattern.
        let header = unsafe { ptr::read_unaligned(header.as_ptr().cast()) };
        Ok((header, attrs))
    }

    /// Splits the payload of `NLMSG_ERROR` or `NLMSG_DONE` into the error, if any, and
    /// what follows the status.
    fn status(&self) -> io::Result<(Option<NonZeroU16>, &[u8])> {
        let Self { header: _, data } = self;
        let (status, rest) = data
            .split_first_chunk()
            .ok_or_else(|| io::Error::other("netlink payload smaller than a status"))?;
        let status = i32::from_ne_bytes(*status);
        // The status is 0 or a negated errno, which is at most 4095 [1].
        //
        // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/err.h#L18
        let errno =
            u16::try_from(-i64::from(status)).map_err(|std::num::TryFromIntError { .. }| {
                io::Error::other(format!("invalid netlink status {status}"))
            })?;
        Ok((NonZeroU16::new(errno), rest))
    }

    fn read(buf: &[u8]) -> io::Result<Self> {
        let header_buf = buf
            .get(..NLMSG_HDR_LEN)
            .ok_or_else(|| io::Error::other("buffer smaller than nlmsghdr"))?;

        // Safety: nlmsghdr is POD so read is safe
        let header: nlmsghdr = unsafe { ptr::read_unaligned(header_buf.as_ptr().cast()) };
        let msg_len = header.nlmsg_len as usize;
        if msg_len < NLMSG_HDR_LEN {
            return Err(io::Error::other("invalid nlmsg_len"));
        }
        let msg = buf
            .get(..msg_len)
            .ok_or_else(|| io::Error::other("invalid nlmsg_len"))?;

        let data = msg
            .get(NLMSG_HDR_ALIGN_LEN..)
            .ok_or_else(|| io::Error::other("need more data"))?;

        Ok(Self {
            header,
            data: data.to_vec(),
        })
    }
}

struct NlAttrsIterator<'a> {
    buf: &'a [u8],
}

impl<'a> NlAttrsIterator<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for NlAttrsIterator<'a> {
    type Item = Result<NlAttr<'a>, NlAttrError>;

    fn next(&mut self) -> Option<Self::Item> {
        let Self { buf } = self;
        if buf.is_empty() {
            return None;
        }
        let buf = mem::take(buf);

        let Some((header_buf, buf)) = buf.split_at_checked(NLA_HDR_LEN) else {
            return Some(Err(NlAttrError::BufferLength {
                size: buf.len(),
                expected: NLA_HDR_LEN,
            }));
        };

        let attr: nlattr = unsafe { ptr::read_unaligned(header_buf.as_ptr().cast()) };
        let len = attr.nla_len as usize;
        let Some(payload_len) = len.checked_sub(NLA_HDR_LEN) else {
            return Some(Err(NlAttrError::HeaderLength(len)));
        };
        let align_len = len.next_multiple_of(NLA_ALIGNTO as usize);
        let payload_align_len = align_len - NLA_HDR_LEN;
        let Some((data, buf)) = buf.split_at_checked(payload_align_len) else {
            return Some(Err(NlAttrError::BufferLength {
                size: buf.len(),
                expected: payload_align_len,
            }));
        };
        let data = &data[..payload_len];

        self.buf = buf;

        Some(Ok(NlAttr { header: attr, data }))
    }
}

#[derive(Clone)]
struct NlAttr<'a> {
    header: nlattr,
    data: &'a [u8],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum NlAttrError {
    #[error("invalid buffer size `{size}`, expected `{expected}`")]
    BufferLength { size: usize, expected: usize },

    #[error("invalid nlattr header length `{0}`")]
    HeaderLength(usize),

    #[error("duplicate nlattr of type `{0}`")]
    Duplicate(u32),

    #[error("invalid CStr from bytes with nul: {0}")]
    CStrFromBytesWithNul(#[from] FromBytesWithNulError),
}

#[cfg(test)]
mod tests {
    use std::{
        io::Read as _,
        os::unix::net::{UnixDatagram, UnixStream},
    };

    use assert_matches::assert_matches;
    use aya_obj::generated::{
        IFLA_XDP_EXPECTED_FD, IFLA_XDP_FD, IFLA_XDP_FLAGS, TCA_BPF_CLASSID, TCA_BPF_FD,
        TCA_BPF_FLAGS,
    };
    use libc::NLA_F_NESTED;
    use rstest::rstest;

    use super::*;
    use crate::util::bytes_of;

    #[rstest]
    #[case::empty(0)]
    #[case::truncated(size_of::<tcmsg>() - 1)]
    fn test_short_tcmsg(#[case] payload_len: usize) {
        let msg = NetlinkMessage {
            header: nlmsghdr {
                nlmsg_len: (NLMSG_HDR_LEN + payload_len) as u32,
                nlmsg_type: RTM_NEWTFILTER,
                nlmsg_flags: 0,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            },
            data: vec![0; payload_len],
        };
        let err = assert_matches!(msg.tcmsg(), Err(NetlinkErrorInternal::IoError(err)) => err);
        assert_eq!(err.to_string(), "RTM_NEWTFILTER payload smaller than tcmsg");
    }

    /// Returns a message as the kernel sends it in a dump.
    fn dump_message(nlmsg_type: u16, flags: i32, payload: &[u8]) -> Vec<u8> {
        let header = nlmsghdr {
            nlmsg_len: (NLMSG_HDR_LEN + payload.len()) as u32,
            nlmsg_type,
            nlmsg_flags: (NLM_F_MULTI | flags) as u16,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        [bytes_of(&header), payload].concat()
    }

    /// Returns a socket that receives `dump`.
    fn dump_socket(dump: &[u8]) -> (NetlinkSocket, UnixDatagram) {
        let (sock, kernel) = UnixDatagram::pair().unwrap();
        assert_eq!(kernel.send(dump).unwrap(), dump.len());
        (NetlinkSocket { sock: sock.into() }, kernel)
    }

    #[rstest]
    #[case::error(
        NLMSG_ERROR,
        0,
        &[(-libc::EINTR).to_ne_bytes().as_slice(), &[0; NLMSG_HDR_LEN]].concat(),
        io::ErrorKind::Interrupted
    )]
    #[case::truncated_error(NLMSG_ERROR, 0, &(-libc::EINTR).to_ne_bytes(), io::ErrorKind::Other)]
    #[case::failed(NLMSG_DONE, 0, &(-libc::EINTR).to_ne_bytes(), io::ErrorKind::Interrupted)]
    #[case::truncated(NLMSG_DONE, 0, &[], io::ErrorKind::Other)]
    #[case::positive(NLMSG_DONE, 0, &1i32.to_ne_bytes(), io::ErrorKind::Other)]
    #[cfg_attr(miri, ignore = "requires datagram sockets")]
    fn test_recv_failed_dump(
        #[case] nlmsg_type: i32,
        #[case] flags: i32,
        #[case] status: &[u8],
        #[case] expected: io::ErrorKind,
    ) {
        let dump = [
            dump_message(RTM_NEWTFILTER, 0, &[]),
            dump_message(nlmsg_type as u16, flags, status),
        ]
        .concat();
        let (sock, _kernel) = dump_socket(&dump);

        let mut messages = sock
            .recv()
            .map(|message| message.map(|message| message.header.nlmsg_type));
        assert_matches!(messages.next(), Some(Ok(RTM_NEWTFILTER)));
        assert_matches!(
            messages.next(),
            Some(Err(
                NetlinkErrorInternal::Error { source: error, .. }
                | NetlinkErrorInternal::IoError(error)
            )) => {
                assert_eq!(error.kind(), expected);
            }
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "requires datagram sockets")]
    fn test_recv_large_datagram() {
        const PAYLOAD_LEN: usize = 12 * 1024;
        let dump = [
            dump_message(RTM_NEWTFILTER, 0, &[0; PAYLOAD_LEN]),
            dump_message(NLMSG_DONE as u16, 0, &0i32.to_ne_bytes()),
        ]
        .concat();
        let (sock, _kernel) = dump_socket(&dump);

        let payload_lens: Vec<_> = sock
            .recv()
            .map(|message| message.unwrap().data.len())
            .collect();
        assert_eq!(payload_lens, [PAYLOAD_LEN]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "requires datagram sockets")]
    fn test_recv_interrupted_dump() {
        let dump = dump_message(NLMSG_DONE as u16, NLM_F_DUMP_INTR, &0i32.to_ne_bytes());
        let (sock, _kernel) = dump_socket(&dump);

        let mut messages = sock
            .recv()
            .map(|message| message.map(|message| message.header.nlmsg_type));
        assert_matches!(
            messages.next(),
            Some(Err(NetlinkErrorInternal::DumpInterrupted))
        );
    }

    #[test]
    fn test_nlattr_iterator_empty() {
        let mut iter = NlAttrsIterator::new(&[]);
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_nlattr_iterator_one() {
        let header = nlattr {
            nla_len: 8,
            nla_type: IFLA_XDP_FD as u16,
        };
        let buf = [bytes_of(&header), bytes_of(&42u32)].concat();
        let mut iter = NlAttrsIterator::new(&buf);
        let attr = iter.next().unwrap().unwrap();
        assert_eq!(attr.header.nla_type, IFLA_XDP_FD as u16);
        assert_eq!(u32::from_ne_bytes(attr.data.try_into().unwrap()), 42);
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_nlattr_iterator_many() {
        let fd = nlattr {
            nla_len: 8,
            nla_type: IFLA_XDP_FD as u16,
        };
        let expected_fd = nlattr {
            nla_len: 8,
            nla_type: IFLA_XDP_EXPECTED_FD as u16,
        };
        let buf = [
            bytes_of(&fd),
            bytes_of(&42u32),
            bytes_of(&expected_fd),
            bytes_of(&12u32),
        ]
        .concat();
        let mut iter = NlAttrsIterator::new(&buf);
        let attr = iter.next().unwrap().unwrap();
        assert_eq!(attr.header.nla_type, IFLA_XDP_FD as u16);
        assert_eq!(u32::from_ne_bytes(attr.data.try_into().unwrap()), 42);
        let attr = iter.next().unwrap().unwrap();
        assert_eq!(attr.header.nla_type, IFLA_XDP_EXPECTED_FD as u16);
        assert_eq!(u32::from_ne_bytes(attr.data.try_into().unwrap()), 12);
        assert!(iter.next().is_none());
    }

    #[rstest]
    #[case::unset(request::Bpf::new(123, c"ab", TCA_BPF_FLAG_ACT_DIRECT), None)]
    #[case::absent(request::Bpf::new(123, c"ab", TCA_BPF_FLAG_ACT_DIRECT).classid(None), None)]
    #[case::present(request::Bpf::new(123, c"ab", TCA_BPF_FLAG_ACT_DIRECT).classid(Some(42)), Some(42))]
    fn test_send_bpf<C: request::Optional<u32>>(
        #[case] bpf: request::Bpf<'_, C>,
        #[case] classid: Option<u32>,
    ) {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sock = NetlinkSocket {
            sock: sender.into(),
        };
        let body = tcmsg {
            tcm_family: AF_UNSPEC as u8,
            tcm__pad1: 0,
            tcm__pad2: 0,
            tcm_ifindex: 1,
            tcm_handle: 0,
            tcm_parent: TC_H_INGRESS,
            tcm_info: 0,
        };
        request::Tc::new_filter(body, bpf)
            .send(&sock, NLM_F_REQUEST as u16)
            .unwrap();
        drop(sock);

        // 16-byte message header, 20-byte tcmsg, 4-byte nested header and up to
        // five 8-byte attributes. One extra byte detects an oversized message.
        let mut buf = Vec::new();
        let len = receiver.take(81).read_to_end(&mut buf).unwrap();
        assert_eq!(len, if classid.is_some() { 80 } else { 72 });
        let msg = NetlinkMessage::read(&buf).unwrap();
        assert_eq!(msg.header.nlmsg_len as usize, len);
        assert_eq!(msg.header.nlmsg_type, RTM_NEWTFILTER);
        assert_eq!(msg.header.nlmsg_flags, NLM_F_REQUEST as u16);

        let (received_body, attrs) = msg.tcmsg().unwrap();
        assert_eq!(bytes_of(&received_body), bytes_of(&body));
        let mut iter = NlAttrsIterator::new(attrs);
        let kind = iter.next().unwrap().unwrap();
        assert_eq!(kind.header.nla_type, TCA_KIND as u16);
        assert_eq!(CStr::from_bytes_with_nul(kind.data).unwrap(), c"bpf");
        let outer = iter.next().unwrap().unwrap();
        assert_eq!(
            outer.header.nla_type,
            TCA_OPTIONS as u16 | NLA_F_NESTED as u16
        );
        assert!(iter.next().is_none());
        let mut iter = NlAttrsIterator::new(outer.data);
        if let Some(classid) = classid {
            let inner = iter.next().unwrap().unwrap();
            assert_eq!(inner.header.nla_type, TCA_BPF_CLASSID as u16);
            assert_eq!(u32::from_ne_bytes(inner.data.try_into().unwrap()), classid);
        }
        let inner = iter.next().unwrap().unwrap();
        assert_eq!(inner.header.nla_type, TCA_BPF_FD as u16);
        assert_eq!(u32::from_ne_bytes(inner.data.try_into().unwrap()), 123);
        let inner = iter.next().unwrap().unwrap();
        assert_eq!(inner.header.nla_type, TCA_BPF_NAME as u16);
        assert_eq!(CStr::from_bytes_with_nul(inner.data).unwrap(), c"ab");
        let inner = iter.next().unwrap().unwrap();
        assert_eq!(inner.header.nla_type, TCA_BPF_FLAGS as u16);
        assert_eq!(
            u32::from_ne_bytes(inner.data.try_into().unwrap()),
            TCA_BPF_FLAG_ACT_DIRECT
        );
        assert!(iter.next().is_none());
    }

    /// Returns an attribute with its padding.
    fn attr(nla_type: u32, data: &[u8]) -> Vec<u8> {
        let header = nlattr {
            nla_len: (NLA_HDR_LEN + data.len()) as u16,
            nla_type: nla_type as u16,
        };
        let mut attr = [bytes_of(&header), data].concat();
        attr.resize(attr.len().next_multiple_of(NLA_ALIGNTO as usize), 0);
        attr
    }

    #[rstest]
    #[case::kind(TCA_KIND, 2, 1, 1, 1)]
    #[case::chain(TCA_CHAIN, 1, 2, 1, 1)]
    #[case::options(TCA_OPTIONS, 1, 1, 2, 1)]
    #[case::name(TCA_BPF_NAME, 1, 1, 1, 2)]
    fn test_filter_with_duplicate_attribute(
        #[case] duplicate: u32,
        #[case] kinds: usize,
        #[case] chains: usize,
        #[case] options: usize,
        #[case] names: usize,
    ) {
        let name = c"filter";
        let body = tcmsg {
            tcm_family: AF_UNSPEC as u8,
            tcm__pad1: 0,
            tcm__pad2: 0,
            tcm_ifindex: 1,
            tcm_handle: 7,
            tcm_parent: TC_H_INGRESS,
            tcm_info: tc_handler_make(1 << 16, TC_PROTOCOL),
        };
        let payload = [
            bytes_of(&body),
            &attr(TCA_KIND, c"bpf".to_bytes_with_nul()).repeat(kinds),
            &attr(TCA_CHAIN, &0u32.to_ne_bytes()).repeat(chains),
            &attr(
                TCA_OPTIONS,
                &attr(TCA_BPF_NAME, name.to_bytes_with_nul()).repeat(names),
            )
            .repeat(options),
        ]
        .concat();
        let message = NetlinkMessage::read(&dump_message(RTM_NEWTFILTER, 0, &payload)).unwrap();
        assert_matches!(
            matching_bpf_filter(&message, name).map(|filter| filter.is_some()),
            Err(NetlinkErrorInternal::NlAttrError(NlAttrError::Duplicate(nla_type))) => {
                assert_eq!(nla_type, duplicate);
            }
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "requires datagram sockets")]
    fn test_find_filter_skips_other_filters() {
        const HANDLE: u32 = 7;
        const ETH_P_IP: u32 = (libc::ETH_P_IP as u16).to_be() as u32;

        let filter = |priority: u32, protocol, kind: &CStr, chain: u32, option: &[u8]| {
            let body = tcmsg {
                tcm_family: AF_UNSPEC as u8,
                tcm__pad1: 0,
                tcm__pad2: 0,
                tcm_ifindex: 1,
                tcm_handle: HANDLE,
                tcm_parent: TC_H_INGRESS,
                tcm_info: tc_handler_make(priority << 16, protocol),
            };
            let kind = attr(TCA_KIND, kind.to_bytes_with_nul());
            let chain = attr(TCA_CHAIN, &chain.to_ne_bytes());
            let options = attr(TCA_OPTIONS, option);
            let payload = [bytes_of(&body), &kind, &chain, &options].concat();
            dump_message(RTM_NEWTFILTER, 0, &payload)
        };

        let name = c"filter";
        // TCA_FLOWER_KEY_ETH_SRC_MASK, a MAC address, has the same number [1].
        //
        // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/pkt_cls.h#L423-L431
        let flower = attr(TCA_BPF_NAME, &[0xff; 6]);
        let bpf = attr(TCA_BPF_NAME, name.to_bytes_with_nul());
        let other = attr(TCA_BPF_NAME, c"other".to_bytes_with_nul());
        let dump = [
            filter(1, TC_PROTOCOL, c"flower", 0, &flower),
            filter(2, TC_PROTOCOL, c"bpf", 0, &bpf),
            filter(3, TC_PROTOCOL, c"bpf", 0, &other),
            filter(3, TC_PROTOCOL, c"bpf", 1, &bpf),
            filter(4, ETH_P_IP, c"bpf", 0, &bpf),
            dump_message(NLMSG_DONE as u16, 0, &0i32.to_ne_bytes()),
        ]
        .concat();

        let (sock, _kernel) = dump_socket(&dump);
        let filters = netlink_find_filter_with_name(
            &sock,
            NonZeroU32::MIN,
            TcHandle::from(TC_H_INGRESS),
            name,
        )
        .unwrap()
        .map(|filter| filter.map(|filter| (filter.priority, filter.handle)))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        assert_eq!(filters, [(2, HANDLE.into())]);
    }

    #[rstest]
    #[case::unset(request::Xdp::new(-1, XDP_FLAGS_REPLACE), None)]
    #[case::absent(request::Xdp::new(-1, XDP_FLAGS_REPLACE).expected_fd(None), None)]
    #[case::present(request::Xdp::new(-1, XDP_FLAGS_REPLACE).expected_fd(Some(12)), Some(12))]
    fn test_send_xdp<E: request::Optional<i32>>(
        #[case] xdp: request::Xdp<E>,
        #[case] expected_fd: Option<i32>,
    ) {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sock = NetlinkSocket {
            sock: sender.into(),
        };
        let body = ifinfomsg {
            ifi_family: AF_UNSPEC as u8,
            __ifi_pad: 0,
            ifi_type: 0,
            ifi_index: 1,
            ifi_flags: 0,
            ifi_change: 0,
        };
        request::Link::new(body)
            .xdp(xdp)
            .send(&sock, NLM_F_REQUEST as u16)
            .unwrap();
        drop(sock);

        // 16-byte message header, 16-byte ifinfomsg, 4-byte nested header,
        // and up to three 8-byte attributes, plus one byte to detect overflow.
        let mut buf = Vec::new();
        let len = receiver.take(61).read_to_end(&mut buf).unwrap();
        assert_eq!(len, if expected_fd.is_some() { 60 } else { 52 });
        let msg = NetlinkMessage::read(&buf).unwrap();
        assert_eq!(msg.header.nlmsg_len as usize, len);
        assert_eq!(msg.header.nlmsg_type, libc::RTM_SETLINK);
        let (received_body, attrs) = msg.data.split_at(size_of::<ifinfomsg>());
        assert_eq!(received_body, bytes_of(&body));
        let mut iter = NlAttrsIterator::new(attrs);
        let outer = iter.next().unwrap().unwrap();
        assert_eq!(outer.header.nla_type, libc::IFLA_XDP | NLA_F_NESTED as u16);
        assert!(iter.next().is_none());
        let mut iter = NlAttrsIterator::new(outer.data);
        for (kind, bytes) in [
            (IFLA_XDP_FD, (-1i32).to_ne_bytes()),
            (IFLA_XDP_FLAGS, XDP_FLAGS_REPLACE.to_ne_bytes()),
        ]
        .into_iter()
        .chain(expected_fd.map(|fd| (IFLA_XDP_EXPECTED_FD, fd.to_ne_bytes())))
        {
            let attr = iter.next().unwrap().unwrap();
            assert_eq!(attr.header.nla_type, kind as u16);
            assert_eq!(attr.data, bytes);
        }
        assert!(iter.next().is_none());
    }
}
