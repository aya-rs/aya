use std::{io, mem, os::fd::AsRawFd as _};

use assert_matches::assert_matches;
use aya::{
    Ebpf,
    programs::{
        ProgramError, SchedClassifier, TcAttach, TcAttachType,
        tc::{NlOptions, TcError, TcHandle, qdisc_add_clsact, qdisc_detach_program},
    },
    test_helpers::NetNsGuard,
};
use aya_obj::generated::{TC_H_INGRESS, TC_H_MAJ_MASK, TCA_KIND, tcmsg};
use libc::{nlattr, nlmsgerr, nlmsghdr};
use nix::sys::socket::{self, AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType};
use rstest::rstest;

use crate::TCX;

/// Verify that `classid` set on the initial netlink attach is preserved when
/// the program is later replaced via [`SchedClassifier::attach_to_link`].
///
/// `cls_bpf_change` allocates a fresh `cls_bpf_prog` on every netlink replace
/// and only sets `prog->res.classid` if the request carries `TCA_BPF_CLASSID`;
/// without preservation in [`NlOptions::classid`] the binding would be
/// silently cleared on program replacement.
#[test_log::test]
fn netlink_attach_to_link_preserves_classid() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let classid = TcHandle::new(1, 1);

    let link_id = prog
        .attach(
            c"lo",
            TcAttach::Netlink {
                parent: TcAttachType::Ingress.into(),
                options: NlOptions {
                    classid: Some(classid),
                    ..Default::default()
                },
            },
        )
        .unwrap();

    let link = prog.take_link(link_id).unwrap();
    assert_eq!(link.parent().unwrap(), TcHandle::new(0xffff, 0xfff2));
    assert_eq!(link.classid().unwrap(), Some(classid));

    let new_link_id = prog.attach_to_link(link).unwrap();
    let new_link = prog.take_link(new_link_id).unwrap();
    assert_eq!(new_link.parent().unwrap(), TcHandle::new(0xffff, 0xfff2));
    assert_eq!(new_link.classid().unwrap(), Some(classid));
}

/// Verify that [`TcHandle::AUTO_ASSIGN`] triggers kernel allocation: the
/// handle reported after attach must differ from the sentinel.
#[test_log::test]
fn netlink_attach_auto_assigns_handle() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let link_id = prog
        .attach(
            c"lo",
            TcAttach::Netlink {
                parent: TcAttachType::Ingress.into(),
                options: NlOptions::default(),
            },
        )
        .unwrap();

    let link = prog.take_link(link_id).unwrap();
    assert_ne!(link.handle().unwrap(), TcHandle::AUTO_ASSIGN);
}

/// Verify that an explicit [`TcHandle`] is preserved across netlink attach.
#[test_log::test]
fn netlink_attach_preserves_explicit_handle() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let handle = TcHandle::new(1, 0xfffe);

    let link_id = prog
        .attach(
            c"lo",
            TcAttach::Netlink {
                parent: TcAttachType::Ingress.into(),
                options: NlOptions {
                    handle,
                    ..Default::default()
                },
            },
        )
        .unwrap();

    let link = prog.take_link(link_id).unwrap();
    assert_eq!(link.handle().unwrap(), handle);
}

// The kernel's NLA_NUL_STRING limit excludes the trailing NUL. Adjacent lengths
// also exercise the padding between TCA_BPF_NAME and TCA_BPF_FLAGS.
#[rstest]
#[case::unaligned(254, true)]
#[case::aligned(255, true)]
#[case::maximum(256, true)]
#[case::too_long(257, false)]
#[test_log::test]
fn netlink_program_name(#[case] len: usize, #[case] valid: bool) {
    let _netns = NetNsGuard::new().unwrap();
    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let name = "a".repeat(len);
    let mut prog =
        SchedClassifier::from_program_info(prog.info().unwrap(), name.clone().into()).unwrap();
    let result = prog.attach(
        c"lo",
        TcAttach::Netlink {
            parent: TcAttachType::Ingress.into(),
            options: NlOptions {
                classid: Some(TcHandle::new(1, 1)),
                ..Default::default()
            },
        },
    );
    if valid {
        let _link = prog.take_link(result.unwrap()).unwrap();
        // Looking up the full name verifies that the kernel received it intact.
        qdisc_detach_program(c"lo", TcHandle::new(0xffff, 0xfff2), &name).unwrap();
    } else {
        assert_matches!(result, Err(ProgramError::TcError(TcError::NetlinkError(err))) => {
            assert_eq!(err.to_string(), "program name exceeds CLS_BPF_NAME_LEN");
        });
    }
}

/// Verify that adding a clsact qdisc twice returns
/// [`TcError::ClsactAlreadyAttached`], so that callers can share the qdisc with
/// other users of the interface.
#[test_log::test]
fn qdisc_add_clsact_twice() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();
    assert_matches!(qdisc_add_clsact(c"lo"), Err(TcError::ClsactAlreadyAttached));
}

/// Verify that an ingress qdisc is not mistaken for a clsact qdisc. Both use the
/// same parent and handle, so the kernel returns `EEXIST` for either, but only
/// callers that don't need an egress hook can use an ingress qdisc.
#[test_log::test]
fn qdisc_add_clsact_with_ingress() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_ingress_to_loopback();
    assert_matches!(
        qdisc_add_clsact(c"lo"),
        Err(TcError::IngressAlreadyAttached)
    );
}

/// Aya only adds clsact qdiscs, so send the request for an ingress qdisc here.
fn qdisc_add_ingress_to_loopback() {
    #[repr(C)]
    struct Request {
        header: nlmsghdr,
        tc: tcmsg,
        kind: nlattr,
        kind_data: [u8; 8],
    }

    let request = Request {
        header: nlmsghdr {
            nlmsg_len: size_of::<Request>() as u32,
            nlmsg_type: libc::RTM_NEWQDISC,
            nlmsg_flags: (libc::NLM_F_REQUEST
                | libc::NLM_F_ACK
                | libc::NLM_F_CREATE
                | libc::NLM_F_EXCL) as u16,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        },
        tc: tcmsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm__pad1: 0,
            tcm__pad2: 0,
            // Linux assigns index 1 to loopback in every new network namespace.
            tcm_ifindex: 1,
            tcm_handle: TC_H_INGRESS & TC_H_MAJ_MASK,
            tcm_parent: TC_H_INGRESS,
            tcm_info: 0,
        },
        kind: nlattr {
            nla_len: (size_of::<nlattr>() + size_of::<[u8; 8]>()) as u16,
            nla_type: TCA_KIND as u16,
        },
        kind_data: *b"ingress\0",
    };
    // SAFETY: Request consists of integers and has no padding.
    let request: [u8; size_of::<Request>()] = unsafe { mem::transmute(request) };

    let sock = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .unwrap();
    let sent = socket::send(sock.as_raw_fd(), &request, MsgFlags::empty()).unwrap();
    assert_eq!(sent, request.len());

    let mut reply = [0u8; 4096];
    let len = socket::recv(sock.as_raw_fd(), &mut reply, MsgFlags::empty()).unwrap();
    let ack = &reply[size_of::<nlmsghdr>()..len];
    assert!(ack.len() >= size_of::<nlmsgerr>());
    // SAFETY: the length was checked, and nlmsgerr accepts any bit pattern.
    let ack: nlmsgerr = unsafe { ack.as_ptr().cast::<nlmsgerr>().read_unaligned() };
    assert_eq!(ack.error, 0, "{}", io::Error::from_raw_os_error(-ack.error));
}
