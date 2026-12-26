use std::{net::UdpSocket, time::Duration};

use assert_matches::assert_matches;
use aya::{
    Ebpf,
    maps::Array,
    programs::{
        LinkOrder, Program, ProgramError, ProgramId, SchedClassifier, TcAttach, TcAttachType,
        tc::{NlOptions, SchedClassifierLinkId, qdisc_add_clsact},
    },
    sys::SyscallError,
    test_helpers::NetNsGuard,
    util::KernelVersion,
};
use rstest::rstest;

/// Attaches `prog` to the ingress of `lo` through TCX, or returns `None` after
/// asserting that the kernel predates TCX: 6.6 added its attach types, which
/// older kernels reject as unknown [1].
///
/// [1]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/bpf/syscall.c#L4553-L4558
pub(super) fn attach_tcx_ingress(
    prog: &mut SchedClassifier,
    order: LinkOrder,
) -> Option<SchedClassifierLinkId> {
    super::ok_or_expect_before(
        prog.attach(
            c"lo",
            TcAttach::Tcx {
                attach_type: TcAttachType::Ingress,
                order,
            },
        ),
        KernelVersion::new(6, 6, 0),
        |error| {
            assert_matches!(error, ProgramError::SyscallError(SyscallError { call, io_error }) => {
                assert_eq!(call, "bpf_mprog_attach");
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{io_error}");
            });
        },
    )
}

#[rstest]
#[case::auto_ingress(TcAttach::Auto(TcAttachType::Ingress), Some(TcAttachType::Ingress))]
#[case::auto_egress(TcAttach::Auto(TcAttachType::Egress), Some(TcAttachType::Egress))]
#[case::netlink_ingress(TcAttach::Netlink {
    parent: TcAttachType::Ingress.into(),
    options: NlOptions::default(),
}, None)]
#[case::netlink_egress(TcAttach::Netlink {
    parent: TcAttachType::Egress.into(),
    options: NlOptions::default(),
}, None)]
#[test_attr(test_log::test)]
fn tc_attach(#[case] attach: TcAttach, #[case] expected_tcx: Option<TcAttachType>) {
    let _netns = NetNsGuard::new().unwrap();
    qdisc_add_clsact(c"lo").unwrap();

    let mut ebpf = Ebpf::load(crate::TCX).unwrap();
    let mut seen: Array<_, u32> = ebpf.take_map("SEEN").unwrap().try_into().unwrap();
    let prog: &mut SchedClassifier = ebpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();
    let link = prog.attach(c"lo", attach).unwrap();
    if KernelVersion::current().unwrap() >= KernelVersion::new(6, 6, 0) {
        for query_type in [TcAttachType::Ingress, TcAttachType::Egress] {
            let (_, programs) = SchedClassifier::query_tcx(c"lo", query_type).unwrap();
            if expected_tcx == Some(query_type) {
                assert_matches!(
                    programs.as_slice(),
                    [program] => assert_eq!(program.id(), prog.info().unwrap().id())
                );
            } else {
                assert!(programs.is_empty());
            }
        }
    }

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let round_trip = || {
        const PAYLOAD: &[u8] = b"hello tc";
        assert_eq!(socket.send_to(PAYLOAD, addr).unwrap(), PAYLOAD.len());
        let mut buf = [0; PAYLOAD.len() + 1];
        // Receiving the datagram ensures both TC hooks have finished before
        // inspecting the map, including when checking that detach took effect.
        let len = socket.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], PAYLOAD);
    };

    round_trip();
    assert_eq!(seen.get(&0, 0).unwrap(), 1);

    prog.detach(link).unwrap();
    seen.set(0, &0, 0).unwrap();
    round_trip();
    assert_eq!(seen.get(&0, 0).unwrap(), 0);
}

#[test_log::test]
fn tcx_attach_does_not_fall_back_to_netlink() {
    let _netns = NetNsGuard::new().unwrap();
    // Install clsact so netlink can attach this program even while it has a
    // TCX link. An incorrect fallback would then turn the expected TCX error
    // into success, failing the assertion below.
    qdisc_add_clsact(c"lo").unwrap();

    let mut ebpf = Ebpf::load(crate::TCX).unwrap();
    let prog: &mut SchedClassifier = ebpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    // Kernels without TCX must return its error too.
    let Some(_link_id) = attach_tcx_ingress(prog, LinkOrder::default()) else {
        return;
    };
    // TCX rejects duplicate program IDs on the same interface and hook [1].
    // `prog` retains the link even though we discard the returned ID.
    //
    // [1]: https://github.com/torvalds/linux/blob/ffc253263/kernel/bpf/mprog.c#L240-L243
    assert_matches!(
        prog.attach(
            c"lo",
            TcAttach::Tcx {
                attach_type: TcAttachType::Ingress,
                order: LinkOrder::default(),
            },
        ),
        Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
            assert_eq!(call, "bpf_mprog_attach");
            assert_eq!(io_error.raw_os_error(), Some(libc::EEXIST), "{io_error}");
        }
    );
}

#[test_log::test]
fn tcx_link_order() {
    let _netns = NetNsGuard::new().unwrap();

    // TCX doesn't allow the same program ID to be attached multiple times to the
    // same interface and direction, so each link needs its own program.
    let load = || {
        let mut ebpf = Ebpf::load(crate::TCX).unwrap();
        let mut prog = assert_matches!(
            ebpf.take_program("tcx_next"),
            Some(Program::SchedClassifier(prog)) => prog
        );
        prog.load().unwrap();
        prog
    };
    let attach = |order| {
        let mut prog = load();
        let link_id = attach_tcx_ingress(&mut prog, order).unwrap();
        (prog, link_id)
    };

    // The programs own their links, so only `last`, whose link is used below,
    // needs its ID.
    let mut default = load();
    let Some(_link_id) = attach_tcx_ingress(&mut default, LinkOrder::default()) else {
        return;
    };

    let (first, _) = attach(LinkOrder::first());
    let (mut last, last_link_id) = attach(LinkOrder::last());

    let last_link = last.take_link(last_link_id).unwrap();

    let (before_last, _) = attach(LinkOrder::before_link(&last_link).unwrap());
    let (after_last, _) = attach(LinkOrder::after_link(&last_link).unwrap());

    let (before_default, _) = attach(LinkOrder::before_program(&default).unwrap());
    let (after_default, _) = attach(LinkOrder::after_program(&default).unwrap());

    let first_id = || unsafe { ProgramId::new(first.info().unwrap().id()) };
    let (before_first, _) = attach(LinkOrder::before_program_id(first_id()));
    let (after_first, _) = attach(LinkOrder::after_program_id(first_id()));

    let expected_order = [
        &before_first,
        &first,
        &after_first,
        &before_default,
        &default,
        &after_default,
        &before_last,
        &last,
        &after_last,
    ]
    .iter()
    .map(|program| program.info().unwrap().id())
    .collect::<Vec<_>>();

    let (revision, got_order) = SchedClassifier::query_tcx(c"lo", TcAttachType::Ingress).unwrap();
    assert_eq!(revision, (expected_order.len() + 1) as u64);
    assert_eq!(
        got_order
            .iter()
            .map(aya::programs::ProgramInfo::id)
            .collect::<Vec<_>>(),
        expected_order
    );
}
