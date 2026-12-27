use std::ffi::CString;

use assert_matches::assert_matches;
use aya::{
    Ebpf,
    programs::{
        ProgramError, SchedClassifier, TcAttach, TcAttachType,
        tc::{NlOptions, TcError, TcHandle, qdisc_add_clsact, qdisc_detach_program},
    },
    test_helpers::NetNsGuard,
};
use rstest::rstest;

use crate::{TCX, TEST_RUN};

/// Verify that `classid` and `name` set on the initial netlink attach are
/// preserved when the program is later replaced via
/// [`SchedClassifier::attach_to_link`].
///
/// `cls_bpf_change` allocates a fresh `cls_bpf_prog` on every netlink replace
/// and only sets `prog->res.classid` and `prog->bpf_name` if the request carries
/// `TCA_BPF_CLASSID` and `TCA_BPF_NAME`; without preservation in [`NlOptions`]
/// they would silently change on program replacement.
#[test_log::test]
fn netlink_attach_to_link_preserves_options() {
    let netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let classid = TcHandle::new(1, 1);
    let name = c"filter";

    let link_id = prog
        .attach(
            c"lo",
            TcAttach::Netlink {
                parent: TcAttachType::Ingress.into(),
                options: NlOptions {
                    classid: Some(classid),
                    name: Some(name.into()),
                    ..Default::default()
                },
            },
        )
        .unwrap();

    let link = prog.take_link(link_id).unwrap();
    assert_eq!(link.parent().unwrap(), TcHandle::new(0xffff, 0xfff2));
    assert_eq!(link.classid().unwrap(), Some(classid));
    assert_eq!(link.options().unwrap().name.as_deref(), Some(name));

    let new_link_id = prog.attach_to_link(link).unwrap();
    let new_link = prog.take_link(new_link_id).unwrap();
    assert_eq!(new_link.parent().unwrap(), TcHandle::new(0xffff, 0xfff2));
    assert_eq!(new_link.classid().unwrap(), Some(classid));
    assert_eq!(new_link.options().unwrap().name.as_deref(), Some(name));
    assert_eq!(
        netns
            .loopback_filter_classid(TcAttachType::Ingress.into(), name)
            .unwrap(),
        Some(classid)
    );
    // Looking up the name verifies that the kernel still has it.
    qdisc_detach_program(c"lo", TcAttachType::Ingress.into(), name).unwrap();
}

/// Verify that a filter named after its program keeps that name when the
/// replacement was reopened from the kernel, which truncates program names.
#[test_log::test]
fn netlink_attach_to_link_preserves_default_name() {
    let _netns = NetNsGuard::new().unwrap();

    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TEST_RUN).unwrap();
    let prog: &mut SchedClassifier = bpf
        .program_mut("test_change_tail_grow")
        .unwrap()
        .try_into()
        .unwrap();
    let name = c"test_change_tail_grow";
    prog.load().unwrap();
    let info = prog.info().unwrap();
    assert_ne!(info.name(), name.to_bytes());
    let mut replacement = SchedClassifier::from_program_info(info).unwrap();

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
    assert_eq!(link.options().unwrap().name.as_deref(), Some(name));

    let link_id = replacement.attach_to_link(link).unwrap();
    let link = replacement.take_link(link_id).unwrap();
    assert_eq!(link.options().unwrap().name.as_deref(), Some(name));
    // Looking up the name verifies that the kernel still has it.
    qdisc_detach_program(c"lo", TcAttachType::Ingress.into(), name).unwrap();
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
fn netlink_filter_name(#[case] len: usize, #[case] valid: bool) {
    let _netns = NetNsGuard::new().unwrap();
    qdisc_add_clsact(c"lo").unwrap();

    let mut bpf = Ebpf::load(TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut("tcx_next").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let name = CString::new("a".repeat(len)).unwrap();
    let result = prog.attach(
        c"lo",
        TcAttach::Netlink {
            parent: TcAttachType::Ingress.into(),
            options: NlOptions {
                classid: Some(TcHandle::new(1, 1)),
                name: Some(name.clone().into()),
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
            assert_eq!(err.to_string(), "filter name exceeds CLS_BPF_NAME_LEN");
        });
    }
}
