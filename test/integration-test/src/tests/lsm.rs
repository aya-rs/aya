use assert_matches::assert_matches;
use aya::{
    Ebpf,
    maps::Array,
    programs::{Lsm, LsmCgroup, ProgramError},
    test_helpers::Cgroup,
    util::KernelVersion,
};

use super::is_bpf_lsm_active;

macro_rules! expect_permission_denied {
    ($result:expr) => {
        let result = $result;
        if !is_bpf_lsm_active() {
            assert_matches!(result, Ok(_));
        } else {
            assert_matches!(result, Err(e) => assert_eq!(
                e.kind(), std::io::ErrorKind::PermissionDenied)
            );
        }
    };
}

#[test]
fn lsm() {
    let Some(btf) = super::kernel_btf() else {
        return;
    };

    let mut bpf: Ebpf = Ebpf::load(crate::TEST).unwrap();
    let mut target_tgid = Array::try_from(bpf.map_mut("LSM_TARGET_TGID").unwrap()).unwrap();
    target_tgid.set(0, &std::process::id(), 0).unwrap();
    let prog = bpf.program_mut("test_lsm").unwrap();
    let prog: &mut Lsm = prog.try_into().unwrap();
    let Some(loaded) =
        super::lsm_load_or_expect_no_hook(prog.load("socket_bind", btf), "socket_bind")
    else {
        return;
    };
    loaded.unwrap();

    assert_matches!(std::net::TcpListener::bind("127.0.0.1:0"), Ok(_));

    let Some(link_id) =
        super::attach_or_expect_no_trampoline(prog.attach(), "bpf_raw_tracepoint_open")
    else {
        return;
    };

    expect_permission_denied!(std::net::TcpListener::bind("127.0.0.1:0"));

    prog.detach(link_id).unwrap();

    assert_matches!(std::net::TcpListener::bind("127.0.0.1:0"), Ok(_));
}

#[test]
fn lsm_cgroup() {
    let Some(btf) = super::kernel_btf() else {
        return;
    };
    let mut bpf: Ebpf = Ebpf::load(crate::TEST).unwrap();
    let prog = bpf.program_mut("test_lsm_cgroup").unwrap();
    let prog: &mut LsmCgroup = prog.try_into().unwrap();
    let Some(loaded) =
        super::lsm_load_or_expect_no_hook(prog.load("socket_bind", btf), "socket_bind")
    else {
        return;
    };
    // BPF_LSM_CGROUP was added in 6.0 [1]. Older verifiers reject the unknown
    // attach type before checking any instruction [2], and then log only their
    // statistics [3].
    //
    // [1]: https://github.com/torvalds/linux/commit/69fd337a9
    // [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L13474-L13476
    // [3]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L13241-L13245
    let Some(()) = super::ok_or_expect_before(loaded, KernelVersion::new(6, 0, 0), |error| {
        assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
            let log = verifier_log.as_ref();
            assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{log}");
            assert!(
                log.lines().any(|line| line.starts_with("processed 0 insns ")),
                "{log}"
            );
        });
    }) else {
        return;
    };

    assert_matches!(std::net::TcpListener::bind("127.0.0.1:0"), Ok(_));

    let pid = std::process::id();
    let root = Cgroup::root().unwrap();
    let cgroup = root.create_child("aya-test-lsm-cgroup").unwrap();

    let Some(link_id) =
        super::attach_or_expect_no_trampoline(prog.attach(cgroup.fd().unwrap()), "bpf_link_create")
    else {
        return;
    };

    let cgroup = cgroup.into_cgroup();

    cgroup.write_pid(pid).unwrap();

    expect_permission_denied!(std::net::TcpListener::bind("127.0.0.1:0"));

    root.write_pid(pid).unwrap();

    assert_matches!(std::net::TcpListener::bind("127.0.0.1:0"), Ok(_));

    cgroup.write_pid(pid).unwrap();

    expect_permission_denied!(std::net::TcpListener::bind("127.0.0.1:0"));

    prog.detach(link_id).unwrap();

    assert_matches!(std::net::TcpListener::bind("127.0.0.1:0"), Ok(_));
}
