use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader,
    programs::{Extension, Program, ProgramError, TracePoint, Xdp, XdpMode, tc},
    test_helpers::NetNsGuard,
    util::KernelVersion,
};

#[test_log::test]
fn modprobe() {
    // This very simple looking test is actually quite complex.
    // The call to tc::qdisc_add_clsact() causes the linux kernel to call into
    // `__request_module()`, which via the usermodehelper calls out into the
    // `/sbin/modprobe` to load the required kernel module.
    // In order for this test to pass, all of that machinery must work
    // correctly within the test environment.
    let _netns = NetNsGuard::new().unwrap();

    tc::qdisc_add_clsact(c"lo").unwrap();
}

#[test_log::test]
fn xdp() {
    let mut bpf = Ebpf::load(crate::PASS).unwrap();
    let dispatcher: &mut Xdp = bpf.program_mut("pass").unwrap().try_into().unwrap();
    // The dispatcher sets BPF_F_XDP_HAS_FRAGS, which was added in 5.18 [1]. Older
    // kernels reject the unknown flag before they verify the program [2].
    //
    // [1]: https://github.com/torvalds/linux/commit/c2f2cdbef
    // [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L2176-L2181
    let Some(()) = super::ok_or_expect_before(
        dispatcher.load(None),
        KernelVersion::new(5, 18, 0),
        |error| {
            assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{io_error}; {verifier_log}");
                assert!(verifier_log.as_ref().is_empty(), "{verifier_log}");
            });
        },
    ) else {
        return;
    };

    let _netns = NetNsGuard::new().unwrap();
    dispatcher.attach(c"lo", XdpMode::default()).unwrap();
}

#[test_log::test]
fn two_progs() {
    let mut bpf = Ebpf::load(crate::TWO_PROGS).unwrap();

    let prog_one: &mut TracePoint = bpf
        .program_mut("test_tracepoint_one")
        .unwrap()
        .try_into()
        .unwrap();

    prog_one.load().unwrap();
    prog_one.attach("sched", "sched_switch").unwrap();

    let prog_two: &mut TracePoint = bpf
        .program_mut("test_tracepoint_two")
        .unwrap()
        .try_into()
        .unwrap();
    prog_two.load().unwrap();
    prog_two.attach("sched", "sched_switch").unwrap();
}

#[test_log::test]
fn take_program() {
    let mut bpf = Ebpf::load(crate::TWO_PROGS).unwrap();
    let programs = ["test_tracepoint_one", "test_tracepoint_two"].map(|name| {
        let program = assert_matches!(
            bpf.take_program(name),
            Some(Program::TracePoint(program)) => program
        );
        assert_matches!(bpf.take_program(name), None);
        program
    });
    drop(bpf);

    for mut program in programs {
        program.load().unwrap();
    }
}

#[test_log::test]
fn extension() {
    let mut bpf = Ebpf::load(crate::MAIN).unwrap();
    let pass: &mut Xdp = bpf.program_mut("xdp_pass").unwrap().try_into().unwrap();
    pass.load(None).unwrap();

    let mut bpf = EbpfLoader::new()
        .extension("xdp_drop")
        .load(crate::EXT)
        .unwrap();
    let drop_: &mut Extension = bpf.program_mut("xdp_drop").unwrap().try_into().unwrap();
    let loaded = drop_.load(pass.fd().unwrap().try_clone().unwrap(), "xdp_pass");
    if super::vmlinux_btf_missing() {
        // Without vmlinux BTF the verifier can't type the context argument of
        // the target [1], so it marks the target's BTF unreliable [2] and
        // refuses to replace it [3].
        //
        // [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/btf.c#L4437-L4441
        // [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/btf.c#L5600-L5605
        // [3]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L13379-L13385
        super::assert_rejected_by_verifier(
            loaded.unwrap_err(),
            libc::EINVAL,
            &["Cannot replace static functions"],
        );
    } else {
        loaded.unwrap_or_else(|err| {
            panic!("{err:?}; extensions need net.core.bpf_jit_enable to be nonzero")
        });
    }
}
