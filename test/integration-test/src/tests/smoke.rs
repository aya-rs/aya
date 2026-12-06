use std::borrow::Cow;

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader,
    programs::{Extension, TracePoint, Xdp, XdpMode, tc},
    test_helpers::NetNsGuard,
    util::KernelVersion,
};
use aya_obj::Object;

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
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(5, 18, 0) {
        eprintln!(
            "skipping test on kernel {kernel_version:?}, support for BPF_F_XDP_HAS_FRAGS was added in 5.18.0; see https://github.com/torvalds/linux/commit/c2f2cdbef"
        );
        return;
    }

    let _netns = NetNsGuard::new().unwrap();

    let mut bpf = Ebpf::load(crate::PASS).unwrap();
    let dispatcher: &mut Xdp<'_> = bpf.program_mut("pass").unwrap().try_into().unwrap();
    dispatcher.load().unwrap();
    dispatcher.attach(c"lo", XdpMode::default()).unwrap();
}

#[test_log::test]
fn two_progs() {
    let mut bpf = Ebpf::load(crate::TWO_PROGS).unwrap();

    let prog_one: &mut TracePoint<'_> = bpf
        .program_mut("test_tracepoint_one")
        .unwrap()
        .try_into()
        .unwrap();

    prog_one.load().unwrap();
    prog_one.attach("sched", "sched_switch").unwrap();

    let prog_two: &mut TracePoint<'_> = bpf
        .program_mut("test_tracepoint_two")
        .unwrap()
        .try_into()
        .unwrap();
    prog_two.load().unwrap();
    prog_two.attach("sched", "sched_switch").unwrap();
}

#[test_log::test]
fn program_license_ownership() {
    let mut bpf = {
        let bytes = crate::MAIN.to_vec();
        let obj = Object::parse(&bytes).unwrap();
        let license = assert_matches!(obj.license, Cow::Borrowed(license) => license);
        assert_eq!(license, c"GPL");
        let program = &obj.programs["xdp_pass"];
        let program_license = assert_matches!(program.license, Cow::Borrowed(license) => license);
        assert!(std::ptr::eq(license, program_license));

        Ebpf::load_owned(&bytes).unwrap()
    };
    let program: &mut Xdp<'_> = bpf.program_mut("xdp_pass").unwrap().try_into().unwrap();
    program.load().unwrap();
}

#[test_log::test]
fn extension() {
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(5, 9, 0) {
        eprintln!("skipping test on kernel {kernel_version:?}, XDP uses netlink");
        return;
    }

    let _netns = NetNsGuard::new().unwrap();

    let mut bpf = Ebpf::load(crate::MAIN).unwrap();
    let pass: &mut Xdp<'_> = bpf.program_mut("xdp_pass").unwrap().try_into().unwrap();
    pass.load().unwrap();
    pass.attach(c"lo", XdpMode::default()).unwrap();

    let mut bpf = EbpfLoader::new()
        .extension("xdp_drop")
        .load(crate::EXT)
        .unwrap();
    let drop_: &mut Extension<'_> = bpf.program_mut("xdp_drop").unwrap().try_into().unwrap();
    drop_
        .load(pass.fd().unwrap().try_clone().unwrap(), "xdp_pass")
        .unwrap();
}
