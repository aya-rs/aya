use assert_matches::assert_matches;
use aya::{
    Ebpf,
    maps::{CgrpStorage, MapError, MapType},
    programs::BtfTracePoint,
    test_helpers::Cgroup,
};
use integration_common::local_storage::SENTINEL;
use test_log::test;

#[test]
fn cgrp_storage() {
    let missing = super::unsupported_map_names([(MapType::CgrpStorage, &["CGRP_STORAGE"][..])]);
    let Some(mut bpf) =
        super::map_load_or_expect_unsupported(Ebpf::load(crate::CGRP_STORAGE), &missing)
    else {
        return;
    };

    let Some(btf) = super::kernel_btf() else {
        return;
    };
    let prog: &mut BtfTracePoint = bpf
        .program_mut("cgrp_storage_test")
        .unwrap()
        .try_into()
        .unwrap();
    // Unlike fentry/fexit, tp_btf attaches through a raw tracepoint link rather than a BPF
    // trampoline, so it does not depend on `ProgramType::Tracing` attach support.
    // https://github.com/torvalds/linux/blob/ffc253263/kernel/bpf/syscall.c#L3581-L3595
    prog.load("cgroup_mkdir", &btf).unwrap();
    prog.attach().unwrap();

    // Creating a cgroup fires `cgroup_mkdir`, populating its storage.
    let root = Cgroup::root().unwrap();
    let cgroup = root.create_child("aya-test-cgrp-storage").unwrap();
    let cgroup_fd = cgroup.fd().unwrap();

    let mut storage =
        CgrpStorage::<_, u64>::try_from(bpf.map_mut("CGRP_STORAGE").unwrap()).unwrap();
    assert_matches!(storage.get(&cgroup_fd, 0), Ok(value) => {
        assert_eq!(value, SENTINEL);
    });
    storage.remove(&cgroup_fd).unwrap();
    assert_matches!(storage.get(&cgroup_fd, 0), Err(MapError::KeyNotFound));
}
