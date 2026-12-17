use std::io::BufRead as _;

use aya::{Ebpf, programs::Iter, util::KernelVersion};

#[test_log::test]
fn iter_task() {
    // The program reads its context through CO-RE relocations.
    let loaded = Ebpf::load(crate::ITER_TASK);
    let Some(btf) = super::kernel_btf() else {
        super::assert_missing_vmlinux_btf_on_load(loaded.unwrap_err());
        return;
    };
    let mut ebpf = loaded.unwrap();
    let prog: &mut Iter = ebpf.program_mut("iter_task").unwrap().try_into().unwrap();
    // https://github.com/torvalds/linux/commit/eaaacd239
    let Some(()) = super::load_or_expect_no_target(
        prog.load("task", btf),
        KernelVersion::new(5, 8, 0),
        "bpf_iter_task",
    ) else {
        return;
    };

    let link_id = prog.attach().unwrap();
    let link = prog.take_link(link_id).unwrap();
    let file = link.into_file().unwrap();
    let reader = std::io::BufReader::new(file);

    let mut lines = reader.lines();
    let line_title = lines.next().unwrap().unwrap();
    let line_init = lines.next().unwrap().unwrap();

    assert_eq!(line_title, "tgid     pid      name");
    let expected_values = ["1        1        init", "1        1        systemd"];
    assert!(
        expected_values.contains(&line_init.as_str()),
        "Unexpected line_init value: '{line_init}', expected one of: {expected_values:?}"
    );
}
