use std::{sync::Barrier, thread};

use aya::{
    Ebpf, EbpfLoader, TestRunOptions,
    maps::Array,
    programs::{TestRun as _, Xdp},
};
use libbpf_rs::libbpf_sys::{XDP_DROP, XDP_PASS};

#[test_log::test]
fn map_spin_lock() {
    const INITIAL: u64 = 42;
    const RUNS_PER_THREAD: u32 = 1_000;

    let mut bpf = EbpfLoader::new()
        .override_global("PACKETS", &INITIAL, true)
        .load(crate::GLOBAL_MUT)
        .unwrap();
    let prog: &mut Xdp = bpf.program_mut("map_lock").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let start = Barrier::new(2);
    let run = || {
        start.wait();
        prog.test_run(TestRunOptions {
            data_in: Some(&[0; 64]),
            repeat: RUNS_PER_THREAD,
            ..TestRunOptions::default()
        })
        .unwrap();
    };
    thread::scope(|scope| {
        // The test thread also calls run(), so we only need to spawn one worker.
        scope.spawn(run);
        run();
    });

    let packets: Array<_, u64> = bpf.map(".data.packets").unwrap().try_into().unwrap();
    let expected = INITIAL + 2 * u64::from(RUNS_PER_THREAD);
    assert_eq!(packets.get(&0, 0).unwrap(), expected);
}

#[test_log::test]
fn userspace_updates_global() {
    let mut bpf = Ebpf::load(crate::GLOBAL_MUT).unwrap();
    // GlobalMut keeps ACTION writable even though the eBPF program only reads it.
    // Its non-zero initializer places it in .data, where it is the only global.
    let mut action: Array<_, u32> = bpf.take_map(".data").unwrap().try_into().unwrap();
    let prog: &mut Xdp = bpf.program_mut("read_action").unwrap().try_into().unwrap();
    prog.load().unwrap();

    let run = || {
        prog.test_run(TestRunOptions {
            data_in: Some(&[0; 64]),
            ..TestRunOptions::default()
        })
        .unwrap()
        .return_value
    };
    assert_eq!(run(), XDP_PASS);
    action.set(0, &XDP_DROP, 0).unwrap();
    assert_eq!(run(), XDP_DROP);
}
