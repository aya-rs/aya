use std::{sync::Barrier, thread};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader, TestRunOptions,
    maps::{Array, MapError},
    programs::{TestRun as _, Xdp},
    sys::SyscallError,
};
use libbpf_rs::libbpf_sys::{XDP_DROP, XDP_PASS};
use rstest::rstest;

#[rstest]
#[case::map_spin_lock("map_lock")]
#[case::atomic_add("atomic_add")]
#[test_attr(test_log::test)]
fn concurrent_increments(#[case] program: &str) {
    const INITIAL: u64 = 42;
    // Our integration tests run with multiple CPUs in CI. Two threads
    // are enough to give this test a chance to catch lost updates.
    const THREADS: usize = 2;
    const RUNS_PER_THREAD: u32 = 1_000;

    let mut bpf = EbpfLoader::new()
        .override_global("PACKETS", &INITIAL, true)
        .load(crate::GLOBAL)
        .unwrap();
    let prog: &mut Xdp = bpf.program_mut(program).unwrap().try_into().unwrap();
    prog.load(None).unwrap();

    let start = Barrier::new(THREADS);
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
        // Use the test thread as one of the two workers. When we spawned both
        // in a loop under a memory limit, the second spawn failed. The scope
        // waited for the first worker to exit, but that worker was waiting
        // for the second at the barrier.
        scope.spawn(run);
        run();
    });

    let packets: Array<_, u64> = bpf.map(".bss.packets").unwrap().try_into().unwrap();
    let expected = INITIAL + THREADS as u64 * u64::from(RUNS_PER_THREAD);
    assert_eq!(packets.get(&0, 0).unwrap(), expected);
}

#[test_log::test]
fn userspace_updates_global() {
    let mut bpf = Ebpf::load(crate::GLOBAL).unwrap();
    // ACTION is the only writable global with a nonzero initializer.
    let mut action: Array<_, u32> = bpf.take_map(".data").unwrap().try_into().unwrap();
    let prog: &mut Xdp = bpf.program_mut("read_action").unwrap().try_into().unwrap();
    prog.load(None).unwrap();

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

#[test_log::test]
fn userspace_cannot_update_read_only_global() {
    let mut bpf = EbpfLoader::new()
        .override_global("READ_ONLY_ACTION", &XDP_DROP, true)
        .load(crate::GLOBAL)
        .unwrap();

    let mut action: Array<_, u32> = bpf.map_mut(".rodata").unwrap().try_into().unwrap();
    assert_eq!(action.get(&0, 0).unwrap(), XDP_DROP);

    // Aya calls BPF_MAP_FREEZE after initializing .rodata, so the kernel
    // rejects subsequent writes from userspace.
    assert_matches!(
        action.set(0, &XDP_PASS, 0),
        Err(MapError::SyscallError(SyscallError { call, io_error })) => {
            assert_eq!(call, "bpf_map_update_elem");
            assert_eq!(io_error.raw_os_error(), Some(libc::EPERM));
        }
    );
}
