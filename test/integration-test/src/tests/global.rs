use std::{sync::Barrier, thread};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader, TestRunOptions,
    maps::{Array, IterableMap as _, MapError},
    programs::{ProgramError, TestRun as _, Xdp},
    sys::SyscallError,
    util::KernelVersion,
};
use aya_obj::generated::BPF_F_RDONLY_PROG;
use libbpf_rs::libbpf_sys::{XDP_DROP, XDP_PASS};
use rstest::rstest;

const INITIAL_PACKETS: u64 = 42;

fn load_packets_ebpf() -> Ebpf {
    EbpfLoader::new()
        .override_global("PACKETS", &INITIAL_PACKETS, true)
        .load(crate::GLOBAL)
        .unwrap()
}

fn check_concurrent_increments(bpf: &mut Ebpf, program: &str) {
    // Our integration tests run with multiple CPUs in CI. Two threads
    // are enough to give this test a chance to catch lost updates.
    const THREADS: usize = 2;
    const RUNS_PER_THREAD: u32 = 1_000;

    let prog: &mut Xdp = bpf.program_mut(program).unwrap().try_into().unwrap();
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
        // Use the test thread as one worker. Under a memory limit, spawning
        // a second thread failed and left the first waiting at the barrier.
        for _ in 1..THREADS {
            scope.spawn(run);
        }
        run();
    });

    let packets: Array<_, u64> = bpf.map(".bss.packets").unwrap().try_into().unwrap();
    let expected = INITIAL_PACKETS + THREADS as u64 * u64::from(RUNS_PER_THREAD);
    assert_eq!(packets.get(&0, 0).unwrap(), expected);
}

#[rstest]
#[case::map_spin_lock("map_lock")]
#[case::atomic_add("atomic_add")]
#[test_attr(test_log::test)]
fn concurrent_increments(#[case] program: &str) {
    let mut bpf = load_packets_ebpf();
    let prog: &mut Xdp = bpf.program_mut(program).unwrap().try_into().unwrap();
    prog.load(None).unwrap();

    check_concurrent_increments(&mut bpf, program);
}

#[test_log::test]
fn global_spin_lock() {
    let mut bpf = load_packets_ebpf();
    let prog: &mut Xdp = bpf.program_mut("global_lock").unwrap().try_into().unwrap();
    if let Err(err) = prog.load(None) {
        let kernel_version = KernelVersion::current().unwrap();
        let expected = if kernel_version < KernelVersion::new(5, 15, 0) {
            // The kernel only looked for a lock in a struct, not in a DATASEC.
            // https://github.com/torvalds/linux/commit/68134668c
            "map '.bss' is not a struct type or bpf_spin_lock is mangled"
        } else if kernel_version < KernelVersion::new(6, 2, 0) {
            // Each load of the lock's address got its own register id, so
            // unlocking looked like unlocking a different lock.
            // https://github.com/torvalds/linux/commit/d0d78c1df
            "bpf_spin_unlock of different lock"
        } else {
            panic!("unexpected error loading program: {err:?}");
        };

        assert_matches!(err, ProgramError::LoadError { verifier_log, .. } => {
            assert!(
                verifier_log.to_string().contains(expected),
                "expected {expected:?} in verifier log: {verifier_log}"
            );
        });
        return;
    }

    check_concurrent_increments(&mut bpf, "global_lock");
}

#[test_log::test]
fn rodata_spin_lock_template() {
    let mut bpf = Ebpf::load(crate::GLOBAL).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("rodata_template")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load(None).unwrap();

    let result = prog
        .test_run(TestRunOptions {
            data_in: Some(&[0; 64]),
            ..TestRunOptions::default()
        })
        .unwrap();
    assert_eq!(result.return_value, XDP_PASS);

    // INITIAL_COUNTER.packets in `.rodata.template` is 42; PACKETS starts at 0.
    let packets: Array<_, u64> = bpf.map(".bss.packets").unwrap().try_into().unwrap();
    assert_eq!(packets.get(&0, 0).unwrap(), 43);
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
fn read_only_global() {
    let mut bpf = EbpfLoader::new()
        .override_global("READ_ONLY_ACTION", &XDP_DROP, true)
        .load(crate::GLOBAL)
        .unwrap();

    let mut action: Array<_, u32> = bpf.map_mut(".rodata").unwrap().try_into().unwrap();
    assert_eq!(action.get(&0, 0).unwrap(), XDP_DROP);
    let flags = action.map().info().unwrap().map_flags();
    assert_ne!(flags & BPF_F_RDONLY_PROG, 0);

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
