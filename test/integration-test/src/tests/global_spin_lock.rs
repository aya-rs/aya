//! A `bpf_spin_lock` in a global variable: the map created for the variable's
//! data section has to carry the BTF that describes the lock.

use assert_matches::assert_matches;
use aya::{
    Ebpf, TestRunOptions,
    maps::Array,
    programs::{ProgramError, TestRun as _, Xdp},
    util::KernelVersion,
};

#[test_log::test]
fn global_spin_lock() {
    let mut bpf = Ebpf::load(crate::GLOBAL_SPIN_LOCK).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("count_packets")
        .unwrap()
        .try_into()
        .unwrap();
    let result = prog.load();

    // Without BTF every kernel refuses the program with "map '.bss' has to
    // have BTF in order to use bpf_spin_lock". With it, older kernels refuse
    // the program for reasons of their own.
    let kernel_version = KernelVersion::current().unwrap();
    let unsupported = if kernel_version < KernelVersion::new(5, 15, 0) {
        // The kernel only looked for a lock in a struct, not in a DATASEC:
        // https://github.com/torvalds/linux/commit/68134668c17f
        Some("map '.bss' is not a struct type or bpf_spin_lock is mangled")
    } else if kernel_version < KernelVersion::new(6, 2, 0) {
        // Each load of the lock's address got its own register id, so
        // unlocking looked like unlocking a different lock:
        // https://github.com/torvalds/linux/commit/d0d78c1df9b1
        Some("bpf_spin_unlock of different lock")
    } else {
        None
    };
    if let Some(expected) = unsupported {
        assert_matches!(
            result,
            Err(ProgramError::LoadError { verifier_log, .. })
                if verifier_log.to_string().contains(expected)
        );
        return;
    }
    result.unwrap();

    const RUNS: u32 = 3;
    let data_in = [0u8; 64];
    let opts = TestRunOptions {
        data_in: Some(&data_in),
        repeat: RUNS,
        ..TestRunOptions::default()
    };
    prog.test_run(opts).unwrap();

    let packets: Array<_, u64> = bpf.map(".data.packets").unwrap().try_into().unwrap();
    assert_eq!(packets.get(&0, 0).unwrap(), u64::from(RUNS));
}
