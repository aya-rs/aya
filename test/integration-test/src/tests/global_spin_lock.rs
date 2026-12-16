use std::{sync::Barrier, thread};

use aya::{
    EbpfLoader, TestRunOptions,
    maps::Array,
    programs::{ProgramError, TestRun as _, Xdp},
};

#[test_log::test]
fn map_spin_lock() {
    check_counter("map_lock").unwrap();
}

fn check_counter(program: &str) -> Result<(), ProgramError> {
    const INITIAL: u64 = 42;
    const RUNS_PER_THREAD: u32 = 1_000;

    let mut bpf = EbpfLoader::new()
        .override_global("PACKETS", &INITIAL, true)
        .load(crate::GLOBAL_SPIN_LOCK)
        .unwrap();
    let prog: &mut Xdp = bpf.program_mut(program).unwrap().try_into().unwrap();
    prog.load()?;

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
    Ok(())
}
