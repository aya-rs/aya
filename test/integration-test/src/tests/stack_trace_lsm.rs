use aya::{
    Ebpf,
    maps::{Array, MapType, StackTraceMap},
    programs::Lsm,
};
use integration_common::{Outcome, Status};
use rstest::rstest;

use super::{is_bpf_lsm_active, run_outcome};

#[rstest]
#[case::legacy("STACKS_LEGACY", "RESULT_LEGACY", "record_stackid_lsm_legacy")]
#[case::btf("STACKS", "RESULT", "record_stackid_lsm")]
#[test_attr(test_log::test)]
fn record_stackid_lsm(#[case] stacks_map: &str, #[case] result_map: &str, #[case] prog: &str) {
    // The object contains both maps, and their creation order is unspecified.
    let Some(mut bpf) = super::map_load_or_expect_unsupported(
        Ebpf::load(crate::STACK_TRACE_LSM),
        &[MapType::StackTrace],
    ) else {
        return;
    };

    let Some(btf) = super::kernel_btf() else {
        return;
    };
    {
        // The trigger below binds on this thread.
        // SAFETY: SYS_gettid takes no arguments and has no safety requirements.
        let tid = u32::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
        let mut target_tid: Array<_, u32> =
            Array::try_from(bpf.map_mut("TARGET_TID").unwrap()).unwrap();
        target_tid.set(0, &tid, 0).unwrap();
    }
    let lsm: &mut Lsm = bpf
        .program_mut(prog)
        .unwrap_or_else(|| panic!("missing program {prog}"))
        .try_into()
        .unwrap();
    let Some(loaded) =
        super::lsm_load_or_expect_no_hook(lsm.load("socket_bind", btf), "socket_bind")
    else {
        return;
    };
    loaded.unwrap();
    let Some(link_id) =
        super::attach_or_expect_no_trampoline(lsm.attach(), "bpf_raw_tracepoint_open")
    else {
        return;
    };

    let mut results = Array::<_, Outcome>::try_from(bpf.map_mut(result_map).unwrap()).unwrap();
    let result = run_outcome(&mut results, 0, || {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    });

    // Attach can succeed when the BPF LSM is inactive. The triggered operation must
    // then leave the result slot untouched instead of recording a stack.
    if is_bpf_lsm_active() {
        let stack_id = u32::try_from(result.unwrap()).unwrap();
        let stacks = StackTraceMap::try_from(bpf.map(stacks_map).unwrap()).unwrap();
        let trace = stacks
            .get(&stack_id, 0)
            .expect("stack_id not found in stack trace map");
        let frames = trace.frames();
        assert!(
            frames.iter().any(|f| f.ip != 0),
            "stack trace for stack_id {stack_id} has no non-zero IP frame; got {} frames",
            frames.len(),
        );
    } else {
        assert_eq!(
            result,
            Err((Status::NotRun, 0)),
            "unexpected result for {prog}"
        );
    }

    let lsm: &mut Lsm = bpf.program_mut(prog).unwrap().try_into().unwrap();
    lsm.detach(link_id).unwrap();
}
