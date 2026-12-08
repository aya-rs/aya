use assert_matches::assert_matches;
use aya::{
    Btf, Ebpf, EbpfError,
    maps::{Array, MapError, MapType, StackTraceMap},
    programs::{Lsm, LsmAttachType, ProgramError, ProgramType},
    sys::{SyscallError, is_map_supported, is_program_supported},
};
use integration_common::stack_trace::TestResult;
use rstest::rstest;

use super::is_bpf_lsm_active;

#[rstest]
#[case::legacy("STACKS_LEGACY", "RESULT_LEGACY", "record_stackid_lsm_legacy")]
#[case::btf("STACKS", "RESULT", "record_stackid_lsm")]
#[test_attr(test_log::test)]
fn record_stackid_lsm(#[case] stacks_map: &str, #[case] result_map: &str, #[case] prog: &str) {
    let result = Ebpf::load(crate::STACK_TRACE_LSM);
    if !is_map_supported(MapType::StackTrace).unwrap() {
        let Err(error) = result else {
            panic!("stack trace maps loaded despite a negative capability probe");
        };
        assert_matches!(error, EbpfError::MapError(error) => {
            assert_matches!(error, MapError::CreateError { name, io_error } => {
                // The object contains both maps, and their creation order is unspecified.
                assert!(matches!(name.as_str(), "STACKS" | "STACKS_LEGACY"));
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL));
            });
        });
        return;
    }

    let btf = Btf::from_sys_fs().unwrap();
    let mut bpf = result.unwrap();
    {
        let mut target_tgid: Array<_, u32> =
            Array::try_from(bpf.map_mut("TARGET_TGID").unwrap()).unwrap();
        target_tgid.set(0, &std::process::id(), 0).unwrap();
    }
    let link_id = {
        let lsm: &mut Lsm = bpf
            .program_mut(prog)
            .unwrap_or_else(|| panic!("missing program {prog}"))
            .try_into()
            .unwrap();
        lsm.load("socket_bind", &btf).unwrap();
        let result = lsm.attach();
        if !is_program_supported(ProgramType::Lsm(LsmAttachType::Mac)).unwrap() {
            assert_matches!(result, Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
                assert_eq!(call, "bpf_raw_tracepoint_open");
                assert_eq!(io_error.raw_os_error(), Some(524));
            });
            return;
        }
        result.unwrap()
    };

    std::net::TcpListener::bind("127.0.0.1:0").unwrap();

    // Attach can succeed when the BPF LSM is inactive. The triggered operation must
    // then leave the result slot untouched instead of recording a stack.
    let active = is_bpf_lsm_active();
    let result = Array::<_, TestResult>::try_from(bpf.map(result_map).unwrap()).unwrap();
    let TestResult { stack_id, ran } = result.get(&0, 0).unwrap();
    assert_eq!(
        ran,
        u32::from(active),
        "unexpected stack-recording state for {prog}"
    );

    if active {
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
        assert_eq!(stack_id, 0);
    }

    let lsm: &mut Lsm = bpf.program_mut(prog).unwrap().try_into().unwrap();
    lsm.detach(link_id).unwrap();
}
