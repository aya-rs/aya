use assert_matches::assert_matches;
use aya::{
    Btf, Ebpf, EbpfError,
    maps::{Array, MapError, MapType, StackTraceMap},
    programs::{Lsm, LsmAttachType, ProgramError, ProgramType},
    sys::{SyscallError, is_map_supported, is_program_supported},
};
use integration_common::{Outcome, Status};
use rstest::rstest;

use super::{is_bpf_lsm_active, run_outcome};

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
            assert_matches!(error, MapError::CreateError { name, map_type, io_error } => {
                // The object contains both maps, and their creation order is unspecified.
                assert!(matches!(name.to_bytes(), b"STACKS" | b"STACKS_LEGACY"));
                assert_eq!(map_type, MapType::StackTrace as u32);
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL));
            });
        });
        return;
    }

    let btf = Btf::from_sys_fs().unwrap();
    let mut bpf = result.unwrap();
    {
        // The trigger below binds on this thread.
        // SAFETY: SYS_gettid takes no arguments and has no safety requirements.
        let tid = u32::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
        let mut target_tid: Array<_, u32> =
            Array::try_from(bpf.map_mut("TARGET_TID").unwrap()).unwrap();
        target_tid.set(0, &tid, 0).unwrap();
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
