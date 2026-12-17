use aya::{
    Ebpf,
    maps::Array,
    programs::{FExit, ProgramError, TestRun as _},
    sys::BpfHelper,
    util::KernelVersion,
};
use integration_common::fexit::{
    ARG_MISMATCH, NO_ERROR, RETVAL_MISMATCH, TEST_RAN, TEST1_INDEX, TEST2_INDEX, TEST3_INDEX,
    TEST4_INDEX, TEST5_INDEX, TEST6_INDEX, TEST7_INDEX, TEST8_INDEX, TEST9_INDEX, TEST10_INDEX,
    TestResult,
};
use rstest::rstest;

fn fexit_error_name(error: i32) -> &'static str {
    match error {
        NO_ERROR => "NO_ERROR",
        RETVAL_MISMATCH => "RETVAL_MISMATCH",
        ARG_MISMATCH => "ARG_MISMATCH",
        _ => "HELPER_ERROR",
    }
}

// Mirrors libbpf's tracing test-run trigger:
// https://github.com/torvalds/linux/blob/5200f5f49/tools/testing/selftests/bpf/prog_tests/fentry_fexit.c#L24-L42
#[rstest]
#[case::test1("test1", "bpf_fentry_test1", KernelVersion::new(5, 5, 0), TEST1_INDEX)]
#[case::test2("test2", "bpf_fentry_test2", KernelVersion::new(5, 5, 0), TEST2_INDEX)]
#[case::test3("test3", "bpf_fentry_test3", KernelVersion::new(5, 5, 0), TEST3_INDEX)]
#[case::test4("test4", "bpf_fentry_test4", KernelVersion::new(5, 5, 0), TEST4_INDEX)]
#[case::test5("test5", "bpf_fentry_test5", KernelVersion::new(5, 5, 0), TEST5_INDEX)]
#[case::test6("test6", "bpf_fentry_test6", KernelVersion::new(5, 5, 0), TEST6_INDEX)]
#[case::test7("test7", "bpf_fentry_test7", KernelVersion::new(5, 8, 0), TEST7_INDEX)]
#[case::test8("test8", "bpf_fentry_test8", KernelVersion::new(5, 8, 0), TEST8_INDEX)]
#[case::test9("test9", "bpf_fentry_test9", KernelVersion::new(6, 4, 0), TEST9_INDEX)]
#[case::test10(
    "test10",
    "bpf_fentry_test10",
    KernelVersion::new(6, 16, 0),
    TEST10_INDEX
)]
fn fexit_reads_args_and_return_values_from_prog_test_run_targets(
    #[case] program: &str,
    #[case] target: &str,
    #[case] target_since: KernelVersion,
    #[case] index: u32,
) {
    let Some(btf) = super::kernel_btf() else {
        return;
    };

    let mut bpf = Ebpf::load(crate::FEXIT).unwrap();

    let mut results: Array<_, TestResult> = bpf.take_map("RESULTS").unwrap().try_into().unwrap();
    results.set(index, &TestResult::default(), 0).unwrap();

    let prog: &mut FExit = bpf.program_mut(program).unwrap().try_into().unwrap();
    let loaded = match prog.load(target, btf) {
        // The kernel's tracing test-run targets have grown over time; Aya looks
        // each one up in the kernel's BTF before loading.
        Err(ProgramError::Btf(error)) => {
            super::ok_or_expect_before(Err(error), target_since, |error| {
                super::assert_missing_btf_type(error, target);
            })
        }
        // The fexit program itself requires Linux 5.5, but FExitContext::ret
        // uses bpf_get_func_ret, which was added in Linux 5.17:
        // https://github.com/torvalds/linux/blob/f443e374a/kernel/trace/bpf_trace.c#L1122-L1127
        // https://github.com/torvalds/linux/blob/f443e374a/kernel/trace/bpf_trace.c#L1679-L1683
        result => super::ok_or_expect_before(result, KernelVersion::new(5, 17, 0), |error| {
            super::assert_unsupported_helper(error, BpfHelper::BPF_FUNC_get_func_ret);
        }),
    };
    let Some(()) = loaded else {
        return;
    };
    let Some(_) = super::attach_or_expect_no_trampoline(prog.attach(), "bpf_raw_tracepoint_open")
    else {
        return;
    };
    // This triggers the kernel's fixed tracing test-run sequence. For FENTRY and
    // FEXIT, a successful syscall only means that sequence ran; the test-run
    // retval carries no additional result. The eBPF program checks the traced
    // function's arguments and return value through FExitContext::{arg,ret}, then
    // records the result in RESULTS.
    // https://github.com/torvalds/linux/blob/5200f5f49/net/bpf/test_run.c#L706-L735
    prog.test_run(()).unwrap();

    let actual = results.get(&index, 0).unwrap();
    assert_eq!(actual.ran, TEST_RAN, "{target} was not called");
    assert_eq!(
        actual.error,
        NO_ERROR,
        "{target} failed: {} ({})",
        fexit_error_name(actual.error),
        actual.error
    );
}
