use assert_matches::assert_matches;
use aya::{
    Ebpf, RawTracePointRunOptions, TestRunOptions, TestRunResult,
    maps::Array,
    programs::{
        ProgramError, RawTracePoint, RawTracePointTestRunResult, SchedClassifier, SocketFilter,
        TestRun as _, Xdp,
    },
    sys::BpfHelper,
    test_helpers::ENOTSUPP,
    util::KernelVersion,
};
use integration_common::test_run::{
    CHANGE_HEAD_LEN, CHANGE_HEAD_VAL, CHANGE_TAIL_GROW_LEN, CHANGE_TAIL_SHRINK_LEN, IF_INDEX,
    SKB_LOAD_BYTES, XDP_MODIFY_LEN, XDP_MODIFY_VAL,
};
use libc::EINVAL;

/// Returns the result of a test run, or `None` after asserting that the kernel
/// predates `since`, which added `BPF_PROG_TEST_RUN` for the program's type.
///
/// Kernels without the command reject it with EINVAL [1]. Kernels with it
/// return ENOTSUPP for program types without a test-run handler [2].
///
/// [1]: https://github.com/torvalds/linux/blob/6f7da2904/kernel/bpf/syscall.c#L986-L987
/// [2]: https://github.com/torvalds/linux/blob/6f7da2904/kernel/bpf/syscall.c#L984-L994
fn test_run_since<T>(result: Result<T, ProgramError>, since: KernelVersion) -> Option<T> {
    let errno = if KernelVersion::current().unwrap() < SCHED_CLS_TEST_RUN {
        EINVAL
    } else {
        ENOTSUPP
    };
    test_run_or_expect_before(result, since, errno)
}

fn test_run_or_expect_before<T>(
    result: Result<T, ProgramError>,
    since: KernelVersion,
    errno: i32,
) -> Option<T> {
    super::ok_or_expect_before(result, since, |error| {
        assert_matches!(error, ProgramError::SyscallError(error) => {
            assert_eq!(error.call, "bpf_prog_test_run");
            assert_eq!(error.io_error.raw_os_error(), Some(errno), "{}", error.io_error);
        });
    })
}

/// `BPF_PROG_TEST_RUN` arrived in 4.12, supporting `sched_cls` programs:
/// <https://github.com/torvalds/linux/commit/1cf1cae96>
const SCHED_CLS_TEST_RUN: KernelVersion = KernelVersion::new(4, 12, 0);

/// `sched_cls` programs can call `bpf_skb_change_head` from 5.8:
/// <https://github.com/torvalds/linux/commit/6f3f65d80>
const CHANGE_HEAD: KernelVersion = KernelVersion::new(5, 8, 0);

/// `bpf_skb_change_tail` arrived in 4.9:
/// <https://github.com/torvalds/linux/commit/5293efe62>
const CHANGE_TAIL: KernelVersion = KernelVersion::new(4, 9, 0);

// https://github.com/torvalds/linux/blob/8fdb05de0/tools/testing/selftests/bpf/prog_tests/xdp_context_test_run.c#L48
// `sizeof(pkt_v4)` = Size(Ethernet) + Size(IPv4) + Size(TCP) = 14 + 20 + 20
const PKT_ETH_HDR_SIZE: usize = 14;
const PKT_IP4_HDR_SIZE: usize = 20;
const PKT_TCP_HDR_SIZE: usize = 20;
const PKT_V4_SIZE: usize = PKT_ETH_HDR_SIZE + PKT_IP4_HDR_SIZE + PKT_TCP_HDR_SIZE;

fn bytes_of<T: Sized>(val: &T) -> &[u8] {
    let size = size_of::<T>();
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref::<T>(val).cast::<u8>(), size) }
}

#[test_log::test]
fn test_classifier_test_run() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut SchedClassifier = bpf
        .program_mut("test_classifier")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };

    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = test_run_since(prog.test_run(opts), SCHED_CLS_TEST_RUN)
    else {
        return;
    };

    assert_eq!(return_value, 1, "Expected SK_PASS(1)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out, 0);
}

#[test_log::test]
fn test_run_repeat() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();

    let mut exec_count: Array<_, u64> = bpf.take_map("EXEC_COUNT").unwrap().try_into().unwrap();

    exec_count.set(0, &0, 0).unwrap();

    let prog: &mut SchedClassifier = bpf
        .program_mut("test_count_exec")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        repeat: 50,
        ..TestRunOptions::default()
    };
    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = test_run_since(prog.test_run(opts), SCHED_CLS_TEST_RUN)
    else {
        return;
    };

    let final_count: u64 = exec_count.get(&0, 0).unwrap();
    assert_eq!(return_value, 1, "Expected SK_PASS(1)");
    assert_eq!(final_count, 50);
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out, 0);
}

#[test_log::test]
fn test_xdp_modify_packet() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("test_xdp_modify")
        .unwrap()
        .try_into()
        .unwrap();
    // The program overwrites packet bytes in a bounded loop. Verifiers before
    // 5.3 reject every back-edge:
    // https://github.com/torvalds/linux/commit/2589726d1
    // https://github.com/torvalds/linux/blob/0ecfebd2b/kernel/bpf/verifier.c#L5470-L5474
    let Some(()) =
        super::ok_or_expect_before(prog.load(None), KernelVersion::new(5, 3, 0), |error| {
            assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                assert_eq!(io_error.raw_os_error(), Some(EINVAL), "{verifier_log}");
                assert!(verifier_log.as_ref().contains("back-edge from insn"), "{verifier_log}");
            });
        })
    else {
        return;
    };

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };

    let TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    } = prog.test_run(opts).unwrap();

    assert_eq!(return_value, 2, "Expected XDP_PASS(2)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out, 0);

    let expected_pattern: Vec<u8> = vec![XDP_MODIFY_VAL; XDP_MODIFY_LEN];
    assert_eq!(&data_out[..XDP_MODIFY_LEN], &*expected_pattern);
    assert_eq!(&data_out[XDP_MODIFY_LEN..], &data_in[XDP_MODIFY_LEN..]);
}

#[test_log::test]
fn test_socket_filter_test_run() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut SocketFilter = bpf
        .program_mut("test_sock_filter")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    let mut data_in = vec![0u8; PKT_V4_SIZE];
    data_in[PKT_ETH_HDR_SIZE..PKT_ETH_HDR_SIZE + SKB_LOAD_BYTES.len()]
        .copy_from_slice(&SKB_LOAD_BYTES);
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };

    // Socket filters gained BPF_PROG_TEST_RUN in 4.16:
    // https://github.com/torvalds/linux/commit/61f3c964d
    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = test_run_since(prog.test_run(opts), KernelVersion::new(4, 16, 0))
    else {
        return;
    };

    assert_eq!(return_value as usize, PKT_V4_SIZE - PKT_ETH_HDR_SIZE);
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out, 0);
}

#[test_log::test]
fn test_xdp_test_run() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut Xdp = bpf.program_mut("test_xdp").unwrap().try_into().unwrap();
    prog.load(None).unwrap();

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };

    // XDP gained BPF_PROG_TEST_RUN alongside sched_cls.
    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = test_run_since(prog.test_run(opts), SCHED_CLS_TEST_RUN)
    else {
        return;
    };

    assert_eq!(return_value, 2, "Expected XDP_PASS(2)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out, 0);
}

#[test_log::test]
fn test_raw_tracepoint_test_run() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();

    let mut last_arg: Array<_, u64> = bpf.take_map("LAST_ARG").unwrap().try_into().unwrap();
    last_arg.set(0, &0, 0).unwrap();

    let prog: &mut RawTracePoint = bpf.program_mut("test_raw_tp").unwrap().try_into().unwrap();
    // BPF_PROG_TYPE_RAW_TRACEPOINT was added in 4.17:
    // https://github.com/torvalds/linux/commit/c4f6699df
    let Some(()) = super::ok_or_expect_before(
        prog.load(),
        KernelVersion::new(4, 17, 0),
        super::assert_rejected_before_verifier,
    ) else {
        return;
    };

    // Pass a sentinel as arg0 via ctx_in. The kernel requires ctx_size_in to
    // be at least max_ctx_offset bytes; since the program reads arg(0), the
    // verifier sets max_ctx_offset = 8 (one u64), so we must supply at least
    // one element.
    const SENTINEL: u64 = 0xdead_beef_cafe_babe;

    let mut opts = RawTracePointRunOptions::default();
    opts.args[0] = SENTINEL;

    // Raw tracepoints gained BPF_PROG_TEST_RUN in 5.10:
    // https://github.com/torvalds/linux/commit/1b4d60ec1
    //
    // Before that, they return ENOTSUPP. Kernels before 5.2 don't know the
    // context fields and reject them first, with EINVAL:
    // https://github.com/torvalds/linux/commit/b0b9395d8
    let errno = if KernelVersion::current().unwrap() < KernelVersion::new(5, 2, 0) {
        EINVAL
    } else {
        ENOTSUPP
    };
    let Some(RawTracePointTestRunResult { return_value }) =
        test_run_or_expect_before(prog.test_run(opts), KernelVersion::new(5, 10, 0), errno)
    else {
        return;
    };

    let stored: u64 = last_arg.get(&0, 0).unwrap();
    assert_eq!(stored, SENTINEL);
    assert_eq!(return_value, 0);
}

#[test_log::test]
fn test_xdp_context() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("test_xdp_context")
        .unwrap()
        .try_into()
        .unwrap();
    // The program reads xdp_md.ingress_ifindex, which XDP programs can access
    // from 4.16; older verifiers reject the context read with EACCES:
    // https://github.com/torvalds/linux/commit/02dd3291b
    // https://github.com/torvalds/linux/blob/d8a5b8056/kernel/bpf/verifier.c#L963-L964
    let Some(()) =
        super::ok_or_expect_before(prog.load(None), KernelVersion::new(4, 16, 0), |error| {
            assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                assert_eq!(io_error.raw_os_error(), Some(libc::EACCES), "{verifier_log}");
                assert!(
                    verifier_log.as_ref().contains("invalid bpf_context access"),
                    "{verifier_log}"
                );
            });
        })
    else {
        return;
    };

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XdpMd {
        data: u32,
        data_end: u32,
        data_meta: u32,
        ingress_ifindex: u32,
        rx_queue_index: u32,
        egress_ifindex: u32,
    }

    // see: https://github.com/torvalds/linux/blob/63804fed1/tools/testing/selftests/bpf/prog_tests/xdp_context_test_run.c#L92
    // for more details.
    let ctx = XdpMd {
        data: 0,
        data_end: data_in.len() as u32,
        data_meta: 0,
        ingress_ifindex: IF_INDEX,
        // RX queue cannot be specified without specifying an ingress
        rx_queue_index: 0,
        // egress cannot be specified
        egress_ifindex: 0,
    };

    let size = size_of::<XdpMd>();
    let ctx_bytes = bytes_of(&ctx);
    let mut ctx_out = vec![0u8; size];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ctx_in: Some(ctx_bytes),
        ctx_out: Some(&mut ctx_out),
        ..TestRunOptions::default()
    };

    // XDP programs gained an xdp_md context, including its ingress_ifindex, in
    // 5.15. XDP test runs exist from 4.12, so older kernels reject the context
    // with EINVAL instead:
    // https://github.com/torvalds/linux/commit/47316f4a3
    // https://github.com/torvalds/linux/commit/ec94670fc
    // https://github.com/torvalds/linux/blob/7d2a07b76/net/bpf/test_run.c#L708-L709
    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = test_run_or_expect_before(prog.test_run(opts), KernelVersion::new(5, 15, 0), EINVAL)
    else {
        return;
    };

    assert_eq!(return_value, 2, "Expected XDP_PASS(2)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out as usize, size_of::<XdpMd>());
}

/// Runs the classifier `name` from the `test-run` object against a packet of
/// `PKT_V4_SIZE` bytes with a recognizable pattern, returning the input packet,
/// the test run result, and the output buffer (sized with enough slack for
/// programs that grow the packet), or `None` when the kernel lacks
/// `BPF_PROG_TEST_RUN` or predates `since`, which added the program's helper to
/// `sched_cls` programs, and `check` accepts the load error.
fn run_classifier(
    name: &str,
    since: KernelVersion,
    check: impl FnOnce(ProgramError),
) -> Option<(Vec<u8>, TestRunResult, Vec<u8>)> {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
    super::ok_or_expect_before(prog.load(), since, check)?;

    let data_in: Vec<u8> = (0..PKT_V4_SIZE).map(|i| i as u8).collect();
    let mut data_out = vec![0u8; PKT_V4_SIZE * 2];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };
    let result = test_run_since(prog.test_run(opts), SCHED_CLS_TEST_RUN)?;

    Some((data_in, result, data_out))
}

#[test_log::test]
fn test_classifier_change_head() {
    let Some((
        data_in,
        TestRunResult {
            return_value,
            duration: _,
            data_size_out,
            ctx_size_out: _,
        },
        data_out,
    )) = run_classifier("test_change_head", CHANGE_HEAD, |error| {
        let helper = BpfHelper::BPF_FUNC_skb_change_head;
        // 4.10 added the helper, but only for lightweight tunnels:
        // https://github.com/torvalds/linux/commit/3a0af8fd6
        if KernelVersion::current().unwrap() < KernelVersion::new(4, 10, 0) {
            super::assert_unsupported_helper(error, helper);
        } else {
            // https://github.com/torvalds/linux/blob/3d77e6a88/kernel/bpf/verifier.c#L4466-L4470
            let line = format!("unknown func bpf_skb_change_head#{}", helper as u32);
            super::assert_rejected_by_verifier(error, &[&line]);
        }
    })
    else {
        return;
    };

    assert_eq!(return_value, 0, "Expected TC_ACT_OK(0)");
    assert_eq!(data_size_out as usize, PKT_V4_SIZE + CHANGE_HEAD_LEN);
    assert_eq!(
        &data_out[..CHANGE_HEAD_LEN],
        &[CHANGE_HEAD_VAL; CHANGE_HEAD_LEN]
    );
    assert_eq!(
        &data_out[CHANGE_HEAD_LEN..PKT_V4_SIZE + CHANGE_HEAD_LEN],
        &*data_in
    );
}

#[test_log::test]
fn test_classifier_change_tail_grow() {
    let Some((
        data_in,
        TestRunResult {
            return_value,
            duration: _,
            data_size_out,
            ctx_size_out: _,
        },
        data_out,
    )) = run_classifier("test_change_tail_grow", CHANGE_TAIL, |error| {
        super::assert_unsupported_helper(error, BpfHelper::BPF_FUNC_skb_change_tail)
    })
    else {
        return;
    };

    let grow_len = CHANGE_TAIL_GROW_LEN as usize;
    assert_eq!(return_value, 0, "Expected TC_ACT_OK(0)");
    assert_eq!(data_size_out as usize, PKT_V4_SIZE + grow_len);
    assert_eq!(&data_out[..PKT_V4_SIZE], &*data_in);
    // The kernel zero-fills the newly added tail bytes.
    assert_eq!(
        &data_out[PKT_V4_SIZE..PKT_V4_SIZE + grow_len],
        &*vec![0u8; grow_len]
    );
}

#[test_log::test]
fn test_classifier_change_tail_shrink() {
    let Some((
        data_in,
        TestRunResult {
            return_value,
            duration: _,
            data_size_out,
            ctx_size_out: _,
        },
        data_out,
    )) = run_classifier("test_change_tail_shrink", CHANGE_TAIL, |error| {
        super::assert_unsupported_helper(error, BpfHelper::BPF_FUNC_skb_change_tail)
    })
    else {
        return;
    };

    let new_len = PKT_V4_SIZE - CHANGE_TAIL_SHRINK_LEN as usize;
    assert_eq!(return_value, 0, "Expected TC_ACT_OK(0)");
    assert_eq!(data_size_out as usize, new_len);
    assert_eq!(&data_out[..new_len], &data_in[..new_len]);
}
