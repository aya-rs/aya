use assert_matches::assert_matches;
use aya::{
    Ebpf, RawTracePointRunOptions, TestRunOptions, TestRunResult,
    maps::Array,
    programs::{
        ProgramError, RawTracePoint, RawTracePointTestRunResult, SchedClassifier, SocketFilter,
        TestRun as _, Xdp,
    },
    sys::{Stats, SyscallError, enable_stats},
    util::KernelVersion,
};
use integration_common::test_run::{
    CHANGE_HEAD_LEN, CHANGE_HEAD_VAL, CHANGE_TAIL_GROW_LEN, CHANGE_TAIL_SHRINK_LEN, IF_INDEX,
    SKB_LOAD_BYTES, XDP_MODIFY_LEN, XDP_MODIFY_VAL,
};

// https://github.com/torvalds/linux/blob/8fdb05de0/tools/testing/selftests/bpf/prog_tests/xdp_context_test_run.c#L48
// `sizeof(pkt_v4)` = Size(Ethernet) + Size(IPv4) + Size(TCP) = 14 + 20 + 20
const PKT_ETH_HDR_SIZE: usize = 14;
const PKT_IP4_HDR_SIZE: usize = 20;
const PKT_TCP_HDR_SIZE: usize = 20;
const PKT_V4_SIZE: usize = PKT_ETH_HDR_SIZE + PKT_IP4_HDR_SIZE + PKT_TCP_HDR_SIZE;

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

    let TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    } = prog.test_run(opts).unwrap();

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
    let TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    } = prog.test_run(opts).unwrap();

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
    prog.load(None).unwrap();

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

    let run_count = |prog: &SocketFilter| prog.info().unwrap().run_count();
    let _stats = enable_stats(Stats::RunTime).unwrap();
    assert_eq!(run_count(prog), 0);

    let TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    } = prog.test_run(opts).unwrap();

    assert_eq!(run_count(prog), 1);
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
}

#[test_log::test]
fn test_raw_tracepoint_test_run() {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();

    let mut last_arg: Array<_, u64> = bpf.take_map("LAST_ARG").unwrap().try_into().unwrap();
    last_arg.set(0, &0, 0).unwrap();

    let prog: &mut RawTracePoint = bpf.program_mut("test_raw_tp").unwrap().try_into().unwrap();
    prog.load().unwrap();

    // Pass a sentinel as arg0 via ctx_in. The kernel requires ctx_size_in to
    // be at least max_ctx_offset bytes; since the program reads arg(0), the
    // verifier sets max_ctx_offset = 8 (one u64), so we must supply at least
    // one element.
    const SENTINEL: u64 = 0xdead_beef_cafe_babe;

    let mut opts = RawTracePointRunOptions::default();
    opts.args[0] = SENTINEL;

    let RawTracePointTestRunResult { return_value } = prog.test_run(opts).unwrap();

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
    prog.load(None).unwrap();

    let data_in = vec![0u8; PKT_V4_SIZE];
    let mut data_out = vec![0u8; PKT_V4_SIZE];

    // see: https://github.com/torvalds/linux/blob/63804fed1/tools/testing/selftests/bpf/prog_tests/xdp_context_test_run.c#L92
    // for more details.
    let ctx_in = [
        0,                  // data
        PKT_V4_SIZE as u32, // data_end
        0,                  // data_meta
        IF_INDEX,           // ingress_ifindex
        // RX queue cannot be specified without specifying an ingress
        0, // rx_queue_index
        // egress cannot be specified
        0, // egress_ifindex
    ]
    .map(u32::to_ne_bytes);
    let ctx_in = ctx_in.as_flattened();
    // Larger than the context, so that the kernel must report the actual size.
    let mut ctx_out = vec![0u8; ctx_in.len() + 1];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ctx_in: Some(ctx_in),
        ctx_out: Some(&mut ctx_out),
        ..TestRunOptions::default()
    };

    // XDP test runs accept a context, including its ingress_ifindex, from 5.15
    // [1][2]. Older kernels reject it with EINVAL [3].
    //
    // [1]: https://github.com/torvalds/linux/commit/47316f4a3
    // [2]: https://github.com/torvalds/linux/commit/ec94670fc
    // [3]: https://github.com/torvalds/linux/blob/7d2a07b76/net/bpf/test_run.c#L708-L709
    let Some(TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    }) = super::ok_or_expect_before(prog.test_run(opts), KernelVersion::new(5, 15, 0), |error| {
        assert_matches!(error, ProgramError::SyscallError(SyscallError { call, io_error }) => {
            assert_eq!(call, "bpf_prog_test_run");
            assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{io_error}");
        });
    })
    else {
        return;
    };

    assert_eq!(return_value, 2, "Expected XDP_PASS(2)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(&ctx_out[..ctx_size_out as usize], ctx_in);
}

/// Runs the classifier `name` from the `test-run` object against a packet of
/// `PKT_V4_SIZE` bytes with a recognizable pattern, returning the input packet,
/// the test run result, and the output buffer (sized with enough slack for
/// programs that grow the packet).
fn run_classifier(name: &str) -> (Vec<u8>, TestRunResult, Vec<u8>) {
    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
    prog.load().unwrap();

    let data_in: Vec<u8> = (0..PKT_V4_SIZE).map(|i| i as u8).collect();
    // Not zeros, which the program can also write.
    let mut data_out = vec![0xffu8; PKT_V4_SIZE * 2];

    let opts = TestRunOptions {
        data_in: Some(&data_in),
        data_out: Some(&mut data_out),
        ..TestRunOptions::default()
    };
    let result = prog.test_run(opts).unwrap();

    (data_in, result, data_out)
}

#[test_log::test]
fn test_classifier_change_head() {
    let (
        data_in,
        TestRunResult {
            return_value,
            data_size_out,
            ..
        },
        data_out,
    ) = run_classifier("test_change_head");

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
    let (
        data_in,
        TestRunResult {
            return_value,
            data_size_out,
            ..
        },
        data_out,
    ) = run_classifier("test_change_tail_grow");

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
    let (
        data_in,
        TestRunResult {
            return_value,
            data_size_out,
            ..
        },
        data_out,
    ) = run_classifier("test_change_tail_shrink");

    let new_len = PKT_V4_SIZE - CHANGE_TAIL_SHRINK_LEN as usize;
    assert_eq!(return_value, 0, "Expected TC_ACT_OK(0)");
    assert_eq!(data_size_out as usize, new_len);
    assert_eq!(&data_out[..new_len], &data_in[..new_len]);
}
