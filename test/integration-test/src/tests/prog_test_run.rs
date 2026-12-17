use aya::{
    Ebpf, RawTracePointRunOptions, TestRunOptions, TestRunResult,
    maps::Array,
    programs::{
        RawTracePoint, RawTracePointTestRunResult, SchedClassifier, SocketFilter, TestRun as _, Xdp,
    },
    sys::{Stats, enable_stats},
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
    let kernel_version = aya::util::KernelVersion::current().unwrap();
    // BPF_PROG_TEST_RUN gained ctx_in/ctx_out support for XDP programs in v5.15.
    // Two commits together enabled this: 47316f4a3053 ("bpf: Support input xdp_md
    // context in BPF_PROG_TEST_RUN") wired up the ctx_in/ctx_out fields so the
    // test runner populates the XDP metadata (including ingress_ifindex) from the
    // caller-supplied context, and ec94670fcb3b added ingress_ifindex propagation
    // into the live xdp_buff. Before v5.15, passing ctx_in for an XDP program
    // returns EINVAL because the kernel does not recognise or forward the context.
    if kernel_version < aya::util::KernelVersion::new(5, 15, 0) {
        return;
    }

    let mut bpf = Ebpf::load(crate::TEST_RUN).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("test_xdp_context")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load(None).unwrap();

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

    let TestRunResult {
        return_value,
        duration,
        data_size_out,
        ctx_size_out,
    } = prog.test_run(opts).unwrap();

    assert_eq!(return_value, 2, "Expected XDP_PASS(2)");
    assert!(!duration.is_zero());
    assert_eq!(data_size_out as usize, PKT_V4_SIZE);
    assert_eq!(ctx_size_out as usize, size_of::<XdpMd>());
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
    let mut data_out = vec![0u8; PKT_V4_SIZE * 2];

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
