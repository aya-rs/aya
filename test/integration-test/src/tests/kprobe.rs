use std::{
    ffi::CStr,
    fs,
    io::{Read as _, Write as _},
};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, MapData},
    programs::{
        KProbe, KProbeError, ProbeKind, ProgramError,
        kprobe::{KProbeAttachPoint, KProbeLinkId},
        links::{FdLink, Link as _, LinkType},
    },
    sys::SyscallError,
    test_helpers::with_tracefs_probes,
    util::KernelVersion,
};
use integration_common::kprobe::{
    COOKIE_NONE_INDEX, COOKIE_SET_INDEX, EXPECTED_COOKIE, HITS_INDEX,
};
use nix::unistd::gettid;

const MISSING_FUNCTION: &CStr = c"__aya_missing_kprobe_function";

type CookieHits = [u64; 3];

#[test_log::test]
fn tracefs_cleanup() {
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let program: &mut KProbe = bpf.program_mut("test_kprobe").unwrap().try_into().unwrap();
    program.load().unwrap();
    super::check_tracefs_cleanup(
        "kprobe",
        1,
        || {
            let id = program.attach([c"try_to_wake_up"]).unwrap();
            program.take_link(id).unwrap()
        },
        |link| link.detach().unwrap(),
    );
}

fn load_for_current_thread() -> Ebpf {
    let target_tid = u32::try_from(gettid().as_raw()).unwrap();
    EbpfLoader::new()
        .override_global("TARGET_TID", &target_tid, true)
        .load(crate::KPROBE)
        .unwrap()
}

#[test_log::test]
fn kprobe_triggers() {
    let mut bpf = load_for_current_thread();

    let hits = Array::try_from(bpf.take_map("HITS").unwrap()).unwrap();

    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    prog.attach([c"vfs_read"]).unwrap();

    let hits_before = read_hits(&hits);

    trigger_read();

    let hits_after = read_hits(&hits);
    assert!(
        hits_after > hits_before,
        "expected kprobe hits to increase, before={hits_before}, after={hits_after}"
    );
}

#[test_log::test]
fn kprobe_preserves_cookies() {
    let mut bpf = load_for_current_thread();

    let cookie_hits = Array::try_from(bpf.take_map("COOKIE_HITS").unwrap()).unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_cookie_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    if !super::load_with_attach_cookie(prog.load()) {
        return;
    }

    // Keep the single-point path covered independently of batch attachment.
    let mut expected = read_cookie_hits(&cookie_hits);
    for (cookie, index) in [
        (None, COOKIE_NONE_INDEX),
        (Some(EXPECTED_COOKIE), COOKIE_SET_INDEX),
    ] {
        let link_id = prog
            .attach([KProbeAttachPoint {
                function: c"vfs_read",
                offset: 0,
                cookie,
            }])
            .unwrap();
        trigger_read();
        prog.detach(link_id).unwrap();

        expected[index as usize] += 1;
        assert_eq!(
            read_cookie_hits(&cookie_hits),
            expected,
            "cookie={cookie:?}"
        );
    }

    // Check each point independently so swapped cookies cannot pass.
    prog.attach([
        KProbeAttachPoint {
            function: c"vfs_read",
            offset: 0,
            cookie: Some(EXPECTED_COOKIE),
        },
        KProbeAttachPoint {
            function: c"vfs_write",
            offset: 0,
            cookie: None,
        },
    ])
    .unwrap();
    assert_io_cookie_hits(&cookie_hits);
}

fn multi_link_or_expect_unsupported(
    result: Result<KProbeLinkId, ProgramError>,
) -> Option<KProbeLinkId> {
    if option_env!("AYA_REQUIRE_KPROBE_MULTI").is_some() {
        return Some(result.expect("this VM kernel must support multi-kprobes"));
    }

    match result {
        Ok(id) => Some(id),
        Err(error) => {
            assert_matches!(
                error,
                ProgramError::KProbeError(KProbeError::MultiLinkNotSupported)
            );
            // Since Linux 5.18, multi-kprobes require a 64-bit kernel [1] with FPROBE [2].
            //
            // [1]: https://github.com/torvalds/linux/blob/4b0986a36/kernel/trace/bpf_trace.c#L2412-L2414
            // [2]: https://github.com/torvalds/linux/blob/4b0986a36/kernel/trace/bpf_trace.c#L2510-L2514
            let current = KernelVersion::current().unwrap();
            if current >= KernelVersion::new(5, 18, 0) {
                let config = procfs::kernel_config().unwrap();
                assert!(
                    ["CONFIG_64BIT", "CONFIG_FPROBE"].into_iter().any(|key| {
                        !matches!(config.get(key), Some(procfs::ConfigSetting::Yes))
                    }),
                    "kernel {current} supports multi-kprobes but attach returned {error}",
                );
            }
            None
        }
    }
}

#[test_log::test]
fn kprobe_multi_triggers() {
    let mut bpf = load_for_current_thread();

    let cookie_hits = Array::try_from(bpf.take_map("COOKIE_HITS").unwrap()).unwrap();
    let name = "test_kprobe_multi_trigger";
    let prog: &mut KProbe = bpf.program_mut(name).unwrap().try_into().unwrap();
    if !super::load_with_attach_cookie(prog.load()) {
        return;
    }

    // Explicit zero offsets must also work with native multi attachment.
    let points = [
        KProbeAttachPoint {
            function: c"vfs_read",
            offset: 0,
            cookie: Some(EXPECTED_COOKIE),
        },
        KProbeAttachPoint {
            function: c"vfs_write",
            offset: 0,
            cookie: None,
        },
    ];
    let Some(link_id) = multi_link_or_expect_unsupported(prog.attach(points)) else {
        return;
    };

    assert_io_cookie_hits(&cookie_hits);

    prog.detach(link_id).unwrap();
    let hits_detached = read_cookie_hits(&cookie_hits);
    trigger_io();
    let hits_after_detach = read_cookie_hits(&cookie_hits);
    assert_eq!(
        hits_after_detach, hits_detached,
        "detaching a native multi-kprobe link must remove every attachment"
    );

    let info = prog.info().unwrap();
    // SAFETY: `info` comes from the entry probe loaded from `kprobe.multi` above.
    let mut restored =
        unsafe { KProbe::from_program_info(info, name.into(), ProbeKind::Entry) }.unwrap();
    assert_matches!(
        restored.attach([KProbeAttachPoint {
            function: c"vfs_read",
            offset: 1,
            cookie: None,
        }]),
        Err(ProgramError::KProbeError(
            KProbeError::FunctionOffsetRequiresSingleMode
        ))
    );

    let link_id = restored.attach(points).unwrap();
    let link = FdLink::try_from(restored.take_link(link_id).unwrap()).unwrap();
    assert_eq!(
        link.info().unwrap().link_type().unwrap(),
        LinkType::KProbeMulti
    );
    assert_io_cookie_hits(&cookie_hits);
    link.detach().unwrap();

    // Linux 5.18 looked up names individually and returned EINVAL for a missing
    // function [1]. Newer kernels reject the whole batch, including duplicates.
    //
    // [1]: https://github.com/torvalds/linux/blob/4b0986a36/kernel/trace/bpf_trace.c#L2374-L2391
    match prog.attach([c"vfs_read", MISSING_FUNCTION]) {
        Err(ProgramError::KProbeError(KProbeError::MultiSymbolLookupFailed)) => {}
        Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
            assert!(KernelVersion::current().unwrap() < KernelVersion::new(5, 19, 0));
            assert_eq!(call, "bpf_link_create");
            assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL));
            return;
        }
        other => panic!("unexpected result for a missing kprobe symbol: {other:?}"),
    }
    assert_matches!(
        prog.attach([c"vfs_read", c"vfs_read"]),
        Err(ProgramError::KProbeError(
            KProbeError::MultiSymbolLookupFailed
        ))
    );
}

#[test_log::test]
fn kretprobe_multi_reads_return_value() {
    const READ_LEN: usize = 32;

    let mut file = fs::File::open("/dev/zero").unwrap();
    let mut bpf = load_for_current_thread();
    let return_value: Array<_, i64> = bpf.take_map("RETURN_VALUE").unwrap().try_into().unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kretprobe_multi_return")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    let Some(link_id) = multi_link_or_expect_unsupported(prog.attach([c"vfs_read"])) else {
        return;
    };
    let link = FdLink::try_from(prog.take_link(link_id).unwrap()).unwrap();
    assert_eq!(
        link.info().unwrap().link_type().unwrap(),
        LinkType::KProbeMulti
    );

    // Use /dev/zero so this small read returns a known, nonzero byte count.
    assert_eq!(file.read(&mut [0; READ_LEN]).unwrap(), READ_LEN);
    assert_eq!(
        return_value.get(&0, 0).unwrap(),
        i64::try_from(READ_LEN).unwrap(),
        "the return probe must capture vfs_read's return value"
    );
}

#[test_log::test]
fn kprobe_restored_single_attaches_to_multiple_functions() {
    let mut bpf = load_for_current_thread();

    let hits = Array::try_from(bpf.take_map("HITS").unwrap()).unwrap();
    let info = {
        let prog: &mut KProbe = bpf
            .program_mut("test_kprobe_trigger")
            .unwrap()
            .try_into()
            .unwrap();
        prog.load().unwrap();
        prog.info().unwrap()
    };

    // SAFETY: `info` comes from the entry probe loaded from `kprobe` above.
    let mut prog =
        unsafe { KProbe::from_program_info(info, "test_kprobe_trigger".into(), ProbeKind::Entry) }
            .unwrap();
    let points = [c"vfs_read", c"vfs_write"];
    let link_id = prog.attach(points).unwrap();

    assert_io_hits(&hits, 1);

    prog.detach(link_id).unwrap();
    assert_io_hits(&hits, 0);

    let link_id = prog.attach(points).unwrap();
    assert_io_hits(&hits, 1);
    prog.detach(link_id).unwrap();
}

#[test_log::test]
fn kprobe_single_batches_detach_independently() {
    let mut bpf = load_for_current_thread();

    let hits = Array::try_from(bpf.take_map("HITS").unwrap()).unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    let points = [
        KProbeAttachPoint::from(c"vfs_read"),
        KProbeAttachPoint {
            function: c"vfs_write",
            offset: 0,
            cookie: None,
        },
    ];
    let first = prog
        .attach(points)
        .expect("legacy kprobe programs should accept a batch of points");
    let second = prog.attach(points).unwrap();
    assert_ne!(first, second);
    assert_io_hits(&hits, 2);

    prog.detach(first).unwrap();
    assert_io_hits(&hits, 1);

    let link = prog.take_link(second).unwrap();
    drop(link);

    assert_io_hits(&hits, 0);
}

#[test_log::test]
fn only_batch_errors_include_the_point_index() {
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let prog: &mut KProbe = bpf.program_mut("test_kprobe").unwrap().try_into().unwrap();
    prog.load().unwrap();

    // Tracefs rejects cookies, so the same first point fails in both calls.
    let point = KProbeAttachPoint {
        function: c"vfs_read",
        offset: 0,
        cookie: Some(7),
    };
    with_tracefs_probes(|| {
        assert_matches!(
            prog.attach([point]),
            Err(ProgramError::AttachCookieNotSupported)
        );
        assert_matches!(
            prog.attach([point, point]),
            Err(ProgramError::KProbeError(KProbeError::LegacyPerfAttachPointError {
                index: 0,
                attach_error,
                ..
            })) => assert_matches!(*attach_error, ProgramError::AttachCookieNotSupported)
        );
    });
}

#[test_log::test]
fn kprobe_single_partial_failure_rolls_back() {
    let mut bpf = load_for_current_thread();

    let hits = Array::try_from(bpf.take_map("HITS").unwrap()).unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    assert_matches!(
        prog.attach([c"vfs_read", MISSING_FUNCTION]),
        Err(ProgramError::KProbeError(KProbeError::LegacyPerfAttachPointError {
            index,
            function,
            offset,
            attach_error: _,
        })) => {
            assert_eq!(index, 1);
            assert_eq!(function.as_c_str(), MISSING_FUNCTION);
            assert_eq!(offset, 0);
        }
    );

    let hits_after_failure = read_hits(&hits);
    trigger_read();
    let hits_after_trigger = read_hits(&hits);
    assert_eq!(
        hits_after_trigger, hits_after_failure,
        "a partial attach failure must detach the preceding successful points"
    );
}

fn trigger_read() {
    let mut file = fs::File::open("/dev/null").unwrap();
    // The synchronous read runs the probe before the caller checks the counters.
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
}

fn trigger_io() {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    assert_eq!(file.write(&[0]).unwrap(), 1);
}

fn read_hits(hits: &Array<MapData, u64>) -> u64 {
    hits.get(&HITS_INDEX, 0).unwrap()
}

fn read_cookie_hits(hits: &Array<MapData, u64>) -> CookieHits {
    std::array::from_fn(|index| hits.get(&(index as u32), 0).unwrap())
}

fn assert_io_cookie_hits(hits: &Array<MapData, u64>) {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();
    let before = read_cookie_hits(hits);
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    let after_read = read_cookie_hits(hits);
    let mut expected = before;
    expected[COOKIE_SET_INDEX as usize] += 1;
    // vfs_read carries EXPECTED_COOKIE, so only that bucket may increase by one.
    // Check before writing: combined read/write totals would miss swapped cookies.
    assert_eq!(
        after_read, expected,
        "vfs_read must use the configured cookie"
    );
    assert_eq!(file.write(&[0]).unwrap(), 1);
    expected[COOKIE_NONE_INDEX as usize] += 1;
    // vfs_write carries the default zero cookie. The other buckets must stay unchanged.
    assert_eq!(
        read_cookie_hits(hits),
        expected,
        "vfs_write must use the zero cookie"
    );
}

fn assert_io_hits(hits: &Array<MapData, u64>, expected: u64) {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();
    let before = read_hits(hits);
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    let after_read = read_hits(hits);
    // Exercise each attachment independently; a total count could hide a missing point.
    assert_eq!(after_read - before, expected, "vfs_read hits");
    assert_eq!(file.write(&[0]).unwrap(), 1);
    assert_eq!(read_hits(hits) - after_read, expected, "vfs_write hits");
}
