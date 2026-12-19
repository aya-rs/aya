use std::{
    env,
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
        kprobe::KProbeAttachPoint,
        links::{FdLink, Link as _, LinkType},
    },
    sys::BpfHelper,
};
use integration_common::kprobe::{
    COOKIE_NONE_INDEX, COOKIE_SET_INDEX, COOKIE_UNEXPECTED_INDEX, EXPECTED_COOKIE, HITS_INDEX,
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

#[test_log::test]
fn kprobe_triggers() {
    let target_tgid = std::process::id();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TGID", &target_tgid, true)
        .load(crate::KPROBE)
        .unwrap();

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
    let target_tid = u32::try_from(gettid().as_raw()).unwrap();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TID", &target_tid, true)
        .load(crate::KPROBE)
        .unwrap();

    let cookie_hits = Array::try_from(bpf.take_map("COOKIE_HITS").unwrap()).unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_cookie_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    if let Err(error) = prog.load() {
        assert_attach_cookie_unsupported(error);
        return;
    }

    let hits_before = read_cookie_hits(&cookie_hits);
    for cookie in [None, Some(EXPECTED_COOKIE)] {
        // Keep the single-point path covered independently of batch attachment.
        let link_id = prog
            .attach([KProbeAttachPoint {
                function: c"vfs_read",
                offset: 0,
                cookie,
            }])
            .unwrap();
        trigger_read();
        prog.detach(link_id).unwrap();
    }
    let hits_after = read_cookie_hits(&cookie_hits);
    assert_expected_cookie_hits(hits_before, hits_after);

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

#[test_log::test]
fn kprobe_multi_triggers() {
    let target_tid = u32::try_from(gettid().as_raw()).unwrap();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TID", &target_tid, true)
        .load(crate::KPROBE)
        .unwrap();

    let cookie_hits = Array::try_from(bpf.take_map("COOKIE_HITS").unwrap()).unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kprobe_multi_trigger")
        .unwrap()
        .try_into()
        .unwrap();
    if let Err(error) = prog.load() {
        assert_attach_cookie_unsupported(error);
        return;
    }

    assert_matches!(
        prog.attach([KProbeAttachPoint {
            function: c"vfs_read",
            offset: 1,
            cookie: None,
        }]),
        Err(ProgramError::KProbeError(
            KProbeError::FunctionOffsetRequiresSingleMode
        ))
    );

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
    let link_id = match prog.attach(points) {
        Ok(link_id) => link_id,
        Err(error) => {
            assert_matches!(
                error,
                ProgramError::KProbeError(KProbeError::MultiLinkNotSupported)
            );
            assert!(
                !kprobe_multi_required(),
                "native multi-kprobe attachment is required by this test target"
            );
            return;
        }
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
}

#[test_log::test]
fn kretprobe_multi_reads_return_value() {
    const READ_LEN: usize = 32;

    let mut file = fs::File::open("/dev/zero").unwrap();
    let target_tid = u32::try_from(gettid().as_raw()).unwrap();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TID", &target_tid, true)
        .load(crate::KPROBE)
        .unwrap();
    let return_value: Array<_, i64> = bpf.take_map("RETURN_VALUE").unwrap().try_into().unwrap();
    let prog: &mut KProbe = bpf
        .program_mut("test_kretprobe_multi_return")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    let link_id = match prog.attach([c"vfs_read"]) {
        Ok(link_id) => link_id,
        Err(error) => {
            assert_matches!(
                error,
                ProgramError::KProbeError(KProbeError::MultiLinkNotSupported)
            );
            assert!(
                !kprobe_multi_required(),
                "native multi-kprobe attachment is required by this test target"
            );
            return;
        }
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
fn kprobe_unknown_program_falls_back_to_many_single_links() {
    let target_tgid = std::process::id();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TGID", &target_tgid, true)
        .load(crate::KPROBE)
        .unwrap();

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

    // Handles reconstructed from program info do not know whether the original
    // section was `kprobe` or `kprobe.multi`, so attach must probe and fall back.
    // SAFETY: `info` comes from the entry kprobe `test_kprobe_trigger` loaded above,
    // so both the KProbe type and ProbeKind::Entry match the original program.
    let mut prog =
        unsafe { KProbe::from_program_info(info, "test_kprobe_trigger".into(), ProbeKind::Entry) }
            .unwrap();
    let points = [c"vfs_read", c"vfs_write"];
    let link_id = prog
        .attach(points)
        .expect("unknown-mode multi-point attach should fall back to single attach");

    assert_io_hits(&hits, 1);

    prog.detach(link_id).unwrap();
    assert_io_hits(&hits, 0);

    // The first attach selected and remembered the legacy per-point mode. A
    // second attach verifies that the reconstructed handle remains reusable.
    let link_id = prog
        .attach(points)
        .expect("unknown-mode fallback should allow attaching again");
    assert_io_hits(&hits, 1);
    prog.detach(link_id).unwrap();
}

#[test_log::test]
fn kprobe_single_batch_take_link_drops_all() {
    let target_tgid = std::process::id();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TGID", &target_tgid, true)
        .load(crate::KPROBE)
        .unwrap();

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
    let link_id = prog
        .attach(points)
        .expect("legacy kprobe programs should accept a batch of points");

    assert_io_hits(&hits, 1);

    let link = prog.take_link(link_id).unwrap();
    drop(link);

    assert_io_hits(&hits, 0);
}

#[test_log::test]
fn kprobe_single_partial_failure_rolls_back() {
    let target_tgid = std::process::id();
    let mut bpf = EbpfLoader::new()
        .override_global("TARGET_TGID", &target_tgid, true)
        .load(crate::KPROBE)
        .unwrap();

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

// Synchronous I/O guarantees the probe target runs before checking the counters.
fn trigger_read() {
    let mut file = fs::File::open("/dev/null").unwrap();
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

fn assert_expected_cookie_hits(before: CookieHits, after: CookieHits) {
    assert!(
        after[COOKIE_NONE_INDEX as usize] > before[COOKIE_NONE_INDEX as usize],
        "expected hits with no cookie to increase, before={before:?}, after={after:?}"
    );
    assert!(
        after[COOKIE_SET_INDEX as usize] > before[COOKIE_SET_INDEX as usize],
        "expected hits with the configured cookie to increase, before={before:?}, after={after:?}"
    );
    assert_eq!(
        after[COOKIE_UNEXPECTED_INDEX as usize], before[COOKIE_UNEXPECTED_INDEX as usize],
        "observed an unexpected cookie binding, before={before:?}, after={after:?}"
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

/// Whether native multi-kprobe coverage must succeed, including loading its helpers.
///
/// Bazel VM test targets enable this requirement; local runs may opt in with the same option.
fn kprobe_multi_required() -> bool {
    const ENV_VAR: &str = "AYA_TEST_REQUIRE_KPROBE_MULTI";
    match env::var_os(ENV_VAR) {
        None => false,
        Some(value) if value == "0" => false,
        Some(value) if value == "1" => true,
        Some(value) => panic!("{ENV_VAR} must be 0 or 1, got {value:?}"),
    }
}

fn assert_attach_cookie_unsupported(error: ProgramError) {
    // Native multi-kprobe support includes bpf_get_attach_cookie,
    // so tests requiring it must not accept a missing-helper load failure.
    assert!(
        !kprobe_multi_required(),
        "required kprobe coverage failed to load: {error}"
    );
    assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
        assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL));
        let log = verifier_log.as_ref();
        let id = BpfHelper::BPF_FUNC_get_attach_cookie as u32;
        assert!(log.lines().any(|line| {
            (line.starts_with("invalid func ") || line.starts_with("unknown func "))
                && line.ends_with(&format!("#{id}"))
        }), "expected rejection of bpf_get_attach_cookie, got: {log}");
    });
}
