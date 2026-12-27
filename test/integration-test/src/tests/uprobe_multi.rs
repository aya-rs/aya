use std::{
    path::Path,
    process::{Command, Output},
};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader,
    maps::{MapType, ring_buf::RingBuf},
    programs::{
        ProbeKind, ProgramError, UProbe,
        links::{FdLink, LinkError, LinkType},
        uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeError, UProbeScope},
    },
    sys::{UProbeMultiFeature, is_uprobe_multi_supported},
};
use rstest::rstest;

const PROG_A: &str = "uprobe_multi_trigger_program_a";
const PROG_B: &str = "uprobe_multi_trigger_program_b";
const PROG_NO_COOKIE: &str = "uprobe_multi_trigger_program_no_cookie";
const PROG_SYMBOL_INVALID: &str = "uprobe_multi_missing_symbol";
const UPROBE_MULTI: &str = "uprobe_multi";
const UPROBE_SINGLE: &str = "uprobe_single";
// Ring buffer sizes are rounded up to a page-sized power-of-two multiple when
// the object is loaded. Using 512 here therefore yields a one-page ring
// buffer on supported test systems, which is ample for the handful of `u64`
// cookie records emitted by these tests.
const RING_BUF_BYTE_SIZE: u32 = 512;

#[rstest]
fn tracefs_cleanup(#[values(1, 2)] count: usize) {
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    // The ordinary uprobe section uses per-point links, including Many for two points.
    let program: &mut UProbe = bpf.program_mut("test_uprobe").unwrap().try_into().unwrap();
    program.load().unwrap();
    let points = [PROG_A, PROG_B];
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
    super::check_tracefs_cleanup(
        "uprobe",
        count,
        || {
            let id = program
                .attach(
                    points[..count].iter().copied(),
                    "/proc/self/exe",
                    UProbeScope::CallingProcess,
                )
                .unwrap();
            program.take_link(id).unwrap()
        },
        |link| {
            assert!(matches!(
                FdLink::try_from(link),
                Err(LinkError::InvalidLink)
            ));
        },
    );
}

#[rstest]
fn tracefs_rolls_back_at_first_requested_cookie(#[values(0, 7)] cookie: u64) {
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let program: &mut UProbe = bpf.program_mut("test_uprobe").unwrap().try_into().unwrap();
    program.load().unwrap();
    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: None,
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(cookie),
        },
    ];

    // The second point fails, so the first must leave no tracefs event behind.
    super::check_tracefs_cleanup(
        "uprobe",
        0,
        || program.attach(points, "/proc/self/exe", UProbeScope::CallingProcess),
        |result| {
            assert_matches!(
                result,
                Err(ProgramError::UProbeError(UProbeError::LegacyPerfAttachPointError {
                    index: 1,
                    attach_error,
                    ..
                })) => assert_matches!(*attach_error, ProgramError::AttachCookieNotSupported)
            );
        },
    );
}

fn load_uprobe_multi() -> Option<Ebpf> {
    let loaded = EbpfLoader::new()
        .map_max_entries("RING_BUF", RING_BUF_BYTE_SIZE)
        .load(crate::UPROBE_MULTI);
    super::map_load_or_expect_unsupported(loaded, &[MapType::RingBuf])
}

fn run_scope_child() {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(std::env::current_exe().unwrap())
        .arg("tests::uprobe_multi::uprobe_multi_scope_child")
        .arg("--exact")
        .arg("--ignored")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        status.success(),
        "scope test child failed: {status}\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("running 1 test"),
        "scope test child did not run: {stdout}"
    );
}

#[test]
#[ignore = "run_scope_child runs this in a separate process"]
fn uprobe_multi_scope_child() {
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
}

#[test_log::test]
fn test_uprobe_attach_multi() {
    let Some(mut bpf) = load_uprobe_multi() else {
        return;
    };
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let prog: &mut UProbe = bpf.program_mut(UPROBE_MULTI).unwrap().try_into().unwrap();
    if !super::load_with_attach_cookie(prog.load()) {
        return;
    }

    const COOKIE_A: u64 = 0x11;
    const COOKIE_B: u64 = 0x22;

    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_NO_COOKIE),
            cookie: None,
        },
    ];
    let attach_res = prog.attach(
        points,
        Path::new("/proc/self/exe"),
        UProbeScope::CallingProcess,
    );
    if !is_uprobe_multi_supported(UProbeMultiFeature::LinkCreation).unwrap() {
        assert_matches!(
            attach_res,
            Err(ProgramError::UProbeError(
                UProbeError::MultiLinkNotSupported
            ))
        );
        return;
    }
    let link_id = attach_res.unwrap();

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    // CallingProcess must ignore events from another process.
    run_scope_child();
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
    uprobe_multi_trigger_program_no_cookie();
    uprobe_multi_trigger_program_a();

    prog.detach(link_id).unwrap();
    // Call again, expect no events because detach removed all active links.
    uprobe_multi_trigger_program_a();

    const EXP: &[u64] = &[COOKIE_A, COOKIE_B, 0, COOKIE_A];
    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, EXP);

    let pins = tempfile::Builder::new()
        .prefix("aya_uprobe_multi_")
        .tempdir_in("/sys/fs/bpf")
        .unwrap();
    let pin = pins.path().join("program");
    prog.pin(&pin).unwrap();
    let mut restored = UProbe::from_pin(&pin, ProbeKind::Entry).unwrap();
    let id = restored
        .attach([PROG_A], "/proc/self/exe", UProbeScope::CallingProcess)
        .unwrap();
    let link = FdLink::try_from(restored.take_link(id).unwrap()).unwrap();
    assert_eq!(
        link.info().unwrap().link_type().unwrap(),
        LinkType::UProbeMulti
    );
    pins.close().unwrap();
}

#[test_log::test]
fn restored_single_attaches_to_multiple_points() {
    let Some(mut bpf) = load_uprobe_multi() else {
        return;
    };
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let info = {
        let prog: &mut UProbe = bpf.program_mut(UPROBE_SINGLE).unwrap().try_into().unwrap();
        if !super::load_with_attach_cookie(prog.load()) {
            return;
        }
        prog.info().unwrap()
    };
    // SAFETY: The program above was loaded from a single uprobe entry section.
    let mut prog =
        unsafe { UProbe::from_program_info(info, UPROBE_SINGLE.into(), ProbeKind::Entry) }.unwrap();

    const COOKIE_A: u64 = 0x33;
    const COOKIE_B: u64 = 0x44;
    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
    ];
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .unwrap();

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    // Restoring a program must preserve the requested scope.
    run_scope_child();
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    prog.detach(link_id).unwrap();
    // Call again, expect no events because detach removed all underlying links.
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    // Reattach using the mode determined on first use.
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .unwrap();

    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    prog.detach(link_id).unwrap();

    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, vec![COOKIE_A, COOKIE_B, COOKIE_A, COOKIE_B]);
}

#[test_log::test]
fn test_uprobe_single_program_composite_link_drop_detaches_all_points() {
    let Some(mut bpf) = load_uprobe_multi() else {
        return;
    };
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let prog: &mut UProbe = bpf.program_mut(UPROBE_SINGLE).unwrap().try_into().unwrap();
    if !super::load_with_attach_cookie(prog.load()) {
        return;
    }

    const COOKIE_A: u64 = 0x55;
    const COOKIE_B: u64 = 0x66;
    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
    ];
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .expect("legacy single-mode multi-point attach should succeed");

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    let link = prog.take_link(link_id).unwrap();
    drop(link);

    // Call again, expect no events because dropping the managed composite link
    // must detach all underlying single-point links.
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, vec![COOKIE_A, COOKIE_B]);
}

#[test_log::test]
fn test_uprobe_attach_multi_invalid_symbol() {
    let Some(mut bpf) = load_uprobe_multi() else {
        return;
    };
    let prog: &mut UProbe = bpf.program_mut(UPROBE_MULTI).unwrap().try_into().unwrap();
    if !super::load_with_attach_cookie(prog.load()) {
        return;
    }

    let points = [PROG_A, PROG_SYMBOL_INVALID];

    let attach_res = prog.attach(
        points,
        Path::new("/proc/self/exe"),
        UProbeScope::CallingProcess,
    );
    // Symbols are resolved before the kernel is asked for a multi-uprobe link, so
    // the error doesn't depend on its support.
    assert_matches!(
        attach_res,
        Err(ProgramError::UProbeError(UProbeError::SymbolError { symbol, .. })) => {
            assert_eq!(symbol, PROG_SYMBOL_INVALID);
        }
    );
}

// Keep these bodies distinct so link-time ICF does not fold the symbols onto
// the same address; the exact values are otherwise irrelevant to the tests.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_a() {
    std::hint::black_box(0u64);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_b() {
    std::hint::black_box(1u64);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_no_cookie() {
    std::hint::black_box(2u64);
}
