//! Tests the Info API.

// TODO: Figure out a way to assert that field is truly not present.
//       We can call `bpf_obj_get_info_by_fd()` and fill our target field with arbitrary data.
//       `E2BIG` error from `bpf_check_uarg_tail_zero()` will detect if we're accessing fields that
//       isn't supported on the kernel.
//       Issue is that `bpf_obj_get_info_by_fd()` will need to be public. :/

use std::{fs, io::ErrorKind, panic, time::SystemTime};

use assert_matches::assert_matches;
use aya::{
    Ebpf,
    maps::{Array, HashMap, IterableMap as _, MapError, MapType, loaded_maps},
    programs::{
        ProgramError, SocketFilter, TracePoint, TracePointError, UProbe, loaded_programs,
        uprobe::UProbeScope,
    },
    sys::SyscallError,
    util::KernelVersion,
};
use aya_obj::generated::bpf_prog_type;
use libc::ENOENT;

#[test_log::test]
fn test_loaded_programs() {
    // Since we are only testing the programs for their metadata, there is no need to "attach" them.
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let prog: &mut UProbe = bpf.program_mut("test_uprobe").unwrap().try_into().unwrap();
    prog.load().unwrap();
    let test_prog = prog.info().unwrap();

    let mut programs = loaded_programs();
    let info = loop {
        match programs
            .next()
            .expect("loaded programs must include our program")
        {
            Ok(info) => {
                if info.id() == test_prog.id() {
                    break info;
                }
            }
            Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
                match (call, io_error.raw_os_error()) {
                    // Another test can unload its program after the iterator reads its ID.
                    ("bpf_prog_get_fd_by_id", Some(ENOENT)) => {}
                    _ => panic!("{call} failed: {io_error}"),
                }
            }
            Err(err) => panic!("{err}"),
        }
    };

    let mut p: UProbe = unsafe {
        UProbe::from_program_info(info, "test_uprobe".into(), aya::programs::ProbeKind::Entry)
            .unwrap()
    };

    // Ensure we can perform basic operations on the re-created program.
    let res = p
        .attach(
            ["uprobe_function"],
            "/proc/self/exe",
            UProbeScope::CallingProcess,
        )
        .unwrap();

    // Ensure the program can be detached.
    p.detach(res).unwrap();
}

#[test_log::test]
fn test_program_info() {
    // `size_jitted` is zero without the JIT.
    let _guard = ensure_sysctl_enabled("/proc/sys/net/core/bpf_jit_enable");

    let mut bpf = Ebpf::load(crate::SIMPLE_PROG).unwrap();
    let prog: &mut SocketFilter = bpf.program_mut("simple_prog").unwrap().try_into().unwrap();
    prog.load().unwrap();
    let test_prog = prog.info().unwrap();

    // Test `bpf_prog_info` fields.
    assert_eq!(
        bpf_prog_type::BPF_PROG_TYPE_SOCKET_FILTER,
        test_prog.program_type()
    );
    assert!(test_prog.id() > 0);
    assert!(test_prog.tag() > 0);
    assert!(test_prog.size_jitted() > 0);
    assert!(test_prog.size_translated().is_some());
    assert!(test_prog.loaded_at().is_some());
    assert_eq!(Some(0), test_prog.created_by_uid());
    let maps = test_prog.map_ids().unwrap();
    assert_eq!(maps, Some(Vec::new()));
    assert_eq!(Some("simple_prog"), test_prog.name_as_str());
    assert_eq!(Some(true), test_prog.gpl_compatible());
    // https://github.com/torvalds/linux/commit/aba64c7da
    let kernel_version = KernelVersion::current().unwrap();
    assert!(
        test_prog.verified_instruction_count().is_some()
            || kernel_version < KernelVersion::new(5, 16, 0),
        "verified_insns is missing on {kernel_version}"
    );

    // We can't reliably test these fields since `0` can be interpreted as the actual value or
    // unavailable.
    test_prog.btf_id();

    // Ensure rest of the fields do not panic.
    test_prog.memory_locked().unwrap();
    test_prog.fd().unwrap();
}

#[test_log::test]
fn test_loaded_at() {
    let mut bpf: Ebpf = Ebpf::load(crate::SIMPLE_PROG).unwrap();
    let prog: &mut SocketFilter = bpf.program_mut("simple_prog").unwrap().try_into().unwrap();

    // SystemTime is not monotonic, which can cause this test to flake. We don't expect the clock
    // timestamp to continuously jump around, so we add some retries. If the test is ever correct,
    // we know that the value returned by loaded_at() was reasonable relative to SystemTime::now().
    let mut failures = Vec::new();
    for () in std::iter::repeat_n((), 5) {
        let t1 = SystemTime::now();
        prog.load().unwrap();

        let t2 = SystemTime::now();
        let loaded_at = prog.info().unwrap().loaded_at().unwrap();
        prog.unload().unwrap();

        let range = t1..t2;
        if range.contains(&loaded_at) {
            failures.clear();
            break;
        }
        failures.push(LoadedAtRange(loaded_at, range));
    }
    assert!(
        failures.is_empty(),
        "loaded_at was not in range: {failures:?}",
    );

    struct LoadedAtRange(SystemTime, std::ops::Range<SystemTime>);
    impl std::fmt::Debug for LoadedAtRange {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let Self(loaded_at, range) = self;
            write!(f, "{range:?}.contains({loaded_at:?})")
        }
    }
}

#[test_log::test]
fn test_prog_stats() {
    let _guard = ensure_sysctl_enabled("/proc/sys/kernel/bpf_stats_enabled");

    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let prog: &mut TracePoint = bpf
        .program_mut("test_tracepoint")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    // Syscall tracepoints exist only with CONFIG_FTRACE_SYSCALLS:
    // https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/syscalls.h#L137-L215
    let attached = prog.attach("syscalls", "sys_enter_bpf");
    if !super::kernel_config_enabled("CONFIG_FTRACE_SYSCALLS") {
        assert_matches!(attached, Err(ProgramError::TracePointError(TracePointError::FileError { filename, io_error })) => {
            assert!(filename.ends_with("events/syscalls/sys_enter_bpf/id"), "{filename:?}");
            assert_eq!(io_error.kind(), ErrorKind::NotFound);
        });
        return;
    }
    attached.unwrap();
    let test_prog = prog.info().unwrap();

    assert!(test_prog.run_count() > 0);
}

#[test_log::test]
fn list_loaded_maps() {
    // Load a program with maps.
    let mut bpf: Ebpf = Ebpf::load(crate::MAP_TEST).unwrap();
    let prog: &mut SocketFilter = bpf.program_mut("simple_prog").unwrap().try_into().unwrap();
    prog.load().unwrap();

    // Loaded maps should contain our test maps
    let maps: Vec<_> = loaded_maps()
        .filter_map(|result| match result {
            Ok(info) => Some(info),
            // BPF_MAP_GET_NEXT_ID returns an ID without holding a reference, so the map can be
            // removed before BPF_MAP_GET_FD_BY_ID. The kernel selftests and bpftool both skip the
            // resulting ENOENT:
            // https://github.com/torvalds/linux/blob/b15dc4170/kernel/bpf/syscall.c#L3184-L3207
            // https://github.com/torvalds/linux/blob/b95f03f04/tools/testing/selftests/bpf/prog_tests/bpf_obj_id.c#L205-L218
            // https://github.com/libbpf/bpftool/blob/5730b384d/src/map.c#L703-L719
            Err(MapError::SyscallError(err))
                if err.call == "bpf_map_get_fd_by_id"
                    && err.io_error.raw_os_error() == Some(ENOENT) =>
            {
                None
            }
            Err(err) => panic!("{err:?}"),
        })
        .collect();
    let map_ids = prog.info().unwrap().map_ids().unwrap().unwrap();
    assert_eq!(2, map_ids.len());
    for id in map_ids {
        assert!(
            maps.iter().any(|m| m.id() == id),
            "expected `loaded_maps()` to have `map_ids` from program",
        );
    }

    let hash: HashMap<_, u32, u8> = HashMap::try_from(bpf.map("BAR").unwrap()).unwrap();
    let hash_id = hash.map().info().unwrap().id();
    assert!(maps.iter().any(|map| map.id() == hash_id));

    let array: Array<_, u32> = Array::try_from(bpf.map("FOO").unwrap()).unwrap();
    let array_id = array.map().info().unwrap().id();
    assert!(maps.iter().any(|map| map.id() == array_id));
}

#[test_log::test]
fn test_map_info() {
    let mut bpf: Ebpf = Ebpf::load(crate::MAP_TEST).unwrap();
    let prog: &mut SocketFilter = bpf.program_mut("simple_prog").unwrap().try_into().unwrap();
    prog.load().unwrap();

    // Test `bpf_map_info` fields.
    let hash: HashMap<_, u32, u8> = HashMap::try_from(bpf.map("BAR").unwrap()).unwrap();
    let hash = hash.map().info().unwrap();
    assert_eq!(MapType::Hash, hash.map_type().unwrap());
    assert!(hash.id() > 0);
    assert_eq!(4, hash.key_size());
    assert_eq!(1, hash.value_size());
    assert_eq!(8, hash.max_entries());
    assert_eq!(Some("BAR"), hash.name_as_str());

    hash.map_flags();
    hash.fd().unwrap();

    let array: Array<_, u32> = Array::try_from(bpf.map("FOO").unwrap()).unwrap();
    let array = array.map().info().unwrap();
    assert_eq!(MapType::Array, array.map_type().unwrap());
    assert!(array.id() > 0);
    assert_eq!(4, array.key_size());
    assert_eq!(4, array.value_size());
    assert_eq!(10, array.max_entries());
    assert_eq!(Some("FOO"), array.name_as_str());

    array.map_flags();
    array.fd().unwrap();
}

fn ensure_sysctl_enabled<'a>(
    path: &'a str,
) -> Option<scopeguard::ScopeGuard<&'a str, impl FnOnce(&'a str)>> {
    let content = fs::read_to_string(path).unwrap();
    (!content.starts_with('1')).then(move || {
        fs::write(path, b"1").unwrap();
        scopeguard::guard(path, |path| fs::write(path, b"0").unwrap())
    })
}
