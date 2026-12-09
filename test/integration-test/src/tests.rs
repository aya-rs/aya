#![expect(
    clippy::self_named_module_files,
    reason = "the test harness uses a flat tests module"
)]
#![expect(clippy::print_stderr, reason = "integration tests print skip reasons")]
#![expect(
    clippy::use_debug,
    reason = "debug formatting aids diagnostics in tests"
)]

use std::{
    borrow::BorrowMut,
    collections::HashSet,
    error::Error as _,
    ffi::CString,
    fmt::Display,
    fs::{self, File, OpenOptions},
    io::{BufRead as _, BufReader},
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    ptr,
};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfError,
    maps::{Array, MapData, MapError, MapType},
    programs::{ProgramError, UProbe},
    sys::{BpfHelper, is_bpf_global_data_supported, is_map_supported},
    test_helpers::{NetNsGuard, with_tracefs_probes},
    util::KernelVersion,
};
use aya_obj::relocation::RelocationError;
use integration_common::{Outcome, Status};

/// Converts `path` for Aya's pinning APIs, which take C strings.
fn c_path(path: impl AsRef<Path>) -> CString {
    CString::new(path.as_ref().as_os_str().as_bytes()).unwrap()
}

/// Faults in the pages holding `bytes` and returns their address, for a BPF
/// program that reads them with `bpf_probe_read_user_str`.
///
/// That helper copies with `strncpy_from_user_nofault` [1], which runs with page
/// faults disabled [2]: if a page holding `bytes` is not mapped into this
/// process yet, the kernel returns -EFAULT instead of faulting it in.
///
/// A literal lives in a file-backed `.rodata` page that this process may never
/// have touched. It is mapped only if something nearby faulted it in, and
/// fault-around maps only pages already in the page cache [3], so whether the
/// read succeeds depends on what earlier test processes read. Reading each byte
/// maps its page; the reads are volatile so the compiler cannot elide them.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L214
/// [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/mm/maccess.c#L191-L193
/// [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/mm/memory.c#L5630-L5636
fn resident_ptr(bytes: &[u8]) -> *const u8 {
    for byte in bytes {
        let _: u8 = unsafe { ptr::read_volatile(byte) };
    }
    bytes.as_ptr()
}

/// Returns the value of `result`, or `None` after asserting that the running
/// kernel predates `since`, which added what `result` exercises, and that
/// `check` accepts the error. Older kernels may succeed through a backport.
fn ok_or_expect_before<T, E: Display>(
    result: Result<T, E>,
    since: KernelVersion,
    check: impl FnOnce(E),
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            let current = KernelVersion::current().unwrap();
            assert!(current < since, "failed on {current} >= {since}: {error}");
            check(error);
            None
        }
    }
}

/// Returns the loaded object, or `None` if the running kernel lacks one of
/// `map_types`, the types of the object's maps that not every kernel has.
///
/// Asserts that the load fails exactly when [`is_map_supported`] reports one of
/// them missing, and then with the EINVAL that the kernel returns for a type it
/// doesn't know [1].
///
/// [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L113-L118
fn map_load_or_expect_unsupported(
    result: Result<Ebpf, EbpfError>,
    map_types: &[MapType],
) -> Option<Ebpf> {
    let missing: Vec<_> = map_types
        .iter()
        .copied()
        .filter(|&map_type| !is_map_supported(map_type).unwrap())
        .collect();
    match result {
        Ok(bpf) => {
            assert!(missing.is_empty(), "loaded without support for {missing:?}");
            Some(bpf)
        }
        Err(error) => {
            assert_matches!(error, EbpfError::MapError(MapError::CreateError { name, map_type, io_error }) => {
                assert!(
                    missing.iter().any(|&missing| missing as u32 == map_type),
                    "creating {name:?} of type {map_type} failed: {io_error}; missing {missing:?}",
                );
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{name:?}: {io_error}");
            });
            None
        }
    }
}

/// Asserts that the verifier rejected a program with EINVAL and logged one of
/// `lines`.
fn assert_rejected_by_verifier(error: ProgramError, lines: &[&str]) {
    assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
        let log = verifier_log.as_ref();
        assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{log}");
        assert!(log.lines().any(|line| lines.contains(&line)), "none of {lines:?} in {log}");
    });
}

/// Asserts that the verifier rejected a call to `helper` because the running
/// kernel predates it: the helper's ID is past the last one the kernel knows,
/// which it names `unknown` [1][2]. Kernels before 4.10 print only the ID [3].
///
/// [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L6180-L6185
/// [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/disasm.c#L54-L60
/// [3]: https://github.com/torvalds/linux/commit/ebb676daa
fn assert_unsupported_helper(error: ProgramError, helper: BpfHelper) {
    let id = helper as u32;
    let line = if KernelVersion::current().unwrap() < KernelVersion::new(4, 10, 0) {
        format!("invalid func {id}")
    } else {
        format!("invalid func unknown#{id}")
    };
    assert_rejected_by_verifier(error, &[&line]);
}

/// Loads `prog`, which calls `helper`, or returns `false` after asserting that
/// the running kernel predates `since`, which added the helper.
fn load_with_helper(prog: &mut UProbe, helper: BpfHelper, since: KernelVersion) -> bool {
    ok_or_expect_before(prog.load(), since, |error| {
        assert_unsupported_helper(error, helper);
    })
    .is_some()
}

/// Loads `prog`, which calls `bpf_get_attach_cookie`, or returns `false` on
/// kernels before 5.15, which added it:
/// <https://github.com/torvalds/linux/commit/7adfc6c9b>
fn load_with_attach_cookie(prog: &mut UProbe) -> bool {
    load_with_helper(
        prog,
        BpfHelper::BPF_FUNC_get_attach_cookie,
        KernelVersion::new(5, 15, 0),
    )
}

/// Loads `bytes`, or returns `None` after asserting that the running kernel
/// lacks global data (added in 5.2): it gets no `.rodata` map, so the loader
/// can't relocate references to it.
fn load_or_expect_no_global_data(bytes: &[u8]) -> Option<Ebpf> {
    let loaded = Ebpf::load(bytes);
    if is_bpf_global_data_supported().unwrap() {
        return Some(loaded.unwrap());
    }
    assert_matches!(loaded, Err(EbpfError::RelocationError(error)) => {
        assert_matches!(
            error.source().and_then(|source| source.downcast_ref::<RelocationError>()),
            Some(RelocationError::SectionNotFound { .. }),
            "{error}"
        );
    });
    None
}

/// Returns whether the kernel is 6.12.122, whose kprobe, uprobe and tracepoint
/// programs can't call `bpf_perf_event_read_value`.
///
/// 6.12.122 backported a change that drops the helper from
/// `bpf_tracing_func_proto` [1] because upstream already returns it from
/// `bpf_base_func_proto` [2], but not that earlier change.
///
/// [1]: https://github.com/gregkh/linux/commit/182d92b1c
/// [2]: https://github.com/torvalds/linux/commit/ae0a457f5
// TODO(https://lore.kernel.org/all/CAJ-ks9k6jhiK4f=EvuMV1y=2mOFE3T=P-j-kqSaQSr=veLchhw@mail.gmail.com/):
// remove once CI runs a 6.12 stable release that backports [2].
fn perf_event_read_value_unreachable() -> bool {
    KernelVersion::current().unwrap() == KernelVersion::new(6, 12, 122)
}

// Returns whether BPF LSM was activated at boot.
fn is_bpf_lsm_active() -> bool {
    let file = File::open("/sys/kernel/security/lsm").unwrap();
    BufReader::new(file)
        .split(b',')
        .any(|entry| entry.unwrap().trim_ascii() == b"bpf")
}

fn run_netns_tokio<F, Fut, T>(test: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    let _netns = NetNsGuard::new().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    runtime.block_on(test())
}

// Tracefs event lists and the printk buffer are shared by every process in the
// guest. Tests that snapshot a list or clear and drain the buffer take an
// exclusive file lock for that resource. Keep the returned file alive until the
// test finishes using tracefs: closing it releases the lock. Keep the lock file
// on disk so all test processes lock the same inode.
fn lock_tracefs(resource: &str) -> File {
    let path = std::env::temp_dir().join(format!("aya-integration-{resource}.lock"));
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap();
    lock.lock().unwrap();
    lock
}

fn check_tracefs_cleanup<L>(pmu: &str, count: usize, attach: impl FnOnce() -> L, finish: fn(L)) {
    fn events(path: &Path) -> HashSet<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    let tracefs = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.join(format!("{pmu}_events")).try_exists().unwrap())
        .unwrap();
    let events_path = tracefs.join(format!("{pmu}_events"));
    // Both event files iterate the kernel's shared dynamic-event list. A
    // registration or removal in either family can shift a reader's position.
    let _lock = lock_tracefs("probe-events");
    let before = events(&events_path);
    let link = with_tracefs_probes(attach);
    let attached = events(&events_path);
    let added: Vec<_> = attached.difference(&before).collect();
    assert_eq!(added.len(), count, "registered events: {added:?}");

    // Run detach or the rejected conversion before checking the registrations.
    finish(link);

    let remaining = events(&events_path);
    for event in added {
        assert!(
            !remaining.contains(event),
            "event still registered: {event}"
        );
    }
}

/// Resets `index` in `outcomes`, calls `trigger`, and returns what the program
/// recorded there. The reset means a program that never runs or never records
/// reads as [`Status::NotRun`] instead of an earlier call's value.
fn run_outcome<T: BorrowMut<MapData>>(
    outcomes: &mut Array<T, Outcome>,
    index: u32,
    trigger: impl FnOnce(),
) -> Result<i64, (Status, i64)> {
    outcomes.set(index, &Outcome::default(), 0).unwrap();
    trigger();
    outcomes.get(&index, 0).unwrap().result()
}

mod array;
mod bloom_filter;
mod bpf_probe_read;
mod btf_map_of_maps;
mod btf_maps;
mod btf_relocations;
mod cgroup_array;
mod cgroup_storage;
mod cgrp_storage;
mod elf;
mod feature_probe;
mod fexit;
mod hash_map;
mod info;
mod inode_storage;
mod iter;
mod kprobe;
mod ksyms;
mod linear_data_structures;
mod load;
mod log;
mod lpm_trie;
mod lsm;
mod map_pin;
mod maps_disjoint;
mod per_cpu_array;
mod perf_event_array;
mod perf_event_bp;
mod printk;
mod prog_array;
mod prog_test_run;
mod raw_tracepoint;
mod rbpf;
mod relocations;
mod ring_buf;
mod sk_lookup;
mod sk_reuseport;
mod sk_storage;
mod smoke;
mod sock_map;
mod socket_filter;
mod stack_trace;
mod stack_trace_lsm;
mod strncmp;
mod tc_classid;
mod tc_netlink;
mod tcx;
mod uprobe_cookie;
mod uprobe_multi;
mod veth;
mod xdp;
