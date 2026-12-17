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
    collections::{HashMap, HashSet},
    error::Error as _,
    fmt::Display,
    fs::{self, File, OpenOptions},
    io::{BufRead as _, BufReader, ErrorKind},
    path::{Path, PathBuf},
    ptr,
    sync::LazyLock,
};

use assert_matches::assert_matches;
use aya::{
    Btf, Ebpf, EbpfError,
    maps::{Array, MapData, MapError, MapType},
    programs::{ProgramError, UProbe},
    sys::{BpfHelper, SyscallError, is_bpf_global_data_supported, is_map_supported},
    test_helpers::{ENOTSUPP, NetNsGuard, with_tracefs_probes},
    util::KernelVersion,
};
use aya_obj::{
    btf::{BtfError, BtfKind},
    relocation::RelocationError,
};
use integration_common::{Outcome, Status};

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

const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// The running kernel's configuration.
///
/// procfs omits `# CONFIG_... is not set` entries, so a disabled option is
/// absent from it.
static KERNEL_CONFIG: LazyLock<HashMap<String, procfs::ConfigSetting>> =
    LazyLock::new(|| procfs::kernel_config().unwrap());

/// Returns whether the running kernel was built with `name` set to `y`.
fn kernel_config_enabled(name: &str) -> bool {
    matches!(KERNEL_CONFIG.get(name), Some(procfs::ConfigSetting::Yes))
}

/// Returns whether the running kernel lacks `/sys/kernel/btf/vmlinux`. 5.4 added
/// the file [1], two releases after the option that generates the BTF [2].
///
/// [1]: https://github.com/torvalds/linux/commit/341dfcf8d
/// [2]: https://github.com/torvalds/linux/commit/e83b9f554
fn vmlinux_btf_missing() -> bool {
    KernelVersion::current().unwrap() < KernelVersion::new(5, 4, 0)
        || !kernel_config_enabled("CONFIG_DEBUG_INFO_BTF")
}

fn assert_missing_vmlinux_btf(error: BtfError) {
    assert_matches!(error, BtfError::FileError { path, error } => {
        assert_eq!(path, Path::new(VMLINUX_BTF));
        assert_eq!(error.kind(), ErrorKind::NotFound);
    });
}

/// The kernel's BTF, or `None` if it was built without it.
static KERNEL_BTF: LazyLock<Option<Btf>> = LazyLock::new(|| {
    let missing = vmlinux_btf_missing();
    match Btf::from_sys_fs() {
        Ok(btf) => {
            assert!(!missing, "unexpected kernel BTF");
            Some(btf)
        }
        Err(error) => {
            assert!(missing, "failed to load available kernel BTF: {error}");
            assert_missing_vmlinux_btf(error);
            None
        }
    }
});

fn kernel_btf() -> Option<&'static Btf> {
    KERNEL_BTF.as_ref()
}

/// Returns whether `btf` has a type called `name` of the given kind.
fn btf_has_type(btf: &Btf, name: &str, kind: BtfKind) -> bool {
    match btf.id_by_type_name_kind(name, kind) {
        Ok(_id) => true,
        Err(error) => {
            assert_missing_btf_type(error, name);
            false
        }
    }
}

fn assert_missing_btf_type(error: BtfError, name: &str) {
    assert_matches!(error, BtfError::UnknownBtfTypeName { type_name } => {
        assert_eq!(type_name, name);
    });
}

/// Returns the value of `loaded`, or `None` after asserting that the running
/// kernel predates `since`, which added the type `name` that the program attaches
/// to. Aya looks it up in the kernel's BTF before loading the program.
fn load_or_expect_no_target(
    loaded: Result<(), ProgramError>,
    since: KernelVersion,
    name: &str,
) -> Option<()> {
    ok_or_expect_before(loaded, since, |error| {
        assert_matches!(error, ProgramError::Btf(error) => assert_missing_btf_type(error, name));
    })
}

fn assert_missing_vmlinux_btf_on_load(error: EbpfError) {
    assert_matches!(error, EbpfError::BtfError(error) => assert_missing_vmlinux_btf(error));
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

/// Asserts that the kernel rejected a program before verifying it, as it does
/// a program type [1] or load flag [2] it doesn't know: with EINVAL and an
/// empty verifier log. Before 4.17 added `expected_attach_type` [3], the kernel
/// instead rejected a program that sets it with E2BIG [4].
///
/// [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L1642-L1651
/// [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L2176-L2181
/// [3]: https://github.com/torvalds/linux/commit/5e43f899b
/// [4]: https://github.com/torvalds/linux/blob/bebc6082d/kernel/bpf/syscall.c#L75-L87
fn assert_rejected_before_verifier(error: ProgramError) {
    assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
        match io_error.raw_os_error() {
            Some(libc::EINVAL) => {}
            Some(libc::E2BIG) => {
                let current = KernelVersion::current().unwrap();
                assert!(current < KernelVersion::new(4, 17, 0), "{current}: {io_error}");
            }
            _ => panic!("unexpected load failure: {io_error}; {verifier_log}"),
        }
        assert!(verifier_log.as_ref().is_empty(), "{verifier_log}");
    });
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
                    "creating {name} of type {map_type} failed: {io_error}; missing {missing:?}",
                );
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{name}: {io_error}");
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

/// Loads an LSM program for `hook`, or returns `None` after asserting that the
/// running kernel was built without the BPF LSM: it then lacks the functions
/// that these programs attach to [1].
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/Makefile#L45
fn lsm_load_or_expect_no_hook(
    hook: &str,
    load: impl FnOnce(&str) -> Result<(), ProgramError>,
) -> Option<Result<(), ProgramError>> {
    let result = load(hook);
    if kernel_config_enabled("CONFIG_BPF_LSM") {
        return Some(result);
    }
    assert_matches!(result, Err(ProgramError::Btf(error)) => {
        assert_missing_btf_type(error, &format!("bpf_lsm_{hook}"));
    });
    None
}

/// Returns whether the running kernel has the BPF trampolines that fentry,
/// fexit and LSM programs attach through. Without an implementation
/// for the architecture, the kernel fails to prepare one with ENOTSUPP [1].
/// arm64 kernels attach them to ftrace-managed kernel functions through
/// ftrace direct calls [2], which 6.4 added there behind a config option
/// [3]; without them that fails with ENOTSUPP [4].
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/trampoline.c#L1084-L1124
/// [2]: https://www.exein.io/blog/exploring-bpf-lsm-support-on-aarch64-with-ftrace
/// [3]: https://github.com/torvalds/linux/blob/2aa6ac035/arch/arm64/Kconfig#L188-L194
/// [4]: https://github.com/torvalds/linux/blob/2aa6ac035/kernel/bpf/trampoline.c#L234-L239
fn has_bpf_trampolines() -> bool {
    !kernel_config_enabled("CONFIG_ARM64")
        || kernel_config_enabled("CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS")
}

/// Returns the link that `call` created, or `None` after asserting that it
/// failed with ENOTSUPP on a kernel without BPF trampolines.
fn attach_or_expect_no_trampoline<T>(attached: Result<T, ProgramError>, call: &str) -> Option<T> {
    match attached {
        Ok(link) => Some(link),
        Err(error) => {
            assert!(!has_bpf_trampolines(), "{call}: {error}");
            assert_matches!(error, ProgramError::SyscallError(SyscallError { call: actual, io_error }) => {
                assert_eq!(actual, call);
                assert_eq!(io_error.raw_os_error(), Some(ENOTSUPP), "{io_error}");
            });
            None
        }
    }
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
