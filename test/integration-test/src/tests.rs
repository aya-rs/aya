#![expect(
    clippy::self_named_module_files,
    reason = "the test harness uses a flat tests module"
)]

use std::{
    borrow::BorrowMut,
    collections::{HashMap, HashSet},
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
    programs::ProgramError,
    sys::{BpfHelper, SyscallError, is_map_supported},
    test_helpers::{ENOTSUPP, NetNsGuard, with_tracefs_probes},
    util::KernelVersion,
};
use aya_obj::{
    btf::BtfError,
    generated::{
        BPF_ATOMIC, BPF_CALL, BPF_DW, BPF_IMM, BPF_JMP, BPF_LD, BPF_PSEUDO_CALL, BPF_PSEUDO_FUNC,
        BPF_STX, BPF_W,
    },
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

fn vmlinux_btf_missing() -> bool {
    !kernel_config_enabled("CONFIG_DEBUG_INFO_BTF")
}

fn assert_missing_vmlinux_btf(error: BtfError) {
    assert_matches!(error, BtfError::FileError { path, error } => {
        assert_eq!(path, Path::new(VMLINUX_BTF));
        assert_eq!(error.kind(), ErrorKind::NotFound);
    });
}

fn kernel_btf() -> Option<Btf> {
    let missing = vmlinux_btf_missing();
    match Btf::from_sys_fs() {
        Ok(btf) => {
            assert!(!missing, "kernel BTF exists without CONFIG_DEBUG_INFO_BTF");
            Some(btf)
        }
        Err(error) => {
            assert!(missing, "failed to load available kernel BTF: {error}");
            assert_missing_vmlinux_btf(error);
            None
        }
    }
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
/// empty verifier log.
///
/// [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L1642-L1651
/// [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L2176-L2181
fn assert_rejected_before_verifier(error: ProgramError) {
    assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
        assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{verifier_log}");
        assert!(verifier_log.to_string().is_empty(), "{verifier_log}");
    });
}

fn unsupported_map_names<'a>(
    maps: impl IntoIterator<Item = (MapType, &'a [&'a str])>,
) -> Vec<&'a str> {
    maps.into_iter()
        .filter(|&(map_type, _)| !is_map_supported(map_type).unwrap())
        .flat_map(|(_, names)| names.iter().copied())
        .collect()
}

fn assert_unsupported_map(error: EbpfError, names: &[&str]) {
    assert!(!names.is_empty(), "map creation failed: {error}");
    assert_matches!(error, EbpfError::MapError(error) => {
        assert_matches!(error, MapError::CreateError { name, io_error } => {
            assert!(names.contains(&name.as_str()), "unexpected map {name}; expected {names:?}");
            assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{name}: {io_error}");
        });
    });
}

fn map_load_or_expect_unsupported(
    result: Result<Ebpf, EbpfError>,
    missing: &[&str],
) -> Option<Ebpf> {
    match result {
        Ok(bpf) => {
            assert!(
                missing.is_empty(),
                "map probe reported unsupported: {missing:?}"
            );
            Some(bpf)
        }
        Err(error) => {
            assert_unsupported_map(error, missing);
            None
        }
    }
}

/// Asserts that the verifier rejected a call to `helper` because the running
/// kernel predates it: the helper's ID is past the last one the kernel knows,
/// which it names `unknown` [1][2].
///
/// [1]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L6180-L6185
/// [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/disasm.c#L54-L60
fn assert_unsupported_helper(error: ProgramError, helper: BpfHelper) {
    assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
        let log = verifier_log.to_string();
        assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{log}");
        let expected = format!("invalid func unknown#{}", helper as u32);
        assert!(log.lines().any(|line| line == expected), "{expected:?} not in {log}");
    });
}

/// Returns whether the kernel can attach fentry, fexit and LSM programs, which
/// it links through BPF trampolines. Without an implementation for the
/// architecture, the kernel fails to prepare one with ENOTSUPP [1], as on
/// 32-bit ARM [2] and x86 [3]. arm64 kernels attach them to ftrace-managed
/// kernel functions through ftrace direct calls [4], which 6.4 added there
/// behind a config option [5]; without them that fails with ENOTSUPP [6].
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/trampoline.c#L1084-L1124
/// [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/net/bpf_jit_32.c
/// [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/net/Makefile#L6-L10
/// [4]: https://www.exein.io/blog/exploring-bpf-lsm-support-on-aarch64-with-ftrace
/// [5]: https://github.com/torvalds/linux/blob/2aa6ac035/arch/arm64/Kconfig#L188-L194
/// [6]: https://github.com/torvalds/linux/blob/2aa6ac035/kernel/bpf/trampoline.c#L234-L239
fn bpf_trampolines_supported() -> bool {
    kernel_config_enabled("CONFIG_64BIT")
        && (!kernel_config_enabled("CONFIG_ARM64")
            || kernel_config_enabled("CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS"))
}

/// Returns the link that `call` created, or `None` after asserting that it
/// failed with ENOTSUPP on a kernel without [`bpf_trampolines_supported`].
fn attach_or_expect_no_trampoline<T>(attached: Result<T, ProgramError>, call: &str) -> Option<T> {
    match attached {
        Ok(link) => Some(link),
        Err(error) => {
            assert!(!bpf_trampolines_supported(), "{call}: {error}");
            assert_matches!(error, ProgramError::SyscallError(SyscallError { call: actual, io_error }) => {
                assert_eq!(actual, call);
                assert_eq!(io_error.raw_os_error(), Some(ENOTSUPP), "{io_error}");
            });
            None
        }
    }
}

/// Returns whether 32-bit JITs can't compile `program` in `object`: they
/// reject atomic instructions [1][2] and BPF-to-BPF calls [3][4], and the
/// verifier rejects what they produce for the subprograms that callbacks
/// create [5].
///
/// [1]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/net/bpf_jit_32.c#L1896-L1898
/// [2]: https://github.com/torvalds/linux/blob/adc218676/arch/x86/net/bpf_jit_comp32.c#L2461-L2463
/// [3]: https://github.com/torvalds/linux/commit/e1d486445
/// [4]: https://github.com/torvalds/linux/blob/adc218676/arch/x86/net/bpf_jit_comp32.c#L2091-L2092
/// [5]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/verifier.c#L20117-L20123
fn rejected_by_32bit_jit(object: &[u8], program: &str) -> bool {
    let mut object = aya_obj::Object::parse(object).unwrap();
    let text_sections: HashSet<_> = object
        .functions
        .keys()
        .map(|&(section_index, _)| section_index)
        .collect();
    // Linking appends the subprograms and marks references to them.
    object.relocate_calls(&text_sections).unwrap();
    object.functions[&object.programs[program].function_key()]
        .instructions
        .iter()
        .any(|insn| {
            let code = u32::from(insn.code);
            let src_reg = u32::from(insn.src_reg());
            [BPF_STX | BPF_ATOMIC | BPF_W, BPF_STX | BPF_ATOMIC | BPF_DW].contains(&code)
                || (code == BPF_JMP | BPF_CALL && src_reg == BPF_PSEUDO_CALL)
                || (code == BPF_LD | BPF_IMM | BPF_DW && src_reg == BPF_PSEUDO_FUNC)
        })
}

/// Returns the value of `result`, or `None` after asserting that the kernel
/// requires a 32-bit JIT that can't compile `program` in `object`.
///
/// Without the interpreter as a fallback, the kernel fails such a load with
/// ENOTSUPP, whether it JITs the program whole [1] or by subprogram [2][3].
///
/// [1]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/core.c#L2425-L2428
/// [2]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/verifier.c#L20075-L20078
/// [3]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/verifier.c#L20117-L20123
fn ok_or_expect_32bit_jit_rejection<T>(
    result: Result<T, ProgramError>,
    object: &[u8],
    program: &str,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            assert!(
                !kernel_config_enabled("CONFIG_64BIT")
                    && kernel_config_enabled("CONFIG_BPF_JIT_ALWAYS_ON")
                    && rejected_by_32bit_jit(object, program),
                "load {program}: {error}"
            );
            assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                assert_eq!(io_error.raw_os_error(), Some(ENOTSUPP), "{verifier_log}");
            });
            None
        }
    }
}

/// Returns whether the kernel is a 6.12 stable release whose kprobe, uprobe
/// and tracepoint programs can't call `bpf_perf_event_read_value`.
///
/// 6.12.122 backported a change that drops the helper from
/// `bpf_tracing_func_proto` [1] because upstream already returns it from
/// `bpf_base_func_proto` [2], but not that earlier change.
///
/// [1]: https://github.com/gregkh/linux/commit/182d92b1c
/// [2]: https://github.com/torvalds/linux/commit/ae0a457f5
// TODO(https://lore.kernel.org/all/CAJ-ks9k6jhiK4f=EvuMV1y=2mOFE3T=P-j-kqSaQSr=veLchhw@mail.gmail.com/):
// end the range at the first 6.12 stable release that backports [2].
fn perf_event_read_value_unreachable() -> bool {
    let current = KernelVersion::current().unwrap();
    (KernelVersion::new(6, 12, 122)..KernelVersion::new(6, 13, 0)).contains(&current)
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

/// Like [`run_outcome`], for programs that record a `u32` they loaded.
///
/// From 6.18 [1] until 7.3 [2], the verifier can fail to mark a 32-bit
/// definition for zero extension when another path reaches the same
/// checkpoint. JITs that rely on the verifier to zero-extend, as every 32-bit
/// kernel's does [3][4], then leave a stale upper half in such a value, so keep
/// only the lower half there.
///
/// TODO(https://github.com/torvalds/linux/commit/7ce090afb): compare the whole
/// value once the 32-bit 6.18 kernels in CI carry the fix.
///
/// [1]: https://github.com/torvalds/linux/commit/107e16979
/// [2]: https://github.com/torvalds/linux/commit/7ce090afb
/// [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/net/bpf_jit_32.c#L2140-L2143
/// [4]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/net/bpf_jit_comp32.c#L2516-L2519
fn run_u32_outcome<T: BorrowMut<MapData>>(
    outcomes: &mut Array<T, Outcome>,
    index: u32,
    trigger: impl FnOnce(),
) -> Result<i64, (Status, i64)> {
    let outcome = run_outcome(outcomes, index, trigger);
    let stale_upper_half = !kernel_config_enabled("CONFIG_64BIT")
        && (KernelVersion::new(6, 18, 0)..KernelVersion::new(7, 3, 0))
            .contains(&KernelVersion::current().unwrap());
    if stale_upper_half {
        outcome.map(|value| value & i64::from(u32::MAX))
    } else {
        outcome
    }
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
