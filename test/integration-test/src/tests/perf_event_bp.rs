use std::{collections::HashMap, fs, io::ErrorKind, num::ParseIntError, path::PathBuf};

use assert_matches::assert_matches;
use aya::{
    Ebpf, maps,
    programs::{
        ProgramError,
        perf_event::{
            BreakpointConfig, PerfBreakpointLength, PerfBreakpointType, PerfEventConfig,
            PerfEventScope, SamplePolicy,
        },
    },
    sys::SyscallError,
    util::online_cpus,
};
use integration_common::perf_event_bp::Hit;
use scopeguard::defer;

/// Breakpoint events report their sample period as each hit's period [1],
/// and a period of 1 runs the program on every hit, which the tests trigger
/// once per scope.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/events/core.c#L10493-L10500
const SAMPLE_PERIOD: u64 = 1;

fn find_system_map() -> Vec<PathBuf> {
    const BOOT_PATH: &str = "/boot/";
    const SYSTEM_MAP_PREFIX: &str = "System.map-";
    let mut system_maps = Vec::new();
    for (i, entry) in fs::read_dir(BOOT_PATH)
        .unwrap_or_else(|error| panic!("fs::read_dir({BOOT_PATH}): {error:?}"))
        .enumerate()
    {
        let entry = entry.unwrap_or_else(|error| {
            panic!("fs::read_dir({BOOT_PATH}).enumerate().nth({i}): {error:?}")
        });
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(SYSTEM_MAP_PREFIX.as_bytes())
        {
            continue;
        }
        system_maps.push(entry.path());
    }
    system_maps
}

struct KernelSymbol<'a> {
    address: u64,
    #[expect(dead_code, reason = "parsed for completeness")]
    r#type: &'a str,
    name: &'a str,
    #[expect(dead_code, reason = "parsed for completeness")]
    module: Option<&'a str>,
}

fn parse_kernel_symbol(line: &str) -> Option<KernelSymbol<'_>> {
    let mut parts = line.splitn(4, char::is_whitespace);
    let address = parts.next()?;
    let r#type = parts.next()?;
    let name = parts.next()?;
    let module = parts.next();
    // TODO(https://github.com/rust-lang/rust-clippy/issues/14112): Remove this allowance
    // when the lint behaves more sensibly.
    #[expect(clippy::manual_ok_err, reason = "type ascription")]
    let address = match u64::from_str_radix(address, 16) {
        Ok(address) => Some(address),
        Err(ParseIntError { .. }) => None,
    }?;
    Some(KernelSymbol {
        address,
        r#type,
        name,
        module,
    })
}

fn parse_kernel_symbols(content: &str) -> HashMap<&str, Vec<u64>> {
    let mut kernel_symbols = HashMap::<_, Vec<_>>::new();
    for line in content.lines() {
        let KernelSymbol {
            address,
            r#type: _,
            name,
            module: _,
        } = parse_kernel_symbol(line).unwrap_or_else(|| panic!("parse_kernel_symbol({line})"));
        kernel_symbols.entry(name).or_default().push(address);
    }
    kernel_symbols
}

#[track_caller]
fn run_breakpoint_case<F>(config: BreakpointConfig, mut trigger: F, expected_addr: u64)
where
    F: FnMut(),
{
    let mut bpf = Ebpf::load(crate::PERF_EVENT_BP).unwrap();

    let tgid = std::process::id();
    // perf_event_open targets a task. Libtest may run the trigger on a
    // worker thread whose TID differs from its thread group's ID.
    // SAFETY: SYS_gettid takes no arguments and has no safety requirements.
    let tid = u32::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
    let mut target_tgid = maps::Array::try_from(bpf.map_mut("TARGET_TGID").unwrap()).unwrap();
    target_tgid.set(0, &tgid, 0).unwrap();
    let mut map: maps::HashMap<_, u32, Hit> = bpf.take_map("READERS").unwrap().try_into().unwrap();

    let prog: &mut aya::programs::PerfEvent = bpf
        .program_mut("perf_event_bp")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();

    // x86 debug registers cannot trigger on read-only watchpoints, so the
    // kernel rejects `HW_BREAKPOINT_R` outright, see
    // https://github.com/torvalds/linux/blob/adc218676/arch/x86/kernel/hw_breakpoint.c#L345-L377.
    let type_supported = !(cfg!(any(target_arch = "x86", target_arch = "x86_64"))
        && matches!(
            config,
            BreakpointConfig::Data {
                r#type: PerfBreakpointType::Read,
                ..
            }
        ));

    let [arm32, arm64] = ["CONFIG_ARM", "CONFIG_ARM64"].map(super::kernel_config_enabled);
    let mut calling_process_scopes = Vec::new();
    let mut one_process_scopes = Vec::new();
    let mut all_processes_one_cpu_scopes = Vec::new();

    for cpu in online_cpus().unwrap() {
        calling_process_scopes.push(PerfEventScope::CallingProcess { cpu: Some(cpu) });
        one_process_scopes.push(PerfEventScope::OneProcess {
            pid: tid,
            cpu: Some(cpu),
        });
        all_processes_one_cpu_scopes.push(PerfEventScope::AllProcessesOneCpu { cpu });
    }

    let scope_groups = &[
        &[PerfEventScope::CallingProcess { cpu: None }][..],
        &[PerfEventScope::OneProcess {
            pid: tid,
            cpu: None,
        }][..],
        calling_process_scopes.as_slice(),
        one_process_scopes.as_slice(),
        all_processes_one_cpu_scopes.as_slice(),
    ];

    for scope_group in scope_groups {
        let mut link_ids = Vec::new();
        for scope in *scope_group {
            // arm64 rejects per-task kernel breakpoints (the scopes that carry
            // a PID) to avoid single-step bookkeeping, see
            // https://github.com/torvalds/linux/blob/adc218676/arch/arm64/kernel/hw_breakpoint.c#L566-L571.
            // arm32 rejects per-CPU breakpoints for the same reason, see
            // https://github.com/torvalds/linux/blob/adc218676/arch/arm/kernel/hw_breakpoint.c#L642-L647.
            let scope_supported = type_supported
                && match scope {
                    PerfEventScope::CallingProcess { cpu: _ }
                    | PerfEventScope::OneProcess { pid: _, cpu: _ } => !arm64,
                    PerfEventScope::AllProcessesOneCpu { cpu: _ } => !arm32,
                };
            let attach = prog.attach(
                PerfEventConfig::Breakpoint(config),
                *scope,
                SamplePolicy::Period(SAMPLE_PERIOD),
                true,
            );
            if scope_supported {
                let link_id = attach.unwrap_or_else(|error| {
                    panic!("{config:?} {scope:?} attach failed: {error:?}")
                });
                link_ids.push(link_id);
            } else {
                assert_matches!(
                    attach.unwrap_err(),
                    ProgramError::SyscallError(SyscallError {
                        call: "perf_event_open",
                        io_error,
                    }) => assert_eq!(io_error.kind(), ErrorKind::InvalidInput, "{io_error}")
                );
            }
        }
        let attached = !link_ids.is_empty();
        defer! {
            for link_id in link_ids {
                prog.detach(link_id).unwrap();
            }
        }

        trigger();

        let lookup = map.get(&tgid, 0);
        if attached {
            let Hit {
                addr,
                sample_period,
            } = lookup.unwrap_or_else(|error| {
                panic!("{config:?} {scope_group:?} map lookup failed: {error:?}")
            });
            assert_eq!(
                addr, expected_addr,
                "{config:?} recorded unexpected address"
            );
            assert_eq!(
                sample_period, SAMPLE_PERIOD,
                "{config:?} recorded unexpected sample period"
            );
            // Each scope must record its own hit.
            map.remove(&tgid).unwrap();
        } else {
            assert_matches!(lookup.unwrap_err(), maps::MapError::KeyNotFound);
        }
    }
}

fn get_address(symbols: &HashMap<&str, Vec<u64>>, name: &str) -> Option<u64> {
    symbols.get(name).map(|addrs| match addrs.as_slice() {
        [addr] => *addr,
        [] => panic!("no address found for {name} in {symbols:?}"),
        addrs => panic!("multiple addresses found for {name}: {addrs:?}"),
    })
}

/// Returns the errno with which `attached` failed to open its perf event.
fn perf_event_open_errno<T>(attached: Result<T, ProgramError>) -> i32 {
    assert_matches!(attached.err(), Some(ProgramError::SyscallError(SyscallError {
        call: "perf_event_open",
        io_error,
    })) => io_error.raw_os_error().unwrap())
}

/// 32-bit ARM opens breakpoint events with the default overflow handler,
/// which Aya replaces only after `perf_event_open`, and that handler must
/// single-step, which ARM can't do in the kernel: it rejects kernel addresses
/// with EPERM [1], where any address at or above `PAGE_OFFSET` is one [2][3].
/// It also rejects load-only and store-only watchpoints on debug
/// architectures before v8 [4]. Watch this task's writes to a user-space
/// address instead, unless the CPU lacks the debug monitor mode that every
/// breakpoint needs [5].
///
/// [1]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/kernel/hw_breakpoint.c#L630-L640
/// [2]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/kernel/hw_breakpoint.c#L452-L461
/// [3]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/include/asm/memory.h#L34-L47
/// [4]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/kernel/hw_breakpoint.c#L649-L656
/// [5]: https://github.com/torvalds/linux/blob/adc218676/arch/arm/kernel/hw_breakpoint.c#L594-L596
fn perf_event_bp_arm32() {
    let page_offset = match super::KERNEL_CONFIG.get("CONFIG_PAGE_OFFSET") {
        Some(procfs::ConfigSetting::Value(value)) => {
            u64::from_str_radix(value.strip_prefix("0x").unwrap(), 16).unwrap()
        }
        setting => panic!("unexpected CONFIG_PAGE_OFFSET: {setting:?}"),
    };
    let mut watched = 0u8;
    let watched_ptr = &raw mut watched;
    let watched_address = u64::try_from(watched_ptr.addr()).unwrap();
    let watch = |address| BreakpointConfig::Data {
        r#type: PerfBreakpointType::ReadWrite,
        address,
        length: PerfBreakpointLength::Len1,
    };

    let mut bpf = Ebpf::load(crate::PERF_EVENT_BP).unwrap();
    let prog: &mut aya::programs::PerfEvent = bpf
        .program_mut("perf_event_bp")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    let mut attach = |address| {
        prog.attach(
            PerfEventConfig::Breakpoint(watch(address)),
            PerfEventScope::CallingProcess { cpu: None },
            SamplePolicy::Period(SAMPLE_PERIOD),
            true,
        )
    };
    match perf_event_open_errno(attach(page_offset)) {
        libc::ENODEV => assert_eq!(perf_event_open_errno(attach(watched_address)), libc::ENODEV),
        libc::EPERM => {
            run_breakpoint_case(
                watch(watched_address),
                // SAFETY: watched_ptr points to `watched`, which outlives the call.
                || unsafe { watched_ptr.write_volatile(1) },
                watched_address,
            );
            assert_eq!(watched, 1);
        }
        errno => panic!("unexpected errno for a kernel breakpoint: {errno}"),
    }
}

// TODO(https://github.com/aya-rs/aya/issues/349): run this on MIPS once
// the program can read addr with a CO-RE relocation.
#[cfg_attr(
    any(target_arch = "mips", target_arch = "mips64"),
    ignore = "the offset of bpf_perf_event_data.addr depends on the kernel's configuration"
)]
#[test_log::test]
fn perf_event_bp() {
    if super::kernel_config_enabled("CONFIG_ARM") {
        perf_event_bp_arm32();
        return;
    }

    // Search for the address of modprobe_path. Prefer to grab it directly from
    // kallsyms, but if it's not there we can grab it from System.map and apply
    // the kaslr offset.
    const KALLSYMS_PATH: &str = "/proc/kallsyms";
    let kernel_symbols = fs::read_to_string(KALLSYMS_PATH)
        .unwrap_or_else(|error| panic!("fs::read_to_string({KALLSYMS_PATH}): {error:?}"));
    let kernel_symbols = parse_kernel_symbols(&kernel_symbols);

    let attach_addr = if let Some(addr) = get_address(&kernel_symbols, "modprobe_path") {
        addr
    } else {
        let gunzip_addr = get_address(&kernel_symbols, "gunzip")
            .unwrap_or_else(|| panic!("gunzip not found in {kernel_symbols:?}"));

        let system_map = find_system_map();
        let system_map = match system_map.as_slice() {
            [system_map] => system_map,
            [] => panic!("no system map found"),
            system_maps => panic!("multiple system maps found: {system_maps:?}"),
        };
        let system_map = fs::read_to_string(system_map).unwrap_or_else(|error| {
            panic!("fs::read_to_string({}): {error:?}", system_map.display())
        });
        let system_map = parse_kernel_symbols(&system_map);

        let gunzip_debug_addr = get_address(&system_map, "gunzip")
            .unwrap_or_else(|| panic!("gunzip not found in {system_map:?}"));
        let modprobe_path_debug_addr = get_address(&system_map, "modprobe_path")
            .unwrap_or_else(|| panic!("modprobe_path not found in {system_map:?}"));

        let kaslr_offset = gunzip_addr.wrapping_sub(gunzip_debug_addr);
        modprobe_path_debug_addr.wrapping_add(kaslr_offset)
    };

    // Trigger the hardware breakpoint by reading or writing
    // /proc/sys/kernel/modprobe, the sysctl connected to modprobe_path.
    //
    // See https://github.com/torvalds/linux/blob/e5f0a698b/kernel/module/main.c#L132-L150.
    const MODPROBE_PATH: &str = "/proc/sys/kernel/modprobe";

    let read = |modprobe_contents: &mut Option<String>| {
        let contents = fs::read_to_string(MODPROBE_PATH)
            .unwrap_or_else(|error| panic!("fs::read_to_string({MODPROBE_PATH}): {error:?}"));
        if let Some(modprobe_contents) = modprobe_contents {
            assert_eq!(*modprobe_contents, contents);
        }
        *modprobe_contents = Some(contents);
    };

    let write = |contents: &str| {
        fs::write(MODPROBE_PATH, contents.as_bytes())
            .unwrap_or_else(|error| panic!("fs::write({MODPROBE_PATH}, ..): {error:?}"));
    };

    let mut modprobe_contents_before = None;
    run_breakpoint_case(
        BreakpointConfig::Data {
            r#type: PerfBreakpointType::Read,
            address: attach_addr,
            length: PerfBreakpointLength::Len1,
        },
        || read(&mut modprobe_contents_before),
        attach_addr,
    );
    let modprobe_contents_before = modprobe_contents_before.unwrap();

    run_breakpoint_case(
        BreakpointConfig::Data {
            r#type: PerfBreakpointType::Write,
            address: attach_addr,
            length: PerfBreakpointLength::Len1,
        },
        || write(&modprobe_contents_before),
        attach_addr,
    );

    let mut modprobe_contents_after = None;
    run_breakpoint_case(
        BreakpointConfig::Data {
            r#type: PerfBreakpointType::ReadWrite,
            address: attach_addr,
            length: PerfBreakpointLength::Len1,
        },
        || read(&mut modprobe_contents_after),
        attach_addr,
    );
    let modprobe_contents_after = modprobe_contents_after.unwrap();

    run_breakpoint_case(
        BreakpointConfig::Data {
            r#type: PerfBreakpointType::ReadWrite,
            address: attach_addr,
            length: PerfBreakpointLength::Len1,
        },
        || write(&modprobe_contents_after),
        attach_addr,
    );

    // Just for fun.
    assert_eq!(modprobe_contents_before, modprobe_contents_after);

    let execute_addr = {
        // `None` rather than `panic!` so the rest of the test stays reachable
        // on architectures that only build it.
        const GETPGID_SYMBOL: Option<&str> = cfg_select! {
            // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/syscall_wrapper.h#L14-L20
            target_arch = "x86" => Some("__ia32_sys_getpgid"),
            target_arch = "x86_64" => Some("__x64_sys_getpgid"),
            target_arch = "aarch64" => Some("__arm64_sys_getpgid"),
            _ => None,
        };
        let getpgid_symbol = GETPGID_SYMBOL.expect("unsupported architecture");
        get_address(&kernel_symbols, getpgid_symbol)
            .unwrap_or_else(|| panic!("{getpgid_symbol} not found in {kernel_symbols:?}"))
    };

    run_breakpoint_case(
        BreakpointConfig::Instruction {
            address: execute_addr,
        },
        || {
            nix::unistd::getpgid(None).unwrap();
        },
        execute_addr,
    );
}
