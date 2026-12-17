//! Integration tests for kernel symbol (ksym) resolution.

use std::{
    fs::File,
    io::{BufRead as _, BufReader},
};

use assert_matches::assert_matches;
use aya::{
    Btf, Ebpf, EbpfError, EbpfLoader,
    maps::{Array, MapData},
    programs::{BtfTracePoint, ProgramError},
    util::KernelVersion,
};
use aya_obj::{
    KsymsError,
    btf::{BtfError, BtfKind},
};
use test_log::test;

const PROC_KALLSYMS: &str = "/proc/kallsyms";
const SYS_ENTER: &str = "sys_enter";

fn kallsyms_available() -> bool {
    let file = File::open(PROC_KALLSYMS)
        .unwrap_or_else(|e| panic!("failed to open {PROC_KALLSYMS}: {e:?}"));
    for line in BufReader::new(file).lines() {
        let line =
            line.unwrap_or_else(|e| panic!("failed to read the line from {PROC_KALLSYMS}: {e:?}"));
        if let Some(addr) = line.split_whitespace().next() {
            let addr = u64::from_str_radix(addr, 16)
                .unwrap_or_else(|e| panic!("failed to parse the address: {addr}: {e:?}"));
            if addr != 0 {
                return true;
            }
        }
    }
    false
}

fn kallsyms_find(symbol_name: &str) -> Option<u64> {
    let file = File::open(PROC_KALLSYMS)
        .unwrap_or_else(|e| panic!("failed to open {PROC_KALLSYMS}: {e:?}"));
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    while reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("failed to read the line from {PROC_KALLSYMS}: {e:?}"))
        != 0
    {
        let mut parts = line.split_whitespace();
        let addr = parts.next();
        if parts.nth(1) == Some(symbol_name) {
            let addr = addr.expect("kallsyms entry with a name must have an address");
            let addr = u64::from_str_radix(addr, 16)
                .unwrap_or_else(|e| panic!("failed to parse the address: {addr}: {e:?}"));
            return Some(addr);
        }
        line.clear();
    }
    None
}

/// Loads `prog`, or asserts that the kernel rejected it with EINVAL because it
/// predates typed ksyms, which 5.10 added [1].
///
/// Kernels before 5.5 predate BTF tracepoints and lack the `btf_trace_*`
/// typedefs Aya looks up before loading; later kernels without typed ksyms
/// reject the program's `ld_imm64` of a BTF ID.
///
/// [1]: https://github.com/torvalds/linux/commit/4976b718c
fn load_or_expect_no_typed_ksyms(prog: &mut BtfTracePoint, btf: &Btf) -> Option<()> {
    super::ok_or_expect_before(
        prog.load(SYS_ENTER, btf),
        KernelVersion::new(5, 10, 0),
        |error| match error {
            ProgramError::Btf(BtfError::UnknownBtfTypeName { type_name }) => {
                assert_eq!(type_name, format!("btf_trace_{SYS_ENTER}"));
                let current = KernelVersion::current().unwrap();
                let since = KernelVersion::new(5, 5, 0);
                assert!(
                    current < since,
                    "{type_name} missing on {current} >= {since}"
                );
            }
            error => {
                assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                    assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{verifier_log}");
                });
            }
        },
    )
}

/// Written to every output slot before the program attaches. The programs ignore
/// `bpf_map_update_elem` failures, and several checks expect zero, so a slot the
/// program never wrote must not read as zero.
const UNWRITTEN: u64 = u64::MAX;

fn seed_output(ebpf: &mut Ebpf, name: &str) {
    let mut output: Array<_, u64> = Array::try_from(ebpf.map_mut(name).unwrap()).unwrap();
    for key in 0..output.len() {
        output.set(key, &UNWRITTEN, 0).unwrap();
    }
}

#[track_caller]
fn read_output(output: &Array<&MapData, u64>, key: u32) -> u64 {
    let value = output.get(&key, 0).unwrap();
    assert_ne!(value, UNWRITTEN, "the program did not write key {key}");
    value
}

mod output_keys {
    pub(super) const WEAK_TYPED: u32 = 2;
    pub(super) const KFUNC_ADDR: u32 = 3;
    pub(super) const KFUNC_CALLED: u32 = 4;
    pub(super) const TYPED_MARKER: u32 = 5;
    pub(super) const KFUNC2_ADDR: u32 = 6;
    pub(super) const KFUNC2_CALLED: u32 = 7;
    pub(super) const TYPELESS_ADDR: u32 = 8;
    pub(super) const WEAK_TYPELESS: u32 = 9;
    pub(super) const TYPELESS_MARKER: u32 = 10;
}

mod output_keys_strong {
    pub(super) const TYPED_ADDR: u32 = 0;
    pub(super) const TYPED_VALUE: u32 = 1;
    pub(super) const PER_CPU_PTR_ADDR: u32 = 2;
    pub(super) const PER_CPU_PTR_VALUE: u32 = 3;
    pub(super) const MARKER: u32 = 4;
}

/// Test STRONG typed ksym resolution with per-cpu helpers.
/// Tests: strong ksym (`bpf_prog_active`), `bpf_this_cpu_ptr`, `bpf_per_cpu_ptr`.
#[test]
fn ksyms_typed_strong() {
    let Some(btf) = super::kernel_btf() else {
        return;
    };

    let var_in_btf = match btf.id_by_type_name_kind("bpf_prog_active", BtfKind::Var) {
        Ok(_id) => true,
        Err(BtfError::UnknownBtfTypeName { type_name }) => {
            assert_eq!(type_name, "bpf_prog_active");
            false
        }
        Err(error) => panic!("unexpected kernel BTF error: {error}"),
    };
    let loaded = EbpfLoader::new().btf(&btf).load(crate::KSYMS_STRONG);
    if !var_in_btf {
        assert_matches!(loaded, Err(EbpfError::KsymsError(KsymsError::VariableNotFound { name })) => {
            assert_eq!(name, "bpf_prog_active");
        });
        return;
    }
    let mut bpf = loaded.unwrap();

    seed_output(&mut bpf, "strong_output");

    let prog: &mut BtfTracePoint = bpf
        .program_mut("ksyms_typed_strong")
        .unwrap()
        .try_into()
        .unwrap();

    let loaded = prog.load(SYS_ENTER, &btf);
    if !super::kernel_config_enabled("CONFIG_KALLSYMS_ALL") {
        // The verifier resolves a BTF variable's address through kallsyms.
        // https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/verifier.c#L11270-L11276
        assert_matches!(loaded, Err(ProgramError::LoadError { io_error, verifier_log }) => {
            assert_eq!(io_error.raw_os_error(), Some(libc::ENOENT), "{verifier_log}");
            assert!(verifier_log.to_string().contains("failed to find the address for kernel symbol 'bpf_prog_active'"), "{verifier_log}");
        });
        return;
    }
    loaded.unwrap();
    prog.attach().unwrap();

    // Trigger the tracepoint
    drop(std::fs::metadata("/"));

    let output: Array<_, u64> = Array::try_from(bpf.map("strong_output").unwrap()).unwrap();

    // Verify BPF program executed
    let marker = read_output(&output, output_keys_strong::MARKER);
    assert_eq!(marker, 0xBEEFCAFE, "BPF program did not execute");

    // bpf_this_cpu_ptr: address should be non-zero
    let typed_addr = read_output(&output, output_keys_strong::TYPED_ADDR);
    assert!(typed_addr != 0, "strong ksym address should be non-zero");

    // bpf_this_cpu_ptr: value should be >= 0 (like libbpf)
    let typed_value = read_output(&output, output_keys_strong::TYPED_VALUE);
    let signed_value = typed_value as i32;
    assert!(
        signed_value >= 0,
        "bpf_prog_active should be >= 0, got {signed_value}"
    );

    // bpf_per_cpu_ptr: address should be non-zero
    let per_cpu_addr = read_output(&output, output_keys_strong::PER_CPU_PTR_ADDR);
    assert!(
        per_cpu_addr != 0,
        "bpf_per_cpu_ptr address should be non-zero"
    );

    // bpf_per_cpu_ptr: value should be >= 0
    let per_cpu_value = read_output(&output, output_keys_strong::PER_CPU_PTR_VALUE);
    let signed_per_cpu = per_cpu_value as i32;
    assert!(
        signed_per_cpu >= 0,
        "bpf_per_cpu_ptr value should be >= 0, got {signed_per_cpu}"
    );
}

/// Test WEAK typed ksym resolution and kfunc calls.
/// Tests: weak nonexistent typed ksym = 0, kfunc resolution.
#[test]
fn ksyms_typed_weak() {
    let Some(btf) = super::kernel_btf() else {
        return;
    };
    let mut bpf = EbpfLoader::new().btf(&btf).load(crate::KSYMS).unwrap();
    seed_output(&mut bpf, "output");
    let prog: &mut BtfTracePoint = bpf
        .program_mut("ksyms_typed_weak")
        .unwrap()
        .try_into()
        .unwrap();

    let Some(()) = load_or_expect_no_typed_ksyms(prog, &btf) else {
        return;
    };
    prog.attach().unwrap();

    // Trigger the tracepoint
    drop(std::fs::metadata("/"));

    let output: Array<_, u64> = Array::try_from(bpf.map("output").unwrap()).unwrap();

    // Verify BPF program executed
    let marker = read_output(&output, output_keys::TYPED_MARKER);
    assert_eq!(marker, 0xDEADBEEF, "BPF program did not execute");

    // Weak typed ksym (nonexistent) should resolve to 0
    let weak_typed = read_output(&output, output_keys::WEAK_TYPED);
    assert_eq!(
        weak_typed, 0,
        "weak nonexistent typed ksym should be 0, got {weak_typed}"
    );

    // Kfunc resolution - availability depends on kernel config, not just version
    let kfunc_addr = read_output(&output, output_keys::KFUNC_ADDR);
    let kfunc_called = read_output(&output, output_keys::KFUNC_CALLED);
    let kfunc2_addr = read_output(&output, output_keys::KFUNC2_ADDR);
    let kfunc2_called = read_output(&output, output_keys::KFUNC2_CALLED);

    assert_eq!(kfunc_called, u64::from(kfunc_addr != 0));
    assert_eq!(kfunc2_called, u64::from(kfunc2_addr != 0));
}

/// Test typeless ksym resolution (kallsyms-based).
/// Tests: `init_task` address + kallsyms cross-check, weak nonexistent = 0.
#[test]
fn ksyms_typeless() {
    let kallsyms_ok = kallsyms_available();
    let expected_addr = if kallsyms_ok {
        kallsyms_find("init_task")
    } else {
        None
    };

    let Some(btf) = super::kernel_btf() else {
        return;
    };
    let mut bpf = EbpfLoader::new().btf(&btf).load(crate::KSYMS).unwrap();
    seed_output(&mut bpf, "output");
    let prog = bpf.program("ksyms_typeless").unwrap();
    assert_eq!(prog.section_name(), Some("tp_btf/sys_enter"));
    let prog: &mut BtfTracePoint = bpf
        .program_mut("ksyms_typeless")
        .unwrap()
        .try_into()
        .unwrap();

    assert_eq!(prog.section_name(), Some("tp_btf/sys_enter"));

    let Some(()) = load_or_expect_no_typed_ksyms(prog, &btf) else {
        return;
    };
    prog.attach().unwrap();

    // Trigger the tracepoint
    drop(std::fs::metadata("/"));

    let output: Array<_, u64> = Array::try_from(bpf.map("output").unwrap()).unwrap();

    // Verify BPF program executed
    let marker = read_output(&output, output_keys::TYPELESS_MARKER);
    assert_eq!(marker, 0xCAFEBABE, "BPF program did not execute");

    // Typeless weak ksym: resolve init_task exactly when kallsyms exposes it.
    let typeless_addr = read_output(&output, output_keys::TYPELESS_ADDR);
    assert_eq!(typeless_addr, expected_addr.unwrap_or(0));

    // Weak typeless ksym (nonexistent) should be 0
    let weak_typeless = read_output(&output, output_keys::WEAK_TYPELESS);
    assert_eq!(
        weak_typeless, 0,
        "weak nonexistent typeless ksym should be 0, got {weak_typeless:#x}"
    );
}

#[test]
fn ksyms_typed_missing_var_fails_at_load() {
    let err = Ebpf::load(crate::KSYMS_TYPED_MISSING_VAR).unwrap_err();
    if super::vmlinux_btf_missing() {
        super::assert_missing_vmlinux_btf_on_load(err);
        return;
    }
    match err {
        EbpfError::KsymsError(KsymsError::VariableNotFound { name }) => {
            assert_eq!(name, "totally_bogus_symbol");
        }
        other => panic!("expected VariableNotFound KsymsError, got {other:?}"),
    }
}

#[test]
fn ksyms_typed_missing_kfunc_fails_at_load() {
    let err = Ebpf::load(crate::KSYMS_TYPED_MISSING_KFUNC).unwrap_err();
    if super::vmlinux_btf_missing() {
        super::assert_missing_vmlinux_btf_on_load(err);
        return;
    }
    match err {
        EbpfError::KsymsError(KsymsError::FunctionNotFound { name }) => {
            assert_eq!(name, "nonexistent_kfunc");
        }
        other => panic!("expected FunctionNotFound KsymsError, got {other:?}"),
    }
}

#[test]
fn ksyms_typeless_missing_fails_at_load() {
    let err = Ebpf::load(crate::KSYMS_TYPELESS_MISSING).unwrap_err();
    match err {
        EbpfError::KsymsError(KsymsError::VariableNotFound { name }) => {
            assert_eq!(name, "totally_bogus_typeless_symbol");
        }
        other => panic!("expected VariableNotFound KsymsError, got {other:?}"),
    }
}
