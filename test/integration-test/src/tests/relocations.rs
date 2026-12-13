use std::error::Error as _;

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfError,
    programs::{ProgramError, SocketFilter, UProbe, Xdp, uprobe::UProbeScope},
    util::KernelVersion,
};
use aya_obj::relocation::RelocationError;
use rstest::rstest;

#[rstest]
#[case::missing_callee(crate::FUNC_INFO_MISSING_CALLEE)]
#[case::missing_program(crate::FUNC_INFO_MISSING_PROGRAM)]
#[test_log::test]
fn mismatched_func_info(#[case] bytes: &[u8]) {
    let error = Ebpf::load(bytes).unwrap_err();
    let error = assert_matches!(error, EbpfError::RelocationError(error) => error);
    let error = error.source().unwrap();
    let error = error.downcast_ref::<RelocationError>().unwrap();
    let name = assert_matches!(error, RelocationError::FunctionInfoMismatch { name } => name);
    assert_eq!(name, "callee");
}

#[test_log::test]
fn absent_func_info() {
    let mut bpf = Ebpf::load(crate::FUNC_INFO_ABSENT).unwrap();
    let program: &mut SocketFilter = bpf.program_mut("entry").unwrap().try_into().unwrap();
    super::ok_or_expect_32bit_jit_rejection(program.load(), crate::FUNC_INFO_ABSENT, "entry");
}

#[test_log::test]
fn relocations() {
    let Some(bpf) = super::ok_or_expect_32bit_jit_rejection(
        load_and_attach("test_64_32_call_relocs", crate::RELOCATIONS),
        crate::RELOCATIONS,
        "test_64_32_call_relocs",
    ) else {
        return;
    };

    trigger_relocations_program();

    let m = aya::maps::Array::<_, u64>::try_from(bpf.map("RESULTS").unwrap()).unwrap();
    assert_eq!(m.get(&0, 0).unwrap(), 1);
    assert_eq!(m.get(&1, 0).unwrap(), 2);
    assert_eq!(m.get(&2, 0).unwrap(), 3);
    assert_eq!(m.get(&3, 0).unwrap(), 5);
}

#[test_log::test]
fn text_64_64_reloc() {
    // bpf_for_each_map_elem and its callbacks were added in 5.13; see
    // https://github.com/torvalds/linux/commit/69c087ba6
    // Older verifiers reject the callback before checking helpers. Aya sends
    // func_info to kernels that support it, which 5.0 added, and those find no
    // subprog for the callback's record; earlier ones don't recognize its
    // BPF_PSEUDO_FUNC load.
    // https://github.com/torvalds/linux/commit/838e96904
    // https://github.com/torvalds/linux/blob/2c85ebc57/kernel/bpf/verifier.c#L8186-L8189
    // https://github.com/torvalds/linux/blob/2c85ebc57/kernel/bpf/verifier.c#L9837-L9844
    let since = KernelVersion::new(5, 13, 0);
    let loaded = load_and_attach("test_text_64_64_reloc", crate::TEXT_64_64_RELOC);
    let Some(mut bpf) = (if KernelVersion::current().unwrap() < since {
        super::ok_or_expect_before(loaded, since, |error| {
            assert_matches!(error, ProgramError::LoadError { io_error, verifier_log } => {
                let log = verifier_log.to_string();
                assert_eq!(io_error.raw_os_error(), Some(libc::EINVAL), "{log}");
                let expected = if KernelVersion::current().unwrap() >= KernelVersion::new(5, 0, 0) {
                    "number of funcs in func_info doesn't match number of subprogs"
                } else {
                    "unrecognized bpf_ld_imm64 insn"
                };
                assert!(log.lines().any(|line| line == expected), "{expected:?} not in {log}");
            });
        })
    } else {
        super::ok_or_expect_32bit_jit_rejection(
            loaded,
            crate::TEXT_64_64_RELOC,
            "test_text_64_64_reloc",
        )
    }) else {
        return;
    };

    let mut m = aya::maps::Array::<_, u64>::try_from(bpf.map_mut("RESULTS").unwrap()).unwrap();
    m.set(0, &1, 0).unwrap();
    m.set(1, &2, 0).unwrap();

    trigger_relocations_program();

    assert_eq!(m.get(&0, 0).unwrap(), 2);
    assert_eq!(m.get(&1, 0).unwrap(), 3);
}

#[test_log::test]
fn variables_reloc() {
    let mut bpf = Ebpf::load(crate::VARIABLES_RELOC).unwrap();
    let prog: &mut Xdp = bpf
        .program_mut("variables_reloc")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load(None).unwrap();
}

fn load_and_attach(name: &str, bytes: &[u8]) -> Result<Ebpf, ProgramError> {
    let mut bpf = Ebpf::load(bytes).unwrap();

    let prog: &mut UProbe = bpf.program_mut(name).unwrap().try_into().unwrap();
    prog.load()?;

    prog.attach(
        ["trigger_relocations_program"],
        "/proc/self/exe",
        UProbeScope::CallingProcess,
    )
    .unwrap();

    Ok(bpf)
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_relocations_program() {
    core::hint::black_box(trigger_relocations_program);
}
