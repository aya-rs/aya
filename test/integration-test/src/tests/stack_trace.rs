use aya::{
    EbpfLoader,
    maps::{Array, MapType, StackTraceMap},
    programs::{UProbe, uprobe::UProbeScope},
};
use integration_common::Outcome;
use rstest::rstest;

use super::run_outcome;

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_record_stackid() {
    std::hint::black_box(());
}

#[rstest]
#[case::legacy("STACKS_LEGACY", "RESULT_LEGACY", "record_stackid_legacy")]
#[case::btf("STACKS", "RESULT", "record_stackid")]
#[test_attr(test_log::test)]
fn record_stackid(#[case] stacks_map: &str, #[case] result_map: &str, #[case] prog: &str) {
    let directory = tempfile::Builder::new()
        .prefix("stack-trace-pin-")
        .tempdir_in("/sys/fs/bpf")
        .unwrap();
    let missing =
        super::unsupported_map_names([(MapType::StackTrace, &["STACKS", "STACKS_LEGACY"][..])]);
    let Some(mut bpf) = super::map_load_or_expect_unsupported(
        EbpfLoader::new()
            .default_map_pin_directory(directory.path())
            .load(crate::STACK_TRACE),
        &missing,
    ) else {
        return;
    };

    let uprobe: &mut UProbe = bpf
        .program_mut(prog)
        .unwrap_or_else(|| panic!("missing program {prog}"))
        .try_into()
        .unwrap_or_else(|err| panic!("program {prog} is not a uprobe: {err}"));
    uprobe
        .load()
        .unwrap_or_else(|err| panic!("load {prog}: {err}"));
    uprobe
        .attach(
            ["trigger_record_stackid"],
            "/proc/self/exe",
            UProbeScope::CallingProcess,
        )
        .unwrap_or_else(|err| panic!("attach {prog}: {err}"));

    let mut result = Array::<_, Outcome>::try_from(bpf.map_mut(result_map).unwrap()).unwrap();
    #[expect(
        clippy::redundant_closure,
        reason = "`extern \"C\" fn` items implement `FnOnce` only on nightly"
    )]
    let stack_id = run_outcome(&mut result, 0, || trigger_record_stackid()).unwrap();
    let stack_id = u32::try_from(stack_id).unwrap();

    let stacks = StackTraceMap::try_from(bpf.map(stacks_map).unwrap()).unwrap();
    let trace = stacks
        .get(&stack_id, 0)
        .expect("stack_id not found in stack trace map");
    let frames = trace.frames();
    assert!(
        frames.iter().any(|f| f.ip != 0),
        "stack trace for stack_id {stack_id} has no non-zero IP frame; got {} frames",
        frames.len(),
    );
}
