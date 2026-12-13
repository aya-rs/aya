use aya::{
    Ebpf,
    maps::{Array, LpmTrie, lpm_trie::Key},
    programs::{UProbe, uprobe::UProbeScope},
};
use integration_common::{
    Outcome, OutcomeError,
    lpm_trie::{LPM_MATCH_SLOT, NO_MATCH_SLOT, NUM_SLOTS, REMOVE_SLOT},
};
use rstest::rstest;

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_lpm_trie() {
    core::hint::black_box(());
}

#[rstest]
#[case::btf("test_btf_lpm_trie", "ROUTES", "RESULTS")]
#[case::legacy("test_lpm_trie_legacy", "ROUTES_LEGACY", "RESULTS_LEGACY")]
#[test_attr(test_log::test)]
fn lpm_trie_basic(#[case] prog_name: &str, #[case] routes_map: &str, #[case] results_map: &str) {
    let mut bpf = Ebpf::load(crate::LPM_TRIE).unwrap();

    {
        let mut routes: LpmTrie<_, [u8; 4], u32> =
            bpf.map_mut(routes_map).unwrap().try_into().unwrap();
        routes
            .insert(&Key::new(16, [192, 168, 0, 0]), &42u32, 0)
            .unwrap();
        routes
            .insert(&Key::new(24, [192, 168, 1, 0]), &7u32, 0)
            .unwrap();
    }

    let prog: &mut UProbe = bpf
        .program_mut(prog_name)
        .unwrap_or_else(|| panic!("missing program {prog_name}"))
        .try_into()
        .unwrap_or_else(|err| panic!("program {prog_name} is not a uprobe: {err}"));
    prog.load()
        .unwrap_or_else(|err| panic!("load {prog_name}: {err}"));
    prog.attach(
        ["trigger_lpm_trie"],
        "/proc/self/exe",
        UProbeScope::CallingProcess,
    )
    .unwrap_or_else(|err| panic!("attach {prog_name}: {err}"));

    let mut results = Array::<_, Outcome>::try_from(bpf.map_mut(results_map).unwrap()).unwrap();
    for slot in 0..NUM_SLOTS {
        results.set(slot, &Outcome::NOT_RUN, 0).unwrap();
    }

    trigger_lpm_trie();

    assert_eq!(
        results.get(&LPM_MATCH_SLOT, 0).unwrap().result(),
        Ok(7),
        "longest-prefix-match should return the /24 value, not the /16"
    );
    assert_eq!(
        results.get(&NO_MATCH_SLOT, 0).unwrap().result(),
        Err(OutcomeError::Failed(-1)),
        "get() should return None for a key outside the trie"
    );
    assert_eq!(
        results.get(&REMOVE_SLOT, 0).unwrap().result(),
        Ok(42),
        "after removing the /24, longest-prefix-match should fall back to the /16"
    );
}
