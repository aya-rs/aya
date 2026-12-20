#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    MapError,
    btf_maps::{Array as BtfArray, LpmTrie as BtfLpmTrie, lpm_trie::Key},
    macros::{btf_map, map, uprobe},
    maps::{Array as LegacyArray, LpmTrie as LegacyLpmTrie},
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    lpm_trie::{LPM_MATCH_SLOT, NO_MATCH_SLOT, NUM_SLOTS, REMOVE_SLOT},
};

#[btf_map]
static ROUTES: BtfLpmTrie<[u8; 4], u32, 64> = BtfLpmTrie::new();

#[btf_map]
static RESULTS: BtfArray<Outcome, { NUM_SLOTS as usize }> = BtfArray::new();

#[map]
static ROUTES_LEGACY: LegacyLpmTrie<[u8; 4], u32> =
    LegacyLpmTrie::<[u8; 4], u32>::with_max_entries(64, 0);

#[map]
static RESULTS_LEGACY: LegacyArray<Outcome> = LegacyArray::with_max_entries(NUM_SLOTS, 0);

// A lookup that finds no entry records -1; a failed remove records its error in `REMOVE_SLOT`.
macro_rules! define_lpm_trie_test {
    ($routes_map:ident, $results_map:ident, $probe_name:ident $(,)?) => {
        #[uprobe]
        fn $probe_name(_ctx: ProbeContext) -> Result<(), MapError> {
            let lookup = |key: &Key<[u8; 4]>| -> Result<i64, i64> {
                $routes_map.get(key).map(|val| i64::from(*val)).ok_or(-1)
            };
            let record = |slot: u32, result: Result<i64, i64>| {
                $results_map.set(slot, &Outcome::new(result), 0)
            };

            record(LPM_MATCH_SLOT, lookup(&Key::new(32, [192, 168, 1, 42])))?;
            record(NO_MATCH_SLOT, lookup(&Key::new(32, [10, 0, 0, 1])))?;
            let result = $routes_map
                .remove(&Key::new(24, [192, 168, 1, 0]))
                .map_err(i64::from)
                .and_then(|()| lookup(&Key::new(32, [192, 168, 1, 42])));
            record(REMOVE_SLOT, result)
        }
    };
}

define_lpm_trie_test!(ROUTES, RESULTS, test_btf_lpm_trie);
define_lpm_trie_test!(ROUTES_LEGACY, RESULTS_LEGACY, test_lpm_trie_legacy);
