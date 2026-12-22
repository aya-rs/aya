#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    EbpfError, Errno, MapError,
    btf_maps::{Array as BtfArray, BloomFilter as BtfBloomFilter},
    macros::{btf_map, map, uprobe},
    maps::{Array as LegacyArray, BloomFilter as LegacyBloomFilter},
    programs::ProbeContext,
};
use integration_common::{Outcome, bloom_filter::CONTAINS_ABSENT_INDEX};

const RESULT_SLOTS: u32 = CONTAINS_ABSENT_INDEX + 1;

#[btf_map]
static RESULT: BtfArray<Outcome, { RESULT_SLOTS as usize }, 0> = BtfArray::new();

#[btf_map(pin_by_name)]
static FILTER: BtfBloomFilter<u32, 64, 0, 3> = BtfBloomFilter::new();

#[map]
static RESULT_LEGACY: LegacyArray<Outcome> = LegacyArray::with_max_entries(RESULT_SLOTS, 0);

#[map]
static FILTER_LEGACY: LegacyBloomFilter<u32> = LegacyBloomFilter::with_max_entries(64, 0);

macro_rules! define_bloom_filter_test {
    (
        $result_map:ident,
        $filter_map:ident,
        $insert_prog:ident,
        $contains_prog:ident
        $(,)?
    ) => {
        #[uprobe]
        fn $insert_prog(ctx: ProbeContext) -> Result<(), EbpfError> {
            let index = ctx.arg(0).ok_or(Errno::EINVAL)?;
            let result = ctx
                .arg(1)
                .ok_or(-1)
                .and_then(|value: u32| $filter_map.insert(&value, 0).map_err(i64::from))
                .map(|()| 0);
            $result_map.set(index, &Outcome::new(result), 0)?;
            Ok(())
        }

        #[uprobe]
        fn $contains_prog(ctx: ProbeContext) -> Result<(), EbpfError> {
            let index = ctx.arg(0).ok_or(Errno::EINVAL)?;
            let value = ctx.arg(1).ok_or(Errno::EINVAL)?;
            let result = match $filter_map.contains(&value) {
                Ok(()) => Ok(1),
                Err(MapError::ElementNotFound) => Ok(0),
                Err(err) => Err(i64::from(err)),
            };
            $result_map.set(index, &Outcome::new(result), 0)?;
            Ok(())
        }
    };
}

define_bloom_filter_test!(
    RESULT,
    FILTER,
    btf_bloom_filter_insert,
    btf_bloom_filter_contains,
);
define_bloom_filter_test!(
    RESULT_LEGACY,
    FILTER_LEGACY,
    bloom_filter_insert_legacy,
    bloom_filter_contains_legacy,
);
