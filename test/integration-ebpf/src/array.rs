#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    btf_maps::Array,
    macros::{btf_map, map, uprobe},
    maps::Array as LegacyArray,
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    array::{ARRAY_LEN, GET_INDEX, GET_PTR_INDEX, GET_PTR_MUT_INDEX, NUM_SLOTS, SET_INDEX},
};

#[btf_map]
static RESULT: Array<Outcome, { NUM_SLOTS as usize }, 0> = Array::new();
#[btf_map]
static ARRAY: Array<u32, { ARRAY_LEN as usize }, 0> = Array::new();

#[map]
static RESULT_LEGACY: LegacyArray<Outcome> = LegacyArray::with_max_entries(NUM_SLOTS, 0);
#[map]
static ARRAY_LEGACY: LegacyArray<u32> = LegacyArray::with_max_entries(ARRAY_LEN, 0);

macro_rules! define_array_test {
    (
        $result_map:ident,
        $array_map:ident,
        $set_prog:ident,
        $get_prog:ident,
        $get_ptr_prog:ident,
        $get_ptr_mut_prog:ident
        $(,)?
    ) => {
        #[uprobe]
        fn $set_prog(ctx: ProbeContext) {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = ctx.arg(0).ok_or(-1)?;
                let value = ctx.arg(1).ok_or(-1)?;
                $array_map.set(index, &value, 0)?;
                Ok(i64::from(value))
            }
            unsafe { Outcome::record($result_map.get_ptr_mut(SET_INDEX), try_run(&ctx)) }
        }

        #[uprobe]
        fn $get_prog(ctx: ProbeContext) {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = ctx.arg(0).ok_or(-1)?;
                let value = $array_map.get(index).ok_or(-1)?;
                Ok(i64::from(*value))
            }
            unsafe { Outcome::record($result_map.get_ptr_mut(GET_INDEX), try_run(&ctx)) }
        }

        #[uprobe]
        fn $get_ptr_prog(ctx: ProbeContext) {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = ctx.arg(0).ok_or(-1)?;
                let value = $array_map.get_ptr(index).ok_or(-1)?;
                Ok(i64::from(unsafe { *value }))
            }
            unsafe { Outcome::record($result_map.get_ptr_mut(GET_PTR_INDEX), try_run(&ctx)) }
        }

        #[uprobe]
        fn $get_ptr_mut_prog(ctx: ProbeContext) {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = ctx.arg(0).ok_or(-1)?;
                let ptr = $array_map.get_ptr_mut(index).ok_or(-1)?;
                Ok(i64::from(unsafe { *ptr }))
            }
            unsafe { Outcome::record($result_map.get_ptr_mut(GET_PTR_MUT_INDEX), try_run(&ctx)) }
        }
    };
}

define_array_test!(RESULT, ARRAY, set, get, get_ptr, get_ptr_mut);
define_array_test!(
    RESULT_LEGACY,
    ARRAY_LEGACY,
    set_legacy,
    get_legacy,
    get_ptr_legacy,
    get_ptr_mut_legacy,
);
