#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    btf_maps::{Array as BtfArray, PerCpuArray as BtfPerCpuArray},
    macros::{btf_map, map, uprobe},
    maps::{Array as LegacyArray, PerCpuArray as LegacyPerCpuArray},
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    array::{GET_INDEX, GET_PTR_INDEX, GET_PTR_MUT_INDEX, NUM_SLOTS, SET_INDEX},
};
use integration_ebpf::uprobe_arg;

#[btf_map]
static RESULT: BtfArray<Outcome, { NUM_SLOTS as usize }, 0> = BtfArray::new();
#[btf_map]
static ARRAY: BtfPerCpuArray<u32, 1, 0> = BtfPerCpuArray::new();

#[map]
static RESULT_LEGACY: LegacyArray<Outcome> = LegacyArray::with_max_entries(NUM_SLOTS, 0);
#[map]
static ARRAY_LEGACY: LegacyPerCpuArray<u32> = LegacyPerCpuArray::with_max_entries(1, 0);

macro_rules! define_per_cpu_array_test {
    (
        $result_map:ident,
        $array_map:ident,
        $get_prog:ident,
        $get_ptr_prog:ident,
        $get_ptr_mut_prog:ident,
        $set_prog:ident
        $(,)?
    ) => {
        #[uprobe]
        fn $get_prog(ctx: ProbeContext) -> Result<(), i32> {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = uprobe_arg(ctx, 0).ok_or(-1)?;
                let value = $array_map.get(index).ok_or(-1)?;
                Ok(i64::from(*value))
            }
            $result_map.set(GET_INDEX, &Outcome::new(try_run(&ctx)), 0)
        }

        #[uprobe]
        fn $get_ptr_prog(ctx: ProbeContext) -> Result<(), i32> {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = uprobe_arg(ctx, 0).ok_or(-1)?;
                let value = $array_map.get_ptr(index).ok_or(-1)?;
                Ok(i64::from(unsafe { *value }))
            }
            $result_map.set(GET_PTR_INDEX, &Outcome::new(try_run(&ctx)), 0)
        }

        #[uprobe]
        fn $get_ptr_mut_prog(ctx: ProbeContext) -> Result<(), i32> {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index = uprobe_arg(ctx, 0).ok_or(-1)?;
                let ptr = $array_map.get_ptr_mut(index).ok_or(-1)?;
                Ok(i64::from(unsafe { *ptr }))
            }
            $result_map.set(GET_PTR_MUT_INDEX, &Outcome::new(try_run(&ctx)), 0)
        }

        #[uprobe]
        fn $set_prog(ctx: ProbeContext) -> Result<(), i32> {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let index: u32 = uprobe_arg(ctx, 0).ok_or(-1)?;
                let value: u32 = uprobe_arg(ctx, 1).ok_or(-1)?;
                $array_map.set(index, &value, 0)?;
                Ok(i64::from(value))
            }
            $result_map.set(SET_INDEX, &Outcome::new(try_run(&ctx)), 0)
        }
    };
}

define_per_cpu_array_test!(RESULT, ARRAY, get, get_ptr, get_ptr_mut, set);
define_per_cpu_array_test!(
    RESULT_LEGACY,
    ARRAY_LEGACY,
    get_legacy,
    get_ptr_legacy,
    get_ptr_mut_legacy,
    set_legacy,
);
