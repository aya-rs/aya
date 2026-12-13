#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    EbpfContext as _,
    btf_maps::{Array as BtfArray, StackTrace as BtfStackTrace},
    macros::{btf_map, lsm, map},
    maps::{Array as LegacyArray, StackTrace as LegacyStackTrace},
    programs::{LsmContext, tracing::StackIdContext as _},
};
use integration_common::Outcome;

#[btf_map]
static STACKS: BtfStackTrace<1> = BtfStackTrace::new();

#[btf_map]
static RESULT: BtfArray<Outcome, 1, 0> = BtfArray::new();

#[map]
static STACKS_LEGACY: LegacyStackTrace = LegacyStackTrace::with_max_entries(1, 0);

#[map]
static RESULT_LEGACY: LegacyArray<Outcome> = LegacyArray::with_max_entries(1, 0);

// Userspace writes the triggering thread's TID to index 0 so the probe only
// records stacks for that thread. Matching the TGID would also record binds
// from the test harness's other threads, which run tests in parallel.
#[map]
static TARGET_TID: LegacyArray<u32> = LegacyArray::with_max_entries(1, 0);

macro_rules! define_lsm_stack_test {
    ($stacks:ident, $result:ident, $probe:ident $(,)?) => {
        #[lsm(hook = "socket_bind")]
        fn $probe(ctx: LsmContext) -> i32 {
            // `socket_bind(sock, addr, addrlen)` has 3 arguments; the prior LSM
            // program's return value is exposed as a synthetic last argument.
            let retval: i32 = ctx.arg(3);
            let target = TARGET_TID.get(0).copied().unwrap_or(0);
            if target == 0 || ctx.pid() != target {
                return retval;
            }
            let result = ctx.get_stackid(&$stacks, 0).map_err(i64::from);
            // A failed write leaves the slot not-run, which the test reports.
            let _res = $result.set(0, &Outcome::new(result), 0);
            retval
        }
    };
}

define_lsm_stack_test!(STACKS, RESULT, record_stackid_lsm);
define_lsm_stack_test!(STACKS_LEGACY, RESULT_LEGACY, record_stackid_lsm_legacy);
