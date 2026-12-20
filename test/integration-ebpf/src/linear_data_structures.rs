#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

use aya_ebpf::{
    MapError,
    btf_maps::{Array as BtfArray, Queue as BtfQueue, Stack as BtfStack},
    macros::{btf_map, map, uprobe},
    maps::{Array, Queue, Stack},
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    linear_data_structures::{CAPACITY, NUM_SLOTS, PEEK_INDEX, POP_INDEX, PUSH_INDEX},
};

#[btf_map]
static RESULT: BtfArray<Outcome, { NUM_SLOTS as usize }, 0> = BtfArray::new();

#[btf_map]
static TEST_QUEUE: BtfQueue<u64, { CAPACITY as usize }> = BtfQueue::new();

#[btf_map]
static TEST_STACK: BtfStack<u64, { CAPACITY as usize }> = BtfStack::new();

#[map]
static RESULT_LEGACY: Array<Outcome> = Array::with_max_entries(NUM_SLOTS, 0);

#[map]
static TEST_QUEUE_LEGACY: Queue<u64> = Queue::with_max_entries(CAPACITY, 0);

#[map]
static TEST_STACK_LEGACY: Stack<u64> = Stack::with_max_entries(CAPACITY, 0);

macro_rules! define_linear_ds_test {
    ($map:ident, $result_map:ident,
        push_fn: $push_fn:ident,
        pop_fn: $pop_fn:ident,
        peek_fn: $peek_fn:ident
        $(,)?
    ) => {
        #[uprobe]
        fn $push_fn(ctx: ProbeContext) -> Result<(), MapError> {
            fn try_run(ctx: &ProbeContext) -> Result<i64, i64> {
                let value: u64 = ctx.arg(0).ok_or(-1)?;
                match $map.push(&value, 0) {
                    Ok(()) => Ok(value as i64),
                    Err(MapError::MapFull(errno)) => Ok(i64::from(errno)),
                    Err(err) => Err(i64::from(err)),
                }
            }
            $result_map.set(PUSH_INDEX, &Outcome::new(try_run(&ctx)), 0)
        }

        define_linear_ds_test!(@probe $map, $result_map, $pop_fn, pop, POP_INDEX);
        define_linear_ds_test!(@probe $map, $result_map, $peek_fn, peek, PEEK_INDEX);
    };

    (@probe $map:ident, $result_map:ident, $fn:ident, $method:ident, $idx:ident) => {
        #[uprobe]
        fn $fn(_: ProbeContext) -> Result<(), MapError> {
            let result = match $map.$method() {
                Ok(Some(value)) => Ok(value as i64),
                Ok(None) => Ok(-1),
                Err(err) => Err(i64::from(err)),
            };
            $result_map.set($idx, &Outcome::new(result), 0)
        }
    };
}

define_linear_ds_test!(TEST_STACK, RESULT,
    push_fn: test_stack_push,
    pop_fn: test_stack_pop,
    peek_fn: test_stack_peek,
);

define_linear_ds_test!(TEST_STACK_LEGACY, RESULT_LEGACY,
    push_fn: test_stack_push_legacy,
    pop_fn: test_stack_pop_legacy,
    peek_fn: test_stack_peek_legacy,
);

define_linear_ds_test!(TEST_QUEUE, RESULT,
    push_fn: test_queue_push,
    pop_fn: test_queue_pop,
    peek_fn: test_queue_peek,
);

define_linear_ds_test!(TEST_QUEUE_LEGACY, RESULT_LEGACY,
    push_fn: test_queue_push_legacy,
    pop_fn: test_queue_pop_legacy,
    peek_fn: test_queue_peek_legacy,
);
