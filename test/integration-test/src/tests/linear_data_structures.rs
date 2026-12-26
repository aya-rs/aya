use aya::{
    EbpfLoader,
    maps::{Array, MapType},
    programs::{UProbe, uprobe::UProbeScope},
};
use integration_common::{
    Outcome,
    linear_data_structures::{PEEK_INDEX, POP_INDEX, PUSH_INDEX},
};

use super::run_outcome;

enum Order {
    Lifo,
    Fifo,
}

macro_rules! define_linear_ds_host_test {
    (
        push_prog: $push_prog:literal,
        pop_prog: $pop_prog:literal,
        peek_prog: $peek_prog:literal,
        result_map: $result_map:literal,
        push_fn: $push_fn:ident,
        pop_fn: $pop_fn:ident,
        peek_fn: $peek_fn:ident,
        test_fn: $test_fn:ident,
        order: $order:expr,
    ) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        extern "C" fn $push_fn(arg: u32) {
            core::hint::black_box(arg);
        }
        #[unsafe(no_mangle)]
        #[inline(never)]
        extern "C" fn $peek_fn(marker: u32) -> u32 {
            core::hint::black_box($peek_fn);
            marker + 1
        }
        #[unsafe(no_mangle)]
        #[inline(never)]
        extern "C" fn $pop_fn(marker: u32) -> u32 {
            core::hint::black_box($pop_fn);
            marker + 2
        }

        #[test_log::test]
        fn $test_fn() {
            // The ELF defines both stacks and queues, including their legacy variants.
            let missing = super::unsupported_map_names([
                (MapType::Stack, &["TEST_STACK", "TEST_STACK_LEGACY"][..]),
                (MapType::Queue, &["TEST_QUEUE", "TEST_QUEUE_LEGACY"]),
            ]);
            let Some(mut bpf) = super::map_load_or_expect_unsupported(
                EbpfLoader::new().load(crate::LINEAR_DATA_STRUCTURES),
                &missing,
            ) else {
                return;
            };
            for (prog_name, symbol) in [
                ($push_prog, stringify!($push_fn)),
                ($peek_prog, stringify!($peek_fn)),
                ($pop_prog, stringify!($pop_fn)),
            ] {
                let prog: &mut UProbe = bpf.program_mut(prog_name).unwrap().try_into().unwrap();
                prog.load().unwrap();
                prog.attach([symbol], "/proc/self/exe", UProbeScope::CallingProcess)
                    .unwrap();
            }
            let mut array =
                Array::<_, Outcome>::try_from(bpf.map_mut($result_map).unwrap()).unwrap();
            let seq = 0..9;
            for i in seq.clone() {
                assert_eq!(
                    run_outcome(&mut array, PUSH_INDEX, || $push_fn(i)),
                    Ok(i64::from(i))
                );
            }
            let mut rev = seq.clone().rev();
            let mut seq = seq;
            let iter: &mut dyn Iterator<Item = u32> = match $order {
                Order::Lifo => &mut rev,
                Order::Fifo => &mut seq,
            };
            for i in iter {
                assert_eq!(
                    run_outcome(&mut array, PEEK_INDEX, || {
                        $peek_fn(i);
                    }),
                    Ok(i64::from(i))
                );
                assert_eq!(
                    run_outcome(&mut array, POP_INDEX, || {
                        $pop_fn(i);
                    }),
                    Ok(i64::from(i))
                );
            }
        }
    };
}

define_linear_ds_host_test!(
    push_prog: "test_stack_push_legacy",
    pop_prog: "test_stack_pop_legacy",
    peek_prog: "test_stack_peek_legacy",
    result_map: "RESULT_LEGACY",
    push_fn: trigger_stack_push_legacy,
    pop_fn: trigger_stack_pop_legacy,
    peek_fn: trigger_stack_peek_legacy,
    test_fn: stack_basic_legacy,
    order: Order::Lifo,
);

define_linear_ds_host_test!(
    push_prog: "test_stack_push",
    pop_prog: "test_stack_pop",
    peek_prog: "test_stack_peek",
    result_map: "RESULT",
    push_fn: trigger_stack_push,
    pop_fn: trigger_stack_pop,
    peek_fn: trigger_stack_peek,
    test_fn: stack_basic_btf,
    order: Order::Lifo,
);

define_linear_ds_host_test!(
    push_prog: "test_queue_push_legacy",
    pop_prog: "test_queue_pop_legacy",
    peek_prog: "test_queue_peek_legacy",
    result_map: "RESULT_LEGACY",
    push_fn: trigger_queue_push_legacy,
    pop_fn: trigger_queue_pop_legacy,
    peek_fn: trigger_queue_peek_legacy,
    test_fn: queue_basic_legacy,
    order: Order::Fifo,
);

define_linear_ds_host_test!(
    push_prog: "test_queue_push",
    pop_prog: "test_queue_pop",
    peek_prog: "test_queue_peek",
    result_map: "RESULT",
    push_fn: trigger_queue_push,
    pop_fn: trigger_queue_pop,
    peek_fn: trigger_queue_peek,
    test_fn: queue_basic_btf,
    order: Order::Fifo,
);
