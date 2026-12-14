#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    macros::{map, perf_event},
    maps::{Array, HashMap},
    programs::PerfEventContext,
};
use integration_common::perf_event_bp::Hit;

#[cfg(not(test))]
extern crate ebpf_panic;

#[map]
static READERS: HashMap<u32, Hit> = HashMap::with_max_entries(1, 0);

#[map]
static TARGET_TGID: Array<u32> = Array::with_max_entries(1, 0);

#[perf_event]
fn perf_event_bp(ctx: PerfEventContext) -> u32 {
    let tgid = ctx.tgid();
    // A CPU-wide breakpoint may also fire on accesses by other test processes.
    if TARGET_TGID.get(0) != Some(&tgid) {
        return 0;
    }
    // TODO(https://github.com/aya-rs/aya/issues/349): record hits on MIPS once
    // PerfEventContext has these methods there.
    #[cfg(not(any(bpf_target_arch = "mips", bpf_target_arch = "mips64")))]
    {
        let hit = Hit {
            addr: ctx.addr(),
            sample_period: ctx.sample_period(),
        };
        let _unused: Result<_, _> = READERS.insert(&tgid, &hit, 0);
    }
    0
}
