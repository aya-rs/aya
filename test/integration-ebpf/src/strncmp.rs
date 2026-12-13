#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_probe_read_user_str_bytes, bpf_strncmp},
    macros::{map, uprobe},
    maps::Array,
    programs::ProbeContext,
};
use integration_common::Outcome;
use integration_ebpf::uprobe_arg;
#[cfg(not(test))]
extern crate ebpf_panic;

#[map]
static RESULT: Array<Outcome> = Array::with_max_entries(1, 0);

#[uprobe]
fn test_bpf_strncmp(ctx: ProbeContext) -> Result<(), i32> {
    RESULT.set(0, &Outcome::new(try_bpf_strncmp(&ctx)), 0)
}

fn try_bpf_strncmp(ctx: &ProbeContext) -> Result<i64, i64> {
    let s1: *const u8 = uprobe_arg(ctx, 0).ok_or(-1)?;
    let mut b1 = [0u8; 3];
    let _: &[u8] = unsafe { bpf_probe_read_user_str_bytes(s1, &mut b1) }?;
    Ok(bpf_strncmp(&b1, c"ff") as i64)
}
