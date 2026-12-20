#![no_std]
#![no_main]

use aya_ebpf::{
    ProbeError,
    helpers::{bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes},
    macros::{map, uprobe},
    maps::Array,
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    bpf_probe_read::{RESULT_BUF_LEN, TestResult},
};
#[cfg(not(test))]
extern crate ebpf_panic;

// Resolve the helper function pointer at compile time. BPF forbids indirect calls.
#[inline(always)]
fn read_str_bytes(
    fun: unsafe fn(*const u8, &mut [u8]) -> Result<&[u8], ProbeError>,
    iptr: Option<*const u8>,
    ilen: Option<usize>,
) {
    let Some(ptr) = RESULT.get_ptr_mut(0) else {
        return;
    };
    let dst = unsafe { ptr.as_mut() };
    let Some(TestResult { buf, result }) = dst else {
        return;
    };
    *result = Outcome::new(try_read_str_bytes(fun, iptr, ilen, buf));
}

#[inline(always)]
fn try_read_str_bytes(
    fun: unsafe fn(*const u8, &mut [u8]) -> Result<&[u8], ProbeError>,
    iptr: Option<*const u8>,
    ilen: Option<usize>,
    buf: &mut [u8; RESULT_BUF_LEN],
) -> Result<i64, i64> {
    let iptr = iptr.ok_or(-1)?;
    let ilen = ilen.ok_or(-1)?;

    // len comes from ctx.arg(1) so it's dynamic and the verifier doesn't see any bounds. We slice
    // here to ensure that the verifier can see the upper bound, or you get:
    //
    // 18: (79) r7 = *(u64 *)(r7 +8)         ; R7_w=scalar()
    // [snip]
    // 27: (bf) r2 = r7                      ;
    // R2_w=scalar(id=2,umax=9223372036854775807,var_off=(0x0; 0x7fffffffffffffff)) [snip]
    // 28: (85) call bpf_probe_read_user_str#114
    // R2 unbounded memory access, use 'var &= const' or 'if (var < const)'
    let buf = buf.get_mut(..ilen).ok_or(-1)?;

    let read = unsafe { fun(iptr, buf) }?;
    Ok(read.len() as i64)
}

#[map]
static RESULT: Array<TestResult> = Array::with_max_entries(1, 0);

#[map]
static KERNEL_BUFFER: Array<[u8; RESULT_BUF_LEN]> = Array::with_max_entries(1, 0);

#[uprobe]
fn test_bpf_probe_read_user_str_bytes(ctx: ProbeContext) {
    read_str_bytes(
        bpf_probe_read_user_str_bytes,
        ctx.arg::<*const u8>(0),
        ctx.arg::<usize>(1),
    );
}

#[uprobe]
fn test_bpf_probe_read_kernel_str_bytes(ctx: ProbeContext) {
    read_str_bytes(
        bpf_probe_read_kernel_str_bytes,
        KERNEL_BUFFER
            .get_ptr(0)
            .and_then(|ptr| unsafe { ptr.as_ref() })
            .map(|buf| buf.as_ptr()),
        ctx.arg::<usize>(0),
    );
}
