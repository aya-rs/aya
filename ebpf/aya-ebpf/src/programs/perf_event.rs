use core::ffi::c_void;
#[cfg(all(target_arch = "bpf", bpf_target_arch = "x86"))]
use core::mem::offset_of;

use crate::{EbpfContext, bindings::bpf_perf_event_data};

pub struct PerfEventContext {
    ctx: *mut bpf_perf_event_data,
}

impl PerfEventContext {
    pub const fn new(ctx: *mut bpf_perf_event_data) -> Self {
        Self { ctx }
    }

    /// Returns the sample period of the event.
    pub fn sample_period(&self) -> u64 {
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "x86") => {
                load_u64::<{ offset_of!(bpf_perf_event_data, sample_period) }>(self.ctx)
            }
            _ => unsafe { (*self.ctx).sample_period },
        }
    }

    /// Returns the address of the event, e.g. the address that triggered a
    /// hardware breakpoint.
    pub fn addr(&self) -> u64 {
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "x86") => {
                load_u64::<{ offset_of!(bpf_perf_event_data, addr) }>(self.ctx)
            }
            _ => unsafe { (*self.ctx).addr },
        }
    }
}

/// Loads the `u64` at `OFFSET` in the kernel's `bpf_perf_event_data` with a
/// single 8-byte load.
///
/// On x86 the `u64` fields are only 4-byte aligned. 32-bit kernels accept
/// 8-byte loads at such offsets, but LLVM's BPF backend treats misaligned
/// accesses as unsupported by default, so it may split a plain read into
/// narrower loads.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L1829-L1836>
/// <https://github.com/llvm/llvm-project/blob/4434dabb6/llvm/lib/Target/BPF/BPFISelLowering.cpp#L213-L218>
/// <https://github.com/llvm/llvm-project/blob/4434dabb6/llvm/lib/Target/BPF/BPFSubtarget.cpp#L72>
#[cfg(all(target_arch = "bpf", bpf_target_arch = "x86"))]
#[inline(always)]
fn load_u64<const OFFSET: usize>(ctx: *const bpf_perf_event_data) -> u64 {
    let value: u64;
    // SAFETY: the kernel passes a valid `bpf_perf_event_data`, and callers pass
    // the offset of one of its `u64` fields.
    unsafe {
        core::arch::asm!(
            "{value} = *(u64 *)({ctx} + {offset})",
            ctx = in(reg) ctx,
            offset = const OFFSET,
            value = lateout(reg) value,
            options(pure, readonly, nostack),
        );
    }
    value
}

impl EbpfContext for PerfEventContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ctx.cast()
    }
}
