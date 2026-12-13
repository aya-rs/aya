use core::ffi::c_void;

use aya_ebpf_bindings::bindings::bpf_perf_event_data;

use crate::EbpfContext;

pub struct PerfEventContext {
    ctx: *mut bpf_perf_event_data,
}

// Loads the `u64` field `$field` of the kernel's `bpf_perf_event_data` with a
// single 8-byte load.
//
// On x86 the field is only 4-byte aligned. 32-bit kernels accept 8-byte loads
// at such offsets, but a plain read could be split into narrower loads.
// https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L1829-L1836
#[cfg(all(target_arch = "bpf", bpf_target_arch = "x86"))]
macro_rules! load_u64 {
    ($ctx:expr, $field:ident) => {{
        let value: u64;
        // SAFETY: the kernel passes a valid `bpf_perf_event_data`.
        unsafe {
            core::arch::asm!(
                "{value} = *(u64 *)({ctx} + {offset})",
                ctx = in(reg) $ctx,
                offset = const core::mem::offset_of!(crate::layout32::BpfPerfEventData, $field),
                value = lateout(reg) value,
                options(pure, readonly, nostack),
            );
        }
        value
    }};
}

impl PerfEventContext {
    pub const fn new(ctx: *mut bpf_perf_event_data) -> Self {
        Self { ctx }
    }

    /// Returns the sample period of the event.
    pub fn sample_period(&self) -> u64 {
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "arm") => unsafe {
                (*self.ctx.cast::<crate::layout32::BpfPerfEventData>()).sample_period
            },
            all(target_arch = "bpf", bpf_target_arch = "x86") => load_u64!(self.ctx, sample_period),
            _ => unsafe { (*self.ctx).sample_period },
        }
    }

    /// Returns the address of the event, e.g. the address that triggered a
    /// hardware breakpoint.
    pub fn addr(&self) -> u64 {
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "arm") => unsafe {
                (*self.ctx.cast::<crate::layout32::BpfPerfEventData>()).addr
            },
            all(target_arch = "bpf", bpf_target_arch = "x86") => load_u64!(self.ctx, addr),
            _ => unsafe { (*self.ctx).addr },
        }
    }
}

impl EbpfContext for PerfEventContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ctx.cast()
    }
}
