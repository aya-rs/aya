use core::ffi::c_void;

use aya_ebpf_bindings::bindings::bpf_perf_event_data;

use crate::EbpfContext;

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
            all(target_arch = "bpf", bpf_target_arch = "arm") => unsafe {
                (*self.ctx.cast::<crate::layout32::BpfPerfEventData>()).sample_period
            },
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
            _ => unsafe { (*self.ctx).addr },
        }
    }
}

impl EbpfContext for PerfEventContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ctx.cast()
    }
}
