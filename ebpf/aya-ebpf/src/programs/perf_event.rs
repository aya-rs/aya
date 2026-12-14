use core::ffi::c_void;

use aya_ebpf_bindings::bindings::bpf_perf_event_data;

use crate::EbpfContext;

pub struct PerfEventContext {
    ctx: *mut bpf_perf_event_data,
}

impl PerfEventContext {
    /// Creates a context from the pointer the kernel passes to a perf event
    /// program.
    ///
    /// # Safety
    ///
    /// `ctx` must be valid for reads of a `bpf_perf_event_data` for as long as
    /// the returned context is used. The pointer the kernel passes to a perf
    /// event program is valid until the program returns.
    pub const unsafe fn new(ctx: *mut bpf_perf_event_data) -> Self {
        Self { ctx }
    }
}

// On MIPS, the offsets of these fields depend on the kernel's configuration, so
// the bindings leave them out.
//
// TODO(https://github.com/aya-rs/aya/issues/349): read them with CO-RE
// relocations there.
#[cfg(not(any(bpf_target_arch = "mips", bpf_target_arch = "mips64")))]
impl PerfEventContext {
    /// Returns the sample period of the event.
    pub fn sample_period(&self) -> u64 {
        // SAFETY: `new`'s caller guarantees that `ctx` is valid.
        unsafe { (*self.ctx).sample_period }
    }

    /// Returns the address of the event, e.g. the address that triggered a
    /// hardware breakpoint.
    pub fn addr(&self) -> u64 {
        // SAFETY: `new`'s caller guarantees that `ctx` is valid.
        unsafe { (*self.ctx).addr }
    }
}

impl EbpfContext for PerfEventContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ctx.cast()
    }
}
