use core::ffi::c_void;
#[cfg(all(target_arch = "bpf", bpf_target_arch = "x86"))]
use core::mem::offset_of;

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
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "x86") => unsafe {
                load_u64::<{ offset_of!(bpf_perf_event_data, sample_period) }>(self.ctx)
            },
            _ => unsafe { (*self.ctx).sample_period },
        }
    }

    /// Returns the address of the event, e.g. the address that triggered a
    /// hardware breakpoint.
    pub fn addr(&self) -> u64 {
        // SAFETY: `new`'s caller guarantees that `ctx` is valid.
        cfg_select! {
            all(target_arch = "bpf", bpf_target_arch = "x86") => unsafe {
                load_u64::<{ offset_of!(bpf_perf_event_data, addr) }>(self.ctx)
            },
            _ => unsafe { (*self.ctx).addr },
        }
    }
}

/// Loads the `u64` at `OFFSET` in `ctx` with a single 8-byte load.
///
/// On x86 the `u64` fields of `bpf_perf_event_data` are only 4-byte aligned.
/// 32-bit kernels accept 8-byte loads at such offsets [1], but LLVM's BPF
/// backend treats misaligned accesses as unsupported by default [2][3], so it
/// may split a plain read into narrower loads.
///
/// # Safety
///
/// `ctx` must be valid for reads of a `bpf_perf_event_data`, and `OFFSET` must
/// be the offset of one of its `u64` fields.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L1829-L1836
/// [2]: https://github.com/llvm/llvm-project/blob/4434dabb6/llvm/lib/Target/BPF/BPFISelLowering.cpp#L213-L218
/// [3]: https://github.com/llvm/llvm-project/blob/4434dabb6/llvm/lib/Target/BPF/BPFSubtarget.cpp#L72
#[cfg(all(target_arch = "bpf", bpf_target_arch = "x86"))]
#[inline(always)]
unsafe fn load_u64<const OFFSET: usize>(ctx: *const bpf_perf_event_data) -> u64 {
    let value: u64;
    // SAFETY: the caller guarantees that the load is in bounds.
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
