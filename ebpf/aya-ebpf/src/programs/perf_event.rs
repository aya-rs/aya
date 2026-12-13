use core::ffi::c_void;

use aya_ebpf_bindings::bindings::bpf_perf_event_data;

use crate::EbpfContext;

pub struct PerfEventContext {
    pub ctx: *mut bpf_perf_event_data,
}

// Offset of `sample_period` in the kernel's `bpf_perf_event_data` on 32-bit
// kernels.
//
// The struct starts with `bpf_user_pt_regs_t`, which is the kernel's
// `pt_regs` on these architectures:
// https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/bpf_perf_event.h#L13-L17
// https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/bpf_perf_event.h#L7
//
// The bindings declare its registers as `c_long`, which is 64 bits wide on
// the BPF target, but the 32-bit kernel's `long` is 32 bits wide, so the
// generated struct places `sample_period` and `addr` past their real offsets.
#[cfg(all(
    target_arch = "bpf",
    any(bpf_target_arch = "arm", bpf_target_arch = "x86")
))]
const SAMPLE_PERIOD_OFFSET: i16 = cfg_select! {
    // 18 registers; the ARM EABI aligns `__u64` to 8 bytes.
    // https://github.com/torvalds/linux/blob/v6.12/arch/arm/include/asm/ptrace.h#L16-L18
    bpf_target_arch = "arm" => 72,
    // 17 registers; the i386 ABI aligns `__u64` to 4 bytes.
    // https://github.com/torvalds/linux/blob/v6.12/arch/x86/include/asm/ptrace.h#L12-L55
    bpf_target_arch = "x86" => 68,
};

// Loads the `__u64` at `$offset` in the context with a single 8-byte load.
//
// On i386 the field is only 4-byte aligned, which the verifier accepts for an
// 8-byte load but not for narrower ones:
// https://github.com/torvalds/linux/blob/v6.12/kernel/trace/bpf_trace.c#L2085-L2092
#[cfg(all(
    target_arch = "bpf",
    any(bpf_target_arch = "arm", bpf_target_arch = "x86")
))]
macro_rules! load_u64 {
    ($ctx:expr, $offset:expr) => {{
        let value: u64;
        // SAFETY: the kernel passes a valid `bpf_perf_event_data` and
        // `$offset` is the offset of one of its `__u64` fields.
        unsafe {
            core::arch::asm!(
                "{value} = *(u64 *)({ctx} + {offset})",
                ctx = in(reg) $ctx,
                offset = const $offset,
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
    ///
    /// Prefer this over reading `(*self.ctx).sample_period`, which has the
    /// wrong offset on 32-bit kernels.
    pub fn sample_period(&self) -> u64 {
        cfg_select! {
            all(
                target_arch = "bpf",
                any(bpf_target_arch = "arm", bpf_target_arch = "x86")
            ) => {
                load_u64!(self.ctx, SAMPLE_PERIOD_OFFSET)
            }
            _ => unsafe { (*self.ctx).sample_period },
        }
    }

    /// Returns the address of the event, e.g. the address that triggered a
    /// hardware breakpoint.
    ///
    /// Prefer this over reading `(*self.ctx).addr`, which has the wrong offset
    /// on 32-bit kernels.
    pub fn addr(&self) -> u64 {
        cfg_select! {
            all(
                target_arch = "bpf",
                any(bpf_target_arch = "arm", bpf_target_arch = "x86")
            ) => {
                load_u64!(self.ctx, SAMPLE_PERIOD_OFFSET + 8)
            }
            _ => unsafe { (*self.ctx).addr },
        }
    }
}

impl EbpfContext for PerfEventContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ctx.cast()
    }
}
