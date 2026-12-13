//! Kernel structures whose generated bindings don't match the 32-bit kernel's
//! layout.
//!
//! The code generator blocklists these, and the generated bindings import them
//! from here instead.

// TODO(https://github.com/torvalds/linux/blob/7d0a66e4b/arch/mips/include/asm/ptrace.h#L28-L52):
// 32-bit MIPS has the same problem: its kernel's pt_regs holds 32-bit longs,
// preceded by 8 saved syscall arguments.

/// The kernel's `struct pt_regs`.
///
/// The uapi header declares the registers as `long`, which bindgen translates
/// to `c_long`. That is 64 bits wide on the BPF target, as BPF helper
/// signatures require, but the 32-bit kernel's registers are 32 bits wide.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/include/asm/ptrace.h#L16-L18>
#[cfg(bpf_target_arch = "arm")]
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct pt_regs {
    pub uregs: [u32; 18],
}

/// The kernel's `struct bpf_perf_event_data`.
///
/// This restates the generated struct, which bindgen can't derive traits for
/// because it holds the hand-written [`pt_regs`].
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf_perf_event.h#L13-L17>
#[cfg(bpf_target_arch = "arm")]
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct bpf_perf_event_data {
    pub regs: pt_regs,
    pub sample_period: u64,
    pub addr: u64,
}
