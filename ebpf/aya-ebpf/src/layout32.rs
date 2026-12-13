//! Kernel structure layouts on 32-bit architectures.
//!
//! The bindings declare C `long` as `c_long`, which is 64 bits wide on the BPF
//! target, as it must be for BPF helper signatures. A 32-bit kernel's `long` is
//! 32 bits wide, so generated structures with `long` fields don't match the
//! kernel's layout there. These mirror the kernel's layout instead.

#![allow(dead_code, reason = "these describe layouts; not every field is read")]

use core::ptr;

use crate::bindings::pt_regs;

/// The kernel's `struct pt_regs`.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/include/asm/ptrace.h#L16-L18>
#[cfg(bpf_target_arch = "arm")]
#[repr(C)]
pub(crate) struct PtRegs {
    pub(crate) uregs: [u32; 18],
}

/// The kernel's `struct bpf_perf_event_data`, which starts with its
/// `pt_regs`.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf_perf_event.h#L13-L17>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/asm-generic/bpf_perf_event.h#L7>
#[repr(C)]
pub(crate) struct BpfPerfEventData {
    pub(crate) regs: PtRegs,
    pub(crate) sample_period: u64,
    pub(crate) addr: u64,
}

/// Reinterprets the generated `pt_regs` as the kernel's.
pub(crate) const fn pt_regs(regs: &pt_regs) -> &PtRegs {
    const {
        assert!(size_of::<PtRegs>() <= size_of::<pt_regs>());
        assert!(align_of::<PtRegs>() <= align_of::<pt_regs>());
    };
    // SAFETY: the generated struct is at least as large and as aligned, and
    // the kernel's registers are plain integers.
    unsafe { &*ptr::from_ref(regs).cast() }
}
