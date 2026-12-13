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

/// The kernel's `struct pt_regs`.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/uapi/asm/ptrace.h#L18-L36>
#[cfg(bpf_target_arch = "x86")]
#[repr(C)]
pub(crate) struct PtRegs {
    pub(crate) ebx: u32,
    pub(crate) ecx: u32,
    pub(crate) edx: u32,
    pub(crate) esi: u32,
    pub(crate) edi: u32,
    pub(crate) ebp: u32,
    pub(crate) eax: u32,
    pub(crate) xds: u32,
    pub(crate) xes: u32,
    pub(crate) xfs: u32,
    pub(crate) xgs: u32,
    pub(crate) orig_eax: u32,
    pub(crate) eip: u32,
    pub(crate) xcs: u32,
    pub(crate) eflags: u32,
    pub(crate) esp: u32,
    pub(crate) xss: u32,
}

/// The kernel's `struct bpf_perf_event_data`, which starts with its
/// `pt_regs`.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf_perf_event.h#L13-L17>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/asm-generic/bpf_perf_event.h#L7>
///
/// The i386 psABI aligns `__u64` to 4 bytes, so on x86 `sample_period`
/// directly follows the 68-byte `pt_regs`.
#[cfg_attr(bpf_target_arch = "x86", repr(C, packed(4)))]
#[cfg_attr(not(bpf_target_arch = "x86"), repr(C))]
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
