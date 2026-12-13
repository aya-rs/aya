//! Kernel structure layouts on 32-bit architectures.
//!
//! The bindings declare C `long` as `c_long`, which is 64 bits wide on the BPF
//! target, as it must be for BPF helper signatures. A 32-bit kernel's `long` is
//! 32 bits wide, so generated structures with `long` fields don't match the
//! kernel's layout there. Likewise the i386 psABI aligns `__u64` to 4 bytes,
//! where the BPF target aligns it to 8. These mirror the kernel's layout
//! instead.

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

/// The kernel's `struct bpf_cgroup_storage_key`.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf.h#L111-L114>
///
/// The i386 psABI aligns `__u64` to 4 bytes, so on x86 the key has no tail
/// padding and is 12 bytes wide rather than the generated struct's 16. The
/// kernel accepts only two key sizes: its own, which selects per-attach-type
/// storage, and that of a bare `u64` cgroup id, which shares storage across
/// attach types. BTF keys must match the size.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/local_storage.c#L298-L300>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/local_storage.c#L34-L37>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/syscall.c#L1254-L1257>
#[cfg(bpf_target_arch = "x86")]
#[repr(C, packed(4))]
pub struct BpfCgroupStorageKey {
    pub cgroup_inode_id: u64,
    pub attach_type: u32,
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
