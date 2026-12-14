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

/// The kernel's `struct pt_regs`, with the uapi header's field names.
///
/// The uapi header declares the registers as `long` and `int`, which bindgen
/// translates to `c_long` and `c_int`. `c_long` is 64 bits wide on the BPF
/// target, as BPF helper signatures require, but every register occupies 32
/// bits in the 32-bit kernel.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/ptrace.h#L12-L55>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/uapi/asm/ptrace.h#L18-L36>
#[cfg(bpf_target_arch = "x86")]
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct pt_regs {
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    pub eax: u32,
    pub xds: u32,
    pub xes: u32,
    pub xfs: u32,
    pub xgs: u32,
    pub orig_eax: u32,
    pub eip: u32,
    pub xcs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub xss: u32,
}

/// The kernel's `struct bpf_perf_event_data`.
///
/// The i386 psABI aligns `__u64` to 4 bytes, where the BPF target aligns it to
/// 8, so `sample_period` directly follows the 68-byte [`pt_regs`].
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf_perf_event.h#L13-L17>
/// <https://github.com/llvm/llvm-project/blob/4434dabb6/clang/lib/Basic/Targets/X86.h#L456>
#[cfg(bpf_target_arch = "x86")]
#[repr(C, packed(4))]
#[derive(Debug, Copy, Clone)]
pub struct bpf_perf_event_data {
    pub regs: pt_regs,
    pub sample_period: u64,
    pub addr: u64,
}

/// The kernel's `struct bpf_cgroup_storage_key`.
///
/// The i386 psABI aligns `__u64` to 4 bytes, so the key has no tail padding
/// and is 12 bytes wide rather than the generated struct's 16. The kernel
/// accepts only two key sizes for cgroup storage maps: its struct's, which
/// keeps storage per attach type, and a bare `u64` cgroup id's, which shares
/// it across attach types. BTF keys must match the size.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf.h#L111-L114>
/// <https://github.com/llvm/llvm-project/blob/4434dabb6/clang/lib/Basic/Targets/X86.h#L456>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/local_storage.c#L298-L300>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/local_storage.c#L34-L37>
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/syscall.c#L1254-L1257>
#[cfg(bpf_target_arch = "x86")]
#[repr(C, packed(4))]
#[derive(Debug, Copy, Clone)]
pub struct bpf_cgroup_storage_key {
    pub cgroup_inode_id: u64,
    pub attach_type: u32,
}
