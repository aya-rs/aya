#![no_std]

// This file exists to enable the library target. It also holds helpers shared by the binaries.

use aya_ebpf::{Argument, programs::ProbeContext};

/// Returns the `n`th argument of the userspace function a uprobe is attached to.
#[cfg(not(bpf_target_arch = "x86"))]
#[inline(always)]
pub fn uprobe_arg<T: Argument>(ctx: &ProbeContext, n: usize) -> Option<T> {
    ctx.arg(n)
}

/// Returns the `n`th argument of the userspace function a uprobe is attached to.
///
/// [`ProbeContext::arg`] reads eax, edx and ecx, the registers the i386 kernel
/// receives arguments in because it is built with -mregparm=3 [1]. Userspace
/// `extern "C"` functions pass every argument in a 4-byte stack slot [2][3],
/// and at function entry esp points at the return address below them. Like
/// `ProbeContext::arg` on 32-bit targets, this reads one 32-bit slot per
/// argument, so a `u64` argument takes two slots and reading it yields its
/// low half.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/Makefile#L114
/// [2]: https://github.com/llvm/llvm-project/blob/2078da43e/llvm/lib/Target/X86/X86CallingConv.td#L855-L877
/// [3]: https://github.com/llvm/llvm-project/blob/2078da43e/llvm/lib/Target/X86/X86CallingConv.td#L827-L829
#[cfg(bpf_target_arch = "x86")]
#[inline(always)]
pub fn uprobe_arg<T: Argument>(ctx: &ProbeContext, n: usize) -> Option<T> {
    use core::ptr;

    use aya_ebpf::helpers::bpf_probe_read_user;

    let esp = unsafe { ptr::addr_of!((*ctx.regs).esp).read() };
    // Lossless: eBPF `usize` is 64 bits.
    let slot = ptr::with_exposed_provenance::<u32>(esp as usize).wrapping_add(n + 1);
    let word = unsafe { bpf_probe_read_user(slot) }.ok()?;
    // Zero-extend the word and take `T`'s low bytes (x86 is little-endian), as
    // `ProbeContext::arg` converts a 32-bit register.
    let word = u64::from(word);
    const { assert!(size_of::<T>() <= size_of::<u64>()) };
    Some(unsafe { ptr::from_ref(&word).cast::<T>().read() })
}
