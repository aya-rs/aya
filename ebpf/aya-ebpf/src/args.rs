use crate::bindings::{bpf_raw_tracepoint_args, pt_regs};

mod sealed {
    use core::ptr;

    #[expect(unnameable_types, reason = "this is the sealed trait pattern")]
    pub trait Argument {
        fn from_register(value: u64) -> Self;
    }

    macro_rules! impl_argument {
        ($($ty:ty),+ $(,)?) => {
            $(
                #[allow(clippy::cast_lossless, trivial_numeric_casts, reason = "macro")]
                impl Argument for $ty {
                    fn from_register(value: u64) -> Self {
                        value as Self
                    }
                }
            )+
        }
    }

    impl_argument!(
        i8, u8, i16, u16, i32, u32, i64, u64, i128, u128, isize, usize,
    );

    impl<T: 'static> Argument for *const T {
        fn from_register(value: u64) -> Self {
            ptr::with_exposed_provenance(value as usize)
        }
    }

    impl<T: 'static> Argument for *mut T {
        fn from_register(value: u64) -> Self {
            ptr::with_exposed_provenance_mut(value as usize)
        }
    }
}

pub trait Argument: sealed::Argument {}

impl<T: sealed::Argument> Argument for T {}

/// Coerces a `T` from the `n`th argument from a BTF context where `n` starts
/// at 0 and increases by 1 for each successive argument.
pub(crate) fn btf_arg<T: Argument>(ctx: &impl crate::EbpfContext, n: usize) -> T {
    // BTF arguments are exposed as an array of `usize` where `usize` can
    // either be treated as a pointer or a primitive type
    let ptr: *const usize = ctx.as_ptr().cast();
    let ptr = unsafe { ptr.add(n) };
    T::from_register(unsafe { *ptr as u64 })
}

/// Registers are as wide as the kernel's `long`. Their conversion to `u64`
/// zero-extends 32-bit ones, as BPF's narrow loads do [1], so that pointers
/// keep their value.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/Documentation/bpf/standardization/instruction-set.rst#L637-L642
trait PtRegsLayout {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>>;
    fn rc_reg(&self) -> impl Into<u64>;
}

#[cfg(bpf_target_arch = "aarch64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // AArch64 arguments align with libbpf's __PT_PARM{1..8}_REG (regs[0..7]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/arm64/include/uapi/asm/ptrace.h#L88-L93
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L229-L244
        match index {
            0..=7 => Some(self.regs[index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (regs[0]/x0).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L248-L251
        self.regs[0]
    }
}

#[cfg(bpf_target_arch = "arm")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // ARM passes the first four arguments in registers and the rest on the
        // stack. They follow libbpf's __PT_PARM{1..4}_REG mapping (uregs[0..3]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/arm/include/uapi/asm/ptrace.h#L124-L152
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L198-L210
        match index {
            0..=3 => Some(self.uregs[index].cast_unsigned()),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (uregs[0]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L211-L214
        self.uregs[0].cast_unsigned()
    }
}

#[cfg(bpf_target_arch = "loongarch64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // LoongArch arguments correspond to libbpf's __PT_PARM{1..8}_REG (regs[4..11]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/loongarch/include/asm/ptrace.h#L20-L33
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L427-L444
        match index {
            0..=7 => Some(self.regs[4 + index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (regs[4], a0).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L445-L447
        self.regs[4]
    }
}

#[cfg(bpf_target_arch = "mips")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // 32-bit kernels use the O32 ABI, which passes the first four
        // arguments in $a0-$a3 (regs[4..7]) and the rest on the stack [1].
        // libbpf's __PT_PARM{5..8}_REG assume N64 [2].
        //
        // [1] https://github.com/torvalds/linux/blob/7d0a66e4b/arch/mips/kernel/scall32-o32.S#L39-L64
        // [2] https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L261-L275
        match index {
            0..=3 => Some(self.regs[4 + index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (regs[2], which aliases MIPS $v0).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L277-L279
        self.regs[2]
    }
}

#[cfg(bpf_target_arch = "mips64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // MIPS N64 arguments correspond to libbpf's __PT_PARM{1..8}_REG (regs[4..11]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/mips/include/asm/ptrace.h#L28-L52
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L261-L275
        match index {
            0..=7 => Some(self.regs[4 + index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (regs[2], which aliases MIPS $v0).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L277-L279
        self.regs[2]
    }
}

#[cfg(bpf_target_arch = "powerpc64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // PowerPC64 arguments follow libbpf's __PT_PARM{1..8}_REG (gpr[3..10]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/powerpc/include/asm/ptrace.h#L28-L56
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L290-L308
        match index {
            0..=7 => Some(self.gpr[3 + index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (gpr[3]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L311-L314
        self.gpr[3]
    }
}

#[cfg(bpf_target_arch = "riscv64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // RISC-V arguments track libbpf's __PT_PARM{1..8}_REG (a0-a7).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/riscv/include/asm/ptrace.h#L15-L55
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L360-L376
        match index {
            0 => Some(self.a0),
            1 => Some(self.a1),
            2 => Some(self.a2),
            3 => Some(self.a3),
            4 => Some(self.a4),
            5 => Some(self.a5),
            6 => Some(self.a6),
            7 => Some(self.a7),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (a0).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L379-L382
        self.a0
    }
}

#[cfg(bpf_target_arch = "s390x")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // s390 arguments match libbpf's __PT_PARM{1..5}_REG (gprs[2..6]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/s390/include/asm/ptrace.h#L111-L131
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L170-L181
        match index {
            0..=4 => Some(self.gprs[2 + index]),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (gprs[2]).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L186-L188
        self.gprs[2]
    }
}

#[cfg(bpf_target_arch = "x86")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // The i386 kernel is built with -mregparm=3, so kernel functions take
        // their first three arguments in eax, edx and ecx, following libbpf's
        // __PT_PARM{1..3}_REG mapping. User-space functions take theirs on the
        // stack; see `user_stack_arg`.
        // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/Makefile#L114
        // https://github.com/libbpf/libbpf/blob/45e89348e/src/bpf_tracing.h#L112-L117
        match index {
            0 => Some(self.eax.cast_unsigned()),
            1 => Some(self.edx.cast_unsigned()),
            2 => Some(self.ecx.cast_unsigned()),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (eax).
        // https://github.com/libbpf/libbpf/blob/45e89348e/src/bpf_tracing.h#L128
        self.eax.cast_unsigned()
    }
}

#[cfg(bpf_target_arch = "x86_64")]
impl PtRegsLayout for pt_regs {
    fn arg_reg(&self, index: usize) -> Option<impl Into<u64>> {
        // x86-64 arguments mirror libbpf's __PT_PARM{1..6}_REG mapping (rdi, rsi, rdx, rcx, r8, r9).
        // https://github.com/torvalds/linux/blob/e5f0a698b/arch/x86/include/asm/ptrace.h#L103-L155
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L134-L152
        match index {
            0 => Some(self.rdi),
            1 => Some(self.rsi),
            2 => Some(self.rdx),
            3 => Some(self.rcx),
            4 => Some(self.r8),
            5 => Some(self.r9),
            _ => None,
        }
    }

    fn rc_reg(&self) -> impl Into<u64> {
        // Return codes use libbpf's __PT_RC_REG (rax).
        // https://github.com/torvalds/linux/blob/e5f0a698b/tools/lib/bpf/bpf_tracing.h#L148-L152
        self.rax
    }
}

/// Coerces a `T` from the `n`th argument of a `pt_regs` context where `n` starts
/// at 0 and increases by 1 for each successive argument.
pub(crate) fn arg<T: Argument>(ctx: &pt_regs, n: usize) -> Option<T> {
    #[cfg(bpf_target_arch = "x86")]
    if user_mode(ctx) {
        return user_stack_arg(ctx, n);
    }
    ctx.arg_reg(n).map(|reg| T::from_register(reg.into()))
}

/// Returns whether `regs` were saved in user mode, as the 32-bit kernel's
/// `user_mode` decides.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/ptrace.h#L209-L216>
#[cfg(bpf_target_arch = "x86")]
const fn user_mode(regs: &pt_regs) -> bool {
    use crate::cty::{c_int, c_long};

    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/segment.h#L33
    const SEGMENT_RPL_MASK: c_int = 0x3;
    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/segment.h#L48
    const USER_RPL: c_int = 0x3;
    // EFLAGS.VM. Kernels without vm86 support use 0 instead, but nothing can
    // enter virtual-8086 mode there, so the flag is clear anyway.
    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/asm/processor-flags.h#L8-L12
    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/include/uapi/asm/processor-flags.h#L37-L38
    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/kernel/Makefile#L118
    const X86_VM_MASK: c_long = 1 << 17;
    regs.xcs & SEGMENT_RPL_MASK == USER_RPL || regs.eflags & X86_VM_MASK != 0
}

/// Reads the `n`th 4-byte slot after the return address on a user-space
/// function's stack.
///
/// User-space functions take their arguments on the stack in 4-byte slots,
/// two for an 8-byte argument [1][2], and on entry esp points at the return
/// address just below the first.
///
/// [1]: https://github.com/llvm/llvm-project/blob/2078da43e/llvm/lib/Target/X86/X86CallingConv.td#L855-L877
/// [2]: https://github.com/llvm/llvm-project/blob/2078da43e/llvm/lib/Target/X86/X86CallingConv.td#L827-L829
#[cfg(bpf_target_arch = "x86")]
fn user_stack_arg<T: Argument>(regs: &pt_regs, n: usize) -> Option<T> {
    // Lossless: eBPF `usize` is 64 bits.
    let slot = core::ptr::with_exposed_provenance::<u32>(regs.esp.cast_unsigned() as usize)
        .wrapping_add(1)
        .wrapping_add(n);
    let mut word = [0; size_of::<u32>()];
    // SAFETY: the helper reads arbitrary user memory, failing rather than
    // faulting.
    let read = unsafe { crate::helpers::bpf_probe_read_user_buf(slot.cast(), &mut word) };
    // Convert eagerly so the argument is defined even when the read fails.
    // Otherwise LLVM may leave an unrelated register (such as the context
    // pointer) in the `None` payload and test the helper's result again
    // before using it; verifiers that don't learn `r0 != 0` from the first
    // test then reject the program for passing that register to a helper.
    read.is_ok()
        .then_some(T::from_register(u64::from(u32::from_ne_bytes(word))))
}

/// Coerces a `T` from the return value of a `pt_regs` context.
pub(crate) fn ret<T: Argument>(ctx: &pt_regs) -> T {
    T::from_register(ctx.rc_reg().into())
}

/// Returns the n-th argument of the raw tracepoint.
///
/// # Safety
///
/// This method is unsafe because it performs raw pointer conversion and makes assumptions
/// about the structure of the `bpf_raw_tracepoint_args` type. The tracepoint arguments are
/// represented as an array of `__u64` values. To be precise, the wrapped
/// `bpf_raw_tracepoint_args` binding defines it as `__IncompleteArrayField<__u64>` and the
/// original C type as `__u64 args[0]`. This method provides a way to access these arguments
/// conveniently in Rust using `__IncompleteArrayField<T>::as_slice` to represent that array
/// as a slice of length n and then retrieve the n-th element of it.
///
/// However, the method does not check the total number of available arguments for a given
/// tracepoint and assumes that the slice has at least `n` elements, leading to undefined
/// behavior if this condition is not met. Such check is impossible to do, because the
/// tracepoint context doesn't contain any information about number of arguments.
///
/// This method also cannot guarantee that the requested type matches the actual value type.
/// Wrong assumptions about types can lead to undefined behavior. The tracepoint context
/// doesn't provide any type information.
///
/// The caller is responsible for ensuring they have accurate knowledge of the arguments
/// and their respective types for the accessed tracepoint context.
pub(crate) fn raw_tracepoint_arg<T: Argument>(ctx: &bpf_raw_tracepoint_args, n: usize) -> T {
    // Raw tracepoint arguments are exposed as `__u64 args[0]`.
    // https://github.com/torvalds/linux/blob/e5f0a698b/include/uapi/linux/bpf.h#L7231-L7233
    // They are represented as `__IncompleteArrayField<T>` in the Rust
    // wrapper.
    //
    // The most convenient way of accessing such type in Rust is to use
    // `__IncompleteArrayField<T>::as_slice` to represent that array as a
    // slice of length n and then retrieve the n-th element of it.
    //
    // We don't know how many arguments are there for the given tracepoint,
    // so we just assume that the slice has at least n elements. The whole
    // assumption and implementation is unsafe.
    let ptr = ctx.args.as_ptr();
    let ptr = unsafe { ptr.add(n) };
    T::from_register(unsafe { *ptr })
}
