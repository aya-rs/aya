use core::ffi::c_void;

use crate::{Argument, EbpfContext, args::arg, bindings::pt_regs};

pub struct ProbeContext {
    pub regs: *mut pt_regs,
}

impl ProbeContext {
    pub const fn new(ctx: *mut c_void) -> Self {
        Self { regs: ctx.cast() }
    }

    /// Returns the `n`th argument to passed to the probe function, starting from 0.
    ///
    /// On 32-bit x86, the kernel's functions take their first three arguments in
    /// registers because it is built with `-mregparm=3`, while user-space
    /// functions take every argument on the stack. When the probe interrupted
    /// user space, this reads the stack with `bpf_probe_read_user`, so programs
    /// that call it on 32-bit x86 require Linux 5.5 or later. There `n` counts
    /// 4-byte stack slots after the return address rather than arguments: for
    /// `extern "C" fn f(a: u64, b: u32)`, slots 0 and 1 hold the low and high
    /// halves of `a`, and `b` is slot 2.
    ///
    /// * <https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/Makefile#L114>
    /// * <https://github.com/llvm/llvm-project/blob/2078da43e/llvm/lib/Target/X86/X86CallingConv.td#L827-L829>
    /// * <https://github.com/torvalds/linux/blob/d5226fa6d/include/uapi/linux/bpf.h#L2938>
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use aya_ebpf::{programs::ProbeContext, cty::c_int, helpers::bpf_probe_read};
    /// # #[expect(non_camel_case_types)]
    /// # type pid_t = c_int;
    /// # #[expect(non_camel_case_types)]
    /// # struct task_struct {
    /// #     pid: pid_t,
    /// # }
    /// unsafe fn try_kprobe_try_to_wake_up(ctx: ProbeContext) -> Result<u32, u32> {
    ///     let tp: *const task_struct = ctx.arg(0).ok_or(1u32)?;
    ///     let pid = unsafe {
    ///         bpf_probe_read(&raw const (*tp).pid)
    ///     }.map_err(|err| err as u32)?;
    ///
    ///     // Do something with pid or something else with tp
    ///
    ///     Ok(0)
    /// }
    /// ```
    pub fn arg<T: Argument>(&self, n: usize) -> Option<T> {
        arg(unsafe { &*self.regs }, n)
    }
}

impl EbpfContext for ProbeContext {
    fn as_ptr(&self) -> *mut c_void {
        self.regs.cast()
    }
}
