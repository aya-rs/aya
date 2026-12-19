cfg_select! {
    any(
        bpf_target_arch = "arm",
        bpf_target_arch = "mips64",
        bpf_target_arch = "powerpc64",
        bpf_target_arch = "x86_64",
    ) => {
        pub use aya_ebpf_bindings::bindings::pt_regs;
    }
    any(
        bpf_target_arch = "aarch64",
        bpf_target_arch = "loongarch64",
        bpf_target_arch = "s390x",
    ) => {
        pub use aya_ebpf_bindings::bindings::user_pt_regs as pt_regs;
    }
    // A 32-bit kernel saves its registers as unsigned long, after 8 words of
    // syscall arguments [1]; the uapi pt_regs is the 64-bit layout ptrace
    // exposes. Only the kernel's internal asm/ptrace.h defines this layout,
    // and its fields after lo vary with the kernel's configuration, so stop
    // at lo: every 32-bit kernel lays out the fields up to it the same way.
    //
    // [1] https://github.com/torvalds/linux/blob/7d0a66e4b/arch/mips/include/asm/ptrace.h#L28-L52
    bpf_target_arch = "mips" => {
        #[repr(C, align(8))]
        #[derive(Debug, Copy, Clone)]
        pub struct pt_regs {
            pub args: [crate::cty::c_ulong; 8],
            pub regs: [crate::cty::c_ulong; 32],
            pub cp0_status: crate::cty::c_ulong,
            pub hi: crate::cty::c_ulong,
            pub lo: crate::cty::c_ulong,
        }
    }
    bpf_target_arch = "riscv64" => {
        pub use aya_ebpf_bindings::bindings::user_regs_struct as pt_regs;
    }
}
pub use aya_ebpf_bindings::bindings::*;
