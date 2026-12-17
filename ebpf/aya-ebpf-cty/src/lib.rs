//! Type aliases to C types like `c_int` for use with bindgen
#![no_std]
#![expect(non_camel_case_types, reason = "C type aliases use libc naming")]

cfg_select! {
    target_arch = "bpf" => {
        pub type c_int = i32;
        pub type c_uint = u32;

        cfg_select! {
            any(
                bpf_target_arch = "aarch64",
                bpf_target_arch = "arm",
                bpf_target_arch = "powerpc64",
                bpf_target_arch = "riscv64",
                bpf_target_arch = "s390x",
            ) => {
                pub type c_char = c_uchar;
            }
            any(
                bpf_target_arch = "loongarch64",
                bpf_target_arch = "mips",
                bpf_target_arch = "mips64",
                bpf_target_arch = "x86",
                bpf_target_arch = "x86_64",
            ) => {
                pub type c_char = c_schar;
            }
        }

        // The BPF target's pointers are 64 bits wide whatever the kernel's
        // are [1], so take the widths of long and of pointer-sized integers
        // from the kernel the bindings describe.
        //
        // [1] https://github.com/rust-lang/rust/blob/781473635/compiler/rustc_target/src/spec/targets/bpfel_unknown_none.rs#L15-L16
        cfg_select! {
            any(
                bpf_target_arch = "arm",
                bpf_target_arch = "mips",
                bpf_target_arch = "x86",
            ) => {
                pub type c_long = i32;
                pub type c_ulong = u32;
            }
            any(
                bpf_target_arch = "aarch64",
                bpf_target_arch = "loongarch64",
                bpf_target_arch = "mips64",
                bpf_target_arch = "powerpc64",
                bpf_target_arch = "riscv64",
                bpf_target_arch = "s390x",
                bpf_target_arch = "x86_64",
            ) => {
                pub type c_long = i64;
                pub type c_ulong = u64;
            }
        }

        // The kernel's uintptr_t is unsigned long [1], and its size_t,
        // ssize_t and ptrdiff_t are as wide as long [2].
        //
        // [1] https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/types.h#L42
        // [2] https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/asm-generic/posix_types.h#L67-L74
        pub type size_t = c_ulong;
        pub type ptrdiff_t = c_long;
        pub type intptr_t = c_long;
        pub type uintptr_t = c_ulong;
        pub type ssize_t = c_long;
    }
    _ => {
        pub type c_char = core::ffi::c_char;
        pub type c_int = core::ffi::c_int;
        pub type c_uint = core::ffi::c_uint;
        pub type c_long = core::ffi::c_long;
        pub type c_ulong = core::ffi::c_ulong;

        pub type size_t = usize;
        pub type ptrdiff_t = isize;
        pub type intptr_t = isize;
        pub type uintptr_t = usize;
        pub type ssize_t = isize;
    }
}

pub type int8_t = i8;
pub type int16_t = i16;
pub type int32_t = i32;
pub type int64_t = i64;

pub type uint8_t = u8;
pub type uint16_t = u16;
pub type uint32_t = u32;
pub type uint64_t = u64;

pub type c_schar = i8;
pub type c_short = i16;
pub type c_longlong = i64;

pub type c_uchar = u8;
pub type c_ushort = u16;
pub type c_ulonglong = u64;

pub type c_float = f32;
pub type c_double = f64;

pub type intmax_t = i64;
pub type uintmax_t = u64;

pub type c_void = core::ffi::c_void;
