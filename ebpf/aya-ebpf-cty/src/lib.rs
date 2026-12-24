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
                bpf_target_arch = "x86_64",
            ) => {
                pub type c_char = c_schar;
            }
        }

        pub type c_long = i64;
        pub type c_ulong = u64;
    }
    _ => {
        pub type c_char = core::ffi::c_char;
        pub type c_int = core::ffi::c_int;
        pub type c_uint = core::ffi::c_uint;
        pub type c_long = core::ffi::c_long;
        pub type c_ulong = core::ffi::c_ulong;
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

pub type size_t = usize;
pub type ptrdiff_t = isize;
pub type intptr_t = isize;
pub type uintptr_t = usize;
pub type ssize_t = isize;

pub type c_void = core::ffi::c_void;
