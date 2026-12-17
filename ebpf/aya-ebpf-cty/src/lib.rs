//! Type aliases to C types like `c_int` for use with bindgen
#![no_std]
#![expect(non_camel_case_types, reason = "C type aliases use libc naming")]

// AD = Architecture dependent
pub use ad::*;
// OD = OS dependent
#[cfg(not(target_arch = "bpf"))]
pub use od::*;

#[cfg(target_arch = "bpf")]
mod ad {
    pub type c_int = i32;
    pub type c_uint = u32;

    cfg_select! {
        any(
            bpf_target_arch = "aarch64",
            bpf_target_arch = "arm",
            bpf_target_arch = "powerpc64",
            bpf_target_arch = "riscv64",
            bpf_target_arch = "s390x",
            bpf_target_arch = "mips",
        ) => {
            pub type c_char = super::c_uchar;
        }
        any(
            bpf_target_arch = "loongarch64",
            bpf_target_arch = "mips64",
            bpf_target_arch = "x86_64",
        ) => {
            pub type c_char = super::c_schar;
        }
    }

    // The BPF target's pointers are 64 bits wide whatever the kernel's are,
    // so take long's width from the kernel the bindings describe.
    cfg_select! {
        any(bpf_target_arch = "arm", bpf_target_arch = "mips") => {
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
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "asmjs",
    target_arch = "wasm32",
    target_arch = "wasm64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "s390x",
    target_arch = "riscv32",
    target_arch = "riscv64"
))]
mod ad {
    pub type c_char = super::c_uchar;

    pub type c_int = i32;
    pub type c_uint = u32;
}

#[cfg(any(
    target_arch = "loongarch64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "nvptx",
    target_arch = "nvptx64",
    target_arch = "sparc64",
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "xtensa",
))]
mod ad {
    pub type c_char = super::c_schar;

    pub type c_int = i32;
    pub type c_uint = u32;
}

#[cfg(target_arch = "msp430")]
mod ad {
    pub type c_char = super::c_uchar;

    pub type c_int = i16;
    pub type c_uint = u16;
}

// NOTE c_{,u}long definitions come from libc v0.2.3
#[cfg(not(target_arch = "bpf"))]
mod od {
    cfg_select! {
        windows => {
            pub type c_long = i32;
            pub type c_ulong = u32;
        }
        any(target_os = "redox", target_os = "solaris") => {
            pub type c_long = i64;
            pub type c_ulong = u64;
        }
        any(target_pointer_width = "16", target_pointer_width = "32") => {
            pub type c_long = i32;
            pub type c_ulong = u32;
        }
        target_pointer_width = "64" => {
            pub type c_long = i64;
            pub type c_ulong = u64;
        }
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
