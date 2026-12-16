#![expect(
    clippy::all,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::as_pointer_underscore,
    clippy::branches_sharing_code,
    clippy::cast_lossless,
    clippy::decimal_literal_representation,
    clippy::missing_const_for_fn,
    clippy::ptr_as_ptr,
    clippy::pub_underscore_fields,
    clippy::ref_as_ptr,
    clippy::renamed_function_params,
    clippy::semicolon_inside_block,
    clippy::use_self,
    clippy::used_underscore_binding,
    missing_docs,
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    trivial_casts,
    unreachable_pub,
    unsafe_op_in_unsafe_fn,
    unused_qualifications,
    reason = "generated code"
)]
#![allow(
    clippy::wildcard_imports,
    reason = "generated code on some architectures"
)]
#![no_std]

#[cfg(bpf_target_arch = "aarch64")]
mod aarch64 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "arm")]
mod armv7 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "loongarch64")]
mod loongarch64 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "mips")]
mod mips {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "mips64")]
mod mips64 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "powerpc64")]
mod powerpc64 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "riscv64")]
mod riscv64 {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "s390x")]
mod s390x {
    pub mod bindings;
    pub mod helpers;
}
#[cfg(bpf_target_arch = "x86_64")]
mod x86_64 {
    pub mod bindings;
    pub mod helpers;
}

mod generated {
    #[cfg(bpf_target_arch = "aarch64")]
    pub use super::aarch64::*;
    #[cfg(bpf_target_arch = "arm")]
    pub use super::armv7::*;
    #[cfg(bpf_target_arch = "loongarch64")]
    pub use super::loongarch64::*;
    #[cfg(bpf_target_arch = "mips")]
    pub use super::mips::*;
    #[cfg(bpf_target_arch = "mips64")]
    pub use super::mips64::*;
    #[cfg(bpf_target_arch = "powerpc64")]
    pub use super::powerpc64::*;
    #[cfg(bpf_target_arch = "riscv64")]
    pub use super::riscv64::*;
    #[cfg(bpf_target_arch = "s390x")]
    pub use super::s390x::*;
    #[cfg(bpf_target_arch = "x86_64")]
    pub use super::x86_64::*;
}

pub use generated::helpers;

pub mod bindings {
    use core::mem;

    pub use crate::generated::bindings::*;

    // We avoid wrapper types such as `SpinLock` for compatibility with older
    // kernels. A wrapper works as the map value itself, but using it as a
    // field of a map value nests `bpf_spin_lock` one level deeper in BTF,
    // even with `#[repr(transparent)]`. Linux 5.1 introduced `bpf_spin_lock`,
    // but recursive BTF field lookup was only added in Linux 6.11.
    // https://github.com/torvalds/linux/commit/d83525ca6
    // https://github.com/torvalds/linux/commit/64e8ee814
    impl bpf_spin_lock {
        /// Creates an unlocked BPF spin lock.
        ///
        /// Use the [`bpf_spin_lock`](crate::helpers::bpf_spin_lock) and
        /// [`bpf_spin_unlock`](crate::helpers::bpf_spin_unlock) helpers to
        /// acquire and release the lock.
        ///
        /// ```
        /// use aya_ebpf_bindings::bindings::bpf_spin_lock;
        ///
        /// const UNLOCKED: bpf_spin_lock = bpf_spin_lock::new();
        /// # assert_eq!(UNLOCKED.val, 0);
        /// # assert_eq!(bpf_spin_lock::default().val, 0);
        /// ```
        pub const fn new() -> Self {
            // The kernel requires the initial (unlocked) state to be zero.
            // https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/helpers.c#L287-L329
            // SAFETY: Zero is valid for the sole field of bpf_spin_lock, a u32.
            unsafe { mem::zeroed() }
        }
    }

    impl Default for bpf_spin_lock {
        fn default() -> Self {
            Self::new()
        }
    }

    pub const TC_ACT_OK: i32 = crate::generated::bindings::TC_ACT_OK as i32;
    pub const TC_ACT_RECLASSIFY: i32 = crate::generated::bindings::TC_ACT_RECLASSIFY as i32;
    pub const TC_ACT_SHOT: i32 = crate::generated::bindings::TC_ACT_SHOT as i32;
    pub const TC_ACT_PIPE: i32 = crate::generated::bindings::TC_ACT_PIPE as i32;
    pub const TC_ACT_STOLEN: i32 = crate::generated::bindings::TC_ACT_STOLEN as i32;
    pub const TC_ACT_QUEUED: i32 = crate::generated::bindings::TC_ACT_QUEUED as i32;
    pub const TC_ACT_REPEAT: i32 = crate::generated::bindings::TC_ACT_REPEAT as i32;
    pub const TC_ACT_REDIRECT: i32 = crate::generated::bindings::TC_ACT_REDIRECT as i32;
    pub const TC_ACT_TRAP: i32 = crate::generated::bindings::TC_ACT_TRAP as i32;
    pub const TC_ACT_VALUE_MAX: i32 = crate::generated::bindings::TC_ACT_VALUE_MAX as i32;
    pub const TC_ACT_EXT_VAL_MASK: i32 = crate::generated::bindings::TC_ACT_EXT_VAL_MASK as i32;

    #[repr(C)]
    pub struct bpf_map_def {
        pub type_: ::aya_ebpf_cty::c_uint,
        pub key_size: ::aya_ebpf_cty::c_uint,
        pub value_size: ::aya_ebpf_cty::c_uint,
        pub max_entries: ::aya_ebpf_cty::c_uint,
        pub map_flags: ::aya_ebpf_cty::c_uint,
        pub id: ::aya_ebpf_cty::c_uint,
        pub pinning: ::aya_ebpf_cty::c_uint,
    }
}
