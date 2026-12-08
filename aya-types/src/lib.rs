//! Byte representation traits shared by userspace and eBPF.
#![no_std]

/// A type that can be read from arbitrary initialized bytes.
///
/// # Safety
///
/// Every initialized bit pattern of the type's size must be a valid value.
/// The value may contain padding. Implementations must not require pointer
/// provenance or other invariants that arbitrary bytes cannot guarantee.
pub unsafe trait FromBytes: Copy + 'static {}

/// A type whose values can be exposed as bytes.
///
/// # Safety
///
/// Every byte of a valid value must be initialized. The type must not
/// contain padding or any other bytes that may be uninitialized.
pub unsafe trait IntoBytes: Copy + 'static {}

/// A type that can be converted both to and from bytes.
///
/// # Safety
///
/// Both the [`FromBytes`] and [`IntoBytes`] guarantees must hold.
pub unsafe trait Pod: Copy + 'static {}

// SAFETY: Pod requires that every initialized bit pattern is valid.
unsafe impl<T: Pod> FromBytes for T {}

// SAFETY: Pod requires that every byte of a valid value is initialized.
unsafe impl<T: Pod> IntoBytes for T {}

macro_rules! impl_pod {
    ($($ty:ty),+ $(,)?) => {
        // SAFETY: these types have no padding and accept all bit patterns.
        $(unsafe impl Pod for $ty {})+
    };
}

impl_pod!(
    i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize, f32, f64,
);

// SAFETY: arrays have no padding beyond that of their elements.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

// SAFETY: these kernel ABI types consist of integers with explicit padding.
#[cfg(all(target_os = "linux", feature = "libc"))]
impl_pod!(libc::nlattr, libc::nlmsghdr);
