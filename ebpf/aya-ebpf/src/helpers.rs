//! This module contains kernel helper functions that may be exposed to specific
//! BPF program types.
//!
//! These helpers can be used to perform common tasks, query and operate on data
//! exposed by the kernel, and perform some operations that would normally be
//! denied by the BPF verifier.
//!
//! Here, we provide some higher-level wrappers around the underlying kernel
//! helpers, but also expose bindings to the underlying helpers as a fall-back
//! in case of a missing implementation.

use core::{
    cmp::Ordering,
    ffi::CStr,
    mem::{self, MaybeUninit},
    ptr,
};

pub use aya_ebpf_bindings::helpers as generated;
#[doc(hidden)]
pub use generated::*;

use crate::{
    EbpfContext as _, Errno, MapError, ProbeError,
    btf_maps::reuseport_sock_array::ReusePortSockArrayImpl,
    check_bounds_signed,
    cty::{c_char, c_long, c_void},
    maps::reuseport_sock_array::ReusePortSockArray,
    programs::SkReuseportContext,
};

// Internal marker trait for the map types accepted by `sk_select_reuseport()`.
// This is only a type-safety gate around `bpf_sk_select_reuseport`, not a
// general pointer conversion API for arbitrary map-like types.
pub(crate) trait ReusePortSockArrayMap {
    fn as_ptr(&self) -> *mut c_void;
}

impl ReusePortSockArrayMap for ReusePortSockArray {
    fn as_ptr(&self) -> *mut c_void {
        Self::as_ptr(self)
    }
}

impl<const MAX_ENTRIES: usize, const FLAGS: usize> ReusePortSockArrayMap
    for ReusePortSockArrayImpl<u32, MAX_ENTRIES, FLAGS>
{
    fn as_ptr(&self) -> *mut c_void {
        Self::as_ptr(self)
    }
}

// TODO: Add a static assertion that `MAX_ERRNO`[0] fits in `i32`, to prove the
// correctness of using `i32` as an error type and catch eventual changes of
// that constant in new kernel versions.
//
// `err.h` is not part of uapi, therefore it's available in `/usr/src/linux*`,
// but not in `/usr/include/linux`. The `codegen` module in our xtask will need
// to be adjusted accordingly.
//
// [0] https://github.com/torvalds/linux/blob/05f7e89ab/include/linux/err.h#L18

/// Read bytes stored at `src` and store them as a `T`.
///
/// Generally speaking, the more specific [`bpf_probe_read_user`] and
/// [`bpf_probe_read_kernel`] should be preferred over this function.
///
/// Returns a bitwise copy of `mem::size_of::<T>()` bytes stored at the user space address
/// `src`. See `bpf_probe_read_kernel` for  reading kernel space memory.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int , helpers::bpf_probe_read};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const c_int = core::ptr::null();
/// let my_int: c_int = unsafe { bpf_probe_read(kernel_ptr)? };
///
/// // Do something with my_int
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read<T>(src: *const T) -> Result<T, ProbeError> {
    let mut v: MaybeUninit<T> = MaybeUninit::uninit();
    let ret = unsafe {
        generated::bpf_probe_read(v.as_mut_ptr().cast(), size_of::<T>() as u32, src.cast())
    };
    Errno::check(ret).map_err(ProbeError::from_errno)?;
    Ok(unsafe { v.assume_init() })
}

/// Read bytes from the pointer `src` into the provided destination buffer.
///
/// Generally speaking, the more specific [`bpf_probe_read_user_buf`] and
/// [`bpf_probe_read_kernel_buf`] should be preferred over this function.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int, helpers::bpf_probe_read_buf};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let ptr: *const u8 = core::ptr::null();
/// let mut buf = [0u8; 16];
/// unsafe { bpf_probe_read_buf(ptr, &mut buf)? };
///
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read_buf(src: *const u8, dst: &mut [u8]) -> Result<(), ProbeError> {
    let ret =
        unsafe { generated::bpf_probe_read(dst.as_mut_ptr().cast(), dst.len() as u32, src.cast()) };
    Errno::check(ret).map_err(ProbeError::from_errno)
}

/// Read bytes stored at the _user space_ pointer `src` and store them as a `T`.
///
/// Returns a bitwise copy of `mem::size_of::<T>()` bytes stored at the user space address
/// `src`. See `bpf_probe_read_kernel` for  reading kernel space memory.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int, helpers::bpf_probe_read_user};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const c_int = core::ptr::null();
/// let my_int: c_int = unsafe { bpf_probe_read_user(user_ptr)? };
///
/// // Do something with my_int
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read_user<T>(src: *const T) -> Result<T, ProbeError> {
    let mut v: MaybeUninit<T> = MaybeUninit::uninit();
    let ret = unsafe {
        generated::bpf_probe_read_user(v.as_mut_ptr().cast(), size_of::<T>() as u32, src.cast())
    };
    Errno::check(ret).map_err(ProbeError::from_errno)?;
    Ok(unsafe { v.assume_init() })
}

/// Read bytes from the _user space_ pointer `src` into the provided destination
/// buffer.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int, helpers::bpf_probe_read_user_buf};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const u8 = core::ptr::null();
/// let mut buf = [0u8; 16];
/// unsafe { bpf_probe_read_user_buf(user_ptr, &mut buf)? };
///
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read_user_buf(src: *const u8, dst: &mut [u8]) -> Result<(), ProbeError> {
    let ret = unsafe {
        generated::bpf_probe_read_user(dst.as_mut_ptr().cast(), dst.len() as u32, src.cast())
    };
    Errno::check(ret).map_err(ProbeError::from_errno)
}

/// Read bytes stored at the _kernel space_ pointer `src` and store them as a `T`.
///
/// Returns a bitwise copy of `mem::size_of::<T>()` bytes stored at the kernel space address
/// `src`. See `bpf_probe_read_user` for  reading user space memory.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int, helpers::bpf_probe_read_kernel};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const c_int = core::ptr::null();
/// let my_int: c_int = unsafe { bpf_probe_read_kernel(kernel_ptr)? };
///
/// // Do something with my_int
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read_kernel<T>(src: *const T) -> Result<T, ProbeError> {
    let mut v: MaybeUninit<T> = MaybeUninit::uninit();
    let ret = unsafe {
        generated::bpf_probe_read_kernel(v.as_mut_ptr().cast(), size_of::<T>() as u32, src.cast())
    };
    Errno::check(ret).map_err(ProbeError::from_errno)?;
    Ok(unsafe { v.assume_init() })
}

/// Read bytes from the _kernel space_ pointer `src` into the provided destination
/// buffer.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{cty::c_int, helpers::bpf_probe_read_kernel_buf};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// let mut buf = [0u8; 16];
/// unsafe { bpf_probe_read_kernel_buf(kernel_ptr, &mut buf)? };
///
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_read_kernel_buf(src: *const u8, dst: &mut [u8]) -> Result<(), ProbeError> {
    let ret = unsafe {
        generated::bpf_probe_read_kernel(dst.as_mut_ptr().cast(), dst.len() as u32, src.cast())
    };
    Errno::check(ret).map_err(ProbeError::from_errno)
}

/// Read a null-terminated string stored at `src` into `dest`.
///
/// Generally speaking, the more specific [`bpf_probe_read_user_str`] and
/// [`bpf_probe_read_kernel_str`] should be preferred over this function.
///
/// In case the length of `dest` is smaller then the length of `src`, the read bytes will
/// be truncated to the size of `dest`.
///
/// # Examples
///
/// ```no_run
/// # #[expect(deprecated)]
/// # use aya_ebpf::{helpers::bpf_probe_read_str};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// let mut my_str = [0u8; 16];
/// # #[expect(deprecated)]
/// let num_read = unsafe { bpf_probe_read_str(kernel_ptr, &mut my_str)? };
///
/// // Do something with num_read and my_str
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[deprecated(
    since = "0.1.0",
    note = "Use `bpf_probe_read_user_str_bytes` or `bpf_probe_read_kernel_str_bytes` instead"
)]
#[inline]
pub unsafe fn bpf_probe_read_str(src: *const u8, dest: &mut [u8]) -> Result<usize, ProbeError> {
    let len = unsafe {
        generated::bpf_probe_read_str(dest.as_mut_ptr().cast(), dest.len() as u32, src.cast())
    };
    let len = str_len(len)?;
    // this can never happen, it's needed to tell the verifier that len is bounded.
    Ok(len.min(dest.len()))
}

/// Read a null-terminated string from _user space_ stored at `src` into `dest`.
///
/// In case the length of `dest` is smaller then the length of `src`, the read bytes will
/// be truncated to the size of `dest`.
///
/// # Examples
///
/// ```no_run
/// # #[expect(deprecated)]
/// # use aya_ebpf::{helpers::bpf_probe_read_user_str};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const u8 = core::ptr::null();
/// let mut my_str = [0u8; 16];
/// # #[expect(deprecated)]
/// let num_read = unsafe { bpf_probe_read_user_str(user_ptr, &mut my_str)? };
///
/// // Do something with num_read and my_str
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[deprecated(since = "0.1.0", note = "Use `bpf_probe_read_user_str_bytes` instead")]
#[inline]
pub unsafe fn bpf_probe_read_user_str(
    src: *const u8,
    dest: &mut [u8],
) -> Result<usize, ProbeError> {
    let len = unsafe {
        generated::bpf_probe_read_user_str(dest.as_mut_ptr().cast(), dest.len() as u32, src.cast())
    };
    let len = str_len(len)?;
    // this can never happen, it's needed to tell the verifier that len is bounded.
    Ok(len.min(dest.len()))
}

/// Returns a byte slice read from _user space_ address `src`.
///
/// Reads at most `dest.len()` bytes from the `src` address, truncating if the
/// length of the source string is larger than `dest`. On success, the
/// destination buffer is always null terminated, and the returned slice
/// includes the bytes up to and not including NULL.
///
/// # Examples
///
/// With an array allocated on the stack (not recommended for bigger strings,
/// eBPF stack limit is 512 bytes):
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_user_str_bytes};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const u8 = core::ptr::null();
/// let mut buf = [0u8; 16];
/// let my_str_bytes = unsafe { bpf_probe_read_user_str_bytes(user_ptr, &mut buf)? };
///
/// // Do something with my_str_bytes
/// # Ok(())
/// # }
/// ```
///
/// With a `PerCpuArray` (with size defined by us):
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_user_str_bytes};
/// use aya_ebpf::{macros::map, maps::PerCpuArray};
///
/// #[repr(C)]
/// pub struct Buf {
///     pub buf: [u8; 4096],
/// }
///
/// #[map]
/// pub static BUF: PerCpuArray<Buf> = PerCpuArray::with_max_entries(1, 0);
///
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const u8 = core::ptr::null();
/// let buf = unsafe {
///     let ptr = BUF.get_ptr_mut(0).ok_or(aya_ebpf::Errno::ENOENT)?;
///     &mut *ptr
/// };
/// let my_str_bytes = unsafe { bpf_probe_read_user_str_bytes(user_ptr, &mut buf.buf)? };
///
/// // Do something with my_str_bytes
/// # Ok(())
/// # }
/// ```
///
/// You can also convert the resulted bytes slice into `&str` using
/// [`core::str::from_utf8_unchecked`]:
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_user_str_bytes};
/// # use aya_ebpf::{macros::map, maps::PerCpuArray};
/// # #[repr(C)]
/// # pub struct Buf {
/// #     pub buf: [u8; 4096],
/// # }
/// # #[map]
/// # pub static BUF: PerCpuArray<Buf> = PerCpuArray::with_max_entries(1, 0);
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let user_ptr: *const u8 = core::ptr::null();
/// # let buf = unsafe {
/// #     let ptr = BUF.get_ptr_mut(0).ok_or(aya_ebpf::Errno::ENOENT)?;
/// #     &mut *ptr
/// # };
/// let my_str = unsafe {
///     core::str::from_utf8_unchecked(bpf_probe_read_user_str_bytes(user_ptr, &mut buf.buf)?)
/// };
///
/// // Do something with my_str
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`ProbeError::BadAddress`] for an inaccessible
/// address, or [`ProbeError::OutOfBounds`] if the reported length exceeds `dest`.
#[inline]
pub unsafe fn bpf_probe_read_user_str_bytes(
    src: *const u8,
    dest: &mut [u8],
) -> Result<&[u8], ProbeError> {
    let len = unsafe {
        generated::bpf_probe_read_user_str(dest.as_mut_ptr().cast(), dest.len() as u32, src.cast())
    };

    read_str_bytes(len, dest)
}

/// Returns the copied length including the NUL terminator, or the helper error.
///
/// The sign of `ret` is reliable on every kernel. eBPF registers are 64 bits
/// even on 32-bit kernels, and a helper returns a `u64` [1] that each JIT
/// copies whole into r0, as one register on 64-bit hosts [2] and as a pair on
/// 32-bit ones [3]. Errors are at least `-MAX_ERRNO` (see above), so they fit
/// in an `i32`.
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/filter.h#L610-L620
/// [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm64/net/bpf_jit_comp.c#L1604-L1611
/// [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/net/bpf_jit_32.c#L150-L152
#[inline(always)]
fn str_len(ret: c_long) -> Result<usize, ProbeError> {
    // Only negative values are errors. Keep the original length for the bounds check.
    Errno::check(ret.min(0)).map_err(ProbeError::from_errno)?;
    Ok(ret.cast_unsigned() as usize)
}

#[inline(always)]
fn read_str_bytes(ret: c_long, dest: &[u8]) -> Result<&[u8], ProbeError> {
    let len = str_len(ret)?;
    // The upper bound check is not needed since the helper truncates, but the
    // verifier doesn't know that so we show it the upper bound.
    if !check_bounds_signed(ret, 0, dest.len() as c_long) {
        return Err(ProbeError::OutOfBounds);
    }

    // len includes the NULL terminator but not for b"\0" for which the kernel
    // returns len=0. So we do a saturating sub and for b"\0" we return the
    // empty slice, for all other cases we omit the terminator.
    let len = len.saturating_sub(1);
    dest.get(..len).ok_or(ProbeError::OutOfBounds)
}

/// Read a null-terminated string from _kernel space_ stored at `src` into `dest`.
///
/// In case the length of `dest` is smaller then the length of `src`, the read bytes will
/// be truncated to the size of `dest`.
///
/// # Examples
///
/// ```no_run
/// # #[expect(deprecated)]
/// # use aya_ebpf::{helpers::bpf_probe_read_kernel_str};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// let mut my_str = [0u8; 16];
/// # #[expect(deprecated)]
/// let num_read = unsafe { bpf_probe_read_kernel_str(kernel_ptr, &mut my_str)? };
///
/// // Do something with num_read and my_str
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[deprecated(since = "0.1.0", note = "Use bpf_probe_read_kernel_str_bytes instead")]
#[inline]
pub unsafe fn bpf_probe_read_kernel_str(
    src: *const u8,
    dest: &mut [u8],
) -> Result<usize, ProbeError> {
    let len = unsafe {
        generated::bpf_probe_read_kernel_str(
            dest.as_mut_ptr().cast(),
            dest.len() as u32,
            src.cast(),
        )
    };
    let len = str_len(len)?;
    // this can never happen, it's needed to tell the verifier that len is bounded.
    Ok(len.min(dest.len()))
}

/// Returns a byte slice read from _kernel space_ address `src`.
///
/// Reads at most `dest.len()` bytes from the `src` address, truncating if the
/// length of the source string is larger than `dest`. On success, the
/// destination buffer is always null terminated, and the returned slice
/// includes the bytes up to and not including NULL.
///
/// # Examples
///
/// With an array allocated on the stack (not recommended for bigger strings,
/// eBPF stack limit is 512 bytes):
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_kernel_str_bytes};
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// let mut buf = [0u8; 16];
/// let my_str_bytes = unsafe { bpf_probe_read_kernel_str_bytes(kernel_ptr, &mut buf)? };
///
/// // Do something with my_str_bytes
/// # Ok(())
/// # }
/// ```
///
/// With a `PerCpuArray` (with size defined by us):
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_kernel_str_bytes};
/// use aya_ebpf::{macros::map, maps::PerCpuArray};
///
/// #[repr(C)]
/// pub struct Buf {
///     pub buf: [u8; 4096],
/// }
///
/// #[map]
/// pub static BUF: PerCpuArray<Buf> = PerCpuArray::with_max_entries(1, 0);
///
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// let buf = unsafe {
///     let ptr = BUF.get_ptr_mut(0).ok_or(aya_ebpf::Errno::ENOENT)?;
///     &mut *ptr
/// };
/// let my_str_bytes = unsafe { bpf_probe_read_kernel_str_bytes(kernel_ptr, &mut buf.buf)? };
///
/// // Do something with my_str_bytes
/// # Ok(())
/// # }
/// ```
///
/// You can also convert the resulted bytes slice into `&str` using
/// [`core::str::from_utf8_unchecked`]:
///
/// ```no_run
/// # use aya_ebpf::{helpers::bpf_probe_read_kernel_str_bytes};
/// # use aya_ebpf::{macros::map, maps::PerCpuArray};
/// # #[repr(C)]
/// # pub struct Buf {
/// #     pub buf: [u8; 4096],
/// # }
/// # #[map]
/// # pub static BUF: PerCpuArray<Buf> = PerCpuArray::with_max_entries(1, 0);
/// # fn try_test() -> Result<(), aya_ebpf::EbpfError> {
/// # let kernel_ptr: *const u8 = core::ptr::null();
/// # let buf = unsafe {
/// #     let ptr = BUF.get_ptr_mut(0).ok_or(aya_ebpf::Errno::ENOENT)?;
/// #     &mut *ptr
/// # };
/// let my_str = unsafe {
///     core::str::from_utf8_unchecked(bpf_probe_read_kernel_str_bytes(kernel_ptr, &mut buf.buf)?)
/// };
///
/// // Do something with my_str
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`ProbeError::BadAddress`] for an inaccessible
/// address, or [`ProbeError::OutOfBounds`] if the reported length exceeds `dest`.
#[inline]
pub unsafe fn bpf_probe_read_kernel_str_bytes(
    src: *const u8,
    dest: &mut [u8],
) -> Result<&[u8], ProbeError> {
    let len = unsafe {
        generated::bpf_probe_read_kernel_str(
            dest.as_mut_ptr().cast(),
            dest.len() as u32,
            src.cast(),
        )
    };

    read_str_bytes(len, dest)
}

/// Write bytes to the _user space_ pointer `src` and store them as a `T`.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::{
/// #     cty::c_int,
/// #     helpers::bpf_probe_write_user,
/// #     programs::ProbeContext,
/// # };
/// fn try_test(ctx: ProbeContext) -> Result<(), aya_ebpf::EbpfError> {
///     let retp: *mut c_int = ctx.arg(0).ok_or(aya_ebpf::Errno::EINVAL)?;
///     let val: i32 = 1;
///     // Write the value to the userspace pointer.
///     unsafe { bpf_probe_write_user(retp, &raw const val)? };
///
///     Ok(())
/// }
/// ```
///
/// # Errors
///
/// Returns the [`ProbeError`] reported by the helper.
#[inline]
pub unsafe fn bpf_probe_write_user<T>(dst: *mut T, src: *const T) -> Result<(), ProbeError> {
    let ret =
        unsafe { generated::bpf_probe_write_user(dst.cast(), src.cast(), size_of::<T>() as u32) };
    Errno::check(ret).map_err(ProbeError::from_errno)
}

pub const TASK_COMM_LEN: usize = 16;

/// Read the `comm` field associated with the current task struct.
///
/// The return value is always null terminated.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::helpers::bpf_get_current_comm;
/// let comm = bpf_get_current_comm();
///
/// // Do something with comm
/// ```
///
/// # Errors
///
/// Returns the [`Errno`] reported by the helper.
#[inline]
pub fn bpf_get_current_comm() -> Result<[u8; TASK_COMM_LEN], Errno> {
    let mut comm = [0; TASK_COMM_LEN];
    let ret = unsafe {
        generated::bpf_get_current_comm(comm.as_mut_ptr().cast(), size_of_val(&comm) as u32)
    };
    Errno::check(ret)?;
    Ok(comm)
}

/// Read the process id and thread group id associated with the current task struct as
/// a `u64`.
///
/// In the return value, the upper 32 bits are the `tgid`, and the lower 32 bits are the
/// `pid`. That is, the returned value is equal to: `(tgid << 32) | pid`. A caller may
/// access the individual fields by either casting to a `u32` or performing a `>> 32` bit
/// shift and casting to a `u32`.
///
/// Note that the naming conventions used in the kernel differ from user space. From the
/// perspective of user space, `pid` may be thought of as the thread id, and `tgid` may be
/// thought of as the process id. For single-threaded processes, these values are
/// typically the same.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::helpers::bpf_get_current_pid_tgid;
/// let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
/// let pid = bpf_get_current_pid_tgid() as u32;
///
/// // Do something with pid and tgid
/// ```
#[inline]
pub fn bpf_get_current_pid_tgid() -> u64 {
    unsafe { generated::bpf_get_current_pid_tgid() }
}

/// Read the user id and group id associated with the current task struct as
/// a `u64`.
///
/// In the return value, the upper 32 bits are the `gid`, and the lower 32 bits are the
/// `uid`. That is, the returned value is equal to: `(gid << 32) | uid`. A caller may
/// access the individual fields by either casting to a `u32` or performing a `>> 32` bit
/// shift and casting to a `u32`.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::helpers::bpf_get_current_uid_gid;
/// let gid = (bpf_get_current_uid_gid() >> 32) as u32;
/// let uid = bpf_get_current_uid_gid() as u32;
///
/// // Do something with uid and gid
/// ```
#[inline]
pub fn bpf_get_current_uid_gid() -> u64 {
    unsafe { generated::bpf_get_current_uid_gid() }
}

/// Prints a debug message to the BPF debugging pipe.
///
/// The [format string syntax][fmt] is the same as that of the `printk` kernel
/// function. The underlying machinery requires that it is nul-terminated so you
/// must pass a [`CStr`].
///
/// The macro can read from arbitrary pointers, so it must be used in an `unsafe`
/// scope in order to compile.
///
/// Invocations with less than 4 arguments call the `bpf_trace_printk` helper,
/// otherwise the `bpf_trace_vprintk` function is called. The latter function
/// requires a kernel version >= 5.16 whereas the former has been around since
/// the dawn of eBPF. The return value of the BPF helper is also returned from
/// this macro.
///
/// Messages can be read by executing the following command in a second terminal:
///
/// ```bash
/// sudo cat /sys/kernel/debug/tracing/trace_pipe
/// ```
///
/// If no messages are printed when calling [`bpf_printk!`] after executing the
/// above command, it is possible that tracing must first be enabled by running:
///
/// ```bash
/// echo 1 | sudo tee /sys/kernel/debug/tracing/tracing_on
/// ```
///
/// # Example
///
/// ```no_run
/// # use aya_ebpf::helpers::bpf_printk;
/// unsafe {
///   bpf_printk!(c"hi there! dec: %d, hex: 0x%08X", 42, 0x1234);
/// }
/// ```
///
/// [fmt]: https://www.kernel.org/doc/html/latest/core-api/printk-formats.html#printk-specifiers
#[macro_export]
macro_rules! bpf_printk {
    ($fmt:expr) => { bpf_printk!($fmt,) };
    ($fmt:expr, $($arg:expr),* $(,)?) => {{
        const FMT: &[u8] = {
            const FMT: &core::ffi::CStr = $fmt;
            FMT.to_bytes_with_nul()
        };
        let data = [$($crate::helpers::PrintkArg::from($arg)),*];
        $crate::helpers::bpf_printk_impl::<{FMT.len()}, _>(FMT.as_ptr(), &data)
    }};
}

// Macros are always exported from the crate root. Also export it from `helpers`.
#[doc(inline)]
pub use bpf_printk;

/// Argument ready to be passed to `printk` BPF helper.
///
/// This wraps a `u64` directly (not `[u8; 8]`) to ensure correct ABI handling
/// when passed as a variadic argument to `bpf_trace_printk`. The C ABI for
/// variadic functions may handle arrays differently than scalar types, causing
/// incorrect values to be printed. Using `u64` ensures the value is passed
/// by value in a register.
#[repr(transparent)]
#[derive(Copy, Clone)]
#[doc(hidden)]
pub struct PrintkArg(u64);

impl PrintkArg {
    /// Manually construct a `printk` BPF helper argument.
    #[inline]
    pub const fn from_raw(x: u64) -> Self {
        Self(x)
    }
}

macro_rules! impl_integer_promotion {
    ($($ty:ty : $(via $via:ty)? $(=> $cast:ident)?),* $(,)?) => {$(
        /// Create `printk` arguments from integer types.
        impl From<$ty> for PrintkArg {
            #[inline]
            fn from(x: $ty) -> Self {
                Self((x $(as $via)?)$(.$cast())?)
            }
        }
    )*}
}

impl_integer_promotion!(
  char:  via u64,
  u8:    via u64,
  u16:   via u64,
  u32:   via u64,
  u64:,
  usize: via u64,
  i8:    via i64 => cast_unsigned,
  i16:   via i64 => cast_unsigned,
  i32:   via i64 => cast_unsigned,
  i64:           => cast_unsigned,
  isize: via i64 => cast_unsigned,
);

/// Construct `printk` BPF helper arguments from constant pointers.
impl<T> From<*const T> for PrintkArg {
    #[inline]
    fn from(x: *const T) -> Self {
        Self(x.expose_provenance() as u64)
    }
}

/// Construct `printk` BPF helper arguments from mutable pointers.
impl<T> From<*mut T> for PrintkArg {
    #[inline]
    fn from(x: *mut T) -> Self {
        Self(x.expose_provenance() as u64)
    }
}

/// Internal helper function for the [`bpf_printk!`] macro.
///
/// The BPF helpers require the length for both the format string as well as
/// the argument array to be of constant size to pass the verifier. Const
/// generics are used to represent this requirement in Rust.
#[inline]
#[doc(hidden)]
pub unsafe fn bpf_printk_impl<const FMT_LEN: usize, const NUM_ARGS: usize>(
    fmt_ptr: *const u8,
    args: &[PrintkArg; NUM_ARGS],
) -> c_long {
    // This function can't be wrapped in `helpers.rs` because it has variadic
    // arguments. We also can't turn the definitions in `helpers.rs` into
    // `const`s because MIRI believes casting arbitrary integers to function
    // pointers to be an error.
    let printk: extern "C" fn(fmt: *const c_char, fmt_size: u32, ...) -> c_long =
        unsafe { mem::transmute(6usize) };

    let fmt_ptr = fmt_ptr.cast();
    let fmt_size = FMT_LEN as u32;

    match NUM_ARGS {
        0 => printk(fmt_ptr, fmt_size),
        1 => printk(fmt_ptr, fmt_size, args[0]),
        2 => printk(fmt_ptr, fmt_size, args[0], args[1]),
        3 => printk(fmt_ptr, fmt_size, args[0], args[1], args[2]),
        _ => unsafe {
            bpf_trace_vprintk(
                fmt_ptr,
                fmt_size,
                args.as_ptr().cast(),
                (NUM_ARGS * 8) as u32,
            )
        },
    }
}

/// Compares the given byte `s1` with a [`&CStr`](core::ffi::CStr) `s2`.
///
/// # Examples
///
/// ```no_run
/// # use aya_ebpf::helpers::bpf_strncmp;
/// # let data = b"something";
/// assert_ne!(bpf_strncmp(data, c"foo"), core::cmp::Ordering::Equal);
/// ```
#[inline]
pub fn bpf_strncmp<const N: usize>(s1: &[u8; N], s2: &CStr) -> Ordering {
    // NB: s1 does not need to be null-terminated.
    //
    // See https://github.com/torvalds/linux/blob/adc218676/include/uapi/linux/bpf.h#L5391-L5393.
    //
    // NB: s1's size must be known at compile time to appease the verifier. This is also the typical
    // usage of strncmp in C programs.
    unsafe { generated::bpf_strncmp(s1.as_ptr().cast(), N as u32, s2.as_ptr().cast()) }.cmp(&0)
}

/// Selects a socket from `reuseport_sock_array` using `key`.
///
/// The map must be populated with sockets from the same `SO_REUSEPORT` group
/// before calling this helper. The kernel does not currently define any flags
/// for `bpf_sk_select_reuseport()`, so this wrapper always passes `0`.
#[inline]
pub(crate) fn sk_select_reuseport<T: ReusePortSockArrayMap + ?Sized>(
    ctx: &SkReuseportContext,
    reuseport_sock_array: &T,
    mut key: u32,
) -> Result<(), MapError> {
    let ret = unsafe {
        bpf_sk_select_reuseport(
            ctx.as_ptr().cast(),
            ReusePortSockArrayMap::as_ptr(reuseport_sock_array),
            ptr::from_mut(&mut key).cast(),
            0,
        )
    };
    Errno::check(ret).map_err(MapError::missing_key)
}
