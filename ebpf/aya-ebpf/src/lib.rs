//! [![](https://aya-rs.dev/assets/images/aya_logo_docs.svg)](https://aya-rs.dev)
//!
//! A library to write eBPF programs.
//!
//! Aya-bpf is an eBPF library built with a focus on operability and developer experience.
//! It is the kernel-space counterpart of [Aya](https://docs.rs/aya)
#![doc(
    html_logo_url = "https://aya-rs.dev/assets/images/crabby.svg",
    html_favicon_url = "https://aya-rs.dev/assets/images/crabby.svg"
)]
#![cfg_attr(
    target_arch = "bpf",
    expect(
        unstable_features,
        reason = "asm_experimental_arch requires unstable features"
    ),
    feature(asm_experimental_arch)
)]
#![warn(clippy::cast_lossless, clippy::cast_sign_loss)]
#![no_std]

mod args;
pub mod bindings;
pub use args::Argument;
pub mod btf_maps;
#[expect(
    clippy::missing_safety_doc,
    reason = "helpers mirror kernel helpers with implicit safety contracts"
)]
pub mod helpers;
pub mod maps;
pub mod programs;

use core::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    ptr::{self, NonNull},
};

pub use aya_ebpf_cty as cty;
pub use aya_ebpf_macros as macros;
use cty::c_void;
pub use helpers::TASK_COMM_LEN;
use helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_map_delete_elem,
    bpf_map_lookup_elem, bpf_map_update_elem,
};

pub trait EbpfContext {
    fn as_ptr(&self) -> *mut c_void;

    #[inline]
    fn command(&self) -> Result<[u8; TASK_COMM_LEN], i32> {
        bpf_get_current_comm()
    }

    fn pid(&self) -> u32 {
        bpf_get_current_pid_tgid() as u32
    }

    fn tgid(&self) -> u32 {
        (bpf_get_current_pid_tgid() >> 32) as u32
    }

    fn uid(&self) -> u32 {
        bpf_get_current_uid_gid() as u32
    }

    fn gid(&self) -> u32 {
        (bpf_get_current_uid_gid() >> 32) as u32
    }
}

#[cfg_attr(
    runtime_symbol_lint,
    expect(
        invalid_runtime_symbol_definitions,
        reason = "BPF subprograms cannot return pointers into the caller's stack"
    )
)]
mod intrinsics {
    use super::cty::c_int;

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(s: *mut u8, c: c_int, n: usize) {
        #[expect(clippy::cast_sign_loss, reason = "architecture-specific")]
        let b = c as u8;
        for i in 0..n {
            unsafe {
                *s.add(i) = b;
            };
        }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(dest: *mut u8, src: *mut u8, n: usize) {
        unsafe { copy_forward(dest, src, n) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(dest: *mut u8, src: *mut u8, n: usize) {
        let delta = dest.addr().wrapping_sub(src.addr());
        if delta >= n {
            // We can copy forwards because either dest is far enough ahead of src,
            // or src is ahead of dest (and delta overflowed).
            unsafe { copy_forward(dest, src, n) }
        } else {
            unsafe { copy_backward(dest, src, n) }
        }
    }

    #[inline(always)]
    unsafe fn copy_forward(dest: *mut u8, src: *mut u8, n: usize) {
        for i in 0..n {
            unsafe {
                *dest.add(i) = *src.add(i);
            };
        }
    }

    #[inline(always)]
    unsafe fn copy_backward(dest: *mut u8, src: *mut u8, n: usize) {
        for i in (0..n).rev() {
            unsafe {
                *dest.add(i) = *src.add(i);
            };
        }
    }
}

/// Builds a flag for [`SkBuffContext::adjust_room`](programs::SkBuffContext::adjust_room)
/// that defines L2 encapsulation, using `len` as the inner MAC header length.
///
/// Equivalent to the [`BPF_F_ADJ_ROOM_ENCAP_L2`][uapi-bpf-adj-room-encap-l2] macro
/// in the Linux user-space API.
///
/// [uapi-bpf-adj-room-encap-l2]: https://github.com/torvalds/linux/blob/e5f0a698b/include/uapi/linux/bpf.h#L6181
#[doc(alias = "BPF_F_ADJ_ROOM_ENCAP_L2")]
#[inline(always)]
pub const fn bpf_f_adj_room_encap_l2(len: u64) -> u64 {
    (len & bindings::BPF_ADJ_ROOM_ENCAP_L2_MASK as u64) << bindings::BPF_ADJ_ROOM_ENCAP_L2_SHIFT
}

/// Check if a value is within a range, using conditional forms compatible with
/// the verifier.
#[inline(always)]
pub fn check_bounds_signed<T: Into<i64>>(value: T, lower: T, upper: T) -> bool {
    let value = value.into();
    let lower = lower.into();
    let upper = upper.into();
    cfg_select! {
        target_arch = "bpf" => unsafe {
            let mut in_bounds = 0u64;
            core::arch::asm!(
                "if {value} s< {lower} goto +2",
                "if {value} s> {upper} goto +1",
                "{i} = 1",
                i = inout(reg) in_bounds,
                lower = in(reg) lower,
                upper = in(reg) upper,
                value = in(reg) value,
            );
            in_bounds == 1
        },
        _ => {#[expect(clippy::unreachable, reason = "only used for doc tests")]
        {
            unreachable!("value={value} lower={lower} upper={upper}")
        }}
    }
}

#[inline]
fn insert<K, V>(def: *mut c_void, key: &K, value: &V, flags: u64) -> Result<(), i32> {
    let key = ptr::from_ref(key);
    let value = ptr::from_ref(value);
    match unsafe { bpf_map_update_elem(def, key.cast(), value.cast(), flags) } {
        0 => Ok(()),
        ret => Err(ret as i32),
    }
}

#[inline]
fn remove<K>(def: *mut c_void, key: &K) -> Result<(), i32> {
    let key = ptr::from_ref(key);
    match unsafe { bpf_map_delete_elem(def, key.cast()) } {
        0 => Ok(()),
        ret => Err(ret as i32),
    }
}

#[inline]
fn lookup<K, V>(def: *mut c_void, key: &K) -> Option<NonNull<V>> {
    let key = ptr::from_ref(key);
    NonNull::new(unsafe { bpf_map_lookup_elem(def, key.cast()) }.cast())
}

/// `ENOENT` errno value, returned (negated) when [`lookup`] misses.
pub(crate) const ENOENT: i32 = 2;

/// A read-only global value that may be initialized by the loader.
///
/// Use [`#[global]`](macros::global) on a `static` for configuration that
/// stays fixed after loading, such as a log level or a target process ID.
/// Use it on a `static mut` to declare a [`GlobalMut`] instead.
///
/// Userspace can set the value at load time with `EbpfLoader::override_global`.
/// [`Global::load`] uses a volatile read to prevent the compiler from
/// optimizing away the access as it might for a plain `static`.
///
/// By default, the compiler places the global in `.rodata`. The loader freezes
/// the corresponding map before loading the program. The verifier can then
/// treat the value as a constant and eliminate unreachable branches. In the
/// example below, setting `DEBUG_LOGGING` to zero lets the verifier skip the
/// logging branch.
///
/// # Example
///
/// ```
/// use aya_ebpf::macros::global;
///
/// #[global]
/// static DEBUG_LOGGING: u8 = 0;
///
/// # fn log_packet() {}
/// if DEBUG_LOGGING.load() != 0 {
///     log_packet();
/// }
/// ```
#[repr(transparent)]
pub struct Global<T> {
    // `MaybeUninit` is used to inhibit compiler analysis and optimizations that may
    // cause unexpected behavior; in reality, this value is always be initialized with a valid `T`.
    value: MaybeUninit<T>,
}

impl<T> Global<T> {
    /// Returns a new [`Global`] which may be overridden at load
    /// time by the loader.
    ///
    /// Aya stores each data section in a single array map element. The
    /// kernel requires a nonzero element size, so a zero-sized global
    /// cannot occupy a section on its own. Aya rejects zero-sized globals
    /// at compile time even when they share a section.
    ///
    /// ```compile_fail,E0080
    /// use aya_ebpf::Global;
    ///
    /// static BUF: Global<[u8; 0]> = Global::new([]);
    /// ```
    ///
    /// The kernel guarantees eight-byte alignment for the map element, so
    /// even a global at offset zero cannot rely on stricter alignment.
    /// Declaring a global with greater alignment is a compile-time error.
    ///
    /// ```compile_fail,E0080
    /// use aya_ebpf::Global;
    ///
    /// #[repr(align(16))]
    /// struct Config(u64);
    ///
    /// static CONFIG: Global<Config> = Global::new(Config(0));
    /// ```
    pub const fn new(value: T) -> Self {
        const {
            assert!(size_of::<T>() > 0);
            assert!(align_of::<T>() <= 8);
        }
        Self {
            value: MaybeUninit::new(value),
        }
    }
}

impl<T> Global<T>
where
    T: Copy,
{
    /// Load the contents of this global variable. Internally, uses a [volatile read](ptr::read_volatile) to avoid
    /// compiler optimizations reordering/removing loads (as would normally be done for a read-only static).
    ///
    /// For arrays and other values containing indexed data, avoid indexing the loaded copy at a
    /// runtime-computed offset. Depending on the kernel and verifier, such variable-offset reads
    /// from the stack can be rejected. Use a BPF map, such as a per-CPU array, when the index is
    /// only known at runtime.
    #[inline]
    pub fn load(&self) -> T {
        unsafe { ptr::read_volatile(self.value.as_ptr()) }
    }
}

/// A writable global value shared across eBPF program invocations.
///
/// Use `GlobalMut` for state that changes at runtime, such as a packet
/// counter. All eBPF programs in the same loaded object that reference
/// this global share its value.
///
/// [`#[global]`](macros::global) turns `static mut` into an ordinary `static`
/// of type `GlobalMut<T>`. By default, it goes in `.data` or `.bss` even if
/// [`store`](Self::store) is never called. Use [`Global`] for fixed configuration
/// so the verifier can eliminate unreachable branches based on its value.
///
/// # Synchronization
///
/// [`load`](Self::load) and [`store`](Self::store) are volatile, non-atomic
/// operations. Synchronize conflicting accesses, including those from userspace.
///
/// ## eBPF programs
///
/// To increment a shared counter, use an atomic operation on the pointer
/// returned by [`as_ptr`](Self::as_ptr).
///
/// ```
/// # #![expect(internal_features, reason = "atomic_xadd is unstable")]
/// #![feature(core_intrinsics)]
/// use core::intrinsics::{AtomicOrdering, atomic_xadd};
/// use aya_ebpf::macros::global;
///
/// #[global]
/// static mut PACKETS: u64 = 0;
///
/// // SAFETY: All invocations update PACKETS atomically. Userspace reads
/// // the counter only after all invocations have finished.
/// unsafe {
///     atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(PACKETS.as_ptr(), 1);
/// }
/// ```
///
/// Where supported, you can guard all accesses with the same
/// [`bpf_spin_lock`](bindings::bpf_spin_lock). For a read-modify-write
/// operation, acquire the lock before calling [`load`](Self::load) and
/// hold it until [`store`](Self::store) returns.
///
/// The lock must reside in a [map value described by BTF], such as an
/// element of a [`btf_maps::Array`]. For compatibility with kernels before
/// [Linux 6.11], declare `bpf_spin_lock` as a direct field of the map
/// value. Those kernels cannot find the lock inside a nested struct.
///
/// The [Linux 6.12 verifier] rejects socket filter, kprobe, tracepoint,
/// perf event, and raw tracepoint programs that use a map whose values
/// contain a `bpf_spin_lock`. In these programs, use an atomic add for
/// shared counters as shown above.
///
/// [map value described by BTF]: https://github.com/torvalds/linux/blob/7d0a66e4b/include/uapi/linux/bpf.h#L3919-L3930
/// [Linux 6.11]: https://github.com/torvalds/linux/commit/64e8ee814
/// [Linux 6.12 verifier]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/verifier.c#L18824-L18863
///
/// ## Userspace
///
/// Before loading, `EbpfLoader::override_global` sets one global by name.
/// After loading, userspace looks up the map by section name. Its single
/// array element contains the entire section, so `Array::set` replaces
/// all globals in that section. Both the loader and userspace must write
/// a valid `T` whenever they update this global.
///
/// Give a global its own section so userspace can access it directly
/// through an `Array<_, T>`, where `T` implements `aya::Pod`.
///
/// ```
/// use aya_ebpf::{bindings::xdp_action::XDP_PASS, macros::global};
///
/// #[global(section = ".data.action")]
/// static mut ACTION: u32 = XDP_PASS;
/// ```
///
/// Userspace can then look up `.data.action` with `Ebpf::map_mut`, convert
/// the map to an `Array<_, u32>`, and read or write `ACTION` at index zero
/// between program runs. Wait for all invocations to finish before accessing
/// a global that they may be writing.
///
/// [`BPF_F_LOCK`](bindings::BPF_F_LOCK) cannot acquire a lock in a separate
/// map. To use this flag, store the counter and the lock together in the
/// same BTF map value.
#[repr(transparent)]
pub struct GlobalMut<T> {
    // `UnsafeCell` makes `GlobalMut<T>` `!Freeze`, so its storage must be
    // writable even if `store` is never called. By default, the compiler
    // places a `GlobalMut` static in `.bss` if its initial bytes are all
    // zero and in `.data` otherwise.
    //
    // Keeping the types separate lets `Global<T>` implement `Freeze` when
    // `T: Freeze`, so it can stay in `.rodata` and the verifier can prune
    // branches based on its value.
    //
    // Even when `T: Copy`, userspace can write bytes that are invalid for
    // `T`. `MaybeUninit<T>` would let `store` overwrite those bytes before
    // a typed read. However, it appears as a union in BTF, and the kernel
    // skips unions when looking for `bpf_spin_lock` fields. We therefore
    // require userspace to write a valid `T`.
    // https://github.com/torvalds/linux/blob/a79543c10/kernel/bpf/btf.c#L3932-L3943
    value: UnsafeCell<T>,
}

// Shared statics require `Sync`, which `UnsafeCell<T>` does not implement.
//
// SAFETY: Accessing the underlying value through a shared reference
// requires unsafe code. The caller must prevent data races. `T: Send`
// allows a value written on one CPU to be read on another.
unsafe impl<T: Send> Sync for GlobalMut<T> {}

impl<T> GlobalMut<T> {
    /// Creates a writable global with the given initial value.
    ///
    /// `T` must be [`Copy`] because the global never runs its destructor.
    ///
    /// ```compile_fail,E0277
    /// use aya_ebpf::GlobalMut;
    ///
    /// struct Counter(u64);
    ///
    /// static PACKETS: GlobalMut<Counter> = GlobalMut::new(Counter(0));
    /// ```
    ///
    /// The same size and alignment requirements as [`Global::new`] apply.
    ///
    /// ```compile_fail,E0080
    /// use aya_ebpf::GlobalMut;
    ///
    /// static BUF: GlobalMut<[u8; 0]> = GlobalMut::new([]);
    /// ```
    ///
    /// ```compile_fail,E0080
    /// use aya_ebpf::GlobalMut;
    ///
    /// #[derive(Clone, Copy)]
    /// #[repr(align(16))]
    /// struct Counter(u64);
    ///
    /// static PACKETS: GlobalMut<Counter> = GlobalMut::new(Counter(0));
    /// ```
    pub const fn new(value: T) -> Self
    where
        T: Copy,
    {
        const {
            assert!(size_of::<T>() > 0);
            assert!(align_of::<T>() <= 8);
        }
        Self {
            value: UnsafeCell::new(value),
        }
    }

    /// Returns a raw pointer to the global for operations such as atomic adds.
    ///
    /// Do not mix atomic operations with concurrent, conflicting calls to
    /// [`load`](Self::load) or [`store`](Self::store).
    #[inline(always)]
    pub const fn as_ptr(&self) -> *mut T {
        self.value.get()
    }
}

impl<T: Copy> GlobalMut<T> {
    // Inline `load` and `store` because the Linux 6.1 verifier rejects
    // BPF-to-BPF calls while a spin lock is held.
    // https://github.com/torvalds/linux/blob/830b3c68c/kernel/bpf/verifier.c#L12386-L12391

    /// Reads the current value with [`ptr::read_volatile`].
    ///
    /// # Safety
    ///
    /// The global must contain a valid `T`. The caller must ensure that no
    /// other program invocation or userspace thread writes to it concurrently.
    ///
    /// Concurrent reads are allowed.
    ///
    /// See [Synchronization](GlobalMut#synchronization).
    #[inline(always)]
    pub unsafe fn load(&self) -> T {
        // The loader can override the initial value after compilation.
        // A volatile read prevents the compiler from substituting the initializer.
        unsafe { ptr::read_volatile(self.as_ptr()) }
    }

    /// Writes a new value with [`ptr::write_volatile`].
    ///
    /// # Safety
    ///
    /// The caller must ensure that no other program invocation or userspace
    /// thread reads or writes the global concurrently.
    ///
    /// See [Synchronization](GlobalMut#synchronization).
    #[inline(always)]
    pub unsafe fn store(&self, value: T) {
        // Userspace can observe writes through the backing map.
        // A volatile write prevents the compiler from eliding the store.
        unsafe { ptr::write_volatile(self.as_ptr(), value) }
    }
}
