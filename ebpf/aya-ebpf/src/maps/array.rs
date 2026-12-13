use core::{marker::PhantomData, ptr::NonNull};

use crate::{
    bindings::bpf_map_type::BPF_MAP_TYPE_ARRAY,
    insert, lookup,
    maps::{MapDef, PinningType},
};

#[repr(transparent)]
pub struct Array<T> {
    def: MapDef,
    _t: PhantomData<T>,
}

impl<T> super::private::Map for Array<T> {
    type Key = u32;
    type Value = T;
}

impl<T> Array<T> {
    map_constructors!(u32, T, BPF_MAP_TYPE_ARRAY, phantom _t);

    /// Borrows the value at the requested index.
    ///
    /// A reader must exclude updates to its slot for the duration of the borrow.
    ///
    /// ```compile_fail,E0133
    /// use aya_ebpf::maps::Array;
    ///
    /// fn first(map: &Array<u32>) -> Option<&u32> {
    ///     map.get(0)
    /// }
    /// ```
    ///
    /// # Safety
    ///
    /// The entry must be aligned for `T` and remain live and unmodified for
    /// the entire borrow, including accesses by userspace and other programs.
    #[inline(always)]
    pub unsafe fn get(&self, index: u32) -> Option<&T>
    where
        T: crate::FromBytes,
    {
        unsafe { self.lookup(index).map(|p| p.as_ref()) }
    }

    #[inline(always)]
    pub fn get_ptr(&self, index: u32) -> Option<*const T> {
        unsafe { self.lookup(index).map(|p| p.as_ptr().cast_const()) }
    }

    #[inline(always)]
    pub fn get_ptr_mut(&self, index: u32) -> Option<*mut T> {
        unsafe { self.lookup(index).map(NonNull::as_ptr) }
    }

    #[inline(always)]
    unsafe fn lookup(&self, index: u32) -> Option<NonNull<T>> {
        lookup(self.def.as_ptr(), &index)
    }

    /// Sets the value of the element at the given index.
    #[inline(always)]
    pub fn set(&self, index: u32, value: &T, flags: u64) -> Result<(), i32>
    where
        T: crate::IntoBytes,
    {
        insert(self.def.as_ptr(), &index, value, flags)
    }
}
