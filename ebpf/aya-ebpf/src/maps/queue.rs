use core::{marker::PhantomData, mem::MaybeUninit, ptr};

use crate::{
    Errno, MapError,
    bindings::bpf_map_type::BPF_MAP_TYPE_QUEUE,
    helpers::{bpf_map_peek_elem, bpf_map_pop_elem, bpf_map_push_elem},
    maps::{MapDef, PinningType},
};

#[repr(transparent)]
pub struct Queue<T> {
    def: MapDef,
    _t: PhantomData<T>,
}

impl<T> super::private::Map for Queue<T> {
    type Key = ();
    type Value = T;
}

impl<T> Queue<T> {
    map_constructors!((), T, BPF_MAP_TYPE_QUEUE, phantom _t);

    /// Returns [`MapError::MapFull`] if the queue is full and `BPF_EXIST` is unset.
    pub fn push(&self, value: &T, flags: u64) -> Result<(), MapError> {
        let ret = unsafe {
            bpf_map_push_elem(self.def.as_ptr().cast(), ptr::from_ref(value).cast(), flags)
        };
        Errno::check(ret).map_err(MapError::push)
    }

    /// Removes and returns the head of the queue.
    ///
    /// Returns `Ok(None)` when the queue is empty.
    ///
    /// # Errors
    ///
    /// Propagates errors other than [`Errno::ENOENT`] from [`bpf_map_pop_elem`] (e.g.
    /// [`Errno::EBUSY`] under lock contention).
    ///
    /// [`bpf_map_pop_elem`]: https://docs.ebpf.io/linux/helper-function/bpf_map_pop_elem/
    pub fn pop(&self) -> Result<Option<T>, MapError> {
        unsafe {
            let mut value = MaybeUninit::<T>::uninit();
            let ret = bpf_map_pop_elem(self.def.as_ptr().cast(), value.as_mut_ptr().cast());
            Ok(MapError::check_presence(ret)?.then(|| value.assume_init()))
        }
    }

    /// Returns the head of the queue without removing it.
    ///
    /// Returns `Ok(None)` when the queue is empty.
    ///
    /// # Errors
    ///
    /// Propagates errors other than [`Errno::ENOENT`] from [`bpf_map_peek_elem`] (e.g.
    /// [`Errno::EBUSY`] under lock contention).
    ///
    /// [`bpf_map_peek_elem`]: https://docs.ebpf.io/linux/helper-function/bpf_map_peek_elem/
    pub fn peek(&self) -> Result<Option<T>, MapError> {
        unsafe {
            let mut value = MaybeUninit::<T>::uninit();
            let ret = bpf_map_peek_elem(self.def.as_ptr().cast(), value.as_mut_ptr().cast());
            Ok(MapError::check_presence(ret)?.then(|| value.assume_init()))
        }
    }
}
