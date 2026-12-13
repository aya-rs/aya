use core::ptr::NonNull;

use crate::{btf_maps::btf_map_def, lookup};

btf_map_def!(
    /// A BTF-compatible BPF hash map that stores references to other maps (hash of maps).
    ///
    /// This map type allows you to store file descriptors of other BPF maps
    /// indexed by arbitrary keys, enabling dynamic map selection at runtime.
    ///
    /// # Minimum kernel version
    ///
    /// The minimum kernel version required to use this feature is 5.7.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use aya_ebpf::{btf_maps::{Array, HashOfMaps}, macros::btf_map};
    ///
    /// // The inner map definition is parsed from BTF at load time.
    /// #[btf_map]
    /// static OUTER: HashOfMaps<u32, Array<u32, 10>, 4> = HashOfMaps::new();
    /// ```
    pub struct HashOfMaps<K, V; const MAX_ENTRIES: usize, const FLAGS: usize = 0>,
    map_type: BPF_MAP_TYPE_HASH_OF_MAPS,
    max_entries: MAX_ENTRIES,
    map_flags: FLAGS,
    key_type: K,
    value_type: u32,
    inner_map: V,
);

impl<K: crate::IntoBytes, V: crate::btf_maps::MapDef, const MAX_ENTRIES: usize, const FLAGS: usize>
    HashOfMaps<K, V, MAX_ENTRIES, FLAGS>
{
    /// Looks up the opaque kernel map handle at `key`.
    ///
    /// Pass the handle to a BPF helper that accepts this kind of map. The
    /// pointee is a kernel object whose layout differs from the BTF definition
    /// `V`; dereferencing it as a Rust `V` is invalid.
    #[inline(always)]
    pub fn get_ptr(&self, key: &K) -> Option<*mut V> {
        lookup(self.as_ptr(), key).map(NonNull::as_ptr)
    }

    /// Looks up the raw result of `bpf_map_lookup_elem` in the inner map.
    ///
    /// The inner map type determines whether the result points to ordinary
    /// value storage or is an opaque handle with its own kernel contract.
    #[inline(always)]
    pub fn get_value_ptr_mut(&self, outer_key: &K, inner_key: &V::Key) -> Option<*mut V::Value>
    where
        V::Key: crate::IntoBytes,
    {
        let inner = self.get_ptr(outer_key)?;
        lookup(inner.cast(), inner_key).map(NonNull::as_ptr)
    }

    /// Looks up a value directly in the inner map at `outer_key`.
    ///
    /// Performs both lookups in one method to minimize verifier states.
    ///
    /// # Safety
    ///
    /// The inner lookup must return initialized storage for a `V::Value` of
    /// the declared layout and alignment. The caller must ensure this storage
    /// remains live and unmodified for the lifetime of the returned reference,
    /// including writes by userspace and other eBPF programs. An inner map
    /// that returns an opaque handle cannot be used with this method.
    #[inline(always)]
    pub unsafe fn get_value(&self, outer_key: &K, inner_key: &V::Key) -> Option<&V::Value>
    where
        V::Key: crate::IntoBytes,
        V::Value: crate::FromBytes,
    {
        let value = self.get_value_ptr_mut(outer_key, inner_key)?;
        // SAFETY: The caller guarantees this pointer can be borrowed as V::Value.
        Some(unsafe { &*value })
    }
}
