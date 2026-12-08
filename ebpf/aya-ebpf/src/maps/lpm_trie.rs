use core::marker::PhantomData;

use aya_ebpf_bindings::bindings::BPF_F_NO_PREALLOC;

use crate::{
    bindings::bpf_map_type::BPF_MAP_TYPE_LPM_TRIE,
    insert, lookup,
    maps::{MapDef, PinningType},
    remove,
};

#[repr(transparent)]
pub struct LpmTrie<K, V> {
    def: MapDef,
    _kv: PhantomData<(K, V)>,
}

impl<K, V> super::private::Map for LpmTrie<K, V> {
    type Key = Key<K>;
    type Value = V;
}

#[repr(C, packed)]
pub struct Key<K> {
    /// Represents the number of bits matched against.
    pub prefix_len: u32,
    /// Represents arbitrary data stored in the [`LpmTrie`].
    pub data: K,
}

// SAFETY: the packed key has no padding between or after its fields.
unsafe impl<K: crate::IntoBytes> crate::IntoBytes for Key<K> {}

impl<K> Key<K> {
    pub const fn new(prefix_len: u32, data: K) -> Self {
        Self { prefix_len, data }
    }
}

impl<K, V> LpmTrie<K, V> {
    map_constructors!(Key<K>, V, BPF_MAP_TYPE_LPM_TRIE, extra_flags BPF_F_NO_PREALLOC, phantom _kv);

    /// Borrows the value at the requested key.
    ///
    /// # Safety
    ///
    /// The entry must be aligned for `V` and remain live and unmodified for
    /// the entire borrow, including accesses by userspace and other programs.
    #[inline]
    pub unsafe fn get(&self, key: &Key<K>) -> Option<&V>
    where
        K: crate::IntoBytes,
        V: crate::FromBytes,
    {
        lookup(self.def.as_ptr(), key).map(|p| unsafe { p.as_ref() })
    }

    #[inline]
    pub fn insert(&self, key: &Key<K>, value: &V, flags: u64) -> Result<(), i32>
    where
        K: crate::IntoBytes,
        V: crate::IntoBytes,
    {
        insert(self.def.as_ptr(), key, value, flags)
    }

    #[inline]
    pub fn remove(&self, key: &Key<K>) -> Result<(), i32>
    where
        K: crate::IntoBytes,
    {
        remove(self.def.as_ptr(), key)
    }
}
