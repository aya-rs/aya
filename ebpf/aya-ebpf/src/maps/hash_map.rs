use core::marker::PhantomData;

use aya_ebpf_bindings::bindings::bpf_map_type;

use crate::{
    insert, lookup,
    maps::{MapDef, PinningType},
    remove,
};

macro_rules! define_hash_map {
    ($name:ident, $map_type:expr) => {
        #[repr(transparent)]
        pub struct $name<K, V> {
            def: MapDef,
            _kv: PhantomData<(K, V)>,
        }

        impl<K, V> $crate::maps::private::Map for $name<K, V> {
            type Key = K;
            type Value = V;
        }

        impl<K, V> $name<K, V> {
            pub const fn with_max_entries(max_entries: u32, flags: u32) -> Self {
                Self::new(max_entries, flags, PinningType::None)
            }

            pub const fn pinned(max_entries: u32, flags: u32) -> Self {
                Self::new(max_entries, flags, PinningType::ByName)
            }

            const fn new(max_entries: u32, flags: u32, pinning: PinningType) -> Self {
                Self {
                    def: MapDef::new::<K, V>($map_type, max_entries, flags, pinning),
                    _kv: PhantomData,
                }
            }

            /// Retrieve the value associate with `key` from the map.
            ///
            /// # Safety
            ///
            /// The entry must be aligned for `V` and remain live and unmodified
            /// throughout the borrow, including accesses from userspace and other programs.
            /// Unless the map flag `BPF_F_NO_PREALLOC` is used, the kernel does not guarantee the
            /// atomicity of `insert` or `remove`, and any element removed from the map might get
            /// aliased by another element in the map, causing garbage to be read, or corruption in
            /// case of writes.
            #[inline]
            pub unsafe fn get(&self, key: &K) -> Option<&V>
            where
                K: crate::IntoBytes,
                V: crate::FromBytes,
            {
                unsafe { get(self.def.as_ptr(), key) }
            }

            /// Retrieve the value associate with `key` from the map.
            /// The same caveat as `get` applies, but this returns a raw pointer and it's up to the
            /// caller to decide whether it's safe to dereference the pointer or not.
            #[inline]
            pub fn get_ptr(&self, key: &K) -> Option<*const V>
            where
                K: crate::IntoBytes,
            {
                get_ptr(self.def.as_ptr(), key)
            }

            /// Retrieve the value associate with `key` from the map.
            /// The same caveat as `get` applies, and additionally cares should be taken to avoid
            /// concurrent writes, but it's up to the caller to decide whether it's safe to
            /// dereference the pointer or not.
            #[inline]
            pub fn get_ptr_mut(&self, key: &K) -> Option<*mut V>
            where
                K: crate::IntoBytes,
            {
                get_ptr_mut(self.def.as_ptr(), key)
            }

            #[inline]
            pub fn insert(&self, key: &K, value: &V, flags: u64) -> Result<(), i32>
            where
                K: crate::IntoBytes,
                V: crate::IntoBytes,
            {
                insert(self.def.as_ptr(), key, value, flags)
            }

            #[inline]
            pub fn remove(&self, key: &K) -> Result<(), i32>
            where
                K: crate::IntoBytes,
            {
                remove(self.def.as_ptr(), key)
            }
        }
    };
}

define_hash_map!(HashMap, bpf_map_type::BPF_MAP_TYPE_HASH);
define_hash_map!(LruHashMap, bpf_map_type::BPF_MAP_TYPE_LRU_HASH);
define_hash_map!(PerCpuHashMap, bpf_map_type::BPF_MAP_TYPE_PERCPU_HASH);
define_hash_map!(LruPerCpuHashMap, bpf_map_type::BPF_MAP_TYPE_LRU_PERCPU_HASH);

#[inline]
unsafe fn get<'a, K, V>(def: *mut aya_ebpf_cty::c_void, key: &K) -> Option<&'a V>
where
    K: crate::IntoBytes,
    V: crate::FromBytes,
{
    get_ptr(def, key).map(|p| unsafe { &*p })
}

#[inline]
fn get_ptr_mut<K, V>(def: *mut aya_ebpf_cty::c_void, key: &K) -> Option<*mut V>
where
    K: crate::IntoBytes,
{
    lookup(def.cast(), key).map(core::ptr::NonNull::as_ptr)
}

#[inline]
fn get_ptr<K, V>(def: *mut aya_ebpf_cty::c_void, key: &K) -> Option<*const V>
where
    K: crate::IntoBytes,
{
    lookup::<_, V>(def.cast(), key).map(|p| p.as_ptr().cast_const())
}
