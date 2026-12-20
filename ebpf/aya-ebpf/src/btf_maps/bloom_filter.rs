use core::ptr;

use crate::{
    Errno, MapError,
    btf_maps::btf_map_def,
    helpers::{bpf_map_peek_elem, bpf_map_push_elem},
};

btf_map_def!(
    /// A BTF-compatible BPF bloom filter map.
    ///
    /// Bloom filters are keyless maps. `HASH_FUNCS` encodes the low 4 bits of
    /// `map_extra`, so it must fit in `0..=15`. `0` delegates to the kernel
    /// default of 5 hash functions.
    ///
    /// # Example
    ///
    /// ```rust
    /// use aya_ebpf::{btf_maps::BloomFilter, macros::btf_map};
    ///
    /// #[btf_map]
    /// static FILTER: BloomFilter<u32, 64, 0, 3> = BloomFilter::new();
    /// ```
    pub struct BloomFilter<T; const MAX_ENTRIES: usize, const FLAGS: usize = 0, const HASH_FUNCS: usize = 0>,
    map_type: BPF_MAP_TYPE_BLOOM_FILTER,
    max_entries: MAX_ENTRIES,
    map_flags: FLAGS,
    key_type: (),
    value_type: T,
    map_extra: *const [i32; HASH_FUNCS] = ::core::ptr::null(),
);

impl<T, const MAX_ENTRIES: usize, const FLAGS: usize, const HASH_FUNCS: usize>
    BloomFilter<T, MAX_ENTRIES, FLAGS, HASH_FUNCS>
{
    /// Returns `Ok(())` if the value may be present.
    ///
    /// Returns [`MapError::ElementNotFound`] if the value is definitely absent.
    #[inline(always)]
    pub fn contains(&self, value: &T) -> Result<(), MapError> {
        let value = ptr::from_ref(value);
        let ret = unsafe { bpf_map_peek_elem(self.as_ptr(), value.cast_mut().cast()) };
        Errno::check(ret).map_err(MapError::bloom_filter_contains)
    }

    #[inline(always)]
    pub fn insert(&self, value: &T, flags: u64) -> Result<(), MapError> {
        let value = ptr::from_ref(value);
        Errno::check(unsafe { bpf_map_push_elem(self.as_ptr(), value.cast(), flags) })
            .map_err(MapError::Errno)
    }
}
