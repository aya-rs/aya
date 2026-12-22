#![no_std]
#![no_main]

//! BTF-compatible map-of-maps tests.
//!
//! Uses BTF map definitions compatible with both aya and libbpf loaders.

use aya_ebpf::{
    MapError,
    btf_maps::{Array, ArrayOfMaps, HashOfMaps, RingBuf},
    macros::{btf_map, uprobe},
    programs::ProbeContext,
};
use integration_common::{
    Outcome,
    btf_map_of_maps::{INNER_MAX_ENTRIES, RING_VALUE},
};

#[cfg(not(test))]
extern crate ebpf_panic;

const INNER_RING_BUF_BYTE_SIZE: u32 = 1024 * 1024;

#[btf_map]
static ARRAY_OF_MAPS: ArrayOfMaps<Array<u32, { INNER_MAX_ENTRIES as usize }>, 4> =
    ArrayOfMaps::new();

#[btf_map]
static HASH_OF_MAPS: HashOfMaps<u32, Array<u32, { INNER_MAX_ENTRIES as usize }>, 4> =
    HashOfMaps::new();

#[btf_map]
static RING_BUFS: ArrayOfMaps<RingBuf<u64, { INNER_RING_BUF_BYTE_SIZE as usize }>, 1> =
    ArrayOfMaps::new();

#[btf_map]
static RESULTS: Array<Outcome, 4> = Array::new();

#[unsafe(no_mangle)]
#[inline(never)]
pub const extern "C" fn trigger_btf_array_of_maps() {
    core::hint::black_box(());
}

#[unsafe(no_mangle)]
#[inline(never)]
pub const extern "C" fn trigger_btf_hash_of_maps() {
    core::hint::black_box(());
}

#[unsafe(no_mangle)]
#[inline(never)]
pub const extern "C" fn trigger_btf_array_of_maps_get_value() {
    core::hint::black_box(());
}

#[unsafe(no_mangle)]
#[inline(never)]
pub const extern "C" fn trigger_btf_hash_of_maps_get_value() {
    core::hint::black_box(());
}

#[unsafe(no_mangle)]
#[inline(never)]
pub const extern "C" fn trigger_btf_array_of_ring_bufs() {
    core::hint::black_box(());
}

// Errors: -1 when the outer lookup fails, -2 when the inner lookup fails.
#[uprobe]
pub(crate) fn test_btf_array_of_maps(_ctx: ProbeContext) -> Result<(), MapError> {
    let result = ARRAY_OF_MAPS
        .get(0)
        .ok_or(-1)
        .and_then(|inner| inner.get(0).ok_or(-2))
        .map(|val| i64::from(*val));
    RESULTS.set(0, &Outcome::new(result), 0)
}

#[uprobe]
pub(crate) fn test_btf_hash_of_maps(_ctx: ProbeContext) -> Result<(), MapError> {
    let result = unsafe { HASH_OF_MAPS.get(&0u32) }
        .ok_or(-1)
        .and_then(|inner| inner.get(0).ok_or(-2))
        .map(|val| i64::from(*val));
    RESULTS.set(1, &Outcome::new(result), 0)
}

#[uprobe]
pub(crate) fn test_btf_array_of_maps_get_value(_ctx: ProbeContext) -> Result<(), MapError> {
    let result = ARRAY_OF_MAPS
        .get_value(0, &0u32)
        .ok_or(-1)
        .map(|val| i64::from(*val));
    RESULTS.set(2, &Outcome::new(result), 0)?;

    if let Some(ptr) = ARRAY_OF_MAPS.get_value_ptr_mut(1, &0u32) {
        unsafe {
            *ptr = 99;
        }
    }

    Ok(())
}

#[uprobe]
pub(crate) fn test_btf_hash_of_maps_get_value(_ctx: ProbeContext) -> Result<(), MapError> {
    let result = unsafe { HASH_OF_MAPS.get_value(&0u32, &0u32) }
        .ok_or(-1)
        .map(|val| i64::from(*val));
    RESULTS.set(3, &Outcome::new(result), 0)?;

    if let Some(ptr) = unsafe { HASH_OF_MAPS.get_value_ptr_mut(&1u32, &0u32) } {
        unsafe {
            *ptr = 88;
        }
    }

    Ok(())
}

#[uprobe]
pub(crate) fn test_btf_array_of_ring_bufs(_ctx: ProbeContext) -> Result<(), MapError> {
    let ring_buf = RING_BUFS.get(0).ok_or(MapError::KeyNotFound)?;
    ring_buf.output(&RING_VALUE, 0)
}
