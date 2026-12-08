#![no_std]
#![no_main]

//! BTF-compatible map-of-maps tests.
//!
//! Uses BTF map definitions compatible with both aya and libbpf loaders.

use core::ptr::{self, NonNull};

use aya_ebpf::{
    btf_maps::{Array, ArrayOfMaps, HashOfMaps, RingBuf},
    helpers::{bpf_map_lookup_elem, bpf_ringbuf_output},
    macros::{btf_map, uprobe},
    programs::ProbeContext,
};
use integration_common::btf_map_of_maps::{INNER_MAX_ENTRIES, RING_VALUE, TestResult};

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
static RESULTS: Array<TestResult, 4> = Array::new();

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

fn record_inner(slot: u32, inner: Option<*mut Array<u32, { INNER_MAX_ENTRIES as usize }>>) {
    let Some(result) = RESULTS.get_ptr_mut(slot) else {
        return;
    };
    if let Some(inner) = inner {
        let key = 0u32;
        // SAFETY: Both callers look up an inner array with u32 keys and values.
        let value = unsafe { bpf_map_lookup_elem(inner.cast(), ptr::from_ref(&key).cast()) };
        if let Some(value) = NonNull::new(value.cast::<u32>()) {
            // SAFETY: The harness initializes the slot before triggering this probe.
            unsafe {
                (*result).value = value.read();
            }
        }
    }
    unsafe {
        (*result).ran = 1;
    }
}

#[uprobe]
pub(crate) fn test_btf_array_of_maps(_ctx: ProbeContext) -> u32 {
    record_inner(0, ARRAY_OF_MAPS.get_ptr(0));
    0
}

#[uprobe]
pub(crate) fn test_btf_hash_of_maps(_ctx: ProbeContext) -> u32 {
    record_inner(1, HASH_OF_MAPS.get_ptr(&0));
    0
}

#[uprobe]
pub(crate) fn test_btf_array_of_maps_get_value(_ctx: ProbeContext) -> u32 {
    if let Some(ptr) = RESULTS.get_ptr_mut(2) {
        // SAFETY: The harness initializes an aligned u32 slot and leaves it unchanged.
        if let Some(val) = unsafe { ARRAY_OF_MAPS.get_value(0, &0u32) } {
            unsafe {
                (*ptr).value = *val;
            }
        }
        unsafe {
            (*ptr).ran = 1;
        }
    }

    if let Some(ptr) = ARRAY_OF_MAPS.get_value_ptr_mut(1, &0u32) {
        unsafe {
            *ptr = 99;
        }
    }

    0
}

#[uprobe]
pub(crate) fn test_btf_hash_of_maps_get_value(_ctx: ProbeContext) -> u32 {
    if let Some(ptr) = RESULTS.get_ptr_mut(3) {
        // SAFETY: The harness initializes an aligned u32 slot and leaves it unchanged.
        if let Some(val) = unsafe { HASH_OF_MAPS.get_value(&0u32, &0u32) } {
            unsafe {
                (*ptr).value = *val;
            }
        }
        unsafe {
            (*ptr).ran = 1;
        }
    }

    if let Some(ptr) = HASH_OF_MAPS.get_value_ptr_mut(&1u32, &0u32) {
        unsafe {
            *ptr = 88;
        }
    }

    0
}

#[uprobe]
pub(crate) fn test_btf_array_of_ring_bufs(_ctx: ProbeContext) -> Result<(), i32> {
    let ring_buf = RING_BUFS.get_ptr(0).ok_or(-1)?;
    let mut value = RING_VALUE;
    // SAFETY: The harness installs a ring buffer at index zero; value is an initialized u64.
    let ret = unsafe {
        bpf_ringbuf_output(
            ring_buf.cast(),
            ptr::from_mut(&mut value).cast(),
            size_of_val(&value) as u64,
            0,
        )
    };
    if ret < 0 { Err(ret as i32) } else { Ok(()) }
}
