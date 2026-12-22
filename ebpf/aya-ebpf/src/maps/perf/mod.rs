use core::mem::MaybeUninit;

use crate::{
    Errno, MapError, bindings::bpf_perf_event_value, cty::c_void,
    helpers::bpf_perf_event_read_value,
};

mod perf_event_array;
mod perf_event_byte_array;

pub use perf_event_array::PerfEventArray;
pub use perf_event_byte_array::PerfEventByteArray;

/// A perf event counter reading.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfEventValue {
    /// The raw counter value.
    pub counter: u64,
    /// Duration in nanoseconds for which the event was enabled.
    pub enabled_nanos: u64,
    /// Duration in nanoseconds for which the event was running.
    pub running_nanos: u64,
}

#[inline(always)]
pub(crate) fn read_value(map: *mut c_void, index: u32) -> Result<PerfEventValue, MapError> {
    let mut value = MaybeUninit::uninit();
    let ret = unsafe {
        bpf_perf_event_read_value(
            map,
            u64::from(index),
            value.as_mut_ptr(),
            size_of::<bpf_perf_event_value>() as u32,
        )
    };
    Errno::check(ret).map_err(|errno| match errno {
        // The resolved CPU or explicit index exceeds the array bounds.
        // https://github.com/torvalds/linux/blob/028ef9c96/kernel/trace/bpf_trace.c#L547-L550
        Errno::E2BIG => MapError::OutOfBounds,
        // The slot exists but has no perf event attached.
        // https://github.com/torvalds/linux/blob/028ef9c96/kernel/trace/bpf_trace.c#L552-L554
        Errno::ENOENT => MapError::KeyNotFound,
        _ => MapError::Errno(errno),
    })?;

    // SAFETY: bpf_perf_event_read_value initializes every field on success.
    let bpf_perf_event_value {
        counter,
        enabled: enabled_nanos,
        running: running_nanos,
    } = unsafe { value.assume_init() };
    Ok(PerfEventValue {
        counter,
        enabled_nanos,
        running_nanos,
    })
}
