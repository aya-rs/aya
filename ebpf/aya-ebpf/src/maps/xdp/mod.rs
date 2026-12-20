mod cpu_map;
mod dev_map;
mod dev_map_hash;
mod xsk_map;

use aya_ebpf_bindings::{bindings::xdp_action::XDP_REDIRECT, helpers::bpf_redirect_map};
use aya_ebpf_cty::c_void;
pub use cpu_map::CpuMap;
pub use dev_map::{DevMap, DevMapValue};
pub use dev_map_hash::DevMapHash;
pub use xsk_map::XskMap;

/// Wrapper around the `bpf_redirect_map` function.
///
/// # Return value
///
/// - `Ok(XDP_REDIRECT)` on success.
/// - `Err(_)` of the lowest two bits of `flags` on failure.
#[inline(always)]
fn try_redirect_map(def: *mut c_void, key: u32, flags: u64) -> Result<u32, u32> {
    let ret = unsafe { bpf_redirect_map(def.cast(), key.into(), flags) };
    match ret.unsigned_abs() as u32 {
        XDP_REDIRECT => Ok(XDP_REDIRECT),
        // On a miss the low two flag bits supply the fallback XDP action.
        // https://github.com/torvalds/linux/blob/028ef9c96/include/uapi/linux/bpf.h#L3045-L3047
        ret => Err(ret),
    }
}
