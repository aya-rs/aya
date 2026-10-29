//! XDP maps.
mod cpu_map;
mod dev_map;
mod dev_map_hash;
mod xsk_map;

pub use cpu_map::CpuMap;
pub use dev_map::DevMap;
pub use dev_map_hash::DevMapHash;
use thiserror::Error;
pub use xsk_map::XskMap;

use super::{MapData, MapError, check_kv_size};

const fn check_value_layout<V>(map: &MapData) -> Result<(), MapError> {
    if map.obj().value_size() as usize == size_of::<u32>() {
        check_kv_size::<u32, u32>(map)
    } else {
        check_kv_size::<u32, V>(map)
    }
}

#[derive(Error, Debug)]
/// Errors occurring from working with XDP maps.
pub enum XdpMapError {
    /// Chained programs are not supported.
    ///
    /// The map has a 4-byte value layout, which has no program-fd slot.
    #[error("chained programs require an 8-byte map value layout")]
    ChainedProgramNotSupported,

    /// Map operation failed.
    #[error(transparent)]
    MapError(#[from] MapError),
}
