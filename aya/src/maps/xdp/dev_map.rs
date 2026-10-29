//! An array of network devices.

use std::{
    borrow::{Borrow, BorrowMut},
    num::NonZeroU32,
    os::fd::{AsFd as _, AsRawFd as _},
};

use aya_obj::generated::bpf_devmap_val;

use super::{XdpMapError, check_value_layout};
use crate::{
    Pod,
    maps::{IterableMap, MapData, MapError, check_bounds, hash_map},
    programs::ProgramFd,
};

/// An array of network devices.
///
/// XDP programs can use this map to redirect to other network
/// devices.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.14.
///
/// # Examples
/// ```no_run
/// # let mut bpf = aya::Ebpf::load(&[])?;
/// use aya::maps::xdp::DevMap;
///
/// let mut devmap = DevMap::try_from(bpf.map_mut("IFACES").unwrap())?;
/// // Lookups at index 2 will redirect packets to interface with index 3 (e.g. eth1)
/// devmap.set(2, 3, None, 0);
///
/// # Ok::<(), aya::EbpfError>(())
/// ```
///
/// # See also
///
/// Kernel documentation: <https://docs.kernel.org/next/bpf/map_devmap.html>
#[doc(alias = "BPF_MAP_TYPE_DEVMAP")]
pub struct DevMap<T> {
    pub(crate) inner: T,
}

impl<T: Borrow<MapData>> DevMap<T> {
    pub(crate) fn new(map: T) -> Result<Self, MapError> {
        check_value_layout::<bpf_devmap_val>(map.borrow())?;
        Ok(Self { inner: map })
    }

    /// Returns the number of elements in the array.
    ///
    /// This corresponds to the value of `bpf_map_def::max_entries` on the eBPF side.
    pub fn len(&self) -> u32 {
        self.inner.borrow().obj.max_entries()
    }

    /// Returns the target interface index and optional program at a given index.
    ///
    /// # Errors
    ///
    /// Returns [`MapError::OutOfBounds`] if `index` is out of bounds, [`MapError::SyscallError`]
    /// if `bpf_map_lookup_elem` fails.
    pub fn get(&self, index: u32, flags: u64) -> Result<DevMapValue, MapError> {
        let data = self.inner.borrow();
        check_bounds(data, index)?;
        get(data, index, flags)
    }

    /// An iterator over the elements of the array.
    pub fn iter(&self) -> impl Iterator<Item = Result<DevMapValue, MapError>> + '_ {
        (0..self.len()).map(move |i| self.get(i, 0))
    }
}

impl<T: BorrowMut<MapData>> DevMap<T> {
    /// Sets the target interface index at index, and optionally a chained program.
    ///
    /// When redirecting using `index`, packets will be transmitted by the interface with
    /// `target_if_index`.
    ///
    /// Starting from Linux kernel 5.8, another XDP program can be passed in that will be run before
    /// actual transmission. It can be used to modify the packet before transmission with NIC
    /// specific data (MAC address update, checksum computations, etc) or other purposes.
    ///
    /// The chained program must be loaded with the `BPF_XDP_DEVMAP` attach type. When using
    /// `aya-ebpf`, that means XDP programs that specify the `map = "devmap"` argument. See the
    /// kernel-space `aya_ebpf::xdp` for more information.
    ///
    /// # Errors
    ///
    /// Returns [`MapError::OutOfBounds`] if `index` is out of bounds,
    /// [`MapError::SyscallError`] if `bpf_map_update_elem` fails,
    /// [`XdpMapError::ChainedProgramNotSupported`] if a program is provided
    /// but the map uses a 4-byte value layout (no program-fd slot).
    pub fn set(
        &mut self,
        index: u32,
        target_if_index: u32,
        program: Option<&ProgramFd>,
        flags: u64,
    ) -> Result<(), XdpMapError> {
        let data = self.inner.borrow_mut();
        check_bounds(data, index)?;
        insert(data, index, target_if_index, program, flags)
    }
}

impl<T: Borrow<MapData>> IterableMap<u32, DevMapValue> for DevMap<T> {
    fn map(&self) -> &MapData {
        self.inner.borrow()
    }

    fn get(&self, key: &u32) -> Result<DevMapValue, MapError> {
        self.get(*key, 0)
    }
}

unsafe impl Pod for bpf_devmap_val {}

#[derive(Clone, Copy, Debug)]
#[expect(
    unnameable_types,
    reason = "this value type is exposed via the map API, not by path"
)]
/// The value of a device map.
pub struct DevMapValue {
    /// Target interface index to redirect to.
    pub if_index: u32,
    /// Chained XDP program ID.
    pub prog_id: Option<NonZeroU32>,
}

pub(super) fn get(data: &MapData, key: u32, flags: u64) -> Result<DevMapValue, MapError> {
    if data.obj().value_size() as usize == size_of::<bpf_devmap_val>() {
        let bpf_devmap_val { ifindex, bpf_prog } = hash_map::get(data, &key, flags)?;
        // SAFETY: map writes use fd, map reads use id.
        // https://github.com/torvalds/linux/blob/2dde18cd1/include/uapi/linux/bpf.h#L6228
        Ok(DevMapValue {
            if_index: ifindex,
            prog_id: NonZeroU32::new(unsafe { bpf_prog.id }),
        })
    } else {
        let if_index = hash_map::get(data, &key, flags)?;
        Ok(DevMapValue {
            if_index,
            prog_id: None,
        })
    }
}

pub(super) fn insert(
    data: &mut MapData,
    key: u32,
    target_if_index: u32,
    program: Option<&ProgramFd>,
    flags: u64,
) -> Result<(), XdpMapError> {
    if data.obj().value_size() as usize == size_of::<bpf_devmap_val>() {
        let mut value = unsafe { std::mem::zeroed::<bpf_devmap_val>() };
        value.ifindex = target_if_index;
        // A zero fd leaves the entry without a chained program.
        value.bpf_prog.fd = program.map_or_default(|prog| prog.as_fd().as_raw_fd());
        hash_map::insert(data, &key, &value, flags)?;
    } else {
        if program.is_some() {
            return Err(XdpMapError::ChainedProgramNotSupported);
        }
        hash_map::insert(data, &key, &target_if_index, flags)?;
    }
    Ok(())
}
