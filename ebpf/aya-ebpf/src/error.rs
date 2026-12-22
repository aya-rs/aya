use crate::cty::c_long;

// BPF helpers and their recognized return codes are part of the stable ABI.
// The meaning of an errno depends on the operation. Map it only when the
// cause is clear and preserve the raw code otherwise.
// https://github.com/torvalds/linux/blob/028ef9c96/Documentation/bpf/bpf_design_QA.rst#L196-L204

/// An error from an Aya wrapper or an eBPF helper.
///
/// Handle operation-specific errors directly or use `?` to convert
/// them into `EbpfError` automatically.
///
/// ```no_run
/// use aya_ebpf::{EbpfError, MapError, bindings::BPF_NOEXIST, maps::HashMap, programs::TcContext};
///
/// fn record(ctx: &TcContext, seen: &HashMap<u32, u8>) -> Result<(), EbpfError> {
///     let key = ctx.load::<u32>(0)?;
///     match seen.insert(&key, &1, u64::from(BPF_NOEXIST)) {
///         Ok(()) | Err(MapError::KeyAlreadyExists) => Ok(()),
///         Err(err) => Err(err.into()),
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EbpfError {
    /// A map operation failed.
    Map(MapError),
    /// A packet or socket message operation failed.
    Packet(PacketError),
    /// A probe memory access failed.
    Probe(ProbeError),
    /// A socket operation failed.
    Socket(SocketError),
    /// A helper returned an error without further context.
    Errno(Errno),
}

impl EbpfError {
    /// Wraps a raw code in [`EbpfError::Errno`]. The code alone cannot
    /// identify the operation that produced it.
    #[inline(always)]
    pub const fn from_raw_code(code: i32) -> Self {
        Self::Errno(Errno::from_raw_code(code))
    }

    /// Returns the original helper status. See [`Errno::raw_code`] for portability.
    ///
    /// Local packet and probe bounds checks have no kernel errno. They retain
    /// Aya's historical sentinel `-1`, which is also the code for [`Errno::EPERM`].
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        match self {
            Self::Map(err) => err.raw_code(),
            Self::Packet(err) => err.raw_code(),
            Self::Probe(err) => err.raw_code(),
            Self::Socket(err) => err.raw_code(),
            Self::Errno(errno) => errno.raw_code(),
        }
    }
}

/// An error operating on a legacy or BTF map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MapError {
    /// The operation required an existing key.
    KeyNotFound,
    /// The Bloom filter ruled out membership for the queried element.
    ElementNotFound,
    /// The operation required an unused key.
    KeyAlreadyExists,
    /// An array index exceeded the last valid index.
    OutOfBounds,
    /// The map had no space for another entry.
    ///
    /// The kernel reports [`Errno::E2BIG`] or [`Errno::ENOSPC`] depending on
    /// the map type. Match `MapError::MapFull(_)` to handle both.
    MapFull(Errno),
    /// The requested cgroup slot has not been populated.
    CgroupNotSet,
    /// The ring buffer could not reserve space for the record.
    RingBufferReservationFailed,
    /// A different stack trace already occupied the stack ID.
    StackIdCollision,
    /// The helper returned another error.
    Errno(Errno),
}

impl MapError {
    /// Returns the helper error code. A missing socket lookup also uses
    /// [`Errno::ENOENT`] when the lookup helper returned a null pointer.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        match self {
            Self::KeyNotFound | Self::ElementNotFound => Errno::ENOENT.raw_code(),
            Self::KeyAlreadyExists | Self::StackIdCollision => Errno::EEXIST.raw_code(),
            Self::OutOfBounds => Errno::E2BIG.raw_code(),
            Self::CgroupNotSet | Self::RingBufferReservationFailed => Errno::EAGAIN.raw_code(),
            Self::MapFull(errno) | Self::Errno(errno) => errno.raw_code(),
        }
    }

    #[inline(always)]
    const fn update(errno: Errno, full: Errno) -> Self {
        match errno {
            // BPF_NOEXIST rejects a key that already has a value. For an LPM
            // trie this requires an exact prefix match.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/hashtab.c#L1155-L1157
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/lpm_trie.c#L388-L394
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L1021-L1024
            Errno::EEXIST => Self::KeyAlreadyExists,
            // BPF_EXIST forbids adding a new entry.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/hashtab.c#L1159-L1161
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/lpm_trie.c#L311-L314
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L1025-L1028
            Errno::ENOENT => Self::KeyNotFound,
            // A full hash map reports E2BIG, while an LPM trie reports ENOSPC.
            // Match only the code for this map type and keep it for raw_code().
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/hashtab.c#L1093-L1108
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L970-L975
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/lpm_trie.c#L315-L316
            _ if errno.raw_code() == full.raw_code() => Self::MapFull(errno),
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) const fn hash_update(errno: Errno) -> Self {
        Self::update(errno, Errno::E2BIG)
    }

    #[inline(always)]
    pub(crate) const fn trie_update(errno: Errno) -> Self {
        Self::update(errno, Errno::ENOSPC)
    }

    #[inline(always)]
    pub(crate) const fn array_update(errno: Errno) -> Self {
        match errno {
            // An array update selects a fixed slot. E2BIG means the index is out of range.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/arraymap.c#L374-L376
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L482-L483
            Errno::E2BIG => Self::OutOfBounds,
            // Regular arrays preallocate every slot. A socket array rejects
            // BPF_NOEXIST only when the slot already holds a socket.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/arraymap.c#L378-L380
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L497-L500
            Errno::EEXIST => Self::KeyAlreadyExists,
            // BPF_EXIST requires a socket in the selected slot.
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L501-L504
            Errno::ENOENT => Self::KeyNotFound,
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) const fn missing_key(errno: Errno) -> Self {
        match errno {
            // Deletion requires an existing entry, including an exact prefix
            // match for an LPM trie.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/hashtab.c#L1516-L1522
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/lpm_trie.c#L496-L502
            // Local storage deletion reports ENOENT if the object has no entry.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/bpf_cgrp_storage.c#L84-L92
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/bpf_inode_storage.c#L105-L113
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/bpf_sk_storage.c#L35-L43
            // Selecting a missing or unhashed socket from a reuseport array
            // also yields ENOENT.
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L11453-L11475
            Errno::ENOENT => Self::KeyNotFound,
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) const fn push(errno: Errno) -> Self {
        match errno {
            // A full queue or stack rejects the push unless BPF_EXIST allows eviction.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/queue_stack_maps.c#L189-L206
            Errno::E2BIG => Self::MapFull(errno),
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) const fn ring_buffer_output(errno: Errno) -> Self {
        match errno {
            // EAGAIN tells us that reservation failed, but leaves the cause unspecified.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/ringbuf.c#L613-L629
            Errno::EAGAIN => Self::RingBufferReservationFailed,
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) fn cgroup(ret: c_long) -> Result<bool, Self> {
        if ret == 1 {
            return Ok(true);
        }
        Errno::check(ret).map_err(|errno| match errno {
            // Both cgroup helpers check the index before reading the slot.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/helpers.c#L2703-L2704
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L4988-L4989
            Errno::E2BIG => Self::OutOfBounds,
            // The index is valid but the slot holds no cgroup.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/helpers.c#L2706-L2708
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L4991-L4993
            Errno::EAGAIN => Self::CgroupNotSet,
            // For an skb, ENOENT can mean there is no full socket. Preserve it
            // so callers can distinguish this from an empty cgroup slot.
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L4985-L4987
            errno => Self::Errno(errno),
        })?;
        Ok(false)
    }

    #[inline(always)]
    pub(crate) const fn bloom_filter_contains(errno: Errno) -> Self {
        match errno {
            // A single unset bit proves the element is absent.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/bloom_filter.c#L36-L49
            Errno::ENOENT => Self::ElementNotFound,
            _ => Self::Errno(errno),
        }
    }

    #[inline(always)]
    pub(crate) const fn check_presence(ret: c_long) -> Result<bool, Self> {
        match Errno::check(ret) {
            Ok(()) => Ok(true),
            // ENOENT means the queue or stack is empty.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/queue_stack_maps.c#L105-L109
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/queue_stack_maps.c#L136-L140
            Err(Errno::ENOENT) => Ok(false),
            // Lock contention returns EBUSY and tells us nothing about emptiness.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/queue_stack_maps.c#L102-L103
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/bpf/queue_stack_maps.c#L133-L134
            Err(errno) => Err(Self::Errno(errno)),
        }
    }
}

/// An error accessing or modifying a packet or socket message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PacketError {
    /// Aya rejected an offset or length outside the buffer.
    OutOfBounds,
    /// The kernel could not access the requested packet data.
    AccessFault,
    /// The redirect helper returned a positive networking status.
    RedirectFailed(i32),
    /// The helper returned another error.
    Errno(Errno),
}

impl PacketError {
    /// Returns the helper status or `-1` for a local bounds check.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        match self {
            Self::OutOfBounds => -1,
            Self::AccessFault => Errno::EFAULT.raw_code(),
            Self::RedirectFailed(status) => status,
            Self::Errno(errno) => errno.raw_code(),
        }
    }

    #[inline(always)]
    pub(crate) const fn access(errno: Errno) -> Self {
        match errno {
            // Even an in-bounds access can return EFAULT if the kernel cannot
            // read the data or make it writable.
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L1753-L1770
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L1710-L1720
            // Both checksum helpers also return EFAULT for an odd offset.
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L1934-L1939
            // https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L1982-L1988
            Errno::EFAULT => Self::AccessFault,
            _ => Self::Errno(errno),
        }
    }
}

/// An error reading or writing memory with a probe helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProbeError {
    /// The helper could not access the address.
    BadAddress,
    /// The helper reported a length larger than the destination.
    OutOfBounds,
    /// The helper returned another error.
    Errno(Errno),
}

impl ProbeError {
    /// Returns the helper error code or `-1` for a local bounds check.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        match self {
            Self::BadAddress => Errno::EFAULT.raw_code(),
            Self::OutOfBounds => -1,
            Self::Errno(errno) => errno.raw_code(),
        }
    }

    #[inline(always)]
    pub(crate) const fn from_errno(errno: Errno) -> Self {
        match errno {
            // Probe reads forward the copy error after clearing the destination.
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/trace/bpf_trace.c#L173-L180
            // https://github.com/torvalds/linux/blob/028ef9c96/include/linux/bpf.h#L3384-L3392
            // The nofault accessors report EFAULT when a read or write faults.
            // https://github.com/torvalds/linux/blob/028ef9c96/mm/maccess.c#L46-L51
            // https://github.com/torvalds/linux/blob/028ef9c96/mm/maccess.c#L118-L160
            Errno::EFAULT => Self::BadAddress,
            // Preserve ERANGE for a disallowed kernel address and EPERM when
            // the helper rejects a user write before attempting the copy.
            // https://github.com/torvalds/linux/blob/028ef9c96/mm/maccess.c#L29-L37
            // https://github.com/torvalds/linux/blob/028ef9c96/kernel/trace/bpf_trace.c#L341-L347
            errno => Self::Errno(errno),
        }
    }
}

/// An error configuring a socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SocketError {
    /// The kernel applied the supported callback flags and returned this
    /// mask of flags it could not set.
    UnsupportedCallbackFlags(u32),
    /// The helper failed to configure the socket.
    Errno(Errno),
}

impl SocketError {
    /// Returns the helper error code or the bit pattern of the rejected flags.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        match self {
            Self::UnsupportedCallbackFlags(flags) => flags.cast_signed(),
            Self::Errno(errno) => errno.raw_code(),
        }
    }
}

macro_rules! impl_error_conversions {
    ($($ty:ident => $variant:ident),+ $(,)?) => {
        $(
            impl From<$ty> for EbpfError {
                #[inline(always)]
                fn from(err: $ty) -> Self {
                    Self::$variant(err)
                }
            }
        )+
    };
}

impl_error_conversions! {
    Errno => Errno,
    MapError => Map,
    PacketError => Packet,
    ProbeError => Probe,
    SocketError => Socket,
}

macro_rules! impl_raw_conversions {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for i32 {
                #[inline(always)]
                fn from(error: $ty) -> Self {
                    error.raw_code()
                }
            }

            impl From<$ty> for i64 {
                #[inline(always)]
                fn from(error: $ty) -> Self {
                    Self::from(error.raw_code())
                }
            }
        )+
    };
}

impl_raw_conversions!(
    Errno,
    EbpfError,
    MapError,
    PacketError,
    ProbeError,
    SocketError
);

include!("generated/errno.rs");

impl Errno {
    /// Checks helpers that return zero on success.
    #[inline(always)]
    pub(crate) const fn check(ret: c_long) -> Result<(), Self> {
        if ret == 0 {
            Ok(())
        } else {
            Err(Self::from_raw_code(ret as i32))
        }
    }

    /// Wraps a raw helper error code. Pass negative errno values directly.
    #[inline(always)]
    pub const fn from_raw_code(code: i32) -> Self {
        Self(code)
    }

    /// Returns the original helper error code.
    ///
    /// # Portability
    ///
    /// Avoid comparing raw codes with hard-coded numbers in CO-RE programs.
    /// For example, `-95` means `-EOPNOTSUPP` on `x86_64` and `-ENOTSOCK` on MIPS.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{EbpfError, Errno, MapError, PacketError, ProbeError, SocketError};

    #[test]
    fn map_operations_interpret_errno_in_context() {
        assert_eq!(Errno::check(0), Ok(()));
        assert_eq!(
            MapError::hash_update(Errno::EEXIST),
            MapError::KeyAlreadyExists
        );
        assert_eq!(MapError::hash_update(Errno::ENOENT), MapError::KeyNotFound);
        assert_eq!(MapError::missing_key(Errno::ENOENT), MapError::KeyNotFound);
        assert_eq!(
            MapError::bloom_filter_contains(Errno::ENOENT),
            MapError::ElementNotFound
        );
        assert_eq!(
            MapError::ElementNotFound.raw_code(),
            Errno::ENOENT.raw_code()
        );
        assert_eq!(
            MapError::bloom_filter_contains(Errno::EINVAL),
            MapError::Errno(Errno::EINVAL)
        );
        assert_eq!(MapError::check_presence(0), Ok(true));
        assert_eq!(MapError::check_presence(-2), Ok(false));
        assert_eq!(
            MapError::check_presence(-16),
            Err(MapError::Errno(Errno::EBUSY))
        );
        assert_eq!(MapError::array_update(Errno::E2BIG), MapError::OutOfBounds);
        assert_eq!(
            MapError::push(Errno::E2BIG),
            MapError::MapFull(Errno::E2BIG)
        );
        assert_eq!(MapError::cgroup(0), Ok(false));
        assert_eq!(MapError::cgroup(1), Ok(true));
        assert_eq!(MapError::cgroup(-2), Err(MapError::Errno(Errno::ENOENT)));
        assert_eq!(MapError::cgroup(-11), Err(MapError::CgroupNotSet));
        assert_eq!(
            MapError::ring_buffer_output(Errno::EAGAIN),
            MapError::RingBufferReservationFailed
        );
        assert_eq!(
            MapError::hash_update(Errno::ENOSPC),
            MapError::Errno(Errno::ENOSPC)
        );
        assert_eq!(
            MapError::trie_update(Errno::E2BIG),
            MapError::Errno(Errno::E2BIG)
        );
        for (err, errno) in [
            (MapError::hash_update(Errno::E2BIG), Errno::E2BIG),
            (MapError::trie_update(Errno::ENOSPC), Errno::ENOSPC),
        ] {
            assert_eq!(err, MapError::MapFull(errno));
            assert_eq!(EbpfError::from(err).raw_code(), errno.raw_code());
        }
    }

    #[test]
    fn propagate_module_errors() {
        fn record(
            packet: Result<(), PacketError>,
            map: Result<(), MapError>,
        ) -> Result<(), EbpfError> {
            packet?;
            map?;
            Ok(())
        }
        assert_eq!(
            record(Err(PacketError::access(Errno::EFAULT)), Ok(())),
            Err(EbpfError::Packet(PacketError::AccessFault))
        );
        assert_eq!(
            record(Ok(()), Err(MapError::KeyNotFound)),
            Err(EbpfError::Map(MapError::KeyNotFound))
        );
        assert_eq!(
            ProbeError::from_errno(Errno::EFAULT),
            ProbeError::BadAddress
        );
        assert_eq!(
            EbpfError::from(ProbeError::BadAddress).raw_code(),
            Errno::EFAULT.raw_code()
        );
        assert_ne!(
            EbpfError::from(PacketError::OutOfBounds),
            EbpfError::from(Errno::EPERM)
        );
        assert_eq!(PacketError::OutOfBounds.raw_code(), -1);
        assert_eq!(ProbeError::OutOfBounds.raw_code(), -1);
        assert_eq!(MapError::OutOfBounds.raw_code(), Errno::E2BIG.raw_code());
    }

    #[test]
    fn helper_statuses() {
        for mask in [1u32 << 20, 1 << 31, 0xffff_ff80] {
            let err = SocketError::UnsupportedCallbackFlags(mask);
            assert_eq!(EbpfError::from(err).raw_code(), mask.cast_signed());
        }
        assert_eq!(
            EbpfError::from(PacketError::RedirectFailed(1)).raw_code(),
            1
        );
    }

    #[test]
    fn portable_errno_codes() {
        for (code, errno) in [
            (-1, Errno::EPERM),
            (-2, Errno::ENOENT),
            (-7, Errno::E2BIG),
            (-14, Errno::EFAULT),
            (-17, Errno::EEXIST),
            (-28, Errno::ENOSPC),
        ] {
            assert_eq!(Errno::from_raw_code(code), errno);
            assert_eq!(errno.raw_code(), code);
            assert_eq!(i32::from(errno), code);
            assert_eq!(i64::from(errno), i64::from(code));
            assert_eq!(EbpfError::from_raw_code(code), EbpfError::from(errno));
        }
    }

    #[test]
    fn unnamed_codes() {
        for code in [-35, -58, -72, -74, -95, -122, -4095, i32::MIN, 0, 1, 14] {
            let errno = Errno::from_raw_code(code);
            assert_eq!(errno.raw_code(), code);
            assert_eq!(i32::from(errno), code);
            assert_eq!(i64::from(errno), i64::from(code));
            let error = EbpfError::from(errno);
            assert_eq!(i32::from(error), code);
            assert_eq!(i64::from(error), i64::from(code));
        }
    }
}
