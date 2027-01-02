use std::{
    convert::Infallible,
    io,
    ops::ControlFlow,
    os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
    ptr::{self, NonNull},
    slice,
    sync::atomic::{self, Ordering},
};

use aya_obj::generated::{
    PERF_FLAG_FD_CLOEXEC, perf_event_header, perf_event_mmap_page,
    perf_event_type::{PERF_RECORD_LOST, PERF_RECORD_SAMPLE},
};
use libc::{MAP_SHARED, PROT_READ, PROT_WRITE};
use thiserror::Error;

use crate::{
    programs::perf_event::{
        PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent, WakeupPolicy,
    },
    sys::{PerfEventIoctlRequest, SyscallError, perf_event_ioctl, perf_event_open},
    util::{MMap, page_size},
};

/// Perf buffer error.
#[derive(Error, Debug)]
pub enum PerfBufferError {
    /// The page count passed to
    /// [`PerfEventArrayBuffer::open`](super::PerfEventArrayBuffer::open) is invalid.
    #[error("invalid page count {page_count}, the value must be a power of two")]
    InvalidPageCount {
        /// the page count
        page_count: usize,
    },

    /// The wakeup threshold passed to
    /// [`PerfEventArrayBuffer::open_with`] is invalid.
    #[error("invalid wakeup threshold {threshold}, the value must be non-zero")]
    InvalidWakeupThreshold {
        /// the wakeup threshold, in events or bytes
        threshold: u32,
    },

    /// The wakeup byte threshold passed to
    /// [`PerfEventArrayBuffer::open_with`] exceeds the usable capacity
    /// of the buffer, so the kernel could fill (and overflow) the buffer
    /// without ever waking userspace: records are 8-byte aligned, the
    /// non-overwrite ring reserves the last 8 bytes, and the buffered
    /// byte count cannot pass `buffer_size - 8`.
    #[error(
        "invalid wakeup watermark {bytes} bytes, the value must not exceed the usable capacity of the {buffer_size} byte buffer"
    )]
    InvalidWakeupWatermark {
        /// the wakeup threshold, in bytes
        bytes: u32,
        /// the buffer size, in bytes
        buffer_size: usize,
    },

    /// `perf_event_open` failed.
    #[error("perf_event_open failed: {io_error}")]
    OpenError {
        /// the source of this error
        #[source]
        io_error: io::Error,
    },

    /// `mmap`-ping the buffer failed.
    #[error("mmap failed: {io_error}")]
    MMapError {
        /// the source of this error
        #[source]
        io_error: io::Error,
    },

    /// The `PERF_EVENT_IOC_ENABLE` ioctl failed
    #[error("PERF_EVENT_IOC_ENABLE failed: {io_error}")]
    PerfEventEnableError {
        #[source]
        /// the source of this error
        io_error: io::Error,
    },
}

/// An event read from a perf event array buffer.
///
/// Yielded by [`PerfEventArrayBuffer::try_fold`], [`PerfEventArrayBuffer::fold`],
/// and [`PerfEventArrayBuffer::for_each`].
///
/// [`PerfEventArrayBuffer::try_fold`]: super::PerfEventArrayBuffer::try_fold
/// [`PerfEventArrayBuffer::fold`]: super::PerfEventArrayBuffer::fold
/// [`PerfEventArrayBuffer::for_each`]: super::PerfEventArrayBuffer::for_each
#[derive(Debug)]
pub enum PerfEvent<'a> {
    /// A sample emitted by `bpf_perf_event_output()`. The bytes are exposed
    /// as up to two slices borrowed directly from the kernel-mapped ring
    /// buffer; the second slice is empty for samples that fit contiguously,
    /// and both are populated when a sample straddles the ring boundary. The
    /// bytes include any kernel-side alignment padding that follows the
    /// payload.
    #[doc(alias = "PERF_RECORD_SAMPLE")]
    Sample {
        /// First chunk of the sample, or the entire sample when it does not wrap.
        head: &'a [u8],
        /// Second chunk; empty unless the sample straddles the ring boundary.
        tail: &'a [u8],
    },
    /// A signal from the kernel that samples were dropped because the ring
    /// buffer was full.
    #[doc(alias = "PERF_RECORD_LOST")]
    Lost {
        /// Number of dropped samples.
        count: u64,
    },
}

/// Options for opening a [`PerfEventArrayBuffer`] with
/// [`PerfEventArrayBuffer::open_with`].
///
/// The defaults match [`PerfEventArrayBuffer::open`]: a two-page buffer that
/// wakes userspace on every event. Raising the wakeup threshold trades
/// wakeup overhead for delivery latency: events already in the buffer are
/// not delivered until the threshold is reached, and a buffer that fills
/// before userspace drains it drops samples, which the kernel reports as
/// [`PerfEvent::Lost`]. There is no time-based wakeup; a caller that needs
/// bounded latency at low event rates should also poll with a timeout.
///
/// # Example
///
/// ```no_run
/// # use aya::maps::perf::{PerfBufferOptions, PerfEventArrayBuffer};
/// # fn open(cpu: u32) -> Result<PerfEventArrayBuffer, aya::maps::perf::PerfBufferError> {
/// // Wake userspace once 64 events are buffered instead of on every event.
/// PerfEventArrayBuffer::open_with(
///     cpu,
///     PerfBufferOptions::new().page_count(8).wake_every(64),
/// )
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct PerfBufferOptions {
    page_count: usize,
    wakeup_policy: WakeupPolicy,
}

impl Default for PerfBufferOptions {
    fn default() -> Self {
        Self {
            page_count: 2,
            wakeup_policy: WakeupPolicy::Events(1),
        }
    }
}

impl PerfBufferOptions {
    /// Creates options with the default page count and wakeup threshold.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the number of data pages in the buffer. Must be a power of two.
    #[must_use]
    pub const fn page_count(mut self, page_count: usize) -> Self {
        self.page_count = page_count;
        self
    }

    /// Wakes userspace after every `events` events instead of every event.
    ///
    /// `events` must be non-zero; zero is rejected by
    /// [`PerfEventArrayBuffer::open_with`]. The last of
    /// [`Self::wake_every`] and [`Self::wake_at_bytes`] wins.
    #[must_use]
    pub const fn wake_every(mut self, events: u32) -> Self {
        self.wakeup_policy = WakeupPolicy::Events(events);
        self
    }

    /// Wakes userspace once at least `bytes` bytes are buffered.
    ///
    /// `bytes` must be non-zero and must not exceed the usable capacity
    /// of the buffer (`buffer_size - 8`); both are rejected by
    /// [`PerfEventArrayBuffer::open_with`]. Leave additional headroom for
    /// the largest record the producer emits: a threshold the ring cannot
    /// reach before filling never wakes a readiness-only reader. The
    /// last of [`Self::wake_every`] and [`Self::wake_at_bytes`] wins.
    #[must_use]
    pub const fn wake_at_bytes(mut self, bytes: u32) -> Self {
        self.wakeup_policy = WakeupPolicy::Watermark(bytes);
        self
    }
}

/// A circular buffer that receives events emitted with `bpf_perf_event_output()`.
#[cfg_attr(test, derive(Debug))]
pub struct PerfEventArrayBuffer {
    mmap: MMap,
    size: usize,
    page_size: usize,
    fd: crate::MockableFd,
}

impl PerfEventArrayBuffer {
    /// Opens a perf event array buffer for `cpu`.
    ///
    /// `page_count` must be a power of two.
    ///
    /// The buffer must be inserted into a [`PerfEventArray`](super::PerfEventArray)
    /// before an eBPF program can write events to it.
    ///
    /// # Errors
    ///
    /// Returns [`PerfBufferError`] if `page_count` is invalid, or if the perf
    /// event array buffer cannot be opened, mapped, or enabled.
    pub fn open(cpu: u32, page_count: usize) -> Result<Self, PerfBufferError> {
        Self::open_with(cpu, PerfBufferOptions::new().page_count(page_count))
    }

    /// Opens a perf event array buffer for `cpu` with `options`.
    ///
    /// The buffer must be inserted into a [`PerfEventArray`](super::PerfEventArray)
    /// before an eBPF program can write events to it.
    ///
    /// # Errors
    ///
    /// Returns [`PerfBufferError`] if the page count or wakeup threshold in
    /// `options` is invalid, or if the perf event array buffer cannot be
    /// opened, mapped, or enabled.
    pub fn open_with(cpu: u32, options: PerfBufferOptions) -> Result<Self, PerfBufferError> {
        let PerfBufferOptions {
            page_count,
            wakeup_policy,
        } = options;
        if !page_count.is_power_of_two() {
            return Err(PerfBufferError::InvalidPageCount { page_count });
        }
        let page_size = page_size();
        let buffer_size = page_size * page_count;
        // `wake_at_bytes` stores an inclusive byte threshold, but perf
        // only notifies once the buffered byte count *exceeds* the
        // watermark, so translate before handing it to the kernel. A
        // threshold of one byte means any buffered data; a watermark of
        // zero never notifies, so wake on every event instead.
        let wakeup_policy = match wakeup_policy {
            WakeupPolicy::Events(0) | WakeupPolicy::Watermark(0) => {
                return Err(PerfBufferError::InvalidWakeupThreshold { threshold: 0 });
            }
            WakeupPolicy::Watermark(bytes) if bytes as usize > buffer_size.saturating_sub(8) => {
                return Err(PerfBufferError::InvalidWakeupWatermark { bytes, buffer_size });
            }
            WakeupPolicy::Watermark(1) => WakeupPolicy::Events(1),
            WakeupPolicy::Watermark(bytes) => WakeupPolicy::Watermark(bytes - 1),
            WakeupPolicy::Events(_) => wakeup_policy,
        };

        let fd = perf_event_open(
            PerfEventConfig::Software(SoftwareEvent::BpfOutput),
            PerfEventScope::AllProcessesOneCpu { cpu },
            SamplePolicy::Period(1),
            wakeup_policy,
            false,
            PERF_FLAG_FD_CLOEXEC,
        )
        .map_err(|io_error| PerfBufferError::OpenError { io_error })?;
        let size = buffer_size;
        let mmap = MMap::new(
            fd.as_fd(),
            size + page_size,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            0,
        )
        .map_err(|SyscallError { call: _, io_error }| PerfBufferError::MMapError { io_error })?;

        let perf_buf = Self {
            mmap,
            size,
            page_size,
            fd,
        };

        perf_event_ioctl(
            perf_buf.fd.as_fd(),
            PerfEventIoctlRequest::Enable { group: false },
        )
        .map_err(|io_error| PerfBufferError::PerfEventEnableError { io_error })?;

        Ok(perf_buf)
    }

    const fn buf(&self) -> NonNull<perf_event_mmap_page> {
        self.mmap.ptr().cast()
    }

    /// Read `data_head`, the kernel's producer position. Pairs with the
    /// kernel's `smp_wmb() + WRITE_ONCE()` publish [1].
    ///
    /// [1]: https://github.com/torvalds/linux/blob/05f7e89ab/kernel/events/ring_buffer.c#L113-L114
    fn data_head(&self) -> u64 {
        // SAFETY: `self.buf()` points to the mmap'd `perf_event_mmap_page` for
        // the lifetime of `self`, so the field projection is in-bounds and
        // aligned.
        let ptr = unsafe { &raw const (*self.buf().as_ptr()).data_head };
        // SAFETY: the kernel writes `data_head` concurrently; a plain read
        // would be UB.
        let value = unsafe { ptr::read_volatile(ptr) };
        atomic::fence(Ordering::Acquire);
        value
    }

    /// Read `data_tail`, the userspace consumer position. Userspace is the
    /// sole writer, so a plain read suffices.
    fn data_tail(&self) -> u64 {
        // SAFETY: `self.buf()` points to the mmap'd `perf_event_mmap_page`
        // for the lifetime of `self`. Only userspace writes this field, so
        // there is no concurrent kernel write to race with.
        unsafe { (*self.buf().as_ptr()).data_tail }
    }

    /// Mutable pointer to `data_tail`, used by [`try_fold`] to commit the
    /// local position with a release-store on scope exit.
    ///
    /// [`try_fold`]: Self::try_fold
    fn data_tail_ptr(&mut self) -> NonNull<u64> {
        // SAFETY: `self.buf()` points to the mmap'd `perf_event_mmap_page` for
        // the lifetime of `self`, so the field projection is in-bounds and
        // aligned.
        let ptr = unsafe { &raw mut (*self.buf().as_ptr()).data_tail };
        // SAFETY: `self.buf()` is `NonNull`, so a field projection within it
        // is non-null.
        unsafe { NonNull::new_unchecked(ptr) }
    }

    /// Pointer to the start of the data pages following the header page.
    const fn data_pages(&self) -> *const u8 {
        // SAFETY: the mmap spans `page_size + size` bytes; the data area
        // starts at offset `page_size`.
        unsafe { self.buf().as_ptr().byte_add(self.page_size) }.cast::<u8>()
    }

    /// Returns true if the buffer contains events that have not been read.
    pub fn readable(&self) -> bool {
        self.data_head() != self.data_tail()
    }

    /// Applies `f` to available events as long as it returns
    /// [`ControlFlow::Continue`], producing a single, final value.
    pub fn try_fold<B, C, F>(&mut self, init: C, mut f: F) -> ControlFlow<B, C>
    where
        F: FnMut(C, PerfEvent<'_>) -> ControlFlow<B, C>,
    {
        let base = self.data_pages();
        let mmap_size = self.size;
        let data_head = self.data_head();
        let initial_tail = self.data_tail();
        let data_tail_ptr = self.data_tail_ptr();

        // Defer the userspace release-store of `data_tail` to scope exit so
        // it pairs with the kernel's `READ_ONCE()` [1] in one SeqCst barrier
        // instead of per event, and remains panic-safe.
        //
        // [1]: https://github.com/torvalds/linux/blob/05f7e89ab/kernel/events/ring_buffer.c#L202
        let mut guard = scopeguard::guard(initial_tail, |tail| {
            if tail != initial_tail {
                atomic::fence(Ordering::SeqCst);
                // SAFETY: `data_tail_ptr` was derived from a `&mut PerfEventArrayBuffer` outliving
                // this scope; userspace is the sole writer of `data_tail`.
                unsafe {
                    ptr::write_volatile(data_tail_ptr.as_ptr(), tail);
                }
            }
        });

        let tail = &mut *guard;

        let mut acc = init;
        while *tail != data_head {
            let event_start = (*tail % mmap_size as u64) as usize;
            debug_assert_eq!(
                event_start % 8,
                0,
                "perf records are 8-byte aligned (event_start={event_start})"
            );
            // SAFETY: the kernel pads each record to 8 bytes [1] and the
            // buffer is page-aligned, so `base + event_start` is aligned for
            // `perf_event_header` and the 8-byte header fits before the wrap
            // boundary.
            //
            // [1]: https://github.com/torvalds/linux/blob/05f7e89ab/kernel/events/core.c#L8451
            let event: perf_event_header = unsafe { ptr::read(base.add(event_start).cast()) };
            *tail = tail.wrapping_add(u64::from(event.size));

            let perf_event = match event.type_ {
                x if x == PERF_RECORD_SAMPLE as u32 => {
                    // The `u32` size prefix follows the header at an 8-aligned
                    // offset, so it never spans the wrap.
                    let size_offset = (event_start + size_of::<perf_event_header>()) % mmap_size;
                    // SAFETY: same kernel-alignment guarantee as the header read.
                    let sample_size: u32 = unsafe { ptr::read(base.add(size_offset).cast()) };
                    let sample_size = sample_size as usize;

                    // The sample payload follows the size prefix and may span
                    // the wrap.
                    let sample_start =
                        (event_start + size_of::<perf_event_header>() + size_of::<u32>())
                            % mmap_size;
                    debug_assert!(sample_size <= mmap_size);
                    let (head, tail) = if let Some(second) =
                        (sample_start + sample_size).checked_sub(mmap_size)
                    {
                        let first = mmap_size - sample_start;
                        // SAFETY: `[sample_start, mmap_size)` and `[0, second)`
                        // are disjoint ranges within the mmap region; the
                        // kernel will not overwrite them until `data_tail`
                        // is committed on scope exit.
                        let head = unsafe { slice::from_raw_parts(base.add(sample_start), first) };
                        let tail = unsafe { slice::from_raw_parts(base, second) };
                        (head, tail)
                    } else {
                        // SAFETY: same as above; `sample_start + sample_size
                        // <= mmap_size`, contiguous within mmap.
                        let head =
                            unsafe { slice::from_raw_parts(base.add(sample_start), sample_size) };
                        (head, &[][..])
                    };
                    PerfEvent::Sample { head, tail }
                }
                x if x == PERF_RECORD_LOST as u32 => {
                    // `PERF_RECORD_LOST` layout is
                    // `{ header, u64 id, u64 lost, sample_id }` [1]; skip past
                    // `id` to read the `lost` count.
                    //
                    // [1]: https://github.com/torvalds/linux/blob/05f7e89ab/include/uapi/linux/perf_event.h#L906-L914
                    let lost_offset =
                        (event_start + size_of::<perf_event_header>() + size_of::<u64>())
                            % mmap_size;
                    // SAFETY: same kernel-alignment guarantee as the header read; the
                    // fixed 8-byte field at an 8-aligned offset cannot span the wrap.
                    let count: u64 = unsafe { ptr::read(base.add(lost_offset).cast()) };
                    PerfEvent::Lost { count }
                }
                event_type => {
                    // `PerfEventArrayBuffer::open` configures `SoftwareEvent::BpfOutput`
                    // with no side-band attr flags [1]; the kernel only emits
                    // SAMPLE and LOST.
                    //
                    // [1]: https://github.com/torvalds/linux/blob/05f7e89ab/kernel/events/core.c#L5182-L5200
                    debug_assert!(false, "unexpected perf record type: {event_type}");
                    continue;
                }
            };

            match f(acc, perf_event) {
                ControlFlow::Continue(next) => acc = next,
                ControlFlow::Break(v) => return ControlFlow::Break(v),
            }
        }

        ControlFlow::Continue(acc)
    }

    /// Folds each available event into an accumulator by applying `f`,
    /// returning the final result.
    pub fn fold<C, F>(&mut self, init: C, mut f: F) -> C
    where
        F: FnMut(C, PerfEvent<'_>) -> C,
    {
        let ControlFlow::Continue(acc) = self
            .try_fold::<Infallible, _, _>(init, |acc, event| ControlFlow::Continue(f(acc, event)));
        acc
    }

    /// Calls `f` on each available event.
    pub fn for_each<F>(&mut self, mut f: F)
    where
        F: FnMut(PerfEvent<'_>),
    {
        self.fold((), |(), event| f(event))
    }
}

impl AsFd for PerfEventArrayBuffer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for PerfEventArrayBuffer {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl Drop for PerfEventArrayBuffer {
    fn drop(&mut self) {
        let _unused: io::Result<()> = perf_event_ioctl(
            self.fd.as_fd(),
            PerfEventIoctlRequest::Disable { group: false },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::sys::{Syscall, TEST_MMAP_RET, override_syscall};

    #[repr(C)]
    #[derive(Debug)]
    struct Sample {
        header: perf_event_header,
        size: u32,
    }

    type MMappedBuf = Box<[u64]>;

    // Thread-local like the syscall mocks in `crate::sys::fake`, so the
    // parameterized cases running in parallel cannot overwrite each
    // other's expectations.
    thread_local! {
        static EXPECTED_EVENTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        static EXPECTED_WATERMARK: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    fn mmapped_buf() -> MMappedBuf {
        let page_size = page_size();
        assert!(page_size.is_multiple_of(size_of::<u64>()));
        assert!(
            align_of::<u64>() >= align_of::<perf_event_mmap_page>(),
            "u64 alignment is insufficient for perf_event_mmap_page"
        );
        vec![0; page_size * 2 / size_of::<u64>()].into_boxed_slice()
    }

    fn mmap_page(buf: &mut MMappedBuf) -> &mut perf_event_mmap_page {
        // SAFETY: `buf` is aligned for `perf_event_mmap_page` and contains two
        // pages, so the first page can hold the metadata.
        unsafe { &mut *buf.as_mut_ptr().cast() }
    }

    fn fake_mmap(buf: &mut MMappedBuf) {
        let buf: *mut u8 = buf.as_mut_ptr().cast();
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { .. } => Ok(crate::MockableFd::mock_signed_fd().into()),
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        TEST_MMAP_RET.with(|ret| *ret.borrow_mut() = buf.cast());
    }

    #[test]
    fn test_invalid_page_count() {
        assert_matches!(
            PerfEventArrayBuffer::open(1, 0),
            Err(PerfBufferError::InvalidPageCount { .. })
        );
        assert_matches!(
            PerfEventArrayBuffer::open(1, 3),
            Err(PerfBufferError::InvalidPageCount { .. })
        );
        assert_matches!(
            PerfEventArrayBuffer::open(1, 5),
            Err(PerfBufferError::InvalidPageCount { .. })
        );
    }

    #[test]
    fn test_invalid_wakeup_threshold() {
        assert_matches!(
            PerfEventArrayBuffer::open_with(1, PerfBufferOptions::new().wake_every(0)),
            Err(PerfBufferError::InvalidWakeupThreshold { threshold: 0 })
        );
        assert_matches!(
            PerfEventArrayBuffer::open_with(1, PerfBufferOptions::new().wake_at_bytes(0)),
            Err(PerfBufferError::InvalidWakeupThreshold { threshold: 0 })
        );
        let too_large = u32::try_from(page_size() * 2 + 1).unwrap();
        assert_matches!(
            PerfEventArrayBuffer::open_with(
                1,
                PerfBufferOptions::new()
                    .page_count(2)
                    .wake_at_bytes(too_large)
            ),
            Err(PerfBufferError::InvalidWakeupWatermark { .. })
        );
        // A byte threshold above the usable capacity (buffer size minus
        // the 8 bytes the non-overwrite ring reserves) can never wake
        // userspace: the buffered byte count cannot pass the usable
        // capacity.
        for above_usable in [page_size() - 7, page_size() - 1, page_size()] {
            let bytes = u32::try_from(above_usable).unwrap();
            assert_matches!(
                PerfEventArrayBuffer::open_with(
                    1,
                    PerfBufferOptions::new().page_count(1).wake_at_bytes(bytes)
                ),
                Err(PerfBufferError::InvalidWakeupWatermark { .. })
            );
        }
    }

    #[test]
    fn test_open_with_wake_every_sets_attr() {
        let mut mmapped_buf = mmapped_buf();
        fake_mmap(&mut mmapped_buf);
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { attr, .. } => {
                // SAFETY: the union field was written by `perf_event_open`
                // for the `Events` policy.
                assert_eq!(unsafe { attr.__bindgen_anon_2.wakeup_events }, 64);
                assert_eq!(attr.watermark(), 0);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        let _buf = PerfEventArrayBuffer::open_with(
            1,
            PerfBufferOptions::new().page_count(1).wake_every(64),
        )
        .unwrap();
    }

    #[test]
    fn test_open_with_wake_at_bytes_sets_attr() {
        let mut mmapped_buf = mmapped_buf();
        fake_mmap(&mut mmapped_buf);
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { attr, .. } => {
                // SAFETY: the union field was written by `perf_event_open`
                // for the `Watermark` policy.
                // The inclusive threshold is translated to the strict
                // watermark perf expects.
                assert_eq!(unsafe { attr.__bindgen_anon_2.wakeup_watermark }, 4095);
                assert_eq!(attr.watermark(), 1);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        let _buf = PerfEventArrayBuffer::open_with(
            1,
            PerfBufferOptions::new().page_count(2).wake_at_bytes(4096),
        )
        .unwrap();
    }

    #[rstest]
    #[case::events_one(PerfBufferOptions::new().wake_every(1), 1, 0)]
    // One byte means any buffered data; a zero watermark never
    // notifies, so this wakes on every event instead.
    #[case::bytes_one(PerfBufferOptions::new().wake_at_bytes(1), 1, 0)]
    #[case::events_max(PerfBufferOptions::new().wake_every(u32::MAX), u32::MAX, 0)]
    #[case::last_wins_events(
        PerfBufferOptions::new().wake_at_bytes(4096).wake_every(7),
        7,
        0
    )]
    fn test_open_with_wake_every_boundaries(
        #[case] options: PerfBufferOptions,
        #[case] expected_events: u32,
        #[case] expected_watermark: u32,
    ) {
        EXPECTED_EVENTS.set(expected_events);
        EXPECTED_WATERMARK.set(expected_watermark);
        let mut mmapped_buf = mmapped_buf();
        fake_mmap(&mut mmapped_buf);
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { attr, .. } => {
                // SAFETY: the union field was written by `perf_event_open`
                // for the `Events` policy.
                assert_eq!(
                    unsafe { attr.__bindgen_anon_2.wakeup_events },
                    EXPECTED_EVENTS.get()
                );
                assert_eq!(attr.watermark(), u64::from(EXPECTED_WATERMARK.get()));
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        let _buf = PerfEventArrayBuffer::open_with(1, options.page_count(1)).unwrap();
    }

    #[test]
    fn test_open_with_wake_at_bytes_at_usable_capacity_and_last_wins() {
        let at_usable = u32::try_from(page_size() - 8).unwrap();
        let mut mmapped_buf = mmapped_buf();
        fake_mmap(&mut mmapped_buf);
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { attr, .. } => {
                // SAFETY: the union field was written by `perf_event_open`
                // for the `Watermark` policy.
                assert_eq!(
                    unsafe { attr.__bindgen_anon_2.wakeup_watermark },
                    u32::try_from(page_size() - 9).unwrap()
                );
                assert_eq!(attr.watermark(), 1);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        // A threshold at the usable capacity is accepted and translated
        // to a watermark one byte below it, and the last of
        // `wake_every`/`wake_at_bytes` wins.
        let _buf = PerfEventArrayBuffer::open_with(
            1,
            PerfBufferOptions::new()
                .page_count(1)
                .wake_every(7)
                .wake_at_bytes(at_usable),
        )
        .unwrap();
    }

    #[test]
    fn test_open_defaults_to_wake_every_event() {
        let mut mmapped_buf = mmapped_buf();
        fake_mmap(&mut mmapped_buf);
        override_syscall(|call| match call {
            Syscall::PerfEventOpen { attr, .. } => {
                // SAFETY: the union field was written by `perf_event_open`
                // for the `Events` policy.
                assert_eq!(unsafe { attr.__bindgen_anon_2.wakeup_events }, 1);
                assert_eq!(attr.watermark(), 0);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::PerfEventIoctl { .. } => Ok(0),
            call @ (Syscall::Ebpf { .. } | Syscall::PerfEventRead { .. }) => {
                panic!("unexpected syscall: {call:?}")
            }
        });
        let _buf = PerfEventArrayBuffer::open(1, 1).unwrap();
    }

    #[test]
    fn test_invalid_options_error_precedence_and_messages() {
        // Page count is validated before the wakeup threshold.
        assert_matches!(
            PerfEventArrayBuffer::open_with(
                1,
                PerfBufferOptions::new().page_count(3).wake_every(0)
            ),
            Err(PerfBufferError::InvalidPageCount { page_count: 3 })
        );
        let err =
            PerfEventArrayBuffer::open_with(1, PerfBufferOptions::new().wake_every(0)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid wakeup threshold 0, the value must be non-zero"
        );
        let too_large = u32::try_from(page_size() + 1).unwrap();
        let err = PerfEventArrayBuffer::open_with(
            1,
            PerfBufferOptions::new()
                .page_count(1)
                .wake_at_bytes(too_large),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "invalid wakeup watermark {too_large} bytes, the value must not exceed the usable capacity of the {} byte buffer",
                page_size()
            )
        );
    }

    fn write<T: Debug>(mmapped_buf: &mut MMappedBuf, offset: usize, value: T) -> usize {
        let dst: *mut u8 = mmapped_buf.as_mut_ptr().cast();
        let head = offset + size_of::<T>();
        unsafe {
            ptr::write_unaligned(dst.add(page_size() + offset).cast(), value);
        }
        mmap_page(mmapped_buf).data_head = head as u64;
        head
    }

    #[repr(C)]
    #[derive(Debug)]
    struct TestPerfRecord<T: Debug> {
        s_hdr: Sample,
        value: T,
    }

    fn write_sample<T: Debug>(mmapped_buf: &mut MMappedBuf, offset: usize, value: T) -> usize {
        write(
            mmapped_buf,
            offset,
            TestPerfRecord {
                s_hdr: Sample {
                    header: perf_event_header {
                        type_: PERF_RECORD_SAMPLE as u32,
                        misc: 0,
                        size: size_of::<TestPerfRecord<T>>() as u16,
                    },
                    size: size_of::<T>() as u32,
                },
                value,
            },
        )
    }

    fn u32_from_buf(buf: &[u8]) -> u32 {
        u32::from_ne_bytes(buf[..4].try_into().unwrap())
    }

    fn sample_bytes(head: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(head.len() + tail.len());
        v.extend_from_slice(head);
        v.extend_from_slice(tail);
        v
    }

    #[rstest]
    #[case::empty(&[])]
    #[case::single(&[0xCAFEBABEu32])]
    #[case::consecutive(&[0xCAFEBABEu32, 0xBADCAFEu32])]
    fn test_for_each_samples(#[case] expected: &[u32]) {
        let mut mmapped_buf = mmapped_buf();

        let mut offset = 0;
        for &v in expected {
            offset = write_sample(&mut mmapped_buf, offset, v);
        }

        fake_mmap(&mut mmapped_buf);
        let mut buf = PerfEventArrayBuffer::open(1, 1).unwrap();

        let mut payloads = Vec::new();
        buf.for_each(|event| match event {
            PerfEvent::Sample { head, tail } => {
                payloads.push(u32_from_buf(&sample_bytes(head, tail)));
            }
            PerfEvent::Lost { count } => panic!("unexpected lost: {count}"),
        });
        assert_eq!(payloads, expected);
    }

    #[test]
    fn test_for_each_lost() {
        #[repr(C)]
        #[derive(Debug)]
        struct LostSamples {
            header: perf_event_header,
            id: u64,
            count: u64,
        }

        let mut mmapped_buf = mmapped_buf();

        write(
            &mut mmapped_buf,
            0,
            LostSamples {
                header: perf_event_header {
                    type_: PERF_RECORD_LOST as u32,
                    misc: 0,
                    size: size_of::<LostSamples>() as u16,
                },
                id: 1,
                count: 0xCAFEBABE,
            },
        );

        fake_mmap(&mut mmapped_buf);
        let mut buf = PerfEventArrayBuffer::open(1, 1).unwrap();

        let mut events = Vec::new();
        buf.for_each(|event| match event {
            PerfEvent::Sample { .. } => panic!("unexpected sample"),
            PerfEvent::Lost { count } => events.push(count),
        });
        assert_eq!(events, [0xCAFEBABE]);
    }

    // The `write` helper sets `data_head` to the post-write absolute byte
    // offset, which is convenient for non-wrapping records but does not match
    // the kernel-side semantics of monotonic `data_head`/`data_tail` counters.
    // Wrap fixtures fix `data_head` up afterwards to match the real kernel
    // contract (tail + total_event_size).
    fn fixture_wrap_data(mmapped_buf: &mut MMappedBuf) -> &'static [u8] {
        let (left, right) = cfg_select! {
            target_endian = "little" => (0xCAFEBABEu32, 0xBAADCAFEu32),
            target_endian = "big" => (0xBAADCAFEu32, 0xCAFEBABEu32),
        };
        let offset = page_size() - size_of::<TestPerfRecord<u32>>();
        write(
            mmapped_buf,
            offset,
            TestPerfRecord {
                s_hdr: Sample {
                    header: perf_event_header {
                        type_: PERF_RECORD_SAMPLE as u32,
                        misc: 0,
                        size: size_of::<TestPerfRecord<u64>>() as u16,
                    },
                    size: size_of::<u64>() as u32,
                },
                value: left,
            },
        );
        write(mmapped_buf, 0, right);
        mmap_page(mmapped_buf).data_tail = offset as u64;
        mmap_page(mmapped_buf).data_head = (offset + size_of::<TestPerfRecord<u64>>()) as u64;
        static EXPECTED: [u8; 8] = 0xBAADCAFECAFEBABEu64.to_ne_bytes();
        &EXPECTED
    }

    #[test]
    fn test_for_each_wrap() {
        let mut mmapped_buf = mmapped_buf();
        let expected = fixture_wrap_data(&mut mmapped_buf);

        fake_mmap(&mut mmapped_buf);
        let mut buf = PerfEventArrayBuffer::open(1, 1).unwrap();

        let mut got: Vec<u8> = Vec::new();
        buf.for_each(|event| match event {
            PerfEvent::Sample { head, tail } => got.extend(sample_bytes(head, tail)),
            PerfEvent::Lost { count } => panic!("unexpected lost: {count}"),
        });
        assert_eq!(&got[..expected.len()], expected);
    }
}
