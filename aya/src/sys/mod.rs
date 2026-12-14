//! A collection of system calls for performing eBPF related operations.

mod bpf;
pub(crate) mod feature_probe;
mod netlink;
mod perf_event;

#[cfg(test)]
mod fake;

use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::{BorrowedFd, OwnedFd},
};

use aya_obj::generated::{bpf_attr, bpf_cmd, bpf_stats_type, perf_event_attr};
pub(crate) use bpf::*;
#[cfg(test)]
pub(crate) use fake::*;
pub use feature_probe::{
    BpfHelper, BtfFeature, is_bpf_global_data_supported, is_bpf_name_supported,
    is_btf_feature_supported, is_btf_supported, is_cpumap_prog_id_supported,
    is_devmap_prog_id_supported, is_helper_supported, is_map_supported, is_perf_link_supported,
    is_program_supported, is_uprobe_multi_supported,
};
pub use netlink::NetlinkError;
pub(crate) use netlink::*;
pub(crate) use perf_event::*;
use thiserror::Error;

/// A multi-uprobe capability that can be probed independently.
#[derive(Clone, Copy, Debug)]
pub enum UProbeMultiFeature {
    /// Support for creating links with the `BPF_TRACE_UPROBE_MULTI` attach type.
    LinkCreation,
    /// Correct process-wide filtering when a multi-uprobe link is attached to a process ID.
    ///
    /// Initial multi-uprobe implementations filtered on one thread instead of all threads sharing
    /// the process address space.
    ProcessScopedPidFilter,
}

pub(crate) type SysResult = Result<i64, (i64, io::Error)>;

/// The kernel's internal `ENOTSUPP`, which `bpf(2)` returns from some paths
/// even though libc doesn't define it.
///
/// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/errno.h#L27>
pub(crate) const ENOTSUPP: i32 = 524;

#[cfg_attr(test, expect(dead_code, reason = "test stubs cut above this"))]
#[derive(Debug)]
pub(crate) enum PerfEventIoctlRequest<'a> {
    Enable { group: bool },
    Disable { group: bool },
    Reset { group: bool },
    SetBpf(BorrowedFd<'a>),
}

#[cfg_attr(test, expect(dead_code, reason = "test stubs cut above this"))]
pub(crate) enum Syscall<'a> {
    Ebpf {
        cmd: bpf_cmd,
        attr: &'a mut bpf_attr,
    },
    PerfEventOpen {
        attr: perf_event_attr,
        pid: libc::pid_t,
        cpu: i32,
        group: i32,
        flags: u32,
    },
    PerfEventIoctl {
        fd: BorrowedFd<'a>,
        request: PerfEventIoctlRequest<'a>,
    },
    PerfEventRead {
        fd: BorrowedFd<'a>,
        values: &'a mut [u64],
    },
}

/// A system call error.
#[derive(Debug, Error)]
#[error("`{call}` failed")]
pub struct SyscallError {
    /// The name of the syscall which failed.
    pub call: &'static str,
    /// The [`io::Error`] returned by the syscall.
    #[source]
    pub io_error: io::Error,
}

impl std::fmt::Debug for Syscall<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ebpf { cmd, attr: _ } => f
                .debug_struct("Syscall::Ebpf")
                .field("cmd", cmd)
                .field("attr", &format_args!("_"))
                .finish(),
            Self::PerfEventOpen {
                attr: _,
                pid,
                cpu,
                group,
                flags,
            } => f
                .debug_struct("Syscall::PerfEventOpen")
                .field("attr", &format_args!("_"))
                .field("pid", pid)
                .field("cpu", cpu)
                .field("group", group)
                .field("flags", flags)
                .finish(),
            Self::PerfEventIoctl { fd, request } => f
                .debug_struct("Syscall::PerfEventIoctl")
                .field("fd", fd)
                .field("request", request)
                .finish(),
            Self::PerfEventRead { fd, values } => f
                .debug_struct("Syscall::PerfEventRead")
                .field("fd", fd)
                .field("counter_count", &values.len())
                .finish(),
        }
    }
}

fn syscall(call: Syscall<'_>) -> SysResult {
    cfg_select! {
        test => TEST_SYSCALL.with(|test_impl| unsafe { test_impl.borrow()(call) }),
        _ => {
            use std::os::fd::AsRawFd as _;

            let ret = unsafe {
                match call {
                    Syscall::Ebpf { cmd, attr } => {
                        libc::syscall(libc::SYS_bpf, cmd, attr, size_of::<bpf_attr>())
                    }
                    Syscall::PerfEventOpen {
                        attr,
                        pid,
                        cpu,
                        group,
                        flags,
                    } => libc::syscall(libc::SYS_perf_event_open, &attr, pid, cpu, group, flags),
                    Syscall::PerfEventIoctl { fd, request } => {
                        let fd = fd.as_raw_fd();
                        match request {
                            PerfEventIoctlRequest::Enable { group } => libc::syscall(
                                libc::SYS_ioctl,
                                fd,
                                aya_obj::generated::PERF_EVENT_IOC_ENABLE,
                                libc::c_ulong::from(group),
                            ),
                            PerfEventIoctlRequest::Disable { group } => libc::syscall(
                                libc::SYS_ioctl,
                                fd,
                                aya_obj::generated::PERF_EVENT_IOC_DISABLE,
                                libc::c_ulong::from(group),
                            ),
                            PerfEventIoctlRequest::Reset { group } => libc::syscall(
                                libc::SYS_ioctl,
                                fd,
                                aya_obj::generated::PERF_EVENT_IOC_RESET,
                                libc::c_ulong::from(group),
                            ),
                            PerfEventIoctlRequest::SetBpf(bpf_fd) => libc::syscall(
                                libc::SYS_ioctl,
                                fd,
                                aya_obj::generated::PERF_EVENT_IOC_SET_BPF,
                                bpf_fd.as_raw_fd(),
                            ),
                        }
                    }
                    Syscall::PerfEventRead { fd, values } => libc::read(
                        fd.as_raw_fd(),
                        values.as_mut_ptr().cast(),
                        size_of_val(values),
                    ) as libc::c_long,
                }
            };
            // c_long is i32 on armv7.
            #[expect(clippy::allow_attributes, reason = "architecture specific")]
            #[allow(clippy::useless_conversion, reason = "architecture specific")]
            let ret: i64 = ret.into();

            match ret {
                0.. => Ok(ret),
                ret => Err((ret, io::Error::last_os_error())),
            }
        }
    }
}

#[cfg_attr(
    test,
    expect(unused_variables, reason = "TODO: we should validate all arguments")
)]
pub(crate) unsafe fn mmap(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: BorrowedFd<'_>,
    offset: libc::off_t,
) -> *mut c_void {
    cfg_select! {
        test => TEST_MMAP_RET.with(|ret| *ret.borrow()),
        _ => {
            use std::os::fd::AsRawFd as _;

            unsafe { libc::mmap(addr, len, prot, flags, fd.as_raw_fd(), offset) }
        }
    }
}

pub(crate) unsafe fn munmap(addr: *mut c_void, len: usize) -> c_int {
    if cfg!(test) {
        0
    } else {
        unsafe { libc::munmap(addr, len) }
    }
}

/// The type of eBPF statistic to enable.
#[non_exhaustive]
#[doc(alias = "bpf_stats_type")]
#[derive(Copy, Clone, Debug)]
pub enum Stats {
    /// Tracks [`run_time`](crate::programs::ProgramInfo::run_time) and
    /// [`run_count`](crate::programs::ProgramInfo::run_count) fields.
    #[doc(alias = "BPF_STATS_RUN_TIME")]
    RunTime,
}

impl From<Stats> for bpf_stats_type {
    fn from(value: Stats) -> Self {
        match value {
            Stats::RunTime => Self::BPF_STATS_RUN_TIME,
        }
    }
}

/// Enable global statistics tracking for eBPF programs and returns a
/// [file descriptor](`OwnedFd`) handler.
///
/// Statistics tracking is disabled when the [file descriptor](`OwnedFd`) is
/// dropped (either automatically when the variable goes out of scope or
/// manually through [`Drop`]).
///
/// Usage:
/// 1. Obtain fd from [`enable_stats`] and bind it to a variable.
/// 2. Record the statistic of interest.
/// 3. Wait for a recorded period of time.
/// 4. Record the statistic of interest again, and calculate the difference.
/// 5. Close/release fd automatically or manually.
///
/// Introduced in kernel v5.8.
///
/// # Examples
///
/// ```no_run
/// # use aya::sys::{SyscallError};
/// use aya::sys::{enable_stats, Stats};
///
/// let _fd = enable_stats(Stats::RunTime)?;
/// # Ok::<(), SyscallError>(())
/// ```
#[doc(alias = "BPF_ENABLE_STATS")]
pub fn enable_stats(stats_type: Stats) -> Result<OwnedFd, SyscallError> {
    bpf_enable_stats(stats_type.into()).map(super::MockableFd::into_inner)
}
