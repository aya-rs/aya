//! Kernel space probes.
use std::{
    ffi::OsStr,
    fmt::{self, Write},
    io,
    os::fd::{AsFd as _, BorrowedFd},
    path::{Path, PathBuf},
};

use aya_obj::generated::{bpf_link_type, bpf_prog_type::BPF_PROG_TYPE_KPROBE};
use libc::{EFAULT, EINVAL, EOPNOTSUPP};
use thiserror::Error;

use crate::{
    VerifierLogLevel,
    programs::{
        ProgramData, ProgramError, ProgramType, define_link_wrapper, impl_try_from_fdlink,
        impl_try_into_fdlink, load_program_without_attach_type,
        perf_attach::{PerfLinkIdInner, PerfLinkInner},
        probe::{Probe, ProbeEventArgs, ProbeKind, attach_impl},
    },
    sys::{SyscallError, bpf_link_create_kprobe_multi, perf_rejects_kprobe_multi},
};

/// A kernel probe.
///
/// Kernel probes are eBPF programs that can be attached to almost any function inside
/// the kernel. They can be of two kinds:
///
/// - `kprobe`: get attached to the *start* of the target functions
/// - `kretprobe`: get attached to the *return address* of the target functions
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.1.
///
/// # Examples
///
/// ```no_run
/// # let mut bpf = Ebpf::load_file("ebpf_programs.o")?;
/// use aya::{Ebpf, programs::KProbe};
///
/// let program: &mut KProbe = bpf.program_mut("intercept_wakeups").unwrap().try_into()?;
/// program.load()?;
/// program.attach("try_to_wake_up", 0)?;
/// # Ok::<(), aya::EbpfError>(())
/// ```
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_KPROBE")]
pub struct KProbe {
    pub(crate) data: ProgramData<KProbeLink>,
    pub(crate) kind: ProbeKind,
}

pub(crate) struct KProbeAttachTarget<'a> {
    function: &'a OsStr,
    offset: u64,
}

impl KProbe {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::KProbe;

    /// Loads the program inside the kernel.
    pub fn load(&mut self) -> Result<(), ProgramError> {
        let Self { data, kind: _ } = self;
        load_program_without_attach_type(BPF_PROG_TYPE_KPROBE, data)
    }

    /// Returns [`ProbeKind::Entry`] if the program is a `kprobe`, or
    /// [`ProbeKind::Return`] if the program is a `kretprobe`.
    pub const fn kind(&self) -> ProbeKind {
        self.kind
    }

    /// Attaches the program.
    ///
    /// Attaches the probe to the given function name inside the kernel. If
    /// `offset` is non-zero, it is added to the address of the target
    /// function.
    ///
    /// If the program is a `kprobe`, it is attached to the *start* address of the target function.
    /// Conversely if the program is a `kretprobe`, it is attached to the return address of the
    /// target function.
    ///
    /// The returned value can be used to detach from the given function, see [`KProbe::detach`].
    pub fn attach<T: AsRef<OsStr>>(
        &mut self,
        fn_name: T,
        offset: u64,
    ) -> Result<KProbeLinkId, ProgramError> {
        let Self { data, kind } = self;
        let link = attach_impl::<Self>(
            data.fd()?.as_fd(),
            ProbeEventArgs {
                target: KProbeAttachTarget {
                    function: fn_name.as_ref(),
                    offset,
                },
                kind: *kind,
            },
            None,
        )?;
        data.links.insert(KProbeLink::from(link))
    }

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links will not be populated. To work with existing links you should use [`crate::programs::links::PinnedLink`].
    ///
    /// On drop, any managed links are detached and the program is unloaded. This will not result in
    /// the program being unloaded from the kernel if it is still pinned.
    pub fn from_pin<P: AsRef<Path>>(path: P, kind: ProbeKind) -> Result<Self, ProgramError> {
        let data = ProgramData::from_pinned_path(path, VerifierLogLevel::default())?;
        Ok(Self { data, kind })
    }
}

impl Probe for KProbe {
    type AttachTarget<'a> = KProbeAttachTarget<'a>;

    const PMU: &'static str = "kprobe";

    type Error = KProbeError;

    fn is_multi(fd: BorrowedFd<'_>) -> Result<bool, ProgramError> {
        // An empty symbol list and a mismatched `expected_attach_type` both
        // yield EINVAL [1]. Pass a valid one-element array with `u64::MAX` as
        // the symbol name pointer. Only a program loaded for
        // `BPF_TRACE_KPROBE_MULTI` reaches `strncpy_from_user` [2], which
        // fails with EFAULT before the kernel can attach anything.
        //
        // [1]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2678-L2729
        // [2]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2484-L2493
        let Err(io_error) = bpf_link_create_kprobe_multi(fd, &[u64::MAX], None, false) else {
            // The kernel must abort link creation if copying the name fails [1].
            // Success invalidates the probe, so drop the link fd and reject the program.
            //
            // [1]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2727-L2729
            return Err(ProgramError::UnexpectedProgramType);
        };
        match io_error.raw_os_error() {
            Some(EFAULT) => Ok(true),
            Some(EINVAL) => Ok(false),
            // On 32-bit kernels, the multi-link check can return EOPNOTSUPP
            // before checking the mode [1]. On 32-bit targets, require perf
            // to reject a known multi program before proceeding. Kernels
            // such as 6.0.0 and 6.1.0 lack this check [2], so even restored
            // single programs can fail on first attach. The check was
            // backported to the 6.1 LTS series.
            //
            // On 64-bit kernels, EOPNOTSUPP means FPROBE is disabled [3].
            // If perf accepts a multi program, its bpf_get_attach_cookie
            // and bpf_get_func_ip helpers return zero. Skip the rejection
            // check to keep restored single programs working on older kernels.
            //
            // [1]: https://github.com/torvalds/linux/blob/adc218676/kernel/trace/bpf_trace.c#L2918-L2923
            // [2]: https://github.com/torvalds/linux/commit/db8eae6bc
            // [3]: https://github.com/torvalds/linux/blob/adc218676/kernel/trace/bpf_trace.c#L3050-L3063
            Some(EOPNOTSUPP)
                if cfg!(target_pointer_width = "64") || perf_rejects_kprobe_multi()? =>
            {
                Ok(false)
            }
            _ => Err(ProgramError::SyscallError(SyscallError {
                call: "bpf_link_create",
                io_error,
            })),
        }
    }

    fn into_common_target(target: Self::AttachTarget<'_>) -> (&OsStr, u64, Option<u32>) {
        let KProbeAttachTarget { function, offset } = target;
        (function, offset, None)
    }

    fn file_error(filename: PathBuf, io_error: io::Error) -> Self::Error {
        KProbeError::FileError { filename, io_error }
    }

    fn write_offset<W: Write>(w: &mut W, kind: ProbeKind, offset: u64) -> fmt::Result {
        match kind {
            ProbeKind::Entry => write!(w, "+{offset}"),
            ProbeKind::Return => Ok(()),
        }
    }
}

define_link_wrapper!(
    KProbeLink,
    KProbeLinkId,
    PerfLinkInner,
    PerfLinkIdInner,
    KProbe,
);

/// The type returned when attaching a [`KProbe`] fails.
#[derive(Debug, Error)]
pub enum KProbeError {
    /// Error detaching from debugfs
    #[error("`{filename}`")]
    FileError {
        /// The file name
        filename: PathBuf,
        /// The [`io::Error`] returned from the file operation
        #[source]
        io_error: io::Error,
    },
}

impl_try_into_fdlink!(KProbeLink, PerfLinkInner);
impl_try_from_fdlink!(
    KProbeLink,
    PerfLinkInner,
    bpf_link_type::BPF_LINK_TYPE_PERF_EVENT
);
