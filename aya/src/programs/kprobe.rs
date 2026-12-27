//! Kernel space probes.
use std::{
    ffi::{CStr, CString},
    fmt::{self, Write},
    io,
    os::fd::{AsFd as _, BorrowedFd},
    path::{Path, PathBuf},
};

use aya_obj::generated::{
    bpf_attach_type::BPF_TRACE_KPROBE_MULTI, bpf_link_type, bpf_prog_type::BPF_PROG_TYPE_KPROBE,
};
use libc::{EFAULT, EINVAL, EOPNOTSUPP, ESRCH};
use thiserror::Error;

use crate::{
    VerifierLogLevel,
    programs::{
        FdLink, ProgramData, ProgramError, ProgramType, define_link_wrapper,
        load_program_with_attach_type, load_program_without_attach_type,
        probe::{
            self, Probe, ProbeAttachMode, ProbeEventArgs, ProbeKind, ProbeLinkIdInner,
            ProbeLinkInner, impl_probe_link,
        },
    },
    sys::{SyscallError, bpf_link_create_kprobe_multi, perf_rejects_kprobe_multi},
    util::KernelVersion,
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
/// The minimum kernel version required to use this feature is 4.1. Native
/// multi-kprobe links require a 64-bit kernel 5.18 or later built with
/// `CONFIG_FPROBE`.
///
/// # Examples
///
/// ```no_run
/// # let mut bpf = Ebpf::load_file("ebpf_programs.o")?;
/// use aya::{Ebpf, programs::KProbe};
///
/// let program: &mut KProbe = bpf.program_mut("intercept_wakeups").unwrap().try_into()?;
/// program.load()?;
/// program.attach([c"try_to_wake_up"])?;
/// # Ok::<(), aya::EbpfError>(())
/// ```
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_KPROBE")]
pub struct KProbe {
    pub(crate) data: ProgramData<KProbeLink>,
    pub(crate) kind: ProbeKind,
    pub(crate) attach_mode: Option<ProbeAttachMode>,
}

/// Describes one kernel attachment point and its optional cookie.
#[derive(Debug, Clone, Copy)]
pub struct KProbeAttachPoint<'a> {
    /// The kernel function to attach to.
    ///
    /// With a zero offset, an entry probe runs at the function's entry and a
    /// return probe runs when the function returns. See [`KProbe::kind`].
    pub function: &'a CStr,
    /// Byte offset from the start of the function; defaults to zero.
    ///
    /// Nonzero offsets require a legacy `kprobe` or `kretprobe` section.
    /// The offset is passed to the kernel for both probe kinds. For a return
    /// probe, the resulting address must be a valid function entry where the
    /// kernel can establish return tracking.
    // Match the kernel's unsigned int kprobe offset to avoid truncation on the PMU path.
    // https://github.com/torvalds/linux/blob/46d9f15a5/include/linux/kprobes.h#L75
    pub offset: u32,
    /// Optional value exposed to eBPF through `bpf_get_attach_cookie()`.
    pub cookie: Option<u64>,
}

impl<'a, T: AsRef<CStr> + ?Sized> From<&'a T> for KProbeAttachPoint<'a> {
    fn from(function: &'a T) -> Self {
        Self {
            function: function.as_ref(),
            offset: 0,
            cookie: None,
        }
    }
}

impl From<&Self> for KProbeAttachPoint<'_> {
    fn from(point: &Self) -> Self {
        *point
    }
}

#[derive(Clone, Copy)]
pub(crate) struct KProbeAttachTarget<'a> {
    function: &'a CStr,
    offset: u32,
}

impl KProbe {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::KProbe;

    /// Loads the program inside the kernel.
    pub fn load(&mut self) -> Result<(), ProgramError> {
        let Self {
            data,
            kind: _,
            attach_mode,
        } = self;
        match attach_mode {
            Some(ProbeAttachMode::Multi) => {
                load_program_with_attach_type(BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, data)
            }
            Some(ProbeAttachMode::Single) => {
                load_program_without_attach_type(BPF_PROG_TYPE_KPROBE, data)
            }
            None => Err(ProgramError::AlreadyLoaded),
        }
    }

    /// Returns [`ProbeKind::Entry`] if the program is a `kprobe`, or
    /// [`ProbeKind::Return`] if the program is a `kretprobe`.
    pub const fn kind(&self) -> ProbeKind {
        self.kind
    }

    /// Attaches the program to one or more kernel functions.
    ///
    /// `points` accepts any `IntoIterator` of attachment points. For a single
    /// point, pass a one-element array such as `[c"try_to_wake_up"]` or
    /// `[KProbeAttachPoint { .. }]`. You can also borrow a slice of function
    /// names, such as `&[&CStr]` or `&[CString]`.
    ///
    /// Programs loaded from legacy `kprobe` or `kretprobe` sections also accept
    /// nonzero byte offsets. Programs loaded from `kprobe.multi` or
    /// `kretprobe.multi` sections require every offset to be zero. Empty
    /// input is rejected with [`KProbeError::EmptyPoints`].
    ///
    /// Programs loaded from `kprobe.multi` and `kretprobe.multi` sections use
    /// one native multi-kprobe link. List each function only once. A missing,
    /// untraceable, or repeated function can cause the entire batch to fail
    /// with [`KProbeError::MultiSymbolLookupFailed`].
    ///
    /// Programs loaded from legacy sections use one perf attachment per point,
    /// managed through one logical link id. They allow repeated function names.
    ///
    /// For handles restored with [`Self::from_pin`] or [`Self::from_program_info`],
    /// the first attachment determines the mode before attaching any points.
    /// An attachment failure never causes a retry in the other mode.
    ///
    /// The returned value can be used to detach, see [`KProbe::detach`].
    pub fn attach<'a, I>(&mut self, points: I) -> Result<KProbeLinkId, ProgramError>
    where
        I: IntoIterator,
        I::Item: Into<KProbeAttachPoint<'a>>,
    {
        let Self {
            data,
            kind,
            attach_mode,
        } = self;
        let mut points = points.into_iter().map(|point| {
            let KProbeAttachPoint {
                function,
                offset,
                cookie,
            } = point.into();
            (KProbeAttachTarget { function, offset }, cookie)
        });
        let Some(first) = points.next() else {
            return Err(KProbeError::EmptyPoints.into());
        };

        let mode = match *attach_mode {
            Some(mode) => mode,
            None => *attach_mode.insert(ProbeAttachMode::detect::<Self>(data.fd()?.as_fd())?),
        };
        let link = match mode {
            ProbeAttachMode::Single => {
                let (target, cookie) = first;
                let mut points = points.peekable();
                if points.peek().is_none() {
                    return probe::attach::<Self, KProbeLink>(
                        data,
                        ProbeEventArgs {
                            target,
                            kind: *kind,
                        },
                        cookie,
                    );
                }

                let links = probe::attach_many::<Self, _, _>(
                    data.fd()?.as_fd(),
                    *kind,
                    (target, cookie),
                    points,
                    |index, KProbeAttachTarget { function, offset }, attach_error| {
                        KProbeError::LegacyPerfAttachPointError {
                            index,
                            function: function.to_owned(),
                            offset,
                            attach_error: Box::new(attach_error),
                        }
                        .into()
                    },
                )?;
                ProbeLinkInner::Many(links)
            }
            ProbeAttachMode::Multi => {
                let points = std::iter::once(first).chain(points);
                let (lower, _) = points.size_hint();
                let mut functions = Vec::with_capacity(lower);
                let mut cookies = None;
                for (KProbeAttachTarget { function, offset }, cookie) in points {
                    if offset != 0 {
                        return Err(KProbeError::FunctionOffsetRequiresSingleMode.into());
                    }
                    probe::push_cookie(&mut cookies, functions.len(), cookie);
                    functions.push(function.as_ptr().expose_provenance() as u64);
                }

                let link = try_attach_kprobe_multi_link(
                    data.fd()?.as_fd(),
                    &functions,
                    *kind,
                    cookies.as_deref(),
                )?;
                ProbeLinkInner::from(link)
            }
        };
        data.links.insert(KProbeLink::from(link))
    }

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links will not be populated. To work with existing links you
    /// should use [`crate::programs::links::PinnedLink`].
    ///
    /// On drop, any managed links are detached and the program is unloaded.
    /// This will not result in the program being unloaded from the kernel if
    /// it is still pinned.
    ///
    /// [`Self::attach`] determines the attachment mode on first use.
    pub fn from_pin<P: AsRef<Path>>(path: P, kind: ProbeKind) -> Result<Self, ProgramError> {
        let data = ProgramData::from_pinned_path_with_type(
            path,
            VerifierLogLevel::default(),
            Some(Self::PROGRAM_TYPE),
        )?;
        Ok(Self {
            data,
            kind,
            attach_mode: None,
        })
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

    fn into_common_target(target: Self::AttachTarget<'_>) -> (&CStr, u64, Option<u32>) {
        let KProbeAttachTarget { function, offset } = target;
        (function, u64::from(offset), None)
    }

    fn file_error(filename: PathBuf, io_error: io::Error) -> Self::Error {
        KProbeError::FileError { filename, io_error }
    }

    fn write_offset<W: Write>(w: &mut W, offset: u64) -> fmt::Result {
        write!(w, "+{offset}")
    }
}

define_link_wrapper!(
    KProbeLink,
    KProbeLinkId,
    ProbeLinkInner,
    ProbeLinkIdInner,
    KProbe,
);
impl_probe_link!(KProbeLink, bpf_link_type::BPF_LINK_TYPE_KPROBE_MULTI,);

fn try_attach_kprobe_multi_link(
    prog_fd: BorrowedFd<'_>,
    names: &[u64],
    kind: ProbeKind,
    cookies: Option<&[u64]>,
) -> Result<FdLink, ProgramError> {
    let link_fd =
        bpf_link_create_kprobe_multi(prog_fd, names, cookies, matches!(kind, ProbeKind::Return))
            .map_err(|io_error| match io_error.raw_os_error() {
                // ftrace_lookup_symbols reports ESRCH for the whole batch.
                // https://github.com/torvalds/linux/blob/adc218676/kernel/trace/ftrace.c#L8629-L8682
                Some(ESRCH) => ProgramError::KProbeError(KProbeError::MultiSymbolLookupFailed),
                // With FPROBE disabled, the multi-link stub returns EOPNOTSUPP:
                // https://github.com/torvalds/linux/blob/adc218676/kernel/trace/bpf_trace.c#L3050-L3054
                Some(EOPNOTSUPP) => ProgramError::KProbeError(KProbeError::MultiLinkNotSupported),
                // Linux 5.17 rejects non-perf attachments with EINVAL:
                // https://github.com/torvalds/linux/blob/f443e374a/kernel/bpf/syscall.c#L4271-L4277
                Some(EINVAL)
                    if KernelVersion::current()
                        .is_ok_and(|kv| kv < KernelVersion::new(5, 18, 0)) =>
                {
                    ProgramError::KProbeError(KProbeError::MultiLinkNotSupported)
                }
                _ => ProgramError::SyscallError(SyscallError {
                    call: "bpf_link_create",
                    io_error,
                }),
            })?;
    Ok(FdLink::new(link_fd))
}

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

    /// The kernel does not support native multi-kprobe links.
    #[error("native multi-kprobe links are not supported by the running kernel")]
    MultiLinkNotSupported,

    /// The kernel could not resolve all native multi-kprobe targets.
    /// It does not identify which function failed.
    #[error("a function was not found, cannot be traced, or was listed more than once")]
    MultiSymbolLookupFailed,

    /// No attach points were provided.
    #[error("no kprobe attach points provided")]
    EmptyPoints,

    /// A nonzero offset was passed to a native multi-kprobe program.
    #[error("nonzero function offsets require a legacy kprobe program")]
    FunctionOffsetRequiresSingleMode,

    /// The legacy perf attach path failed for a specific point.
    #[error(
        "legacy perf attach failed at point #{index} for `{function:?}` + {offset:#x}: \
         {attach_error}"
    )]
    // Box the nested ProgramError value to avoid the recursive
    // `ProgramError -> KProbeError -> ProgramError` type.
    LegacyPerfAttachPointError {
        /// Index of the attach point within the caller input.
        index: usize,
        /// Kernel function name provided by the caller.
        function: CString,
        /// Function offset used by the failing perf attachment.
        offset: u32,
        /// Original error returned by the attach syscall path.
        #[source]
        attach_error: Box<ProgramError>,
    },
}

#[cfg(test)]
mod tests {
    use std::{iter, os::fd::FromRawFd as _, ptr, slice};

    use assert_matches::assert_matches;
    use aya_obj::generated::bpf_cmd;
    use rstest::rstest;

    use super::*;
    use crate::{
        programs::{ProgramFd, links::Links},
        sys::{Syscall, override_syscall},
    };

    fn test_program(attach_mode: Option<ProbeAttachMode>) -> KProbe {
        KProbe {
            data: ProgramData {
                name: None,
                obj: None,
                fd: None,
                links: Links::new(),
                attach_btf_obj_fd: None,
                attach_btf_id: None,
                attach_prog_fd: None,
                btf_fd: None,
                verifier_log_level: VerifierLogLevel::default(),
                path: None,
                flags: 0,
            },
            kind: ProbeKind::Entry,
            attach_mode,
        }
    }

    #[rstest]
    #[case::borrowed(c"vfs_read")]
    #[case::owned(c"vfs_read".to_owned())]
    fn attach_point_borrows_function_name(#[case] name: impl AsRef<CStr>) {
        let KProbeAttachPoint {
            function,
            offset: _,
            cookie: _,
        } = KProbeAttachPoint::from(&name);
        assert!(ptr::eq(function, name.as_ref()));
    }

    #[rstest]
    #[case::single(Some(ProbeAttachMode::Single))]
    #[case::multi(Some(ProbeAttachMode::Multi))]
    #[case::restored(None)]
    fn attach_rejects_empty_input(#[case] attach_mode: Option<ProbeAttachMode>) {
        assert_matches!(
            test_program(attach_mode).attach(iter::empty::<KProbeAttachPoint<'_>>()),
            Err(ProgramError::KProbeError(KProbeError::EmptyPoints))
        );
    }

    #[test]
    fn restored_mode_is_cached_only_after_successful_detection() {
        let mut program = test_program(None);
        program.data.fd = Some(ProgramFd(unsafe {
            crate::MockableFd::from_raw_fd(crate::MockableFd::mock_signed_fd())
        }));
        let points = [KProbeAttachPoint {
            function: c"vfs_read",
            offset: 1,
            cookie: None,
        }];

        override_syscall(|_| Err((-1, io::Error::from_raw_os_error(libc::EIO))));
        assert_matches!(program.attach(points), Err(ProgramError::SyscallError(error)) => {
            assert_eq!(error.io_error.raw_os_error(), Some(libc::EIO));
        });

        // The retry detects multi before validating the offset. The invalid
        // offset must never send the program to perf, even on the first call.
        override_syscall(|_| Err((-1, io::Error::from_raw_os_error(EFAULT))));
        assert_matches!(
            program.attach(points),
            Err(ProgramError::KProbeError(
                KProbeError::FunctionOffsetRequiresSingleMode
            ))
        );
        override_syscall(|call| panic!("unexpected syscall: {call:?}"));
        assert_matches!(
            program.attach(points),
            Err(ProgramError::KProbeError(
                KProbeError::FunctionOffsetRequiresSingleMode
            ))
        );
    }

    #[test]
    fn multi_attach_preserves_symbol_cookie_order() {
        const FUNCTIONS: [&CStr; 3] = [c"first", c"second", c"third"];
        const COOKIES: [Option<u64>; 3] = [None, Some(17), None];

        override_syscall(|call| {
            assert_matches!(call, Syscall::Ebpf { cmd: bpf_cmd::BPF_LINK_CREATE, attr } => {
                let link = unsafe { &attr.link_create };
                assert_eq!(link.attach_type, BPF_TRACE_KPROBE_MULTI as u32);
                let multi = unsafe { &link.__bindgen_anon_3.kprobe_multi };
                assert_eq!(multi.cnt as usize, FUNCTIONS.len());
                assert_ne!(multi.syms, 0);
                let symbols = unsafe {
                    slice::from_raw_parts(ptr::with_exposed_provenance::<u64>(multi.syms as usize), FUNCTIONS.len())
                };
                for (&symbol, expected) in symbols.iter().zip(FUNCTIONS) {
                    assert_eq!(
                        unsafe { CStr::from_ptr(ptr::with_exposed_provenance(symbol as usize)) },
                        expected
                    );
                }
                assert_ne!(multi.cookies, 0);
                let cookies = unsafe {
                    slice::from_raw_parts(ptr::with_exposed_provenance::<u64>(multi.cookies as usize), FUNCTIONS.len())
                };
                assert_eq!(cookies, COOKIES.map(Option::unwrap_or_default));
            });
            Ok(crate::MockableFd::mock_signed_fd().into())
        });

        let mut program = test_program(Some(ProbeAttachMode::Multi));
        program.data.fd = Some(ProgramFd(unsafe {
            crate::MockableFd::from_raw_fd(crate::MockableFd::mock_signed_fd())
        }));
        let mut points = FUNCTIONS
            .into_iter()
            .zip(COOKIES)
            .map(|(function, cookie)| KProbeAttachPoint {
                function,
                offset: 0,
                cookie,
            });
        // Exercise an iterator without an exact length, including a cookie after a None entry.
        let link_id = program
            .attach(iter::from_fn(move || points.next()))
            .unwrap();
        assert_matches!(link_id, KProbeLinkId(ProbeLinkIdInner::One(_)));
        program.detach(link_id).unwrap();
    }
}
