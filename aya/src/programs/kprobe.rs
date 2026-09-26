//! Kernel space probes.
use std::{
    ffi::{CStr, CString, OsStr},
    fmt::{self, Write},
    io, iter,
    os::{
        fd::{AsFd as _, BorrowedFd},
        unix::ffi::OsStrExt as _,
    },
    path::{Path, PathBuf},
    slice,
};

use aya_obj::generated::{
    bpf_attach_type::BPF_TRACE_KPROBE_MULTI, bpf_link_type, bpf_prog_type::BPF_PROG_TYPE_KPROBE,
};
use libc::{EINVAL, ENOTSUP, EOPNOTSUPP};
use thiserror::Error;

use crate::{
    VerifierLogLevel,
    programs::{
        FdLink, ProgramData, ProgramError, ProgramType, define_link_wrapper,
        load_program_with_attach_type, load_program_without_attach_type,
        probe::{
            self, AttachMode, Probe, ProbeEventArgs, ProbeKind, ProbeLinkIdInner, ProbeLinkInner,
            impl_probe_link,
        },
    },
    sys::{SyscallError, bpf_link_create_kprobe_multi},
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
    pub(crate) attach_mode: AttachMode,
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
    pub offset: u64,
    /// Optional value exposed to eBPF through `bpf_get_attach_cookie()`.
    pub cookie: Option<u64>,
}

impl<'a> From<&'a CStr> for KProbeAttachPoint<'a> {
    fn from(function: &'a CStr) -> Self {
        Self {
            function,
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
    offset: u64,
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
            AttachMode::Multi => {
                load_program_with_attach_type(BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, data)
            }
            AttachMode::Single | AttachMode::Unknown => {
                load_program_without_attach_type(BPF_PROG_TYPE_KPROBE, data)
            }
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
    /// `[KProbeAttachPoint { .. }]`. Function names are borrowed C strings.
    /// Programs loaded from legacy `kprobe` or `kretprobe` sections also accept
    /// nonzero byte offsets. Programs loaded from `kprobe.multi` or
    /// `kretprobe.multi` sections require every offset to be zero. Empty
    /// input is rejected with [`KProbeError::EmptyPoints`].
    ///
    /// Programs loaded from `kprobe.multi` and `kretprobe.multi` sections use
    /// one native multi-kprobe link. Programs loaded from legacy sections use
    /// one perf attachment per point, managed through one logical link id.
    ///
    /// The returned value can be used to detach, see [`KProbe::detach`].
    pub fn attach<'a, I>(&mut self, points: I) -> Result<KProbeLinkId, ProgramError>
    where
        I: IntoIterator,
        I::Item: Into<KProbeAttachPoint<'a>>,
    {
        let mut points = points.into_iter().map(Into::into);
        match self.attach_mode {
            AttachMode::Single => self.attach_single_impl(points),
            AttachMode::Multi => self.attach_multi_impl(points),
            AttachMode::Unknown => {
                let Some(first) = points.next() else {
                    return Err(KProbeError::EmptyPoints.into());
                };
                // Retain the points so fallback can reuse the same input after a failed native
                // multi attach. The caller's iterator may not be replayable.
                let mut collected;
                let points = if let Some(second) = points.next() {
                    collected = Vec::with_capacity(points.size_hint().0.saturating_add(2));
                    collected.extend([first, second]);
                    collected.extend(points);
                    collected.as_slice()
                } else {
                    slice::from_ref(&first)
                };
                // The native multi ABI has no per-symbol offset field.
                if points.iter().any(|point| point.offset != 0) {
                    return match self.attach_single_impl(points.iter().copied()) {
                        Ok(link_id) => {
                            self.attach_mode = AttachMode::Single;
                            Ok(link_id)
                        }
                        Err(error) => Err(error),
                    };
                }

                let multi_result = self.attach_multi_impl(points.iter().copied());
                match multi_result {
                    Ok(link_id) => {
                        self.attach_mode = AttachMode::Multi;
                        Ok(link_id)
                    }
                    Err(multi_error) if should_fallback_to_single(&multi_error) => {
                        match self.attach_single_impl(points.iter().copied()) {
                            Ok(link_id) => {
                                self.attach_mode = AttachMode::Single;
                                Ok(link_id)
                            }
                            Err(single_error) => Err(KProbeError::AttachModeSelectionFailed {
                                multi_error: Box::new(multi_error),
                                single_error: Box::new(single_error),
                            }
                            .into()),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links will not be populated. To work with existing links you should use [`crate::programs::links::PinnedLink`].
    ///
    /// This constructor starts in unknown mode because it cannot determine
    /// whether the original program was loaded for a legacy or multi-kprobe
    /// attachment. The first attachment selects a mode and remembers it.
    ///
    /// On drop, any managed links are detached and the program is unloaded. This will not result in
    /// the program being unloaded from the kernel if it is still pinned.
    pub fn from_pin<P: AsRef<Path>>(path: P, kind: ProbeKind) -> Result<Self, ProgramError> {
        let data = ProgramData::from_pinned_path(path, VerifierLogLevel::default())?;
        Ok(Self {
            data,
            kind,
            attach_mode: AttachMode::Unknown,
        })
    }

    fn attach_single_impl<'a, I>(&mut self, points: I) -> Result<KProbeLinkId, ProgramError>
    where
        I: IntoIterator<Item = KProbeAttachPoint<'a>>,
    {
        let Self {
            data,
            kind,
            attach_mode: _,
        } = self;
        let mut points = points.into_iter();
        let Some(KProbeAttachPoint {
            function,
            offset,
            cookie,
        }) = points.next()
        else {
            return Err(KProbeError::EmptyPoints.into());
        };
        let target = KProbeAttachTarget { function, offset };

        let Some(second) = points.next() else {
            return probe::attach::<Self, KProbeLink>(
                data,
                ProbeEventArgs {
                    target,
                    kind: *kind,
                },
                cookie,
            );
        };

        let prog_fd = data.fd()?;
        let points = iter::once(second).chain(points).map(
            |KProbeAttachPoint {
                 function,
                 offset,
                 cookie,
             }| { (KProbeAttachTarget { function, offset }, cookie) },
        );
        let links = probe::attach_many::<Self, _, _>(
            prog_fd.as_fd(),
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

        data.links
            .insert(KProbeLink::from(ProbeLinkInner::Many(links)))
    }

    fn attach_multi_impl<'a, I>(&mut self, points: I) -> Result<KProbeLinkId, ProgramError>
    where
        I: IntoIterator<Item = KProbeAttachPoint<'a>>,
    {
        let Self {
            data,
            kind,
            attach_mode: _,
        } = self;
        let points = points.into_iter();
        let mut functions = Vec::with_capacity(points.size_hint().0);
        let mut cookies: Option<Vec<u64>> = None;
        for KProbeAttachPoint {
            function,
            offset,
            cookie,
        } in points
        {
            if offset != 0 {
                return Err(KProbeError::FunctionOffsetRequiresSingleMode.into());
            }
            probe::push_cookie(&mut cookies, functions.len(), cookie);
            functions.push(function.as_ptr().expose_provenance() as u64);
        }
        if functions.is_empty() {
            return Err(KProbeError::EmptyPoints.into());
        }

        let prog_fd = data.fd()?;
        let link =
            try_attach_kprobe_multi_link(prog_fd.as_fd(), &functions, *kind, cookies.as_deref())?;
        data.links
            .insert(KProbeLink::from(ProbeLinkInner::from(link)))
    }
}

impl Probe for KProbe {
    type AttachTarget<'a> = KProbeAttachTarget<'a>;

    const PMU: &'static str = "kprobe";

    type Error = KProbeError;

    fn into_common_target(target: Self::AttachTarget<'_>) -> (&OsStr, u64, Option<u32>) {
        let KProbeAttachTarget { function, offset } = target;
        (OsStr::from_bytes(function.to_bytes()), offset, None)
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
            .map_err(|io_error| {
                let errno = io_error.raw_os_error();
                let is_unsupported = match errno {
                    // With FPROBE disabled, the multi-link stub returns EOPNOTSUPP:
                    // https://github.com/torvalds/linux/blob/adc218676/kernel/trace/bpf_trace.c#L3050-L3054
                    Some(code) if code == ENOTSUP || code == EOPNOTSUPP => true,
                    // Linux 5.17 rejects non-perf attachments with EINVAL:
                    // https://github.com/torvalds/linux/blob/f443e374a/kernel/bpf/syscall.c#L4271-L4277
                    // A multi-capable kernel also returns EINVAL for a program
                    // loaded for legacy attachment. Preserve that error so an
                    // unknown-mode handle can retry the per-point path:
                    // https://github.com/torvalds/linux/blob/adc218676/kernel/trace/bpf_trace.c#L2918-L2923
                    Some(code) if code == EINVAL => {
                        KernelVersion::current().is_ok_and(|kv| kv < KernelVersion::new(5, 18, 0))
                    }
                    _ => false,
                };

                if is_unsupported {
                    ProgramError::KProbeError(KProbeError::MultiLinkNotSupported)
                } else {
                    ProgramError::SyscallError(SyscallError {
                        call: "bpf_link_create",
                        io_error,
                    })
                }
            })?;
    Ok(FdLink::new(link_fd))
}

// Only unknown-mode handles retry the per-point path for the unsupported or
// mode-mismatch errors described in try_attach_kprobe_multi_link.
fn should_fallback_to_single(error: &ProgramError) -> bool {
    match error {
        ProgramError::KProbeError(KProbeError::MultiLinkNotSupported) => true,
        ProgramError::SyscallError(SyscallError {
            call: "bpf_link_create",
            io_error,
        }) => io_error.raw_os_error() == Some(EINVAL),
        _ => false,
    }
}

/// The type returned when attaching a [`KProbe`] fails.
#[derive(Debug, Error)]
pub enum KProbeError {
    /// Automatic attach-mode selection failed in both multi and legacy paths.
    #[error(
        "automatic kprobe attach-mode selection failed: multi={multi_error}; \
         legacy perf={single_error}"
    )]
    // Box the nested ProgramError values to avoid the recursive
    // `ProgramError -> KProbeError -> ProgramError` type.
    AttachModeSelectionFailed {
        /// Error returned by the native multi-kprobe path.
        multi_error: Box<ProgramError>,
        /// Error returned by the legacy per-point path.
        single_error: Box<ProgramError>,
    },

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
        offset: u64,
        /// Original error returned by the attach syscall path.
        #[source]
        attach_error: Box<ProgramError>,
    },
}

#[cfg(test)]
mod tests {
    use std::{os::fd::FromRawFd as _, ptr};

    use assert_matches::assert_matches;
    use aya_obj::generated::bpf_cmd;
    use rstest::rstest;

    use super::*;
    use crate::{
        programs::{ProgramFd, links::Links},
        sys::{Syscall, override_syscall},
    };

    fn test_program(attach_mode: AttachMode) -> KProbe {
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

    #[test]
    fn multi_attach_stops_at_nonzero_offset() {
        let mut points = [
            KProbeAttachPoint {
                offset: 1,
                ..c"first".into()
            },
            c"second".into(),
        ]
        .into_iter();
        assert_matches!(
            test_program(AttachMode::Multi).attach(points.by_ref()),
            Err(ProgramError::KProbeError(
                KProbeError::FunctionOffsetRequiresSingleMode
            ))
        );
        assert!(points.next().is_some());
    }

    #[rstest]
    #[case::single(AttachMode::Single)]
    #[case::multi(AttachMode::Multi)]
    #[case::unknown(AttachMode::Unknown)]
    fn attach_rejects_empty_input(#[case] attach_mode: AttachMode) {
        assert_matches!(
            test_program(attach_mode).attach(iter::empty::<KProbeAttachPoint<'_>>()),
            Err(ProgramError::KProbeError(KProbeError::EmptyPoints))
        );
    }

    #[test]
    fn multi_attach_preserves_symbol_cookie_order() {
        override_syscall(|call| {
            assert_matches!(call, Syscall::Ebpf { cmd: bpf_cmd::BPF_LINK_CREATE, attr } => {
                let link = unsafe { &attr.link_create };
                assert_eq!(link.attach_type, BPF_TRACE_KPROBE_MULTI as u32);
                let multi = unsafe { &link.__bindgen_anon_3.kprobe_multi };
                assert_eq!(multi.cnt, 3);
                assert_ne!(multi.syms, 0);
                let symbols = unsafe {
                    slice::from_raw_parts(ptr::with_exposed_provenance::<u64>(multi.syms as usize), 3)
                };
                for (&symbol, expected) in symbols.iter().zip([c"first", c"second", c"third"]) {
                    assert_eq!(
                        unsafe { CStr::from_ptr(ptr::with_exposed_provenance(symbol as usize)) },
                        expected
                    );
                }
                assert_ne!(multi.cookies, 0);
                let cookies = unsafe {
                    slice::from_raw_parts(ptr::with_exposed_provenance::<u64>(multi.cookies as usize), 3)
                };
                assert_eq!(cookies, [0, 17, 0]);
            });
            Ok(crate::MockableFd::mock_signed_fd().into())
        });

        let mut program = test_program(AttachMode::Unknown);
        program.data.fd = Some(ProgramFd(unsafe {
            crate::MockableFd::from_raw_fd(crate::MockableFd::mock_signed_fd())
        }));
        let mut points = [
            KProbeAttachPoint::from(c"first"),
            KProbeAttachPoint {
                cookie: Some(17),
                ..c"second".into()
            },
            KProbeAttachPoint::from(c"third"),
        ]
        .into_iter();
        // Exercise an iterator without an exact length, including a cookie after a None entry.
        let link_id = program
            .attach(iter::from_fn(move || points.next()))
            .unwrap();
        assert_matches!(link_id, KProbeLinkId(ProbeLinkIdInner::One(_)));
        assert_matches!(program.attach_mode, AttachMode::Multi);
        program.detach(link_id).unwrap();
    }
}
