use std::{
    convert::Infallible,
    ffi::{CStr, OsStr, OsString},
    fmt::{self, Write},
    fs::{self, OpenOptions},
    io::{self, Write as _},
    os::fd::{AsFd as _, BorrowedFd},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::{
    kernel_features::{FEATURES, Feature},
    programs::{
        FdLink, Link, PerfLink, PerfLinkIdInner, PerfLinkInner, ProgramData, ProgramError,
        attach_bpf_link, attach_perf_event, id_as_key, trace_point::read_sys_fs_trace_point_id,
        utils::find_tracefs_path,
    },
    sys::{SyscallError, perf_event_open_probe, perf_event_open_trace_point, probe_perf_link_fd},
    util::KernelVersion,
};

static PROBE_NAME_INDEX: AtomicUsize = AtomicUsize::new(0);

/// Kind of probe program
#[derive(Debug, Copy, Clone)]
pub enum ProbeKind {
    /// Probe the entry of the function
    Entry,
    /// Probe the return of the function
    Return,
}

/// The attachment mode selected when the probe program was loaded.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProbeAttachMode {
    Single,
    Multi,
}

impl ProbeAttachMode {
    pub(super) fn detect<P: Probe>(fd: BorrowedFd<'_>) -> Result<Self, ProgramError> {
        // TODO: If the proposed kernel change [1] lands, read the attach mode
        // from `bpf_prog_info.expected_attach_type` when available. Keep the
        // probes below for older kernels.
        //
        // [1]: https://lore.kernel.org/bpf/20261226063847.400359-1-jt26wzz@gmail.com/

        // Probe the actual program fd before opening any perf events.
        if P::is_multi(fd)? {
            return Ok(Self::Multi);
        }

        // A negative multi check alone cannot establish single mode.
        // Another probe family or a session can also return EINVAL [1].
        // Check perf compatibility before using the ioctl backend, which
        // used to accept multi-kprobe programs [2].
        //
        // [1]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/syscall.c#L3995-L4010
        // [2]: https://github.com/torvalds/linux/commit/6a6beb501
        let accepts_perf = probe_perf_link_fd(fd).map_err(|io_error| SyscallError {
            call: "bpf_link_create",
            io_error,
        })?;
        if accepts_perf {
            return Ok(Self::Single);
        }

        // Before Linux 5.15, the kernel rejects both requests [1]. Linux
        // 5.15 added perf links for probes [2], before multi-specific helpers.
        //
        // [1]: https://github.com/torvalds/linux/blob/2c85ebc57/kernel/bpf/syscall.c#L4052-L4056
        // [2]: https://github.com/torvalds/linux/blob/8bb7eca97/kernel/bpf/syscall.c#L4224-L4232
        if KernelVersion::current().is_ok_and(|v| v < KernelVersion::new(5, 15, 0)) {
            Ok(Self::Single)
        } else {
            Err(ProgramError::UnexpectedProgramType)
        }
    }
}

/// Internal identifier for [`ProbeLinkInner`].
#[derive(Debug, Hash, Eq, PartialEq)]
pub(crate) enum ProbeLinkIdInner {
    // One underlying link, which may represent one or multiple attachment points.
    One(PerfLinkIdInner),
    // Multiple underlying links, one per attachment point in single mode.
    Many(Vec<PerfLinkIdInner>),
}

/// Homogeneous per-point links created in single mode.
///
/// The first attached point selects the variant, making mixed fd-backed and
/// perf-backed collections unrepresentable.
#[derive(Debug)]
pub(crate) enum ManyProbeLinks {
    Fd(Vec<FdLink>),
    PerfLink(Vec<PerfLink>),
}

/// Attaches a batch of points in single mode.
pub(crate) fn attach_many<'a, P, I, F>(
    prog_fd: BorrowedFd<'_>,
    kind: ProbeKind,
    first: (P::AttachTarget<'a>, Option<u64>),
    rest: I,
    attach_error: F,
) -> Result<ManyProbeLinks, ProgramError>
where
    P: Probe,
    P::AttachTarget<'a>: Copy,
    I: IntoIterator<Item = (P::AttachTarget<'a>, Option<u64>)>,
    F: Fn(usize, P::AttachTarget<'a>, ProgramError) -> ProgramError,
{
    let rest = rest.into_iter();
    let (target, cookie) = first;
    // The first link selects the fd or perf backend for the rest of the batch.
    let first_link = attach_impl::<P>(prog_fd, ProbeEventArgs { target, kind }, cookie)
        .map_err(|error| attach_error(0, target, error))?;
    let (lower, _) = rest.size_hint();
    // Each inner link owns its cleanup, including tracefs events. Dropping this
    // collection rolls back on attachment errors and iterator panics alike.
    let mut links = ManyProbeLinks::from_first_link(first_link, lower.saturating_add(1));
    for (index, (target, cookie)) in rest.enumerate() {
        links
            .attach_point::<P>(prog_fd, ProbeEventArgs { target, kind }, cookie)
            .map_err(|error| attach_error(index + 1, target, error))?;
    }
    Ok(links)
}

/// Build the optional parallel cookie array required by the multi-probe ABI.
pub(crate) fn push_cookie(cookies: &mut Option<Vec<u64>>, index: usize, cookie: Option<u64>) {
    // `bpf_link_create()` expects either no cookie array or a full `u64` array
    // aligned with the attachment points. Once any point has a cookie, fill in
    // `0` for points that do not.
    match (cookies, cookie) {
        (Some(values), cookie) => values.push(cookie.unwrap_or_default()),
        (slot @ None, Some(cookie)) => {
            let mut values = vec![0; index];
            values.push(cookie);
            *slot = Some(values);
        }
        (None, None) => {}
    }
}

impl ManyProbeLinks {
    pub(crate) fn from_first_link(first: PerfLinkInner, capacity: usize) -> Self {
        match first {
            PerfLinkInner::Fd(link) => {
                let mut links = Vec::with_capacity(capacity);
                links.push(link);
                Self::Fd(links)
            }
            PerfLinkInner::PerfLink(link) => {
                let mut links = Vec::with_capacity(capacity);
                links.push(link);
                Self::PerfLink(links)
            }
        }
    }

    pub(crate) fn attach_point<P: Probe>(
        &mut self,
        prog_fd: BorrowedFd<'_>,
        args: ProbeEventArgs<P::AttachTarget<'_>>,
        cookie: Option<u64>,
    ) -> Result<(), ProgramError> {
        // The first attached point selected this variant, so subsequent points can use the same
        // fd-backed or perf-backed path directly without repeating backend selection.
        match self {
            Self::Fd(links) => {
                let link = attach_bpf_probe::<P>(prog_fd, args, cookie)?;
                links.push(link);
            }
            Self::PerfLink(links) => {
                let link = attach_perf_event_probe::<P>(prog_fd, args, cookie)?;
                links.push(link);
            }
        }
        Ok(())
    }

    fn ids(&self) -> Vec<PerfLinkIdInner> {
        match self {
            Self::Fd(links) => links
                .iter()
                .map(|link| PerfLinkIdInner::FdLinkId(link.id()))
                .collect(),
            Self::PerfLink(links) => links
                .iter()
                .map(|link| PerfLinkIdInner::PerfLinkId(link.id()))
                .collect(),
        }
    }

    pub(crate) fn detach(self) {
        match self {
            Self::Fd(links) => {
                for link in links {
                    let Ok(()) = link.detach();
                }
            }
            Self::PerfLink(links) => {
                for link in links {
                    let Ok(()) = link.detach();
                }
            }
        }
    }
}

/// Internal representation shared by probe programs whose logical attachment
/// may be backed by one native link or several per-point links.
#[derive(Debug)]
pub(crate) enum ProbeLinkInner {
    // One underlying link, which may represent one or multiple attachment points.
    One(PerfLinkInner),
    // Multiple underlying links, one per attachment point in single mode.
    Many(ManyProbeLinks),
}

impl ProbeLinkInner {
    pub(crate) fn into_fd_links(self) -> Result<Vec<FdLink>, Self> {
        match self {
            Self::One(link) => match link {
                PerfLinkInner::Fd(link) => Ok(vec![link]),
                link @ PerfLinkInner::PerfLink(_) => Err(Self::One(link)),
            },
            Self::Many(ManyProbeLinks::Fd(links)) => Ok(links),
            Self::Many(links @ ManyProbeLinks::PerfLink(_)) => Err(Self::Many(links)),
        }
    }
}

impl From<PerfLinkInner> for ProbeLinkInner {
    fn from(link: PerfLinkInner) -> Self {
        Self::One(link)
    }
}

impl From<FdLink> for ProbeLinkInner {
    fn from(link: FdLink) -> Self {
        Self::One(PerfLinkInner::Fd(link))
    }
}

macro_rules! impl_probe_link {
    ($wrapper:ident, $multi_link_type:expr $(,)?) => {
        impl From<$crate::programs::perf_attach::PerfLinkInner> for $wrapper {
            fn from(link: $crate::programs::perf_attach::PerfLinkInner) -> Self {
                Self::from($crate::programs::probe::ProbeLinkInner::from(link))
            }
        }

        impl TryFrom<$wrapper> for $crate::programs::FdLink {
            type Error = $crate::programs::LinkError;

            fn try_from(value: $wrapper) -> Result<Self, Self::Error> {
                match value.into_inner() {
                    $crate::programs::probe::ProbeLinkInner::One(
                        $crate::programs::perf_attach::PerfLinkInner::Fd(link),
                    ) => Ok(link),
                    $crate::programs::probe::ProbeLinkInner::One(
                        $crate::programs::perf_attach::PerfLinkInner::PerfLink(_),
                    )
                    | $crate::programs::probe::ProbeLinkInner::Many(_) => {
                        // FdLink and PerfLink clean up on drop, including each link in Many.
                        Err($crate::programs::LinkError::InvalidLink)
                    }
                }
            }
        }

        impl TryFrom<$crate::programs::FdLink> for $wrapper {
            type Error = $crate::programs::LinkError;

            fn try_from(fd_link: $crate::programs::FdLink) -> Result<Self, Self::Error> {
                let info =
                    $crate::sys::bpf_link_get_info_by_fd(std::os::fd::AsFd::as_fd(&fd_link.fd))?;
                if info.type_ == aya_obj::generated::bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32
                    || info.type_ == ($multi_link_type) as u32
                {
                    return Ok(Self::new($crate::programs::probe::ProbeLinkInner::from(
                        fd_link,
                    )));
                }
                Err($crate::programs::LinkError::InvalidLink)
            }
        }

        impl $wrapper {
            /// Returns the underlying fd-backed links when available.
            ///
            /// One probe link may correspond to multiple
            /// [`FdLink`](crate::programs::FdLink) values when a legacy program
            /// is attached to multiple points.
            ///
            /// If the underlying link representation is not fd-backed, the
            /// original probe link is returned.
            pub fn into_fd_links(self) -> Result<Vec<$crate::programs::FdLink>, Self> {
                self.into_inner().into_fd_links().map_err(Self::from)
            }
        }
    };
}

pub(crate) use impl_probe_link;

impl Link for ProbeLinkInner {
    type Id = ProbeLinkIdInner;
    type Error = Infallible;

    fn id(&self) -> Self::Id {
        match self {
            Self::One(link) => ProbeLinkIdInner::One(link.id()),
            Self::Many(links) => ProbeLinkIdInner::Many(links.ids()),
        }
    }

    fn detach(self) -> Result<(), Self::Error> {
        match self {
            Self::One(link) => {
                let Ok(()) = link.detach();
            }
            Self::Many(links) => links.detach(),
        }
        Ok(())
    }
}

id_as_key!(ProbeLinkInner, ProbeLinkIdInner);

/// Arguments used to create a perf event for a probe family's target.
pub(crate) struct ProbeEventArgs<T> {
    pub(crate) target: T,
    pub(crate) kind: ProbeKind,
}

pub(crate) trait Probe {
    type AttachTarget<'a>;

    const PMU: &'static str;

    type Error: Into<ProgramError>;

    /// Returns whether the program expects this probe's multi attach type.
    fn is_multi(fd: BorrowedFd<'_>) -> Result<bool, ProgramError>;

    fn into_common_target(target: Self::AttachTarget<'_>) -> (&CStr, u64, Option<u32>);

    fn file_error(filename: PathBuf, io_error: io::Error) -> Self::Error;

    fn write_offset<W: Write>(w: &mut W, offset: u64) -> fmt::Result;
}

pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = &OsStr> {
    use std::os::unix::ffi::OsStrExt as _;

    bytes.as_ref().split(|b| b == &b'\n').map(|mut line| {
        while let [stripped @ .., c] = line {
            if c.is_ascii_whitespace() {
                line = stripped;
                continue;
            }
            break;
        }
        OsStr::from_bytes(line)
    })
}

pub(crate) trait OsStringExt {
    fn starts_with(&self, needle: &OsStr) -> bool;
    #[expect(dead_code, reason = "kept for symmetry with the other helpers")]
    fn ends_with(&self, needle: &OsStr) -> bool;
    fn strip_prefix(&self, prefix: &OsStr) -> Option<&OsStr>;
    fn strip_suffix(&self, suffix: &OsStr) -> Option<&OsStr>;
}

impl OsStringExt for OsStr {
    fn starts_with(&self, needle: &OsStr) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        self.as_bytes().starts_with(needle.as_bytes())
    }

    fn ends_with(&self, needle: &OsStr) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        self.as_bytes().ends_with(needle.as_bytes())
    }

    fn strip_prefix(&self, prefix: &OsStr) -> Option<&OsStr> {
        use std::os::unix::ffi::OsStrExt as _;
        self.as_bytes()
            .strip_prefix(prefix.as_bytes())
            .map(Self::from_bytes)
    }

    fn strip_suffix(&self, suffix: &OsStr) -> Option<&OsStr> {
        use std::os::unix::ffi::OsStrExt as _;
        self.as_bytes()
            .strip_suffix(suffix.as_bytes())
            .map(Self::from_bytes)
    }
}

type DetachDebugFs = fn(&OsStr) -> Result<(), ProgramError>;

#[derive(Debug)]
pub(crate) struct ProbeEvent {
    event_alias: OsString,
    detach_debug_fs: DetachDebugFs,
}

impl Drop for ProbeEvent {
    fn drop(&mut self) {
        let Self {
            event_alias,
            detach_debug_fs,
        } = self;
        let _unused: Result<(), ProgramError> = detach_debug_fs(event_alias);
    }
}

pub(crate) fn attach<P: Probe, T: Link + From<PerfLinkInner>>(
    program_data: &mut ProgramData<T>,
    args: ProbeEventArgs<P::AttachTarget<'_>>,
    cookie: Option<u64>,
) -> Result<T::Id, ProgramError> {
    // https://github.com/torvalds/linux/commit/e12f03d70
    // Use debugfs to create probe
    let prog_fd = program_data.fd()?;
    let prog_fd = prog_fd.as_fd();
    let link = attach_impl::<P>(prog_fd, args, cookie)?;
    program_data.links.insert(T::from(link))
}

pub(crate) fn attach_impl<P: Probe>(
    prog_fd: BorrowedFd<'_>,
    args: ProbeEventArgs<P::AttachTarget<'_>>,
    cookie: Option<u64>,
) -> Result<PerfLinkInner, ProgramError> {
    if probe_pmu_supported() && FEATURES.is_supported(Feature::BpfPerfLink) {
        attach_bpf_probe::<P>(prog_fd, args, cookie).map(PerfLinkInner::Fd)
    } else {
        attach_perf_event_probe::<P>(prog_fd, args, cookie).map(PerfLinkInner::PerfLink)
    }
}

fn attach_bpf_probe<P: Probe>(
    prog_fd: BorrowedFd<'_>,
    args: ProbeEventArgs<P::AttachTarget<'_>>,
    cookie: Option<u64>,
) -> Result<FdLink, ProgramError> {
    let perf_fd = create_as_probe::<P>(args)?;
    attach_bpf_link(prog_fd, perf_fd, cookie)
}

fn attach_perf_event_probe<P: Probe>(
    prog_fd: BorrowedFd<'_>,
    args: ProbeEventArgs<P::AttachTarget<'_>>,
    cookie: Option<u64>,
) -> Result<PerfLink, ProgramError> {
    if cookie.is_some() {
        return Err(ProgramError::AttachCookieNotSupported);
    }

    let (perf_fd, event) = if probe_pmu_supported() {
        (create_as_probe::<P>(args)?, None)
    } else {
        let (perf_fd, event) = create_as_trace_point::<P>(args)?;
        (perf_fd, Some(event))
    };
    attach_perf_event(prog_fd, perf_fd, event)
}

fn probe_pmu_supported() -> bool {
    // TODO: Remove this hook once CI runs the tracefs cleanup tests on kernels
    // older than 4.17, where per-point probes use tracefs by default.
    #[cfg(feature = "test-helpers")]
    if crate::test_helpers::FORCE_TRACEFS.get() {
        return false;
    }

    KernelVersion::at_least(4, 17, 0)
}

fn detach_debug_fs<P: Probe>(event_alias: &OsStr) -> Result<(), ProgramError> {
    let tracefs = find_tracefs_path()?;

    delete_probe_event(tracefs, P::PMU, event_alias)
        .map_err(|(filename, io_error)| P::file_error(filename, io_error).into())
}

fn create_as_probe<P: Probe>(
    ProbeEventArgs { target, kind }: ProbeEventArgs<P::AttachTarget<'_>>,
) -> Result<crate::MockableFd, ProgramError> {
    let (target, offset, pid) = P::into_common_target(target);
    let perf_ty = read_sys_fs_perf_type(P::PMU)
        .map_err(|(filename, io_error)| P::file_error(filename, io_error).into())?;

    let ret_bit = match kind {
        ProbeKind::Return => Some(
            read_sys_fs_perf_ret_probe(P::PMU)
                .map_err(|(filename, io_error)| P::file_error(filename, io_error).into())?,
        ),
        ProbeKind::Entry => None,
    };

    perf_event_open_probe(perf_ty, ret_bit, target, offset, pid)
        .map_err(|io_error| SyscallError {
            call: "perf_event_open",
            io_error,
        })
        .map_err(Into::into)
}

fn create_as_trace_point<P: Probe>(
    ProbeEventArgs { target, kind }: ProbeEventArgs<P::AttachTarget<'_>>,
) -> Result<(crate::MockableFd, ProbeEvent), ProgramError> {
    let tracefs = find_tracefs_path()?;
    let (target, offset, pid) = P::into_common_target(target);

    use std::os::unix::ffi::OsStrExt as _;
    let target = OsStr::from_bytes(target.to_bytes());
    let event = create_probe_event::<P>(tracefs, kind, target, offset)
        .map_err(|(filename, io_error)| P::file_error(filename, io_error).into())?;

    let ProbeEvent {
        event_alias,
        detach_debug_fs: _,
    } = &event;
    let category = format!("{}s", P::PMU);
    let tpid = read_sys_fs_trace_point_id(tracefs, &category, event_alias.as_ref())?;
    let perf_fd = perf_event_open_trace_point(tpid, pid).map_err(|io_error| SyscallError {
        call: "perf_event_open",
        io_error,
    })?;

    Ok((perf_fd, event))
}

fn create_probe_event<P: Probe>(
    tracefs: &Path,
    kind: ProbeKind,
    target: &OsStr,
    offset: u64,
) -> Result<ProbeEvent, (PathBuf, io::Error)> {
    use std::os::unix::ffi::OsStrExt as _;

    let probe_type_prefix = match kind {
        ProbeKind::Entry => 'p',
        ProbeKind::Return => 'r',
    };

    let mut event_alias = OsString::new();
    write!(
        &mut event_alias,
        "aya_{}_{}_",
        process::id(),
        probe_type_prefix,
    )
    .unwrap();
    for b in target.as_bytes() {
        let b = match *b {
            b'.' | b'/' | b'-' => b'_',
            b => b,
        };
        event_alias.push(OsStr::from_bytes(&[b]));
    }
    write!(
        &mut event_alias,
        "_{:#x}_{}",
        offset,
        PROBE_NAME_INDEX.fetch_add(1, Ordering::AcqRel)
    )
    .unwrap();

    let mut probe = OsString::new();
    write!(&mut probe, "{}:{}s/", probe_type_prefix, P::PMU).unwrap();
    probe.push(&event_alias);
    probe.push(" ");
    probe.push(target);
    P::write_offset(&mut probe, offset).unwrap();
    probe.push("\n");

    let events_file_name = tracefs.join(format!("{}_events", P::PMU));
    OpenOptions::new()
        .append(true)
        .open(&events_file_name)
        .and_then(|mut events_file| events_file.write_all(probe.as_bytes()))
        .map_err(|e| (events_file_name, e))?;

    Ok(ProbeEvent {
        event_alias,
        detach_debug_fs: detach_debug_fs::<P>,
    })
}

fn delete_probe_event(
    tracefs: &Path,
    pmu: &str,
    event_alias: &OsStr,
) -> Result<(), (PathBuf, io::Error)> {
    use std::os::unix::ffi::OsStrExt as _;

    let events_file_name = tracefs.join(format!("{pmu}_events"));

    fs::read(&events_file_name)
        .and_then(|events| {
            let found = lines(&events).any(|line| {
                let mut line = line.as_bytes();
                // See [`create_probe_event`] and the documentation:
                //
                // https://docs.kernel.org/trace/kprobetrace.html
                //
                // https://docs.kernel.org/trace/uprobetracer.html
                loop {
                    match line.split_first() {
                        None => break false,
                        Some((b, rest)) => {
                            line = rest;
                            if *b == b'/' {
                                break line.starts_with(event_alias.as_bytes());
                            }
                        }
                    }
                }
            });

            if found {
                let mut events_file = OpenOptions::new().append(true).open(&events_file_name)?;
                let mut rm = OsString::new();
                rm.push("-:");
                rm.push(event_alias);
                rm.push("\n");

                events_file.write_all(rm.as_bytes())
            } else {
                Ok(())
            }
        })
        .map_err(|e| (events_file_name, e))
}

fn read_sys_fs_perf_type(pmu: &str) -> Result<u32, (PathBuf, io::Error)> {
    let file = Path::new("/sys/bus/event_source/devices")
        .join(pmu)
        .join("type");

    fs::read_to_string(&file)
        .and_then(|perf_ty| perf_ty.trim().parse().map_err(io::Error::other))
        .map_err(|e| (file, e))
}

fn read_sys_fs_perf_ret_probe(pmu: &str) -> Result<u32, (PathBuf, io::Error)> {
    let file = Path::new("/sys/bus/event_source/devices")
        .join(pmu)
        .join("format/retprobe");

    fs::read_to_string(&file)
        .and_then(|data| {
            let mut parts = data.trim().splitn(2, ':').skip(1);
            let config = parts
                .next()
                .ok_or_else(|| io::Error::other("invalid format"))?;

            config.parse().map_err(io::Error::other)
        })
        .map_err(|e| (file, e))
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io::Read as _, os::unix::net::UnixStream};

    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::sys::{PerfEventIoctlRequest, SysResult, Syscall, override_syscall};

    #[test]
    fn detect_probes_only_the_required_link_types() {
        use std::cell::Cell;

        use ProbeAttachMode::{Multi, Single};
        use aya_obj::generated::{
            bpf_attach_type::{
                self, BPF_PERF_EVENT as PERF, BPF_TRACE_KPROBE_MULTI as KPROBE,
                BPF_TRACE_UPROBE_MULTI as UPROBE,
            },
            bpf_cmd,
        };
        use libc::{EBADF, EFAULT, EINVAL};

        use crate::programs::{KProbe, UProbe};

        thread_local! {
            static EXPECTED: Cell<&'static [(bpf_attach_type, i32)]> = const { Cell::new(&[]) };
        }

        fn detect<P: Probe>(
            calls: &'static [(bpf_attach_type, i32)],
        ) -> Result<ProbeAttachMode, ProgramError> {
            let (fd, _) = UnixStream::pair().unwrap();
            EXPECTED.set(calls);
            let result = ProbeAttachMode::detect::<P>(fd.as_fd());
            assert_eq!(EXPECTED.get(), []);
            result
        }

        override_syscall(|call| {
            let Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                attr,
            } = call
            else {
                panic!("unexpected syscall: {call:?}");
            };
            let [(ty, errno), rest @ ..] = EXPECTED.get() else {
                panic!("unexpected link creation");
            };
            assert_eq!(unsafe { attr.link_create.attach_type }, *ty as u32);
            EXPECTED.set(rest);
            Err((-1, io::Error::from_raw_os_error(*errno)))
        });
        assert_matches!(detect::<KProbe>(&[(KPROBE, EFAULT)]), Ok(Multi));
        assert_matches!(detect::<UProbe>(&[(UPROBE, EBADF)]), Ok(Multi));
        assert_matches!(
            detect::<KProbe>(&[(KPROBE, EINVAL), (PERF, EBADF)]),
            Ok(Single)
        );
        assert_matches!(
            detect::<UProbe>(&[(UPROBE, EINVAL), (KPROBE, EINVAL), (PERF, EBADF)]),
            Ok(Single)
        );
        // Even if the kernel would accept a multi-kprobe on perf, never try it.
        assert_matches!(
            detect::<UProbe>(&[(UPROBE, EINVAL), (KPROBE, EFAULT)]),
            Err(ProgramError::UnexpectedProgramType)
        );

        for result in [
            detect::<UProbe>(&[(UPROBE, libc::EPERM)]),
            detect::<UProbe>(&[(UPROBE, EINVAL), (KPROBE, libc::EPERM)]),
            detect::<KProbe>(&[(KPROBE, EINVAL), (PERF, libc::EPERM)]),
        ] {
            assert_matches!(result, Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
                assert_eq!(call, "bpf_link_create");
                assert_eq!(io_error.raw_os_error(), Some(libc::EPERM));
            });
        }
    }

    #[rstest]
    #[case::absent([None, None, None], None)]
    #[case::explicit_zero([None, Some(0), None], Some(vec![0, 0, 0]))]
    #[case::backfilled([None, Some(17), None], Some(vec![0, 17, 0]))]
    fn cookies_preserve_point_order(
        #[case] input: [Option<u64>; 3],
        #[case] expected: Option<Vec<u64>>,
    ) {
        let mut cookies = None;
        for (index, cookie) in input.into_iter().enumerate() {
            push_cookie(&mut cookies, index, cookie);
        }
        assert_eq!(cookies, expected);
    }

    type SyscallFn = unsafe fn(Syscall<'_>) -> SysResult;

    #[rstest]
    #[case::set_bpf_failure(
        |_: Syscall<'_>| Err((-1, io::Error::from_raw_os_error(libc::EIO))),
        "PERF_EVENT_IOC_SET_BPF"
    )]
    #[case::enable_failure(
        |call: Syscall<'_>| match call {
            Syscall::PerfEventIoctl { request: PerfEventIoctlRequest::Enable { .. }, .. } => {
                Err((-1, io::Error::from_raw_os_error(libc::EIO)))
            }
            _ => Ok(0),
        },
        "PERF_EVENT_IOC_ENABLE"
    )]
    fn attachment_failure_closes_fd_before_event_cleanup(
        #[case] syscall: SyscallFn,
        #[case] expected_error: &str,
    ) {
        struct Cleanup {
            peer: UnixStream,
            fd_closed: bool,
            calls: usize,
        }

        thread_local! {
            static CLEANUP: RefCell<Option<Cleanup>> = const { RefCell::new(None) };
        }

        // The ioctl is mocked, so any live fd can stand in for the program.
        let (prog_fd, _) = UnixStream::pair().unwrap();
        override_syscall(syscall);
        // The syscall mock controls only ioctl outcomes; this fd and its close are real.
        // Reading its peer during cleanup checks drop order without requiring tracefs.
        let (perf_fd, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        CLEANUP.with_borrow_mut(|cleanup| {
            *cleanup = Some(Cleanup {
                peer,
                fd_closed: false,
                calls: 0,
            });
        });
        let event = ProbeEvent {
            event_alias: "test_probe".into(),
            detach_debug_fs: |_event_alias| {
                CLEANUP.with_borrow_mut(|cleanup| {
                    let Cleanup {
                        peer,
                        fd_closed,
                        calls,
                    } = cleanup.as_mut().unwrap();
                    // EOF proves the owned fd was closed before event cleanup started.
                    *fd_closed = matches!(peer.read(&mut [0]), Ok(0));
                    *calls += 1;
                });
                Ok(())
            },
        };
        assert_matches!(
            attach_perf_event(prog_fd.as_fd(), perf_fd.into(), Some(event)),
            Err(ProgramError::SyscallError(SyscallError { call, io_error })) => {
                assert_eq!(call, expected_error);
                assert_eq!(io_error.raw_os_error(), Some(libc::EIO));
            }
        );

        let Cleanup {
            peer: _,
            fd_closed,
            calls,
        } = CLEANUP.take().unwrap();
        assert_eq!(calls, 1, "event must be cleaned up exactly once");
        assert!(fd_closed, "perf fd must be closed before event cleanup");
    }
}
