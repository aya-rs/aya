//! Raw tracepoints.
use std::ffi::CString;

use aya_obj::{SectionTarget, generated::bpf_prog_type::BPF_PROG_TYPE_RAW_TRACEPOINT};

use crate::programs::{
    AttachTarget, FdLink, FdLinkId, ProgramData, ProgramError, ProgramType, define_link_wrapper,
    load_program_without_attach_type, utils::attach_raw_tracepoint,
};

/// A program that can be attached at a pre-defined kernel trace point.
///
/// Unlike [`TracePoint`](super::TracePoint), the kernel does not pre-process
/// the arguments before calling the program.
///
/// The kernel provides a set of pre-defined trace points that eBPF programs can
/// be attached to. See`/sys/kernel/debug/tracing/events` for a list of which
/// events can be traced.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.17.
///
/// # Examples
///
/// ```no_run
/// # let mut bpf = aya::Ebpf::load(&[])?;
/// use aya::programs::RawTracePoint;
///
/// let program: &mut RawTracePoint = bpf.program_mut("sys_enter").unwrap().try_into()?;
/// program.load()?;
/// program.attach("sys_enter")?;
/// # Ok::<(), aya::EbpfError>(())
/// ```
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_RAW_TRACEPOINT")]
pub struct RawTracePoint {
    pub(crate) data: ProgramData<RawTracePointLink>,
}

impl RawTracePoint {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::RawTracePoint;

    /// Loads the program inside the kernel.
    pub fn load(&mut self) -> Result<(), ProgramError> {
        let Self { data } = self;
        load_program_without_attach_type(BPF_PROG_TYPE_RAW_TRACEPOINT, data)
    }

    /// Attaches the program to the given tracepoint.
    ///
    /// Pass [`AttachTarget::FromSection`] to infer the tracepoint name from
    /// the ELF section name (for example `raw_tp/sys_enter`).
    ///
    /// The returned value can be used to detach, see [`RawTracePoint::detach`].
    pub fn attach<'a>(
        &mut self,
        tp_name: impl Into<AttachTarget<&'a str>>,
    ) -> Result<RawTracePointLinkId, ProgramError> {
        let tp_name = match tp_name.into() {
            AttachTarget::Explicit(tp_name) => tp_name.to_owned(),
            AttachTarget::FromSection => match self.data.section_target()? {
                SectionTarget::RawTracePoint(tp_name) => tp_name.to_owned(),
                _ => return Err(self.data.unsupported_section_target()),
            },
        };
        let tp_name_c = CString::new(tp_name).map_err(|err| {
            let name = String::from_utf8_lossy(&err.into_vec()).into_owned();
            ProgramError::InvalidName { name }
        })?;
        attach_raw_tracepoint(&mut self.data, Some(&tp_name_c))
    }
}

define_link_wrapper!(
    RawTracePointLink,
    RawTracePointLinkId,
    FdLink,
    FdLinkId,
    RawTracePoint,
);
