//! Struct ops programs.

use aya_obj::generated::bpf_prog_type::BPF_PROG_TYPE_STRUCT_OPS;

use crate::programs::{
    FdLink, FdLinkId, ProgramData, ProgramError, ProgramType, define_link_wrapper, load_program_raw,
};

/// A program that implements a kernel struct ops interface.
///
/// Struct ops programs are used to implement kernel-defined structures
/// containing function pointers, such as `sched_ext_ops` for custom
/// schedulers. Individual struct ops programs correspond to methods
/// in the kernel struct.
///
/// Unlike most program types, struct ops programs are not individually
/// attached. Instead, they are associated with a struct ops map that
/// is created and attached as a unit. Use [`Ebpf::attach_struct_ops`]
/// to attach the struct ops map after loading.
///
/// [`Ebpf::attach_struct_ops`]: crate::Ebpf::attach_struct_ops
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 5.3.
#[derive(Debug)]
#[doc(alias = "BPF_PROG_TYPE_STRUCT_OPS")]
pub struct StructOps {
    pub(crate) data: ProgramData<StructOpsLink>,
    // Record only successful loads. The same FD cannot implement another member.
    pub(crate) binding: Option<(u32, u32)>,
}

impl StructOps {
    /// The type of the program according to the kernel.
    pub const PROGRAM_TYPE: ProgramType = ProgramType::StructOps;

    /// Creates a program from a pinned entry on a bpffs.
    ///
    /// Existing links are not populated. The callback binding is unknown, so a
    /// program restored this way cannot be reused by `Ebpf::attach_struct_ops`.
    pub fn from_pin<P: AsRef<std::path::Path>>(path: P) -> Result<Self, ProgramError> {
        Ok(Self {
            data: ProgramData::from_pinned_path(path, crate::VerifierLogLevel::default())?,
            binding: None,
        })
    }

    /// Loads the program inside the kernel.
    ///
    /// Struct ops programs use `attach_btf_id` to identify the implementing
    /// struct in the kernel BTF. `member_index` identifies the callback
    /// within the kernel struct.
    pub fn load(&mut self, attach_btf_id: u32, member_index: u32) -> Result<(), ProgramError> {
        if self.data.fd.is_some() {
            return Err(ProgramError::AlreadyLoaded);
        }
        self.data.attach_btf_id = Some(attach_btf_id);
        load_program_raw(BPF_PROG_TYPE_STRUCT_OPS, Some(member_index), &mut self.data)?;
        self.binding = Some((attach_btf_id, member_index));
        Ok(())
    }
}

define_link_wrapper!(StructOpsLink, StructOpsLinkId, FdLink, FdLinkId, StructOps);

impl StructOpsLink {
    pub(crate) const fn wrap(base: FdLink) -> Self {
        Self(Some(base))
    }
}
