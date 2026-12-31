//! Network traffic control programs.

use crate::generated::bpf_attach_type;

/// Traffic control attach type.
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub enum TcAttachType {
    /// Attach to ingress.
    Ingress,
    /// Attach to egress.
    Egress,
}

impl From<TcAttachType> for bpf_attach_type {
    fn from(value: TcAttachType) -> Self {
        match value {
            TcAttachType::Ingress => Self::BPF_TCX_INGRESS,
            TcAttachType::Egress => Self::BPF_TCX_EGRESS,
        }
    }
}
