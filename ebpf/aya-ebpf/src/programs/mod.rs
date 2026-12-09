/// Implements accessors for a socket's addresses and ports, which
/// `bpf_sock_ops` and `sk_msg_md` expose under the same names.
macro_rules! impl_sock_addrs {
    ($ty:ty, $field:ident) => {
        impl $ty {
            /// Returns the address family, as an `AF_*` value.
            pub fn family(&self) -> u32 {
                unsafe { (*self.$field).family }
            }

            /// Returns the remote IPv4 address, in network byte order.
            pub fn remote_ip4(&self) -> u32 {
                unsafe { (*self.$field).remote_ip4 }
            }

            /// Returns the local IPv4 address, in network byte order.
            pub fn local_ip4(&self) -> u32 {
                unsafe { (*self.$field).local_ip4 }
            }

            /// Returns the remote IPv6 address, in network byte order.
            pub fn remote_ip6(&self) -> [u32; 4] {
                unsafe { (*self.$field).remote_ip6 }
            }

            /// Returns the local IPv6 address, in network byte order.
            pub fn local_ip6(&self) -> [u32; 4] {
                unsafe { (*self.$field).local_ip6 }
            }

            /// Returns the local port, in host byte order.
            pub fn local_port(&self) -> u32 {
                unsafe { (*self.$field).local_port }
            }

            /// Returns the remote port, in network byte order.
            pub fn remote_port(&self) -> u32 {
                unsafe { (*self.$field).remote_port }
            }
        }
    };
}
use impl_sock_addrs;

pub mod device;
pub mod fentry;
pub mod fexit;
pub mod flow_dissector;
pub mod lsm;
pub mod perf_event;
pub mod probe;
pub mod raw_tracepoint;
pub mod retprobe;
pub mod sk_buff;
pub mod sk_lookup;
pub mod sk_msg;
pub mod sk_reuseport;
pub mod sock;
pub mod sock_addr;
pub mod sock_ops;
pub mod sockopt;
pub mod sysctl;
pub mod tc;
pub mod tp_btf;
pub mod tracepoint;
pub mod tracing;
pub mod xdp;

pub use device::DeviceContext;
pub use fentry::FEntryContext;
pub use fexit::FExitContext;
pub use flow_dissector::FlowDissectorContext;
pub use lsm::LsmContext;
pub use perf_event::PerfEventContext;
pub use probe::ProbeContext;
pub use raw_tracepoint::RawTracePointContext;
pub use retprobe::RetProbeContext;
pub use sk_buff::SkBuffContext;
pub use sk_lookup::SkLookupContext;
pub use sk_msg::SkMsgContext;
pub use sk_reuseport::SkReuseportContext;
pub use sock::SockContext;
pub use sock_addr::SockAddrContext;
pub use sock_ops::SockOpsContext;
pub use sockopt::SockoptContext;
pub use sysctl::SysctlContext;
pub use tc::TcContext;
pub use tp_btf::BtfTracePointContext;
pub use tracepoint::TracePointContext;
pub use xdp::XdpContext;
