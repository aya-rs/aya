pub(crate) mod args;
mod btf_map;
mod btf_tracepoint;
mod cgroup_device;
mod cgroup_skb;
mod cgroup_sock;
mod cgroup_sock_addr;
mod cgroup_sockopt;
mod cgroup_sysctl;
mod fentry;
mod fexit;
mod flow_dissector;
mod kprobe;
mod lsm;
mod lsm_cgroup;
mod map;
mod perf_event;
mod raw_tracepoint;
mod sk_lookup;
mod sk_msg;
mod sk_reuseport;
mod sk_skb;
mod sock_ops;
mod socket_filter;
mod tc;
mod tracepoint;
mod uprobe;
mod xdp;

use btf_map::BtfMap;
use btf_tracepoint::BtfTracePoint;
use cgroup_device::CgroupDevice;
use cgroup_skb::CgroupSkb;
use cgroup_sock::CgroupSock;
use cgroup_sock_addr::CgroupSockAddr;
use cgroup_sockopt::CgroupSockopt;
use cgroup_sysctl::CgroupSysctl;
use fentry::FEntry;
use fexit::FExit;
use flow_dissector::FlowDissector;
use kprobe::{KProbe, KProbeKind};
use lsm::Lsm;
use lsm_cgroup::LsmCgroup;
use map::Map;
use perf_event::PerfEvent;
use proc_macro::TokenStream;
use raw_tracepoint::RawTracePoint;
use sk_lookup::SkLookup;
use sk_msg::SkMsg;
use sk_reuseport::SkReuseport;
use sk_skb::{SkSkb, SkSkbKind};
use sock_ops::SockOps;
use socket_filter::SocketFilter;
use tc::SchedClassifier;
use tracepoint::TracePoint;
use uprobe::{UProbe, UProbeKind};
use xdp::Xdp;

/// Declares a BTF map in the `.maps` section.
///
/// `name = "..."` overrides the exported map name. `pin_by_name` requests
/// automatic pinning and reuse by the loader, and changes the static's type
/// to `aya_ebpf::btf_maps::Pinned<OriginalType>`.
#[proc_macro_attribute]
pub fn btf_map(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match BtfMap::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn map(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match Map::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a [`KProbe`] eBPF program that runs on entry to a kernel
/// function.
///
/// For a probe that runs when the function returns, use [`macro@kretprobe`].
///
/// # Arguments
///
/// All arguments are optional.
///
/// - `function = "name"`: a nonempty kernel function name containing only ASCII
///   letters, digits, `_`, and `.`. With `multi`, `*` and `?` are also allowed.
/// - `offset = "N"`: a byte offset from the function, written as a decimal
///   `u32` string. Write `function = "foo", offset = "8"` for `foo+8`.
///   Requires `function` and cannot be combined with `multi`.
/// - `multi`: enables native multi-kprobe attachment.
///
/// The macro encodes `function` and `offset` in the compiled eBPF object's
/// ELF section name for loaders that support automatic attachment. Aya does
/// not use these arguments to select the target function or offset; specify
/// them when calling `aya::programs::KProbe::attach` in userspace.
///
/// # Examples
///
/// With Aya, use `#[kprobe]` and select the target in userspace:
///
/// ```no_run
/// use aya_ebpf::{macros::kprobe, programs::ProbeContext};
///
/// #[kprobe]
/// pub fn observe(_ctx: ProbeContext) -> u32 {
///     0
/// }
/// ```
///
/// Load the program and attach it to `vfs_read`:
///
/// ```ignore
/// let program: &mut aya::programs::KProbe =
///     bpf.program_mut("observe").unwrap().try_into()?;
///
/// program.load()?;
/// program.attach([c"vfs_read"])?;
/// ```
///
/// # Native multi-kprobe attachment
///
/// Add `multi` to attach to multiple kernel functions through one native link:
///
/// ```no_run
/// use aya_ebpf::{macros::kprobe, programs::ProbeContext};
///
/// #[kprobe(multi)]
/// pub fn observe(_ctx: ProbeContext) -> u32 {
///     0
/// }
/// ```
///
/// Pass the target functions explicitly to `KProbe::attach` in userspace:
///
/// ```ignore
/// let program: &mut aya::programs::KProbe =
///     bpf.program_mut("observe").unwrap().try_into()?;
///
/// program.load()?;
/// program.attach([c"vfs_read", c"vfs_write"])?;
/// ```
///
/// With `multi`, `function` can be a glob pattern, as in
/// `#[kprobe(multi, function = "vfs_*")]`. During automatic attachment, libbpf
/// expands the pattern. `*` matches zero or more characters and `?` matches
/// exactly one. Aya requires explicit function names in `KProbe::attach`.
///
/// `multi` cannot be combined with `offset`, even `offset = "0"`, or an
/// offset in `function`, such as `function = "vfs_read+8"`.
///
/// [`KProbe`]: ../aya/programs/kprobe/struct.KProbe.html
#[proc_macro_attribute]
pub fn kprobe(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match KProbe::parse(KProbeKind::KProbe, attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a [`KProbe`] eBPF program that runs when a kernel function
/// returns.
///
/// The `function` and `multi` arguments work as in [`macro@kprobe`].
/// This macro rejects `offset`, including `offset = "0"`.
///
/// In userspace, load and attach it with [`KProbe`] as shown in the
/// [`kprobe` examples].
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::kretprobe, programs::RetProbeContext};
///
/// #[kretprobe]
/// pub fn observe(_ctx: RetProbeContext) -> u32 {
///     0
/// }
/// ```
///
/// Use `#[kretprobe(multi)]` for native multi-kprobe attachment. See the
/// [`kprobe` multi example] for attaching to an explicit list of functions
/// from Aya.
///
/// [`KProbe`]: ../aya/programs/kprobe/struct.KProbe.html
/// [`kprobe` examples]: macro@kprobe#examples
/// [`kprobe` multi example]: macro@kprobe#native-multi-kprobe-attachment
#[proc_macro_attribute]
pub fn kretprobe(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match KProbe::parse(KProbeKind::KRetProbe, attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn uprobe(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match UProbe::parse(UProbeKind::UProbe, attrs.into(), item.into()) {
        Ok(prog) => match prog.expand() {
            Ok(tokens) => tokens,
            Err(err) => err.into_compile_error(),
        },
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn uretprobe(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match UProbe::parse(UProbeKind::URetProbe, attrs.into(), item.into()) {
        Ok(prog) => match prog.expand() {
            Ok(tokens) => tokens,
            Err(err) => err.into_compile_error(),
        },
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn sock_ops(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SockOps::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn sk_msg(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SkMsg::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an eBPF XDP program that can be attached to a network interface.
///
/// On some NIC drivers, XDP probes are compatible with jumbo frames through the use of
/// multi-buffer packets. Programs can opt-in this support by passing the `frags` argument.
///
/// Use `#[xdp(cpumap)]` for a program chained through a CPU map or `#[xdp(devmap)]` for one chained
/// through a device map. These flags are mutually exclusive. Either can be combined with `frags`,
/// for example `#[xdp(frags, cpumap)]`.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.8.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{bindings::xdp_action::XDP_PASS, macros::xdp, programs::XdpContext};
///
/// #[xdp(frags)]
/// pub fn xdp(ctx: XdpContext) -> u32 {
///     XDP_PASS
/// }
/// ```
#[proc_macro_attribute]
pub fn xdp(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match Xdp::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn classifier(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SchedClassifier::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn cgroup_sysctl(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupSysctl::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn cgroup_sockopt(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupSockopt::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn cgroup_skb(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupSkb::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a [`CgroupSockAddr`] eBPF program.
///
/// [`CgroupSockAddr`] programs can be used to inspect or modify socket addresses passed to
/// various syscalls within a [cgroup]. The `attach_type` argument specifies a place to attach
/// the eBPF program to. See [`CgroupSockAddrAttachType`] for more details.
///
/// [cgroup]: https://man7.org/linux/man-pages/man7/cgroups.7.html
/// [`CgroupSockAddrAttachType`]: ../aya/programs/cgroup_sock_addr/enum.CgroupSockAddrAttachType.html
/// [`CgroupSockAddr`]: ../aya/programs/cgroup_sock_addr/struct.CgroupSockAddr.html
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.17.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::cgroup_sock_addr, programs::SockAddrContext};
///
/// #[cgroup_sock_addr(connect4)]
/// pub fn connect4(ctx: SockAddrContext) -> i32 {
///     match try_connect4(ctx) {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// fn try_connect4(ctx: SockAddrContext) -> Result<i32, i32> {
///     Ok(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn cgroup_sock_addr(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupSockAddr::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}
#[proc_macro_attribute]
pub fn cgroup_sock(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupSock::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn tracepoint(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match TracePoint::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

#[proc_macro_attribute]
pub fn perf_event(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match PerfEvent::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a raw tracepoint eBPF program that can be attached at a
/// pre-defined kernel trace point.
///
/// The kernel provides a set of pre-defined trace points that eBPF programs can
/// be attached to. See `/sys/kernel/debug/tracing/events` for a list of which
/// events can be traced.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.7.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::raw_tracepoint, programs::RawTracePointContext};
///
/// #[raw_tracepoint(tracepoint = "sys_enter")]
/// pub fn sys_enter(ctx: RawTracePointContext) -> i32 {
///     match unsafe { try_sys_enter(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_sys_enter(_ctx: RawTracePointContext) -> Result<i32, i32> {
///     Ok(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn raw_tracepoint(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match RawTracePoint::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an LSM program that can be attached to Linux LSM hooks.
/// Used to implement security policy and audit logging.
///
/// The hook name is the first argument to the macro.
/// You may also provide `sleepable` to mark the program as sleepable.
/// Arguments should be comma separated.
///
/// LSM probes can be attached to the kernel's security hooks to implement mandatory
/// access control policy and security auditing.
///
/// LSM probes require a kernel compiled with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`.
/// In order for the probes to fire, you also need the BPF LSM to be enabled through your
/// kernel's boot parameters (like `lsm=lockdown,yama,bpf`).
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 5.7.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::lsm, programs::LsmContext};
///
/// #[lsm(hook = "file_open")]
/// pub fn file_open(ctx: LsmContext) -> i32 {
///     match unsafe { try_file_open(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_file_open(_ctx: LsmContext) -> Result<i32, i32> {
///     Ok(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn lsm(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match Lsm::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an LSM program that can be attached to cgroups.
/// This program will only trigger for workloads in the attached cgroups.
/// Used to implement security policy and audit logging.
///
/// The hook name is the first and only argument to the macro.
///
/// LSM probes can be attached to the kernel's security hooks to implement mandatory
/// access control policy and security auditing.
///
/// LSM probes require a kernel compiled with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`.
/// In order for the probes to fire, you also need the BPF LSM to be enabled through your
/// kernel's boot parameters (like `lsm=lockdown,yama,bpf`).
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 6.0.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::lsm_cgroup, programs::LsmContext};
///
/// #[lsm_cgroup(hook = "file_open")]
/// pub fn file_open(ctx: LsmContext) -> i32 {
///     match unsafe { try_file_open(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_file_open(_ctx: LsmContext) -> Result<i32, i32> {
///     Err(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn lsm_cgroup(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match LsmCgroup::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a [BTF-enabled raw tracepoint][1] eBPF program that can be attached at
/// a pre-defined kernel trace point.
///
/// The kernel provides a set of pre-defined trace points that eBPF programs can
/// be attached to. See `/sys/kernel/debug/tracing/events` for a list of which
/// events can be traced.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 5.5.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::btf_tracepoint, programs::BtfTracePointContext};
///
/// #[btf_tracepoint(function = "sched_process_fork")]
/// pub fn sched_process_fork(ctx: BtfTracePointContext) -> u32 {
///     match unsafe { try_sched_process_fork(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_sched_process_fork(_ctx: BtfTracePointContext) -> Result<u32, u32> {
///     Ok(0)
/// }
/// ```
///
/// [1]: https://github.com/torvalds/linux/commit/9e15db661
#[proc_macro_attribute]
pub fn btf_tracepoint(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match BtfTracePoint::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a `SK_SKB` Stream Parser eBPF program that can be attached
/// to a `SockMap`.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.14
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::stream_parser, programs::SkBuffContext};
///
///
///#[stream_parser]
///fn stream_parser(ctx: SkBuffContext) -> u32 {
///    match try_stream_parser(ctx) {
///        Ok(ret) => ret,
///        Err(ret) => ret,
///    }
///}
///
///fn try_stream_parser(ctx: SkBuffContext) -> Result<u32, u32> {
///    Ok(ctx.len())
///}
/// ```
#[proc_macro_attribute]
pub fn stream_parser(attrs: TokenStream, item: TokenStream) -> TokenStream {
    sk_skb(SkSkbKind::StreamParser, attrs, item)
}

/// Marks a function as a `SK_SKB` Stream Verdict eBPF program that can be attached
/// to a `SockMap`.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.14
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::stream_verdict, programs::SkBuffContext, bindings::sk_action};
///
///
///#[stream_verdict]
///fn stream_verdict(ctx: SkBuffContext) -> u32 {
///    match try_stream_verdict(ctx) {
///        Ok(ret) => ret,
///        Err(ret) => ret,
///    }
///}
///
///fn try_stream_verdict(_ctx: SkBuffContext) -> Result<u32, u32> {
///    Ok(sk_action::SK_PASS)
///}
/// ```
#[proc_macro_attribute]
pub fn stream_verdict(attrs: TokenStream, item: TokenStream) -> TokenStream {
    sk_skb(SkSkbKind::StreamVerdict, attrs, item)
}

fn sk_skb(kind: SkSkbKind, attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SkSkb::parse(kind, attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a eBPF Socket Filter program that can be attached to
/// a socket.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 3.19
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::socket_filter, programs::SkBuffContext};
///
/// #[socket_filter]
/// pub fn accept_all(_ctx: SkBuffContext) -> i64 {
///     0
/// }
/// ```
#[proc_macro_attribute]
pub fn socket_filter(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SocketFilter::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a fentry eBPF program that can be attached to almost
/// any function inside the kernel.
///
/// The difference between fentry and kprobe is that fexit has practically zero
/// overhead to call before kernel function. fentry programs can be also
/// attached to other eBPF programs.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 5.5.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::fentry, programs::FEntryContext};
/// # #[expect(non_camel_case_types)]
/// # type filename = u32;
/// # #[expect(non_camel_case_types)]
/// # type path = u32;
///
/// #[fentry(function = "filename_lookup")]
/// fn filename_lookup(ctx: FEntryContext) -> i32 {
///     match unsafe { try_filename_lookup(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_filename_lookup(ctx: FEntryContext) -> Result<i32, i32> {
///     let _f: *const filename = ctx.arg(1);
///     let _p: *const path = ctx.arg(3);
///
///     Ok(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn fentry(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match FEntry::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a fexit eBPF program that can be attached to almost
/// any function inside the kernel.
///
/// The difference between fexit and kretprobe is that fexit has practically
/// zero overhead to call after the kernel function returns. Fexit programs can
/// access arguments, can access the return value with `FExitContext::ret`, and
/// can also be attached to other eBPF programs.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use fexit programs is 5.5. Accessing
/// the return value with `FExitContext::ret` requires Linux 5.17 or later.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{cty::c_int, macros::fexit, programs::FExitContext};
/// # #[expect(non_camel_case_types)]
/// # type filename = u32;
/// # #[expect(non_camel_case_types)]
/// # type path = u32;
///
/// #[fexit(function = "filename_lookup")]
/// fn filename_lookup(ctx: FExitContext) -> i32 {
///     match unsafe { try_filename_lookup(ctx) } {
///         Ok(ret) => ret,
///         Err(ret) => ret,
///     }
/// }
///
/// unsafe fn try_filename_lookup(ctx: FExitContext) -> Result<i32, i32> {
///     let _f: *const filename = ctx.arg(1);
///     let _p: *const path = ctx.arg(3);
///     let _retval: c_int = ctx.ret()?;
///
///     Ok(0)
/// }
/// ```
#[proc_macro_attribute]
pub fn fexit(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match FExit::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an eBPF Flow Dissector program.
///
/// Flow dissector is a program type that parses metadata out of the packets.
///
/// BPF flow dissectors can be attached per network namespace. These programs
/// are given a packet and expected to populate the fields of
/// `FlowDissectorContext::flow_keys`. The return code of the BPF program is
/// either [`BPF_OK`] to indicate successful dissection, [`BPF_DROP`] to
/// indicate parsing error, or [`BPF_FLOW_DISSECTOR_CONTINUE`] to indicate that
/// no custom dissection was performed, and fallback to standard dissector is
/// requested.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.20.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{bindings::bpf_ret_code, macros::flow_dissector, programs::FlowDissectorContext};
///
/// #[flow_dissector]
/// pub fn dissect(_ctx: FlowDissectorContext) -> u32 {
///     // TODO: do something useful here.
///     bpf_ret_code::BPF_FLOW_DISSECTOR_CONTINUE
/// }
/// ```
///
/// [`FlowDissectorContext::flow_keys`]: ../aya_ebpf/programs/flow_dissector/struct.FlowDissectorContext.html#method.flow_keys
/// [`BPF_OK`]: ../aya_ebpf/bindings/bpf_ret_code/constant.bpf_ok
/// [`BPF_DROP`]: ../aya_ebpf/bindings/bpf_ret_code/constant.bpf_drop
/// [`BPF_FLOW_DISSECTOR_CONTINUE`]: ../aya_ebpf/bindings/bpf_ret_code/constant.bpf_flow_dissector_continue
#[proc_macro_attribute]
pub fn flow_dissector(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match FlowDissector::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an eBPF Socket Lookup program that can be attached to
/// a network namespace.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 5.9
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{macros::sk_lookup, programs::SkLookupContext};
///
/// #[sk_lookup]
/// pub fn accept_all(_ctx: SkLookupContext) -> u32 {
///     // use sk_assign to redirect
///     0
/// }
/// ```
#[proc_macro_attribute]
pub fn sk_lookup(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SkLookup::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as an eBPF Socket Reuseport program that can be attached to
/// a socket with `SO_REUSEPORT` set.
///
/// Pass `migrate` to generate a `sk_reuseport/migrate` program section. These
/// programs use the `BPF_SK_REUSEPORT_SELECT_OR_MIGRATE` attach type, so the
/// kernel may invoke them both for normal reuseport selection and for
/// listener-close migration paths. The `migrate` section and
/// [`SkReuseportContext::sk`](../aya_ebpf/programs/struct.SkReuseportContext.html#method.sk) /
/// [`SkReuseportContext::migrating_sk`](../aya_ebpf/programs/struct.SkReuseportContext.html#method.migrating_sk)
/// accessors require Linux 5.14 or later.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.19.
///
/// # Examples
///
/// Basic usage allowing kernel to handle socket selection:
///
/// ```no_run
/// use aya_ebpf::{
///     bindings::sk_action::SK_PASS,
///     macros::sk_reuseport,
///     programs::SkReuseportContext,
/// };
///
/// #[sk_reuseport]
/// pub fn select_socket(_ctx: SkReuseportContext) -> u32 {
///     SK_PASS
/// }
/// ```
///
/// Advanced usage with explicit socket selection:
///
/// ```no_run
/// use aya_ebpf::{
///     bindings::sk_action::{SK_DROP, SK_PASS},
///     macros::{sk_reuseport, map},
///     maps::ReusePortSockArray,
///     programs::SkReuseportContext,
/// };
///
/// const IPPROTO_TCP: u32 = 6;
/// const SOCKET_COUNT: u32 = 4;
///
/// #[map(name = "SOCKETS")]
/// // Userspace must populate this map with sockets from the same `SO_REUSEPORT`
/// // group before the program calls `select_reuseport()`.
/// static SOCKETS: ReusePortSockArray = ReusePortSockArray::with_max_entries(SOCKET_COUNT, 0);
///
/// #[sk_reuseport]
/// pub fn load_balance(ctx: SkReuseportContext) -> u32 {
///     if ctx.ip_protocol() != IPPROTO_TCP {
///         return SK_PASS;
///     }
///
///     let socket_idx = ctx.hash() % SOCKET_COUNT;
///     match SOCKETS.select_reuseport(&ctx, socket_idx) {
///         Ok(()) => SK_PASS,
///         Err(_) => SK_DROP,
///     }
/// }
/// ```
///
/// Declaring a migrate-capable program:
///
/// ```no_run
/// use aya_ebpf::{
///     bindings::sk_action::SK_PASS,
///     macros::sk_reuseport,
///     programs::SkReuseportContext,
/// };
///
/// // Linux 5.14+ only.
/// #[sk_reuseport(migrate)]
/// pub fn select_or_migrate(ctx: SkReuseportContext) -> u32 {
///     if ctx.migrating_sk().is_some() {
///         // Handle listener-close migration.
///     }
///
///     SK_PASS
/// }
/// ```
#[proc_macro_attribute]
pub fn sk_reuseport(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match SkReuseport::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}

/// Marks a function as a cgroup device eBPF program that can be attached to a
/// cgroup.
///
/// # Minimum kernel version
///
/// The minimum kernel version required to use this feature is 4.15.
///
/// # Examples
///
/// ```no_run
/// use aya_ebpf::{
///     macros::cgroup_device,
///     programs::DeviceContext,
/// };
///
/// #[cgroup_device]
/// pub fn cgroup_dev(ctx: DeviceContext) -> i32 {
///     // Reject all device access
///     0
/// }
/// ```
#[proc_macro_attribute]
pub fn cgroup_device(attrs: TokenStream, item: TokenStream) -> TokenStream {
    match CgroupDevice::parse(attrs.into(), item.into()) {
        Ok(prog) => prog.expand(),
        Err(err) => err.into_compile_error(),
    }
    .into()
}
