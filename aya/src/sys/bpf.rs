use std::{
    cmp,
    ffi::{CStr, CString, c_char},
    fmt, io, iter,
    mem::{self, MaybeUninit},
    num::NonZeroU32,
    os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, RawFd},
    path::PathBuf,
    ptr,
};

use assert_matches::assert_matches;
use aya_obj::{
    EbpfSectionKind, VerifierLog,
    btf::{
        BtfEnum64, BtfParam, BtfType, DataSec, DataSecEntry, DeclTag, Enum64, Float, Func,
        FuncLinkage, FuncProto, FuncSecInfo, Int, IntEncoding, LineSecInfo, Ptr, TypeTag, Var,
        VarLinkage,
    },
    generated::{
        BPF_ALU64, BPF_DW, BPF_EXIT, BPF_F_KPROBE_MULTI_RETURN, BPF_F_REPLACE,
        BPF_F_TEST_RUN_ON_CPU, BPF_F_UPROBE_MULTI_RETURN, BPF_F_XDP_DEV_BOUND_ONLY, BPF_IMM,
        BPF_JMP, BPF_K, BPF_LD, BPF_MEM, BPF_MOV, BPF_PSEUDO_MAP_VALUE, BPF_ST, bpf_attach_type,
        bpf_attr, bpf_attr__bindgen_ty_7, bpf_btf_info, bpf_cmd, bpf_insn, bpf_link_info,
        bpf_map_info, bpf_map_type, bpf_prog_info, bpf_prog_type, bpf_stats_type,
    },
    maps::{LegacyMap, bpf_map_def},
};
use libc::{
    E2BIG, EBADF, EFAULT, EINVAL, ENOENT, ENOMEM, ENOSPC, EOPNOTSUPP, EPERM, RLIM_INFINITY,
    RLIMIT_MEMLOCK, getrlimit, rlim_t, rlimit, setrlimit,
};
use log::warn;

use crate::{
    Btf, Pod, TestRunAttrs, VerifierLogLevel,
    maps::{MapData, PerCpuValues},
    pin::PinnedObjectError,
    programs::{
        LsmAttachType, ProgramType, RawTracePointRunOptions, RawTracePointTestRunResult,
        TestRunOptions, TestRunResult, links::LinkRef,
    },
    sys::{Syscall, SyscallError, UProbeMultiFeature, syscall},
    util::KernelVersion,
};

pub(crate) fn bpf_create_iter(link_fd: BorrowedFd<'_>) -> io::Result<crate::MockableFd> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.iter_create };
    u.link_fd = link_fd.as_raw_fd() as u32;

    // SAFETY: BPF_ITER_CREATE returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_ITER_CREATE, &mut attr) }
}

pub(crate) fn bpf_create_map(
    name: &CStr,
    def: &aya_obj::Map,
    btf_fd: Option<BorrowedFd<'_>>,
    inner_map_fd: Option<BorrowedFd<'_>>,
) -> io::Result<crate::MockableFd> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_1 };
    u.map_type = def.map_type();
    u.key_size = def.key_size();
    u.value_size = def.value_size();
    u.max_entries = def.max_entries();
    u.map_flags = def.map_flags();
    u.map_extra = def.map_extra();

    // For map-of-maps types, set the inner_map_fd.
    if let Some(inner_fd) = inner_map_fd {
        u.inner_map_fd = inner_fd.as_raw_fd() as u32;
    }

    // Type IDs are meaningful only with a loaded BTF descriptor. Descriptor
    // zero is valid, so use the presence of the descriptor to decide.
    // https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/syscall.c#L1534-L1547
    if let (aya_obj::Map::Btf(m), Some(btf_fd)) = (def, btf_fd) {
        // Mimic https://github.com/libbpf/libbpf/issues/355
        // Currently a bunch of (usually pretty specialized) BPF maps do not support
        // specifying BTF types for the key and value.
        match u.map_type.try_into() {
            Ok(
                bpf_map_type::BPF_MAP_TYPE_PERF_EVENT_ARRAY
                | bpf_map_type::BPF_MAP_TYPE_CGROUP_ARRAY
                | bpf_map_type::BPF_MAP_TYPE_STACK_TRACE
                | bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS
                | bpf_map_type::BPF_MAP_TYPE_HASH_OF_MAPS
                | bpf_map_type::BPF_MAP_TYPE_DEVMAP
                | bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH
                | bpf_map_type::BPF_MAP_TYPE_CPUMAP
                | bpf_map_type::BPF_MAP_TYPE_XSKMAP
                | bpf_map_type::BPF_MAP_TYPE_SOCKMAP
                | bpf_map_type::BPF_MAP_TYPE_SOCKHASH
                | bpf_map_type::BPF_MAP_TYPE_QUEUE
                | bpf_map_type::BPF_MAP_TYPE_STACK
                | bpf_map_type::BPF_MAP_TYPE_RINGBUF,
            ) => {
                u.btf_key_type_id = 0;
                u.btf_value_type_id = 0;
                u.btf_fd = 0;
            }
            Ok(bpf_map_type::BPF_MAP_TYPE_BLOOM_FILTER) => {
                // Bloom filters are keyless maps, so the kernel expects a void
                // key type even when a value BTF type is provided.
                u.btf_key_type_id = 0;
                u.btf_value_type_id = m.def.btf_value_type_id;
                u.btf_fd = btf_fd.as_raw_fd() as u32;
            }
            _ => {
                u.btf_key_type_id = m.def.btf_key_type_id;
                u.btf_value_type_id = m.def.btf_value_type_id;
                u.btf_fd = btf_fd.as_raw_fd() as u32;
            }
        }
    }

    // https://github.com/torvalds/linux/commit/ad5b177bd
    // The map name was added as a parameter in kernel 4.15+ so we skip adding it on
    // older kernels for compatibility
    if KernelVersion::at_least(4, 15, 0) {
        let name_bytes = name.to_bytes();
        let len = cmp::min(name_bytes.len(), u.map_name.len() - 1); // Ensure NULL termination.
        u.map_name[..len]
            .copy_from_slice(unsafe { mem::transmute::<&[u8], &[c_char]>(&name_bytes[..len]) });
    }

    bpf_map_create(&mut attr)
}

pub(crate) fn bpf_pin_object(fd: BorrowedFd<'_>, path: &CStr) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_4 };
    u.bpf_fd = fd.as_raw_fd() as u32;
    u.pathname = path.as_ptr().expose_provenance() as u64;
    unit_sys_bpf(bpf_cmd::BPF_OBJ_PIN, &mut attr)
}

/// Introduced in kernel v4.4.
pub(crate) fn bpf_get_object(path: &CStr) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_4 };
    u.pathname = path.as_ptr().expose_provenance() as u64;
    // SAFETY: BPF_OBJ_GET returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_OBJ_GET, &mut attr) }.map_err(|io_error| SyscallError {
        call: "bpf_obj_get",
        io_error,
    })
}

/// The kinds of objects that can be pinned on bpffs.
pub(crate) enum PinnedKind {
    Map,
    Program,
    Link,
}

impl PinnedKind {
    /// Checks that [`bpf_get_object`] opened an object of this kind.
    ///
    /// The kernel opens any pinned object, and only the name of the file tells
    /// which kind it is [1]. bpftool does the same [2].
    ///
    /// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/syscall.c#L3461-L3466
    /// [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/tools/bpf/bpftool/common.c#L456-L483
    pub(crate) fn check(self, fd: BorrowedFd<'_>) -> Result<(), PinnedObjectError> {
        let expected = match self {
            Self::Map => "anon_inode:bpf-map",
            Self::Program => "anon_inode:bpf-prog",
            Self::Link => "anon_inode:bpf-link",
        };
        let name = read_fd_link(fd).map_err(PinnedObjectError::ReadKind)?;
        if name.as_os_str() == expected {
            Ok(())
        } else {
            Err(PinnedObjectError::UnexpectedKind(name))
        }
    }
}

fn read_fd_link(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    cfg_select! {
        test => {
            let _: BorrowedFd<'_> = fd;
            crate::sys::TEST_FD_LINK
                .get()
                .expect("unexpected readlink")
                .map(PathBuf::from)
                .map_err(io::Error::from_raw_os_error)
        }
        // `/proc/self` would show the files of the main thread, which may not
        // share them with this one.
        _ => std::fs::read_link(format!("/proc/thread-self/fd/{}", fd.as_raw_fd())),
    }
}

pub(crate) struct EbpfLoadProgramAttrs<'a> {
    pub(crate) ty: bpf_prog_type,
    pub(crate) insns: &'a [bpf_insn],
    pub(crate) license: &'a CStr,
    pub(crate) kernel_version: u32,
    pub(crate) flags: u32,
    pub(crate) name: Option<CString>,
    pub(crate) prog_ifindex: Option<NonZeroU32>,
    pub(crate) expected_attach_type: Option<bpf_attach_type>,
    pub(crate) prog_btf_fd: Option<BorrowedFd<'a>>,
    pub(crate) func_info_rec_size: usize,
    pub(crate) func_info: FuncSecInfo,
    pub(crate) line_info_rec_size: usize,
    pub(crate) line_info: LineSecInfo,
    pub(crate) attach_btf_id: Option<u32>,
    pub(crate) attach_prog_fd: Option<BorrowedFd<'a>>,
    pub(crate) attach_btf_obj_fd: Option<BorrowedFd<'a>>,
}

pub(crate) fn bpf_load_program(
    aya_attr: &EbpfLoadProgramAttrs<'_>,
    log_buf: &mut [u8],
    verifier_log_level: VerifierLogLevel,
) -> io::Result<crate::MockableFd> {
    let EbpfLoadProgramAttrs {
        ty,
        insns,
        license,
        kernel_version,
        flags,
        name,
        prog_ifindex,
        expected_attach_type,
        prog_btf_fd,
        func_info_rec_size,
        func_info,
        line_info_rec_size,
        line_info,
        attach_btf_id,
        attach_prog_fd,
        attach_btf_obj_fd,
    } = aya_attr;
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_3 };

    if let Some(name) = name {
        let name_bytes = name.to_bytes();
        let len = cmp::min(name_bytes.len(), u.prog_name.len() - 1); // Ensure NULL termination.
        u.prog_name[..len]
            .copy_from_slice(unsafe { mem::transmute::<&[u8], &[c_char]>(&name_bytes[..len]) });
    }

    u.prog_flags = *flags;
    // BPF_PROG_LOAD skips device binding when prog_ifindex is zero.
    // https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/syscall.c#L2771-L2805
    if let Some(ifindex) = prog_ifindex {
        u.prog_ifindex = ifindex.get();
        u.prog_flags |= BPF_F_XDP_DEV_BOUND_ONLY;
    }
    u.prog_type = *ty as u32;
    if let Some(v) = expected_attach_type {
        u.expected_attach_type = *v as u32;
    }
    u.insns = insns.as_ptr().expose_provenance() as u64;
    u.insn_cnt = insns.len() as u32;
    u.license = license.as_ptr().expose_provenance() as u64;
    u.kern_version = *kernel_version;

    // these must be allocated here to ensure the slice outlives the pointer
    // so .as_ptr below won't point to garbage
    let line_info_buf = line_info.line_info_bytes();
    let func_info_buf = func_info.func_info_bytes();

    if let Some(btf_fd) = prog_btf_fd {
        u.prog_btf_fd = btf_fd.as_raw_fd() as u32;
        if *line_info_rec_size > 0 {
            u.line_info = line_info_buf.as_ptr().expose_provenance() as u64;
            u.line_info_cnt = line_info.len() as u32;
            u.line_info_rec_size = *line_info_rec_size as u32;
        }
        if *func_info_rec_size > 0 {
            u.func_info = func_info_buf.as_ptr().expose_provenance() as u64;
            u.func_info_cnt = func_info.len() as u32;
            u.func_info_rec_size = *func_info_rec_size as u32;
        }
    }
    if !log_buf.is_empty() {
        u.log_level = verifier_log_level.bits();
        u.log_buf = log_buf.as_mut_ptr().expose_provenance() as u64;
        u.log_size = log_buf.len() as u32;
    }
    if let Some(v) = attach_btf_obj_fd {
        u.__bindgen_anon_1.attach_btf_obj_fd = v.as_raw_fd() as u32;
    }
    if let Some(v) = attach_prog_fd {
        u.__bindgen_anon_1.attach_prog_fd = v.as_raw_fd() as u32;
    }

    if let Some(v) = attach_btf_id {
        u.attach_btf_id = *v;
    }
    bpf_prog_load(&mut attr)
}

fn lookup<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: Option<&K>,
    flags: u64,
    cmd: bpf_cmd,
) -> io::Result<Option<V>> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let mut value = MaybeUninit::zeroed();

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    if let Some(key) = key {
        u.key = ptr::from_ref(key).expose_provenance() as u64;
    }
    u.__bindgen_anon_1.value = ptr::from_mut(&mut value).expose_provenance() as u64;
    u.flags = flags;

    match unit_sys_bpf(cmd, &mut attr) {
        Ok(()) => Ok(Some(unsafe { value.assume_init() })),
        Err(io_error) if io_error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn bpf_map_lookup_elem<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: &K,
    flags: u64,
) -> io::Result<Option<V>> {
    lookup(fd, Some(key), flags, bpf_cmd::BPF_MAP_LOOKUP_ELEM)
}

pub(crate) fn bpf_map_lookup_and_delete_elem<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: Option<&K>,
    flags: u64,
) -> io::Result<Option<V>> {
    lookup(fd, key, flags, bpf_cmd::BPF_MAP_LOOKUP_AND_DELETE_ELEM)
}

pub(crate) fn bpf_map_lookup_elem_per_cpu<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: &K,
    flags: u64,
) -> io::Result<Option<PerCpuValues<V>>> {
    let mut mem = PerCpuValues::<V>::alloc_kernel_mem()?;
    match bpf_map_lookup_elem_ptr(fd, Some(key), mem.as_mut_ptr(), flags) {
        Ok(v) => Ok(v.map(|()| unsafe { PerCpuValues::from_kernel_mem(mem) })),
        Err(io_error) if io_error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn bpf_map_lookup_elem_ptr<K: Pod, V>(
    fd: BorrowedFd<'_>,
    key: Option<&K>,
    value: *mut V,
    flags: u64,
) -> io::Result<Option<()>> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    if let Some(key) = key {
        u.key = ptr::from_ref(key).expose_provenance() as u64;
    }
    u.__bindgen_anon_1.value = value.expose_provenance() as u64;
    u.flags = flags;

    match unit_sys_bpf(bpf_cmd::BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(()) => Ok(Some(())),
        Err(io_error) if io_error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn bpf_map_peek_elem<V: Pod>(
    fd: BorrowedFd<'_>,
    value: &V,
    flags: u64,
) -> io::Result<Option<()>> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    u.__bindgen_anon_1.value = ptr::from_ref(value).expose_provenance() as u64;
    u.flags = flags;

    match unit_sys_bpf(bpf_cmd::BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(()) => Ok(Some(())),
        Err(io_error) if io_error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn bpf_map_update_elem<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: Option<&K>,
    value: &V,
    flags: u64,
) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    if let Some(key) = key {
        u.key = ptr::from_ref(key).expose_provenance() as u64;
    }
    u.__bindgen_anon_1.value = ptr::from_ref(value).expose_provenance() as u64;
    u.flags = flags;

    unit_sys_bpf(bpf_cmd::BPF_MAP_UPDATE_ELEM, &mut attr)
}

pub(crate) fn bpf_map_push_elem<V: Pod>(
    fd: BorrowedFd<'_>,
    value: &V,
    flags: u64,
) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    u.__bindgen_anon_1.value = ptr::from_ref(value).expose_provenance() as u64;
    u.flags = flags;

    unit_sys_bpf(bpf_cmd::BPF_MAP_UPDATE_ELEM, &mut attr)
}

pub(crate) fn bpf_map_update_elem_ptr<K, V>(
    fd: BorrowedFd<'_>,
    key: *const K,
    value: *mut V,
    flags: u64,
) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    u.key = key.expose_provenance() as u64;
    u.__bindgen_anon_1.value = value.expose_provenance() as u64;
    u.flags = flags;

    unit_sys_bpf(bpf_cmd::BPF_MAP_UPDATE_ELEM, &mut attr)
}

pub(crate) fn bpf_map_update_elem_per_cpu<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    key: &K,
    values: &PerCpuValues<V>,
    flags: u64,
) -> io::Result<()> {
    let mut mem = values.build_kernel_mem()?;
    bpf_map_update_elem_ptr(fd, key, mem.as_mut_ptr(), flags)
}

pub(crate) fn bpf_map_delete_elem<K: Pod>(fd: BorrowedFd<'_>, key: &K) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    u.key = ptr::from_ref(key).expose_provenance() as u64;

    unit_sys_bpf(bpf_cmd::BPF_MAP_DELETE_ELEM, &mut attr)
}

pub(crate) fn bpf_map_get_next_key<K: Pod>(
    fd: BorrowedFd<'_>,
    key: Option<&K>,
) -> io::Result<Option<K>> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let mut next_key = MaybeUninit::uninit();

    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    if let Some(key) = key {
        u.key = ptr::from_ref(key).expose_provenance() as u64;
    }
    u.__bindgen_anon_1.next_key = ptr::from_mut(&mut next_key).expose_provenance() as u64;

    match unit_sys_bpf(bpf_cmd::BPF_MAP_GET_NEXT_KEY, &mut attr) {
        Ok(()) => Ok(Some(unsafe { next_key.assume_init() })),
        Err(io_error) if io_error.raw_os_error() == Some(ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

// since kernel 5.2
pub(crate) fn bpf_map_freeze(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_2 };
    u.map_fd = fd.as_raw_fd() as u32;
    unit_sys_bpf(bpf_cmd::BPF_MAP_FREEZE, &mut attr)
}

pub(crate) enum LinkTarget<'f> {
    Fd(BorrowedFd<'f>),
    IfIndex(NonZeroU32),
    Iter,
    None,
}

// Models https://github.com/torvalds/linux/blob/2144da255/include/uapi/linux/bpf.h#L1724-L1782.
pub(crate) enum BpfLinkCreateArgs<'a> {
    TargetBtfId(u32),
    // since kernel 5.15
    PerfEvent {
        bpf_cookie: u64,
    },
    // since kernel 5.18
    KProbeMulti {
        // The kernel's copy_user_syms() reads each address as an unsigned long [1].
        // Use u64 entries so 32-bit userspace matches the 64-bit kernel's layout.
        //
        // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L2313-L2334
        symbols: &'a [u64],
        cookies: Option<&'a [u64]>,
        flags: u32,
    },
    // since kernel 6.6
    Tcx(&'a LinkRef),
    // since kernel 6.6
    UProbeMulti {
        path: &'a CStr,
        offsets: &'a [u64],
        ref_ctr_offsets: Option<&'a [u64]>,
        cookies: Option<&'a [u64]>,
        pid: u32,
        flags: u32,
    },
}

fn multi_probe_count(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

// since kernel 5.7
pub(crate) fn bpf_link_create(
    prog_fd: BorrowedFd<'_>,
    target: LinkTarget<'_>,
    attach_type: impl Into<bpf_attach_type>,
    flags: u32,
    args: Option<BpfLinkCreateArgs<'_>>,
) -> io::Result<crate::MockableFd> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.link_create.__bindgen_anon_1.prog_fd = prog_fd.as_raw_fd() as u32;

    match target {
        LinkTarget::Fd(fd) => {
            attr.link_create.__bindgen_anon_2.target_fd = fd.as_raw_fd() as u32;
        }
        LinkTarget::IfIndex(ifindex) => {
            attr.link_create.__bindgen_anon_2.target_ifindex = ifindex.get();
        }
        // When attaching to an iterator program, no target FD is needed. In
        // fact, the kernel explicitly rejects non-zero target FDs for
        // iterators:
        // https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/bpf_iter.c#L517-L518
        LinkTarget::Iter | LinkTarget::None => {}
    }
    attr.link_create.attach_type = attach_type.into() as u32;
    attr.link_create.flags = flags;

    if let Some(args) = args {
        match args {
            BpfLinkCreateArgs::TargetBtfId(btf_id) => {
                attr.link_create.__bindgen_anon_3.target_btf_id = btf_id;
            }
            BpfLinkCreateArgs::PerfEvent { bpf_cookie } => {
                attr.link_create.__bindgen_anon_3.perf_event.bpf_cookie = bpf_cookie;
            }
            BpfLinkCreateArgs::KProbeMulti {
                symbols,
                cookies,
                flags,
            } => {
                let multi = unsafe { &mut attr.link_create.__bindgen_anon_3.kprobe_multi };
                multi.syms = symbols.as_ptr().expose_provenance() as u64;
                multi.cnt = multi_probe_count(symbols.len())?;
                multi.cookies =
                    cookies.map_or_default(|slice| slice.as_ptr().expose_provenance() as u64);
                multi.flags = flags;
            }
            BpfLinkCreateArgs::Tcx(link_ref) => match link_ref {
                LinkRef::Fd(fd) => {
                    attr.link_create
                        .__bindgen_anon_3
                        .tcx
                        .__bindgen_anon_1
                        .relative_fd = fd.as_raw_fd() as u32;
                }
                LinkRef::Id(id) => unsafe {
                    id.clone_into(
                        &mut attr
                            .link_create
                            .__bindgen_anon_3
                            .tcx
                            .__bindgen_anon_1
                            .relative_id,
                    );
                },
            },
            BpfLinkCreateArgs::UProbeMulti {
                path,
                offsets,
                ref_ctr_offsets,
                cookies,
                pid,
                flags,
            } => {
                let multi = unsafe { &mut attr.link_create.__bindgen_anon_3.uprobe_multi };
                multi.path = path.as_ptr().expose_provenance() as u64;
                multi.offsets = offsets.as_ptr().expose_provenance() as u64;
                multi.cnt = multi_probe_count(offsets.len())?;
                multi.flags = flags;
                multi.pid = pid;
                multi.ref_ctr_offsets = ref_ctr_offsets
                    .map_or_default(|slice| slice.as_ptr().expose_provenance() as u64);
                multi.cookies =
                    cookies.map_or_default(|slice| slice.as_ptr().expose_provenance() as u64);
            }
        }
    }

    // Cgroup storage allocation can report memlock failures as ENOMEM:
    // https://github.com/torvalds/linux/blob/b15dc4170/kernel/bpf/cgroup.c#L475-L477
    //
    // SAFETY: BPF_LINK_CREATE returns a new file descriptor.
    with_raised_rlimit_retry(
        || unsafe { fd_sys_bpf(bpf_cmd::BPF_LINK_CREATE, &mut attr) },
        &[EPERM, ENOMEM],
    )
}

pub(crate) fn bpf_link_create_kprobe_multi(
    prog_fd: BorrowedFd<'_>,
    symbols: &[u64],
    cookies: Option<&[u64]>,
    retprobe: bool,
) -> io::Result<crate::MockableFd> {
    let args = BpfLinkCreateArgs::KProbeMulti {
        symbols,
        cookies,
        flags: if retprobe {
            BPF_F_KPROBE_MULTI_RETURN
        } else {
            0
        },
    };
    bpf_link_create(
        prog_fd,
        LinkTarget::None,
        bpf_attach_type::BPF_TRACE_KPROBE_MULTI,
        0,
        Some(args),
    )
}

pub(crate) fn bpf_link_create_uprobe_multi(
    prog_fd: BorrowedFd<'_>,
    path: &CStr,
    offsets: &[u64],
    ref_ctr_offsets: Option<&[u64]>,
    cookies: Option<&[u64]>,
    pid: u32,
    retprobe: bool,
) -> io::Result<crate::MockableFd> {
    let args = BpfLinkCreateArgs::UProbeMulti {
        path,
        offsets,
        ref_ctr_offsets,
        cookies,
        pid,
        flags: if retprobe {
            BPF_F_UPROBE_MULTI_RETURN
        } else {
            0
        },
    };
    bpf_link_create(
        prog_fd,
        LinkTarget::None,
        bpf_attach_type::BPF_TRACE_UPROBE_MULTI,
        0,
        Some(args),
    )
}

// since kernel 5.7
pub(crate) fn bpf_link_update(
    link_fd: BorrowedFd<'_>,
    new_prog_fd: BorrowedFd<'_>,
    old_prog_fd: Option<RawFd>,
    flags: u32,
) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.link_update.link_fd = link_fd.as_raw_fd() as u32;
    attr.link_update.__bindgen_anon_1.new_prog_fd = new_prog_fd.as_raw_fd() as u32;
    if let Some(fd) = old_prog_fd {
        attr.link_update.__bindgen_anon_2.old_prog_fd = fd as u32;
        attr.link_update.flags = flags | BPF_F_REPLACE;
    } else {
        attr.link_update.flags = flags;
    }

    unit_sys_bpf(bpf_cmd::BPF_LINK_UPDATE, &mut attr)
}

pub(crate) fn bpf_prog_attach(
    prog_fd: BorrowedFd<'_>,
    target_fd: BorrowedFd<'_>,
    attach_type: impl Into<bpf_attach_type>,
    flags: u32,
) -> Result<(), SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.__bindgen_anon_5.attach_bpf_fd = prog_fd.as_raw_fd() as u32;
    attr.__bindgen_anon_5.__bindgen_anon_1.target_fd = target_fd.as_raw_fd() as u32;
    attr.__bindgen_anon_5.attach_type = attach_type.into() as u32;
    attr.__bindgen_anon_5.attach_flags = flags;

    // Cgroup storage allocation can report memlock failures as ENOMEM:
    // https://github.com/torvalds/linux/blob/b15dc4170/kernel/bpf/cgroup.c#L475-L477
    with_raised_rlimit_retry(
        || unit_sys_bpf(bpf_cmd::BPF_PROG_ATTACH, &mut attr),
        &[EPERM, ENOMEM],
    )
    .map_err(|io_error| SyscallError {
        call: "bpf_prog_attach",
        io_error,
    })
}

pub(crate) fn bpf_prog_detach(
    prog_fd: BorrowedFd<'_>,
    target_fd: BorrowedFd<'_>,
    attach_type: bpf_attach_type,
) -> Result<(), SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.__bindgen_anon_5.attach_bpf_fd = prog_fd.as_raw_fd() as u32;
    attr.__bindgen_anon_5.__bindgen_anon_1.target_fd = target_fd.as_raw_fd() as u32;
    attr.__bindgen_anon_5.attach_type = attach_type as u32;

    unit_sys_bpf(bpf_cmd::BPF_PROG_DETACH, &mut attr).map_err(|io_error| SyscallError {
        call: "bpf_prog_detach",
        io_error,
    })
}

#[derive(Debug)]
pub(crate) enum ProgQueryTarget<'a> {
    Fd(BorrowedFd<'a>),
    IfIndex(NonZeroU32),
}

pub(crate) fn bpf_prog_query(
    target: &ProgQueryTarget<'_>,
    attach_type: bpf_attach_type,
    query_flags: u32,
    attach_flags: Option<&mut u32>,
    prog_ids: &mut [u32],
    prog_cnt: &mut u32,
    revision: &mut u64,
) -> io::Result<()> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    match target {
        ProgQueryTarget::Fd(fd) => {
            attr.query.__bindgen_anon_1.target_fd = fd.as_raw_fd() as u32;
        }
        ProgQueryTarget::IfIndex(ifindex) => {
            attr.query.__bindgen_anon_1.target_ifindex = ifindex.get();
        }
    }
    attr.query.attach_type = attach_type as u32;
    attr.query.query_flags = query_flags;
    attr.query.__bindgen_anon_2.prog_cnt = prog_ids.len() as u32;
    attr.query.prog_ids = prog_ids.as_mut_ptr().expose_provenance() as u64;
    let ret = unit_sys_bpf(bpf_cmd::BPF_PROG_QUERY, &mut attr);

    *prog_cnt = unsafe { attr.query.__bindgen_anon_2.prog_cnt };
    *revision = unsafe { attr.query.revision };

    if let Some(attach_flags) = attach_flags {
        *attach_flags = unsafe { attr.query.attach_flags };
    }

    ret
}

/// Introduced in kernel v4.13.
pub(crate) fn bpf_prog_get_fd_by_id(prog_id: u32) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.__bindgen_anon_6.__bindgen_anon_1.prog_id = prog_id;
    // SAFETY: BPF_PROG_GET_FD_BY_ID returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_PROG_GET_FD_BY_ID, &mut attr) }.map_err(|io_error| {
        SyscallError {
            call: "bpf_prog_get_fd_by_id",
            io_error,
        }
    })
}

fn invoke_prog_test_run(attr: &mut bpf_attr) -> Result<&bpf_attr__bindgen_ty_7, SyscallError> {
    unit_sys_bpf(bpf_cmd::BPF_PROG_TEST_RUN, attr).map_err(|io_error| SyscallError {
        call: "bpf_prog_test_run",
        io_error,
    })?;
    Ok(unsafe { &attr.test })
}

/// Run a loaded BPF program with test data.
///
/// Introduced in kernel v4.12.
pub(crate) fn bpf_prog_test_run(
    prog_fd: BorrowedFd<'_>,
    opts: TestRunOptions<'_>,
) -> Result<TestRunResult, SyscallError> {
    let TestRunOptions {
        data_in,
        data_out,
        ctx_in,
        ctx_out,
        repeat,
        attrs: TestRunAttrs { batch_size, flags },
    } = opts;

    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    let test = unsafe { &mut attr.test };
    test.prog_fd = prog_fd.as_raw_fd() as u32;
    test.repeat = repeat;
    test.flags = flags;
    test.batch_size = batch_size;

    if let Some(data_in) = data_in {
        test.data_in = data_in.as_ptr().expose_provenance() as u64;
        test.data_size_in = data_in.len() as u32;
    }

    if let Some(data_out) = data_out {
        test.data_out = data_out.as_mut_ptr().expose_provenance() as u64;
        test.data_size_out = data_out.len() as u32;
    }

    if let Some(ctx_in) = ctx_in {
        test.ctx_in = ctx_in.as_ptr().expose_provenance() as u64;
        test.ctx_size_in = ctx_in.len() as u32;
    }

    if let Some(ctx_out) = ctx_out {
        test.ctx_out = ctx_out.as_mut_ptr().expose_provenance() as u64;
        test.ctx_size_out = ctx_out.len() as u32;
    }

    let test = invoke_prog_test_run(&mut attr)?;

    Ok(TestRunResult {
        return_value: test.retval,
        duration: std::time::Duration::from_nanos(u64::from(test.duration)),
        data_size_out: test.data_size_out,
        ctx_size_out: test.ctx_size_out,
    })
}

/// Run a loaded [`RawTracePoint`](crate::programs::RawTracePoint) program with
/// fake tracepoint arguments.
///
/// Introduced in kernel v5.10.
///
/// The kernel handler (`bpf_prog_test_run_raw_tp`) enforces that `data_in`,
/// `data_out`, `ctx_out`, `repeat`, and `batch_size` are all zero/NULL,
/// returning `EINVAL` otherwise. This function only sets the fields the kernel
/// actually accepts: `ctx_in` (fake tracepoint args) and, optionally,
/// `cpu`/`BPF_F_TEST_RUN_ON_CPU`.
pub(crate) fn bpf_prog_test_run_raw_tp(
    prog_fd: BorrowedFd<'_>,
    opts: RawTracePointRunOptions,
) -> Result<RawTracePointTestRunResult, SyscallError> {
    let RawTracePointRunOptions { args, cpu } = opts;

    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    // repeat, data_in, data_out, ctx_out, batch_size intentionally left as 0/NULL.
    let test = unsafe { &mut attr.test };
    test.prog_fd = prog_fd.as_raw_fd() as u32;

    test.ctx_in = args.as_ptr().expose_provenance() as u64;
    test.ctx_size_in = size_of_val(&args) as u32;

    if let Some(cpu) = cpu {
        test.cpu = cpu;
        test.flags |= BPF_F_TEST_RUN_ON_CPU;
    }

    let test = invoke_prog_test_run(&mut attr)?;
    Ok(RawTracePointTestRunResult {
        return_value: test.retval,
    })
}

/// Run a loaded tracing program through the kernel's synthetic fentry/fexit
/// test path.
pub(crate) fn bpf_prog_test_run_tracing(prog_fd: BorrowedFd<'_>) -> Result<(), SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    // The tracing test-run handler uses a fixed synthetic call sequence instead
    // of caller-provided input. It rejects non-zero flags, CPU, and batch size,
    // so only prog_fd is set here.
    // https://github.com/torvalds/linux/blob/5200f5f49/net/bpf/test_run.c#L699-L715
    let test = unsafe { &mut attr.test };
    test.prog_fd = prog_fd.as_raw_fd() as u32;

    invoke_prog_test_run(&mut attr)?;
    // For fentry/fexit, the tracing test-run handler writes 0 to attr.test.retval
    // after the fixed synthetic call sequence succeeds. That value carries no
    // extra information beyond syscall success.
    // https://github.com/torvalds/linux/blob/5200f5f49/net/bpf/test_run.c#L695-L732
    Ok(())
}

/// Introduced in kernel v4.13.
fn bpf_obj_get_info_by_fd<T, F: FnOnce(&mut T)>(
    fd: BorrowedFd<'_>,
    init: F,
) -> Result<T, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let mut info = unsafe { mem::zeroed() };

    init(&mut info);

    attr.info.bpf_fd = fd.as_raw_fd() as u32;
    attr.info.info = ptr::from_mut(&mut info).expose_provenance() as u64;
    attr.info.info_len = size_of_val(&info) as u32;

    match unit_sys_bpf(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD, &mut attr) {
        Ok(()) => Ok(info),
        Err(io_error) => Err(SyscallError {
            call: "bpf_obj_get_info_by_fd",
            io_error,
        }),
    }
}

/// Introduced in kernel v4.13.
pub(crate) fn bpf_prog_get_info_by_fd(
    fd: BorrowedFd<'_>,
    map_ids: &mut [u32],
) -> Result<bpf_prog_info, SyscallError> {
    // An `E2BIG` error can occur on kernels below v4.15 when handing over a large struct where the
    // extra space is not all-zero bytes.
    bpf_obj_get_info_by_fd(fd, |info: &mut bpf_prog_info| {
        if !map_ids.is_empty() {
            info.nr_map_ids = map_ids.len() as u32;
            info.map_ids = map_ids.as_mut_ptr().expose_provenance() as u64;
        }
    })
}

/// Introduced in kernel v4.13.
pub(crate) fn bpf_map_get_fd_by_id(map_id: u32) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.__bindgen_anon_6.__bindgen_anon_1.map_id = map_id;

    // SAFETY: BPF_MAP_GET_FD_BY_ID returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_MAP_GET_FD_BY_ID, &mut attr) }.map_err(|io_error| {
        SyscallError {
            call: "bpf_map_get_fd_by_id",
            io_error,
        }
    })
}

pub(crate) fn bpf_map_get_info_by_fd(fd: BorrowedFd<'_>) -> Result<bpf_map_info, SyscallError> {
    bpf_obj_get_info_by_fd(fd, |_| {})
}

pub(crate) fn bpf_link_get_fd_by_id(link_id: u32) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.__bindgen_anon_6.__bindgen_anon_1.link_id = link_id;
    // SAFETY: BPF_LINK_GET_FD_BY_ID returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_LINK_GET_FD_BY_ID, &mut attr) }.map_err(|io_error| {
        SyscallError {
            call: "bpf_link_get_fd_by_id",
            io_error,
        }
    })
}

pub(crate) fn bpf_link_get_info_by_fd(fd: BorrowedFd<'_>) -> Result<bpf_link_info, SyscallError> {
    bpf_obj_get_info_by_fd(fd, |_| {})
}

pub(crate) fn btf_obj_get_info_by_fd(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
) -> Result<bpf_btf_info, SyscallError> {
    bpf_obj_get_info_by_fd(fd, |info: &mut bpf_btf_info| {
        info.btf = buf.as_mut_ptr().expose_provenance() as u64;
        info.btf_size = buf.len() as u32;
    })
}

pub(crate) fn bpf_raw_tracepoint_open(
    name: Option<&CStr>,
    prog_fd: BorrowedFd<'_>,
) -> io::Result<crate::MockableFd> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };

    attr.raw_tracepoint.name = match name {
        Some(n) => n.as_ptr().expose_provenance() as u64,
        None => 0,
    };
    attr.raw_tracepoint.prog_fd = prog_fd.as_raw_fd() as u32;

    // SAFETY: BPF_RAW_TRACEPOINT_OPEN returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_RAW_TRACEPOINT_OPEN, &mut attr) }
}

pub(crate) fn bpf_load_btf(
    raw_btf: &[u8],
    log_buf: &mut [u8],
    verifier_log_level: VerifierLogLevel,
) -> io::Result<crate::MockableFd> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_7 };
    u.btf = raw_btf.as_ptr().expose_provenance() as u64;
    u.btf_size = size_of_val(raw_btf) as u32;
    if !log_buf.is_empty() {
        u.btf_log_level = verifier_log_level.bits();
        u.btf_log_buf = log_buf.as_mut_ptr().expose_provenance() as u64;
        u.btf_log_size = log_buf.len() as u32;
    }
    // SAFETY: `BPF_BTF_LOAD` returns a newly created fd.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_BTF_LOAD, &mut attr) }
}

/// # Safety
///
/// Only use for `bpf_cmd` values that return a new file descriptor on success.
pub(super) unsafe fn fd_sys_bpf(
    cmd: bpf_cmd,
    attr: &mut bpf_attr,
) -> io::Result<crate::MockableFd> {
    let fd = sys_bpf(cmd, attr)?;
    let fd = fd.try_into().map_err(|std::num::TryFromIntError { .. }| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{cmd:?}: invalid fd returned: {fd}"),
        )
    })?;
    Ok(unsafe { crate::MockableFd::from_raw_fd(fd) })
}

static RAISE_MEMLIMIT: std::sync::Once = std::sync::Once::new();

fn with_raised_rlimit_retry<T, F: FnMut() -> io::Result<T>>(
    mut op: F,
    memlock_errnos: &[i32],
) -> io::Result<T> {
    let mut result = op();
    // Linux 5.11 stopped accounting BPF allocations against RLIMIT_MEMLOCK.
    if !KernelVersion::at_least(5, 11, 0)
        && matches!(
            result.as_ref(),
            Err(err)
                if err
                    .raw_os_error()
                    .is_some_and(|errno| memlock_errnos.contains(&errno))
        )
    {
        RAISE_MEMLIMIT.call_once(|| {
            let mut limit = MaybeUninit::<rlimit>::uninit();
            let ret = unsafe { getrlimit(RLIMIT_MEMLOCK, limit.as_mut_ptr()) };
            if ret != 0 {
                warn!("getrlimit(RLIMIT_MEMLOCK) failed: {ret}");
                return;
            }
            let rlimit {
                rlim_cur,
                rlim_max: _,
            } = unsafe { limit.assume_init() };

            if rlim_cur == RLIM_INFINITY {
                return;
            }
            let limit = rlimit {
                rlim_cur: RLIM_INFINITY,
                rlim_max: RLIM_INFINITY,
            };
            let ret = unsafe { setrlimit(RLIMIT_MEMLOCK, &raw const limit) };
            if ret != 0 {
                struct HumanSize(rlim_t);

                impl fmt::Display for HumanSize {
                    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        let &Self(size) = self;
                        if size < 1024 {
                            write!(f, "{size} bytes")
                        } else if size < 1024 * 1024 {
                            write!(f, "{} KiB", size / 1024)
                        } else {
                            write!(f, "{} MiB", size / 1024 / 1024)
                        }
                    }
                }
                warn!(
                    "setrlimit(RLIMIT_MEMLOCK, RLIM_INFINITY) failed: {ret}; current value is {}",
                    HumanSize(rlim_cur)
                );
            }
        });
        // Retry after raising the limit.
        result = op();
    }
    result
}

pub(super) fn bpf_map_create(attr: &mut bpf_attr) -> io::Result<crate::MockableFd> {
    // SAFETY: BPF_MAP_CREATE returns a new file descriptor.
    with_raised_rlimit_retry(
        || unsafe { fd_sys_bpf(bpf_cmd::BPF_MAP_CREATE, attr) },
        &[EPERM],
    )
}

pub(crate) fn bpf_btf_get_fd_by_id(id: u32) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    attr.__bindgen_anon_6.__bindgen_anon_1.btf_id = id;

    // SAFETY: BPF_BTF_GET_FD_BY_ID returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_BTF_GET_FD_BY_ID, &mut attr) }.map_err(|io_error| {
        SyscallError {
            call: "bpf_btf_get_fd_by_id",
            io_error,
        }
    })
}

fn feature_probe_result(
    result: io::Result<crate::MockableFd>,
    unsupported_errors: &[i32],
) -> io::Result<bool> {
    match result.map(|_: crate::MockableFd| ()) {
        Ok(()) => Ok(true),
        Err(error) => {
            if error
                .raw_os_error()
                .is_some_and(|errno| unsupported_errors.contains(&errno))
            {
                Ok(false)
            } else {
                Err(error)
            }
        }
    }
}

pub(crate) fn probe_bpf_name() -> io::Result<bool> {
    // Avoid making the name probe depend on CONFIG_BPF_EVENTS by using the same
    // socket-filter carrier as libbpf.
    // https://github.com/libbpf/libbpf/blob/20ea95b45/src/features.c#L23-L45
    with_trivial_prog(ProgramType::SocketFilter, |attr| {
        let u = unsafe { &mut attr.__bindgen_anon_3 };
        let name = c"aya_name_check";
        let name_bytes = name.to_bytes();
        let len = cmp::min(name_bytes.len(), u.prog_name.len() - 1); // Ensure NULL termination.
        u.prog_name[..len]
            .copy_from_slice(unsafe { mem::transmute::<&[u8], &[c_char]>(&name_bytes[..len]) });
        feature_probe_result(bpf_prog_load(attr), &[EINVAL, E2BIG])
    })
}

pub(super) fn new_insn(code: u8, dst_reg: u8, src_reg: u8, offset: i16, imm: i32) -> bpf_insn {
    let mut insn = unsafe { mem::zeroed::<bpf_insn>() };
    insn.code = code;
    insn.set_dst_reg(dst_reg);
    insn.set_src_reg(src_reg);
    insn.off = offset;
    insn.imm = imm;
    insn
}

pub(super) fn with_prog_insns<T, F>(program_type: ProgramType, insns: &[bpf_insn], op: F) -> T
where
    F: FnOnce(&mut bpf_attr) -> T,
{
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_3 };

    let gpl = c"GPL";
    u.license = gpl.as_ptr().expose_provenance() as u64;

    u.insn_cnt = insns.len() as u32;
    u.insns = insns.as_ptr().expose_provenance() as u64;

    // `expected_attach_type` field was added in v4.17 https://github.com/torvalds/linux/blob/29dcea887/include/uapi/linux/bpf.h#L310.
    let expected_attach_type = match program_type {
        ProgramType::SkMsg => Some(bpf_attach_type::BPF_SK_MSG_VERDICT),
        // `CONNECT` is a broader probe target than `BIND`: some sock_addr helpers, such as
        // `bpf_bind`, are available from connect hooks but not bind hooks.
        // https://github.com/libbpf/libbpf/blob/f5dcbae73/src/libbpf_probes.c#L116-L119
        ProgramType::CgroupSockAddr => Some(bpf_attach_type::BPF_CGROUP_INET4_CONNECT),
        ProgramType::LircMode2 => Some(bpf_attach_type::BPF_LIRC_MODE2),
        ProgramType::SkReuseport => Some(bpf_attach_type::BPF_SK_REUSEPORT_SELECT),
        ProgramType::FlowDissector => Some(bpf_attach_type::BPF_FLOW_DISSECTOR),
        ProgramType::CgroupSysctl => Some(bpf_attach_type::BPF_CGROUP_SYSCTL),
        ProgramType::CgroupSockopt => Some(bpf_attach_type::BPF_CGROUP_GETSOCKOPT),
        ProgramType::Tracing => Some(bpf_attach_type::BPF_TRACE_FENTRY),
        ProgramType::Lsm(lsm_attach_type) => match lsm_attach_type {
            LsmAttachType::Mac => Some(bpf_attach_type::BPF_LSM_MAC),
            LsmAttachType::Cgroup => Some(bpf_attach_type::BPF_LSM_CGROUP),
        },
        ProgramType::SkLookup => Some(bpf_attach_type::BPF_SK_LOOKUP),
        ProgramType::Netfilter => Some(bpf_attach_type::BPF_NETFILTER),
        // Program types below v4.17, or do not accept `expected_attach_type`, should leave the
        // field unset.
        //
        // Types below v4.17:
        ProgramType::Unspecified
        | ProgramType::SocketFilter
        | ProgramType::KProbe
        | ProgramType::SchedClassifier
        | ProgramType::SchedAction
        | ProgramType::TracePoint
        | ProgramType::Xdp
        | ProgramType::PerfEvent
        | ProgramType::CgroupSkb
        | ProgramType::CgroupSock
        | ProgramType::LwtInput
        | ProgramType::LwtOutput
        | ProgramType::LwtXmit
        | ProgramType::SockOps
        | ProgramType::SkSkb
        | ProgramType::CgroupDevice
        // Types that do not accept `expected_attach_type`:
        | ProgramType::RawTracePoint
        | ProgramType::LwtSeg6local
        | ProgramType::RawTracePointWritable
        | ProgramType::StructOps
        | ProgramType::Extension
        | ProgramType::Syscall => None,
    };

    match program_type {
        ProgramType::KProbe => {
            if let Ok(current_version) = KernelVersion::current() {
                u.kern_version = current_version.code();
            }
        }
        // syscall required to be sleepable: https://github.com/torvalds/linux/blob/7d2a07b76/kernel/bpf/verifier.c#L13240
        ProgramType::Syscall => u.prog_flags = aya_obj::generated::BPF_F_SLEEPABLE,
        _ => {}
    }

    let program_type: bpf_prog_type = program_type.into();
    u.prog_type = program_type as u32;
    if let Some(expected_attach_type) = expected_attach_type {
        u.expected_attach_type = expected_attach_type as u32;
    }

    op(&mut attr)
}

pub(super) fn with_trivial_prog<T, F>(program_type: ProgramType, op: F) -> T
where
    F: FnOnce(&mut bpf_attr) -> T,
{
    let mov64_imm = (BPF_ALU64 | BPF_MOV | BPF_K) as u8;
    let exit = (BPF_JMP | BPF_EXIT) as u8;
    let insns = [new_insn(mov64_imm, 0, 0, 0, 0), new_insn(exit, 0, 0, 0, 0)];

    with_prog_insns(program_type, &insns, op)
}

pub(crate) fn probe_perf_link_fd(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // Once the kernel accepts the program for a perf link, it looks up the
    // target fd [1]. An invalid fd makes that lookup return EBADF [2].
    //
    // [1]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/syscall.c#L3750-L3755
    // [2]: https://github.com/torvalds/linux/blob/adc218676/kernel/events/core.c#L13514-L13518
    let Err(error) = bpf_link_create(
        fd,
        LinkTarget::IfIndex(NonZeroU32::MAX),
        bpf_attach_type::BPF_PERF_EVENT,
        0,
        None,
    ) else {
        return Err(io::Error::other(
            "unexpected perf link for invalid target fd",
        ));
    };

    match error.raw_os_error() {
        Some(EBADF) => Ok(true),
        Some(EINVAL) => Ok(false),
        _ => Err(error),
    }
}

pub(crate) fn probe_kprobe_multi_link_fd(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // An empty symbol list and a mismatched `expected_attach_type` both
    // yield EINVAL [1]. Pass a valid one-element array with `u64::MAX` as
    // the symbol name pointer. Only a program loaded for
    // `BPF_TRACE_KPROBE_MULTI` reaches `strncpy_from_user` [2], which
    // fails with EFAULT before the kernel can attach anything.
    //
    // [1]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2678-L2729
    // [2]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2484-L2493
    let Err(error) = bpf_link_create_kprobe_multi(fd, &[u64::MAX], None, false) else {
        // The kernel must abort link creation if copying the name fails [1].
        //
        // [1]: https://github.com/torvalds/linux/blob/830b3c68c/kernel/trace/bpf_trace.c#L2727-L2729
        return Err(io::Error::other(
            "unexpected multi-kprobe link for an invalid symbol pointer",
        ));
    };

    match error.raw_os_error() {
        Some(EFAULT) => Ok(true),
        Some(EINVAL) => Ok(false),
        _ => Err(error),
    }
}

pub(crate) fn perf_rejects_kprobe_multi() -> Result<bool, SyscallError> {
    with_trivial_prog(ProgramType::KProbe, |attr| {
        // On 32-bit kernels, multi-link creation can fail before checking the
        // program type. Load a known multi-kprobe to test perf's rejection
        // directly, including on kernels that backported the check [1].
        //
        // [1]: https://github.com/torvalds/linux/commit/db8eae6bc
        let u = unsafe { &mut attr.__bindgen_anon_3 };
        u.expected_attach_type = bpf_attach_type::BPF_TRACE_KPROBE_MULTI as u32;
        let fd = bpf_prog_load(attr).map_err(|io_error| SyscallError {
            call: "bpf_prog_load",
            io_error,
        })?;
        let accepts = probe_perf_link_fd(fd.as_fd()).map_err(|io_error| SyscallError {
            call: "bpf_link_create",
            io_error,
        })?;
        Ok(!accepts)
    })
}

pub(crate) fn probe_perf_link() -> io::Result<bool> {
    with_trivial_prog(ProgramType::TracePoint, |attr| {
        let fd = match bpf_prog_load(attr) {
            Ok(fd) => fd,
            Err(error) => match error.raw_os_error() {
                Some(EINVAL | E2BIG) => return Ok(false),
                _ => return Err(error),
            },
        };
        probe_perf_link_fd(fd.as_fd())
    })
}

pub(crate) fn probe_uprobe_multi_link_fd(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // As in libbpf [1], use "/" so the regular-file check rejects the
    // directory [2] before the kernel can attach anything.
    //
    // [1]: https://github.com/libbpf/libbpf/blob/f5dcbae73/src/features.c#L362-L395
    // [2]: https://github.com/torvalds/linux/blob/ffc253263/kernel/trace/bpf_trace.c#L3211-L3218
    let Err(error) = bpf_link_create_uprobe_multi(fd, c"/", &[0], None, None, 0, false) else {
        // Success invalidates the probe. Drop the link fd and report the error.
        return Err(io::Error::other(
            "unexpected multi-uprobe link for a directory",
        ));
    };

    match error.raw_os_error() {
        // EBADF means the program passed the `BPF_TRACE_UPROBE_MULTI`
        // check [1] and reached the regular-file check.
        //
        // [1]: https://github.com/torvalds/linux/blob/ffc253263/kernel/trace/bpf_trace.c#L3184-L3185
        Some(EBADF) => Ok(true),
        // EINVAL can mean an unknown attach type [1] or a mismatch [2].
        // A 32-bit kernel [2] or one built without CONFIG_UPROBES [3]
        // returns EOPNOTSUPP. Neither error establishes single mode.
        //
        // [1]: https://github.com/torvalds/linux/blob/2dde18cd1/kernel/bpf/syscall.c#L4696-L4702
        // [2]: https://github.com/torvalds/linux/blob/ffc253263/kernel/trace/bpf_trace.c#L3180-L3185
        // [3]: https://github.com/torvalds/linux/blob/ffc253263/kernel/trace/bpf_trace.c#L3307-L3311
        Some(EINVAL | EOPNOTSUPP) => Ok(false),
        _ => Err(error),
    }
}

pub(crate) fn probe_uprobe_multi_link(feature: UProbeMultiFeature) -> io::Result<bool> {
    with_trivial_prog(ProgramType::KProbe, |attr| {
        let u = unsafe { &mut attr.__bindgen_anon_3 };
        u.expected_attach_type = bpf_attach_type::BPF_TRACE_UPROBE_MULTI as u32;

        let prog_fd = match bpf_prog_load(attr) {
            Ok(fd) => fd,
            // The probe program is known to be valid, so these errors mean the kernel does not
            // accept the required program type or load attribute. Any other error means the probe
            // itself failed.
            Err(error) => match error.raw_os_error() {
                Some(EINVAL | E2BIG) => return Ok(false),
                _ => return Err(error),
            },
        };
        let prog_fd = prog_fd.as_fd();
        let supported = probe_uprobe_multi_link_fd(prog_fd)?;
        if !supported || matches!(feature, UProbeMultiFeature::LinkCreation) {
            return Ok(supported);
        }

        // Follow libbpf's probe [1] for the process-scoped PID-filter fix [2]. Fixed kernels reject
        // pid == -1 with EINVAL before resolving "/", while affected kernels inspect the path
        // first and return EBADF. The same fix changes runtime filtering from task identity to
        // address-space identity.
        //
        // [1]: https://github.com/libbpf/libbpf/blob/f5dcbae73/src/features.c#L397-L424
        // [2]: https://github.com/torvalds/linux/commit/46ba0e49b
        let Err(error) =
            bpf_link_create_uprobe_multi(prog_fd, c"/", &[0], None, None, u32::MAX, false)
        else {
            return Err(io::Error::other(
                "unexpected multi-uprobe link for a directory",
            ));
        };

        match error.raw_os_error() {
            Some(EINVAL) => Ok(true),
            Some(EBADF | EOPNOTSUPP) => Ok(false),
            _ => Err(error),
        }
    })
}

pub(crate) fn probe_bpf_global_data() -> io::Result<bool> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_3 };

    let map = MapData::create(
        aya_obj::Map::Legacy(LegacyMap {
            def: bpf_map_def {
                map_type: bpf_map_type::BPF_MAP_TYPE_ARRAY as u32,
                key_size: 4,
                value_size: 32,
                max_entries: 1,
                ..Default::default()
            },
            inner_def: None,
            section_index: 0,
            section_kind: EbpfSectionKind::Maps,
            symbol_index: None,
            data: Vec::new(),
        }),
        "aya_global",
        None,
    )
    .map_err(io::Error::other)?;

    let ld_map_value = (BPF_LD | BPF_DW | BPF_IMM) as u8;
    let pseudo_map_value = BPF_PSEUDO_MAP_VALUE as u8;
    let fd = map.fd().as_fd().as_raw_fd();
    let st_mem = (BPF_ST | BPF_DW | BPF_MEM) as u8;
    let mov64_imm = (BPF_ALU64 | BPF_MOV | BPF_K) as u8;
    let exit = (BPF_JMP | BPF_EXIT) as u8;
    let insns = [
        new_insn(ld_map_value, 1, pseudo_map_value, 0, fd),
        new_insn(0, 0, 0, 0, 0),
        new_insn(st_mem, 1, 0, 0, 42),
        new_insn(mov64_imm, 0, 0, 0, 0),
        new_insn(exit, 0, 0, 0, 0),
    ];

    let gpl = c"GPL";
    u.license = gpl.as_ptr().expose_provenance() as u64;
    u.insn_cnt = insns.len() as u32;
    u.insns = insns.as_ptr().expose_provenance() as u64;
    u.prog_type = bpf_prog_type::BPF_PROG_TYPE_SOCKET_FILTER as u32;

    feature_probe_result(bpf_prog_load(&mut attr), &[EINVAL, E2BIG])
}

/// Tests whether [`CpuMap`], [`DevMap`] and [`DevMapHash`] support program ids.
pub(crate) fn probe_prog_id(map_type: bpf_map_type) -> io::Result<bool> {
    assert_matches!(
        map_type,
        bpf_map_type::BPF_MAP_TYPE_CPUMAP
            | bpf_map_type::BPF_MAP_TYPE_DEVMAP
            | bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH
    );

    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_1 };

    u.map_type = map_type as u32;
    u.key_size = 4;
    u.value_size = 8; // 4 for CPU ID, 8 for CPU ID + prog ID
    u.max_entries = 1;
    u.map_flags = 0;

    feature_probe_result(bpf_map_create(&mut attr), &[EINVAL])
}

pub(crate) fn probe_btf() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("int");
    let int_type = BtfType::Int(Int::new(name_offset, 4, IntEncoding::Signed, 0));
    btf.add_type(int_type);
    let btf_bytes = btf.to_bytes();
    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_func() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("int");
    let int_type = BtfType::Int(Int::new(name_offset, 4, IntEncoding::Signed, 0));
    let int_type_id = btf.add_type(int_type);

    let a_name = btf.add_string("a");
    let b_name = btf.add_string("b");
    let params = vec![
        BtfParam {
            name_offset: a_name,
            btf_type: int_type_id,
        },
        BtfParam {
            name_offset: b_name,
            btf_type: int_type_id,
        },
    ];
    let func_proto = BtfType::FuncProto(FuncProto::new(params, int_type_id));
    let func_proto_type_id = btf.add_type(func_proto);

    let add = btf.add_string("inc");
    let func = BtfType::Func(Func::new(add, func_proto_type_id, FuncLinkage::Static));
    btf.add_type(func);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_func_global() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("int");
    let int_type = BtfType::Int(Int::new(name_offset, 4, IntEncoding::Signed, 0));
    let int_type_id = btf.add_type(int_type);

    let a_name = btf.add_string("a");
    let b_name = btf.add_string("b");
    let params = vec![
        BtfParam {
            name_offset: a_name,
            btf_type: int_type_id,
        },
        BtfParam {
            name_offset: b_name,
            btf_type: int_type_id,
        },
    ];
    let func_proto = BtfType::FuncProto(FuncProto::new(params, int_type_id));
    let func_proto_type_id = btf.add_type(func_proto);

    let add = btf.add_string("inc");
    let func = BtfType::Func(Func::new(add, func_proto_type_id, FuncLinkage::Global));
    btf.add_type(func);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_datasec() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("int");
    let int_type = BtfType::Int(Int::new(name_offset, 4, IntEncoding::Signed, 0));
    let int_type_id = btf.add_type(int_type);

    let name_offset = btf.add_string("foo");
    let var_type = BtfType::Var(Var::new(name_offset, int_type_id, VarLinkage::Static));
    let var_type_id = btf.add_type(var_type);

    let name_offset = btf.add_string(".data");
    let variables = vec![DataSecEntry {
        btf_type: var_type_id,
        offset: 0,
        size: 4,
    }];
    let datasec_type = BtfType::DataSec(DataSec::new(name_offset, variables, 4));
    btf.add_type(datasec_type);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_datasec_zero() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string(".empty");
    // Linux 5.12 allowed DATASECs with zero entries; their section size must still be non-zero.
    // https://github.com/torvalds/linux/commit/13ca51d5e
    let datasec_type = BtfType::DataSec(DataSec::new(name_offset, Vec::new(), 4));
    btf.add_type(datasec_type);

    feature_probe_result(
        bpf_load_btf(btf.to_bytes().as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_enum64() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("enum64");

    let enum_64_type = BtfType::Enum64(Enum64::new(
        name_offset,
        true,
        vec![BtfEnum64::new(btf.add_string("a"), 1)],
    ));
    btf.add_type(enum_64_type);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_float() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("float");
    let float_type = BtfType::Float(Float::new(name_offset, 16));
    btf.add_type(float_type);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_decl_tag() -> io::Result<bool> {
    let mut btf = Btf::new();
    let name_offset = btf.add_string("int");
    let int_type = BtfType::Int(Int::new(name_offset, 4, IntEncoding::Signed, 0));
    let int_type_id = btf.add_type(int_type);

    let name_offset = btf.add_string("foo");
    let var_type = BtfType::Var(Var::new(name_offset, int_type_id, VarLinkage::Static));
    let var_type_id = btf.add_type(var_type);

    let name_offset = btf.add_string("decl_tag");
    let decl_tag = BtfType::DeclTag(DeclTag::new(name_offset, var_type_id, -1));
    btf.add_type(decl_tag);

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

pub(crate) fn probe_btf_type_tag() -> io::Result<bool> {
    let mut btf = Btf::new();

    let int_type = BtfType::Int(Int::new(0, 4, IntEncoding::Signed, 0));
    let int_type_id = btf.add_type(int_type);

    let name_offset = btf.add_string("int");
    let type_tag = BtfType::TypeTag(TypeTag::new(name_offset, int_type_id));
    let type_tag_type = btf.add_type(type_tag);

    btf.add_type(BtfType::Ptr(Ptr::new(0, type_tag_type)));

    let btf_bytes = btf.to_bytes();

    feature_probe_result(
        bpf_load_btf(btf_bytes.as_slice(), &mut [], Default::default()),
        &[EINVAL],
    )
}

const BPF_PROG_LOAD_ATTEMPTS: usize = 5;

pub(super) fn bpf_prog_load(attr: &mut bpf_attr) -> io::Result<crate::MockableFd> {
    // The verifier aborts program verification with EAGAIN when a signal is pending so that it
    // can release the resources used by the current verification attempt:
    // https://github.com/torvalds/linux/blob/c3494801c/kernel/bpf/verifier.c#L5151-L5155
    // Match libbpf by retrying this transient failure, with a bounded attempt count so that
    // continuously delivered signals cannot cause an infinite loop:
    // https://github.com/libbpf/libbpf/blob/f7081a6ba/src/bpf.c#L125-L133
    // https://github.com/torvalds/linux/commit/d6d418bd8
    let mut attempts = BPF_PROG_LOAD_ATTEMPTS;
    loop {
        // SAFETY: BPF_PROG_LOAD returns a new file descriptor.
        let result = with_raised_rlimit_retry(
            || unsafe { fd_sys_bpf(bpf_cmd::BPF_PROG_LOAD, attr) },
            &[EPERM],
        );
        if attempts == 1
            || !matches!(
                result.as_ref(),
                Err(error) if error.raw_os_error() == Some(libc::EAGAIN)
            )
        {
            return result;
        }
        attempts -= 1;
    }
}

fn sys_bpf(cmd: bpf_cmd, attr: &mut bpf_attr) -> io::Result<i64> {
    syscall(Syscall::Ebpf { cmd, attr }).map_err(|(code, io_error)| {
        assert_eq!(code, -1);
        io_error
    })
}

pub(super) fn unit_sys_bpf(cmd: bpf_cmd, attr: &mut bpf_attr) -> io::Result<()> {
    sys_bpf(cmd, attr).map(|code| assert_eq!(code, 0))
}

fn bpf_obj_get_next_id(
    id: u32,
    cmd: bpf_cmd,
    name: &'static str,
) -> Result<Option<u32>, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    let u = unsafe { &mut attr.__bindgen_anon_6 };
    u.__bindgen_anon_1.start_id = id;
    match unit_sys_bpf(cmd, &mut attr) {
        Ok(()) => Ok(Some(unsafe { attr.__bindgen_anon_6.next_id })),
        Err(io_error) => {
            if io_error.raw_os_error() == Some(ENOENT) {
                Ok(None)
            } else {
                Err(SyscallError {
                    call: name,
                    io_error,
                })
            }
        }
    }
}

fn iter_obj_ids(
    cmd: bpf_cmd,
    name: &'static str,
) -> impl Iterator<Item = Result<u32, SyscallError>> {
    let mut current_id = Some(0);
    iter::from_fn(move || {
        let next_id = {
            let current_id = current_id?;
            bpf_obj_get_next_id(current_id, cmd, name).transpose()
        };
        current_id = next_id.as_ref().and_then(|next_id| match next_id {
            Ok(next_id) => Some(*next_id),
            Err(SyscallError { .. }) => None,
        });
        next_id
    })
}

/// Introduced in kernel v4.13.
pub(crate) fn iter_prog_ids() -> impl Iterator<Item = Result<u32, SyscallError>> {
    iter_obj_ids(bpf_cmd::BPF_PROG_GET_NEXT_ID, "bpf_prog_get_next_id")
}

pub(crate) fn iter_link_ids() -> impl Iterator<Item = Result<u32, SyscallError>> {
    iter_obj_ids(bpf_cmd::BPF_LINK_GET_NEXT_ID, "bpf_link_get_next_id")
}

/// Introduced in kernel v4.13.
pub(crate) fn iter_map_ids() -> impl Iterator<Item = Result<u32, SyscallError>> {
    iter_obj_ids(bpf_cmd::BPF_MAP_GET_NEXT_ID, "bpf_map_get_next_id")
}

/// Introduced in kernel v5.8.
pub(crate) fn bpf_enable_stats(
    stats_type: bpf_stats_type,
) -> Result<crate::MockableFd, SyscallError> {
    let mut attr = unsafe { mem::zeroed::<bpf_attr>() };
    attr.enable_stats.type_ = stats_type as u32;

    // SAFETY: BPF_ENABLE_STATS returns a new file descriptor.
    unsafe { fd_sys_bpf(bpf_cmd::BPF_ENABLE_STATS, &mut attr) }.map_err(|io_error| SyscallError {
        call: "bpf_enable_stats",
        io_error,
    })
}

const MIN_LOG_BUF_SIZE: usize = 1024 * 10;
const MAX_LOG_BUF_SIZE: usize = (u32::MAX >> 8) as usize;

pub(crate) fn retry_with_verifier_logs<T>(
    max_retries: usize,
    f: impl Fn(&mut [u8]) -> io::Result<T>,
) -> (io::Result<T>, VerifierLog) {
    let mut log_buf = Vec::new();
    let mut retries = 0;
    let mut first_error = None;
    let ret = loop {
        let ret = f(log_buf.as_mut_slice());
        if retries == max_retries {
            break ret;
        }
        match ret {
            Err(io_error) if retries == 0 => first_error = Some(io_error),
            Err(io_error)
                if io_error.raw_os_error() == Some(ENOSPC) && log_buf.len() < MAX_LOG_BUF_SIZE => {}
            ret => break ret,
        }
        let len = (log_buf.len() * 10).clamp(MIN_LOG_BUF_SIZE, MAX_LOG_BUF_SIZE);
        log_buf.resize(len, 0);
        if let Some(first) = log_buf.first_mut() {
            *first = 0;
        }
        retries += 1;
    };
    // The kernel reports ENOSPC in place of the load error when the log
    // doesn't fit. The first attempt runs without a log, so its error is the
    // real one.
    let ret = match (ret, first_error) {
        (Err(io_error), Some(first_error)) if io_error.raw_os_error() == Some(ENOSPC) => {
            Err(first_error)
        }
        (ret, _) => ret,
    };
    if let Some(pos) = log_buf.iter().position(|b| *b == 0) {
        log_buf.truncate(pos);
    }
    let log_buf = String::from_utf8(log_buf).unwrap();

    (ret, VerifierLog::new(log_buf))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use aya_obj::{
        generated::bpf_map_type::BPF_MAP_TYPE_BLOOM_FILTER, maps::PinningType, obj::parse_map_info,
    };
    use libc::EIO;
    use rstest::rstest;

    use super::*;
    use crate::sys::{SysResult, override_syscall};

    thread_local! {
        static BPF_PROG_LOAD_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn test_bpf_prog_load_retries_eagain_then_succeeds() {
        BPF_PROG_LOAD_CALLS.set(0);
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                attr: _,
            } => {
                let calls = BPF_PROG_LOAD_CALLS.get() + 1;
                BPF_PROG_LOAD_CALLS.set(calls);
                if calls == 1 {
                    Err((-1, io::Error::from_raw_os_error(libc::EAGAIN)))
                } else {
                    Ok(crate::MockableFd::mock_signed_fd().into())
                }
            }
            unexpected => panic!("unexpected syscall: {unexpected:?}"),
        });

        let mut attr = unsafe { mem::zeroed() };
        bpf_prog_load(&mut attr).unwrap();
        assert_eq!(BPF_PROG_LOAD_CALLS.get(), 2);
    }

    #[test]
    fn test_bpf_prog_load_stops_after_attempt_limit() {
        BPF_PROG_LOAD_CALLS.set(0);
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                attr: _,
            } => {
                BPF_PROG_LOAD_CALLS.set(BPF_PROG_LOAD_CALLS.get() + 1);
                Err((-1, io::Error::from_raw_os_error(libc::EAGAIN)))
            }
            unexpected => panic!("unexpected syscall: {unexpected:?}"),
        });

        let mut attr = unsafe { mem::zeroed() };
        let error = bpf_prog_load(&mut attr).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        assert_eq!(BPF_PROG_LOAD_CALLS.get(), BPF_PROG_LOAD_ATTEMPTS);
    }

    #[test]
    fn test_retry_with_verifier_logs_keeps_first_error() {
        let calls = Cell::new(0);
        let (ret, verifier_log) = retry_with_verifier_logs(2, |log_buf| {
            calls.set(calls.get() + 1);
            // Without a log, the load fails with its real error; with one, the
            // log never fits.
            let errno = if log_buf.is_empty() {
                EINVAL
            } else {
                log_buf[..3].copy_from_slice(b"log");
                ENOSPC
            };
            Err::<(), _>(io::Error::from_raw_os_error(errno))
        });
        assert_eq!(ret.unwrap_err().raw_os_error(), Some(EINVAL));
        assert_eq!(verifier_log.as_ref(), "log");
        assert_eq!(calls.get(), 3);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri is too slow to zero-fill a 16 MiB log buffer")]
    fn test_retry_with_verifier_logs_stops_at_max_log_size() {
        let sizes = RefCell::new(Vec::new());
        let (ret, _) = retry_with_verifier_logs(10, |log_buf| {
            sizes.borrow_mut().push(log_buf.len());
            let errno = if log_buf.is_empty() { EINVAL } else { ENOSPC };
            Err::<(), _>(io::Error::from_raw_os_error(errno))
        });
        assert_eq!(ret.unwrap_err().raw_os_error(), Some(EINVAL));
        assert_eq!(
            sizes.into_inner(),
            [
                0,
                MIN_LOG_BUF_SIZE,
                MIN_LOG_BUF_SIZE * 10,
                MIN_LOG_BUF_SIZE * 100,
                MIN_LOG_BUF_SIZE * 1000,
                MAX_LOG_BUF_SIZE,
            ]
        );
    }

    #[test]
    fn test_attach_with_attributes() {
        const FAKE_FLAGS: u32 = 1234;
        const FAKE_FD: i32 = 4321;

        // Test attach flags propagated to system call.
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_ATTACH,
                attr,
            } => {
                assert_eq!(unsafe { attr.__bindgen_anon_5.attach_flags }, FAKE_FLAGS);
                Ok(0)
            }
            _ => Err((-1, io::Error::from_raw_os_error(EINVAL))),
        });

        let prog_fd = unsafe { BorrowedFd::borrow_raw(FAKE_FD) };
        let tgt_fd = unsafe { BorrowedFd::borrow_raw(FAKE_FD) };
        let mut result = bpf_prog_attach(
            prog_fd,
            tgt_fd,
            bpf_attach_type::BPF_CGROUP_SOCK_OPS,
            FAKE_FLAGS,
        );
        result.unwrap();

        // Test with no flags.
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_ATTACH,
                attr,
            } => {
                assert_eq!(unsafe { attr.__bindgen_anon_5.attach_flags }, 0);
                Ok(0)
            }
            _ => Err((-1, io::Error::from_raw_os_error(EINVAL))),
        });

        result = bpf_prog_attach(prog_fd, tgt_fd, bpf_attach_type::BPF_CGROUP_SOCK_OPS, 0);
        result.unwrap();
    }

    #[test]
    fn test_perf_link_supported() {
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                ..
            } => Err((-1, io::Error::from_raw_os_error(EBADF))),
            _ => Ok(crate::MockableFd::mock_signed_fd().into()),
        });
        let supported = probe_perf_link().unwrap();
        assert!(supported);

        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                ..
            } => Err((-1, io::Error::from_raw_os_error(EINVAL))),
            _ => Ok(crate::MockableFd::mock_signed_fd().into()),
        });
        let supported = probe_perf_link().unwrap();
        assert!(!supported);

        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                ..
            } => Err((-1, io::Error::from_raw_os_error(EIO))),
            _ => Ok(crate::MockableFd::mock_signed_fd().into()),
        });
        let error = probe_perf_link().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(EIO));
    }

    #[test]
    fn multi_probe_count_checks_u32_bounds() {
        let max = u32::MAX as usize;
        assert_eq!(multi_probe_count(max).unwrap(), u32::MAX);

        #[cfg(target_pointer_width = "64")]
        for len in [max + 1, max + 2] {
            let error = multi_probe_count(len).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn perf_rejection_requires_a_multi_kprobe_program() {
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                attr,
            } => {
                let load = unsafe { &attr.__bindgen_anon_3 };
                assert_eq!(load.prog_type, bpf_prog_type::BPF_PROG_TYPE_KPROBE as u32);
                assert_eq!(
                    load.expected_attach_type,
                    bpf_attach_type::BPF_TRACE_KPROBE_MULTI as u32
                );
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                attr,
            } => {
                assert_eq!(
                    unsafe { attr.link_create.attach_type },
                    bpf_attach_type::BPF_PERF_EVENT as u32
                );
                Err((-1, io::Error::from_raw_os_error(EINVAL)))
            }
            _ => panic!("unexpected syscall: {call:?}"),
        });
        assert!(perf_rejects_kprobe_multi().unwrap());

        // Before the perf attach-type check, even multi programs reached
        // the invalid target fd. That response cannot establish single mode.
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                ..
            } => Ok(crate::MockableFd::mock_signed_fd().into()),
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_LINK_CREATE,
                ..
            } => Err((-1, io::Error::from_raw_os_error(EBADF))),
            _ => panic!("unexpected syscall: {call:?}"),
        });
        assert!(!perf_rejects_kprobe_multi().unwrap());
    }

    #[test]
    fn uprobe_multi_probe_rejects_an_unexpected_link() {
        override_syscall(|_| Ok(crate::MockableFd::mock_signed_fd().into()));
        let error = probe_uprobe_multi_link(UProbeMultiFeature::LinkCreation).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
    }

    // A kernel can support multi-uprobe links while still having the PID filtering bug.
    // Verify that the probe reports LinkCreation as supported and ProcessScopedPidFilter
    // as unsupported on such kernels.
    #[test]
    fn test_probe_uprobe_multi_detects_pid_filter_bug() {
        fn mock_syscall<const INVALID_PID_ERROR: i32>(call: Syscall<'_>) -> SysResult {
            match call {
                Syscall::Ebpf {
                    cmd: bpf_cmd::BPF_PROG_LOAD,
                    attr: _,
                } => Ok(crate::MockableFd::mock_signed_fd().into()),
                Syscall::Ebpf {
                    cmd: bpf_cmd::BPF_LINK_CREATE,
                    attr,
                } => {
                    let link_create = unsafe { &attr.link_create };
                    assert_eq!(
                        link_create.attach_type,
                        bpf_attach_type::BPF_TRACE_UPROBE_MULTI as u32
                    );
                    let multi = unsafe { &link_create.__bindgen_anon_3.uprobe_multi };
                    assert_eq!(
                        unsafe {
                            CStr::from_ptr(ptr::with_exposed_provenance::<c_char>(
                                multi.path as usize,
                            ))
                        },
                        c"/"
                    );
                    let error = match multi.pid {
                        0 => EBADF,
                        u32::MAX => INVALID_PID_ERROR,
                        pid => panic!("unexpected PID {pid}"),
                    };
                    Err((-1, io::Error::from_raw_os_error(error)))
                }
                call => panic!("unexpected syscall {call:?}"),
            }
        }

        // Simulate the buggy kernel returning EBADF for both the basic and invalid-PID probes.
        override_syscall(mock_syscall::<EBADF>);
        assert!(probe_uprobe_multi_link(UProbeMultiFeature::LinkCreation).unwrap());
        assert!(!probe_uprobe_multi_link(UProbeMultiFeature::ProcessScopedPidFilter).unwrap());

        // As a positive control, simulate a fixed kernel returning EINVAL for the invalid PID.
        override_syscall(mock_syscall::<EINVAL>);
        assert!(probe_uprobe_multi_link(UProbeMultiFeature::LinkCreation).unwrap());
        assert!(probe_uprobe_multi_link(UProbeMultiFeature::ProcessScopedPidFilter).unwrap());
    }

    #[test]
    fn test_prog_id_supported() {
        override_syscall(|_: Syscall<'_>| Ok(crate::MockableFd::mock_signed_fd().into()));

        // Ensure that the three map types we can check are accepted
        let supported = probe_prog_id(bpf_map_type::BPF_MAP_TYPE_CPUMAP).unwrap();
        assert!(supported);
        let supported = probe_prog_id(bpf_map_type::BPF_MAP_TYPE_DEVMAP).unwrap();
        assert!(supported);
        let supported = probe_prog_id(bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH).unwrap();
        assert!(supported);

        override_syscall(|_: Syscall<'_>| Err((-1, io::Error::from_raw_os_error(EINVAL))));
        let supported = probe_prog_id(bpf_map_type::BPF_MAP_TYPE_CPUMAP).unwrap();
        assert!(!supported);

        override_syscall(|_: Syscall<'_>| Err((-1, io::Error::from_raw_os_error(EIO))));
        let error = probe_prog_id(bpf_map_type::BPF_MAP_TYPE_CPUMAP).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(EIO));
    }

    #[test]
    #[should_panic = "assertion failed: `BPF_MAP_TYPE_HASH` does not match `bpf_map_type::BPF_MAP_TYPE_CPUMAP | bpf_map_type::BPF_MAP_TYPE_DEVMAP |
bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH`"]
    fn test_prog_id_supported_reject_types() {
        drop(probe_prog_id(bpf_map_type::BPF_MAP_TYPE_HASH));
    }

    #[test]
    fn test_bloom_filter_btf_map_create_uses_void_key_type() {
        const BTF_FD: i32 = 0;

        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_MAP_CREATE,
                attr,
            } => {
                let u = unsafe { attr.__bindgen_anon_1 };
                assert_eq!(u.map_type, BPF_MAP_TYPE_BLOOM_FILTER as u32);
                assert_eq!(u.key_size, 0);
                assert_eq!(u.btf_key_type_id, 0);
                assert_eq!(u.btf_value_type_id, 7);
                assert_eq!(u.btf_fd, BTF_FD as u32);
                assert_eq!(u.map_extra, 3);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            _ => Err((-1, io::Error::from_raw_os_error(EINVAL))),
        });

        let mut info = unsafe { mem::zeroed::<bpf_map_info>() };
        info.type_ = BPF_MAP_TYPE_BLOOM_FILTER as u32;
        info.key_size = 0;
        info.value_size = 4;
        info.max_entries = 64;
        info.map_extra = 3;
        info.btf_key_type_id = 99;
        info.btf_value_type_id = 7;
        let map = parse_map_info(info, PinningType::None);

        let btf_fd = unsafe { BorrowedFd::borrow_raw(BTF_FD) };
        bpf_create_map(c"FILTER", &map, Some(btf_fd), None).unwrap();
    }

    #[rstest]
    #[case::perf_event_array(bpf_map_type::BPF_MAP_TYPE_PERF_EVENT_ARRAY)]
    #[case::cgroup_array(bpf_map_type::BPF_MAP_TYPE_CGROUP_ARRAY)]
    #[case::stack_trace(bpf_map_type::BPF_MAP_TYPE_STACK_TRACE)]
    #[case::array_of_maps(bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS)]
    #[case::hash_of_maps(bpf_map_type::BPF_MAP_TYPE_HASH_OF_MAPS)]
    #[case::devmap(bpf_map_type::BPF_MAP_TYPE_DEVMAP)]
    #[case::devmap_hash(bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH)]
    #[case::cpumap(bpf_map_type::BPF_MAP_TYPE_CPUMAP)]
    #[case::xskmap(bpf_map_type::BPF_MAP_TYPE_XSKMAP)]
    #[case::sockmap(bpf_map_type::BPF_MAP_TYPE_SOCKMAP)]
    #[case::sockhash(bpf_map_type::BPF_MAP_TYPE_SOCKHASH)]
    #[case::queue(bpf_map_type::BPF_MAP_TYPE_QUEUE)]
    #[case::stack(bpf_map_type::BPF_MAP_TYPE_STACK)]
    #[case::ringbuf(bpf_map_type::BPF_MAP_TYPE_RINGBUF)]
    fn test_btf_blocklist_strips_type_ids(#[case] map_type: bpf_map_type) {
        const BTF_FD: i32 = 42;

        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_MAP_CREATE,
                attr,
            } => {
                let u = unsafe { attr.__bindgen_anon_1 };
                assert_eq!(u.btf_key_type_id, 0);
                assert_eq!(u.btf_value_type_id, 0);
                assert_eq!(u.btf_fd, 0);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            _ => Err((-1, io::Error::from_raw_os_error(EINVAL))),
        });

        let mut info = unsafe { mem::zeroed::<bpf_map_info>() };
        info.type_ = map_type as u32;
        info.key_size = 4;
        info.value_size = 4;
        info.max_entries = 64;
        info.btf_key_type_id = 99;
        info.btf_value_type_id = 7;
        let map = parse_map_info(info, PinningType::None);

        let btf_fd = unsafe { BorrowedFd::borrow_raw(BTF_FD) };
        bpf_create_map(c"TEST", &map, Some(btf_fd), None).unwrap();
    }

    #[rstest]
    #[case::hash(bpf_map_type::BPF_MAP_TYPE_HASH, 4)]
    #[case::bloom_filter(BPF_MAP_TYPE_BLOOM_FILTER, 0)]
    fn test_map_create_without_btf(#[case] map_type: bpf_map_type, #[case] key_size: u32) {
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_MAP_CREATE,
                attr,
            } => {
                let u = unsafe { attr.__bindgen_anon_1 };
                assert_eq!(
                    (u.btf_fd, u.btf_key_type_id, u.btf_value_type_id),
                    (0, 0, 0)
                );
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            call => panic!("unexpected syscall {call:?}"),
        });

        let mut info = unsafe { mem::zeroed::<bpf_map_info>() };
        info.type_ = map_type as u32;
        info.key_size = key_size;
        info.value_size = 4;
        info.max_entries = 64;
        info.btf_key_type_id = 99;
        info.btf_value_type_id = 7;
        let map = parse_map_info(info, PinningType::None);

        bpf_create_map(c"TEST", &map, None, None).unwrap();
    }
}
