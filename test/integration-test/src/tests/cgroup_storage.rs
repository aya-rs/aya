#![expect(
    deprecated,
    reason = "exercising the deprecated cgroup storage map types"
)]

use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::fd::{AsFd as _, AsRawFd as _, BorrowedFd},
    process,
};

use aya::{
    EbpfLoader,
    maps::{CgroupStorage, CgroupStorageKey, MapType, PerCpuCgroupStorage},
    programs::{CgroupAttachMode, CgroupSockAddr},
    test_helpers::{Cgroup, NetNsGuard},
};
use aya_obj::generated::bpf_attach_type::BPF_CGROUP_INET4_CONNECT;
use rstest::rstest;

/// Returns the id of the cgroup open at `fd`, which keys cgroup storage [1].
///
/// This is not `st_ino`: where `ino_t` is 32 bits wide, the kernfs node id
/// keeps a generation number in its upper 32 bits [2]. kernfs encodes the
/// whole id in the file handle [3], from which the kernel selftests read it
/// too [4].
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/local_storage.c#L577
/// [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/kernfs.h#L223-L227
/// [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/fs/kernfs/mount.c#L82-L95
/// [4]: https://github.com/torvalds/linux/blob/7d0a66e4b/tools/testing/selftests/bpf/cgroup_helpers.c#L473-L516
fn cgroup_id(fd: BorrowedFd<'_>) -> u64 {
    /// <https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/exportfs.h#L131-L134>
    const FILEID_KERNFS: i32 = 0xfe;

    #[repr(C)]
    struct Handle {
        header: libc::file_handle,
        id: u64,
    }

    let id_bytes = u32::try_from(size_of::<u64>()).unwrap();
    let mut handle = Handle {
        header: libc::file_handle {
            handle_bytes: id_bytes,
            handle_type: 0,
            f_handle: [],
        },
        id: 0,
    };
    let mut mount_id = 0;
    let ret = unsafe {
        libc::name_to_handle_at(
            fd.as_raw_fd(),
            c"".as_ptr(),
            (&raw mut handle).cast(),
            &raw mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    assert_eq!(ret, 0, "name_to_handle_at: {}", io::Error::last_os_error());
    let Handle {
        header:
            libc::file_handle {
                handle_bytes,
                handle_type,
                f_handle: [],
            },
        id,
    } = handle;
    assert_eq!(handle_bytes, id_bytes);
    assert_eq!(handle_type, FILEID_KERNFS);
    id
}

#[rstest]
#[case::legacy("STORAGE_LEGACY", "PERCPU_LEGACY", "connect4_legacy")]
#[case::btf("STORAGE", "PERCPU", "connect4_btf")]
#[test_attr(test_log::test)]
fn cgroup_storage(#[case] storage_map: &str, #[case] percpu_map: &str, #[case] prog: &str) {
    let missing = super::unsupported_map_names([
        (MapType::CgroupStorage, &["STORAGE", "STORAGE_LEGACY"][..]),
        (MapType::PerCpuCgroupStorage, &["PERCPU", "PERCPU_LEGACY"]),
    ]);
    let Some(mut bpf) = super::map_load_or_expect_unsupported(
        EbpfLoader::new().load(crate::CGROUP_STORAGE),
        &missing,
    ) else {
        return;
    };

    let _netns = NetNsGuard::new().unwrap();
    let root = Cgroup::root().unwrap();
    let cgroup = root.create_child(prog).unwrap();
    let cgroup_fd = cgroup.fd().unwrap();
    let cgroup_id = cgroup_id(cgroup_fd.as_fd());

    {
        let program: &mut CgroupSockAddr = bpf
            .program_mut(prog)
            .unwrap_or_else(|| panic!("missing program {prog}"))
            .try_into()
            .unwrap_or_else(|err| panic!("program {prog} is not a cgroup_sock_addr: {err}"));
        program
            .load()
            .unwrap_or_else(|err| panic!("load {prog}: {err}"));
        program
            .attach(cgroup_fd, CgroupAttachMode::Single)
            .unwrap_or_else(|err| panic!("attach {prog}: {err}"));
    }

    let cgroup = cgroup.into_cgroup();
    cgroup.write_pid(process::id()).unwrap();

    // A single connect over loopback fires the connect4 program exactly once.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    TcpStream::connect(addr).unwrap();

    let key = CgroupStorageKey::new(cgroup_id, BPF_CGROUP_INET4_CONNECT as u32);

    let storage = CgroupStorage::<_, u64>::try_from(bpf.map(storage_map).unwrap()).unwrap();
    assert_eq!(storage.get(key, 0).unwrap(), 1);

    let percpu = PerCpuCgroupStorage::<_, u64>::try_from(bpf.map(percpu_map).unwrap()).unwrap();
    let percpu = percpu.get(key, 0).unwrap();
    assert_eq!(percpu.iter().sum::<u64>(), 1);
}
