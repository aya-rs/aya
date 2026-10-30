//! BPF token tests.
//!
//! The kernel only creates a BPF token in the non-initial user namespace that
//! owns the bpffs instance, and only a privileged process may set the
//! delegation options of a bpffs instance. Like the kernel selftests, the
//! tests below therefore run a child in new user and mount namespaces, which
//! creates a bpffs context with `fsopen(2)`. The privileged parent configures
//! and mounts that context and hands the mount back to the child, which then
//! creates the token.
//!
//! The child is this test binary, re-executed to run `userns_child`:
//! `unshare(CLONE_NEWUSER)` requires a single-threaded process, which the
//! test harness isn't, so the child unshares between `fork` and `exec`.
//!
//! See <https://github.com/torvalds/linux/blob/a38297e3f/tools/testing/selftests/bpf/prog_tests/token.c>.

use std::{
    env,
    error::Error,
    ffi::CStr,
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd},
        unix::process::CommandExt as _,
    },
    process::{Command, Stdio},
};

use aya::{
    Ebpf, EbpfLoader,
    maps::CpuMap,
    programs::{Extension, Xdp},
    token::BpfToken,
    util::KernelVersion,
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat},
    sys::{
        socket::{
            AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
            recvmsg, sendmsg, socketpair,
        },
        stat::Mode,
    },
};

/// The environment variable naming the operation `userns_child` runs.
const CHILD_OP_ENV: &str = "AYA_TOKEN_TEST_CHILD_OP";

/// The file descriptor of the socket connecting the child to the parent.
const CHILD_SOCK_FD: RawFd = 3;

/// An operation run by the child on the root directory of its bpffs instance.
type ChildOp = fn(OwnedFd) -> Result<(), Errno>;

/// The operations `userns_child` can run, by name.
const CHILD_OPS: &[(&str, ChildOp)] = &[
    ("create_token", create_token),
    ("create_token_with_flags", create_token_with_flags),
    ("load_pass_with_token", load_pass_with_token),
    ("load_pass_without_token", load_pass_without_token),
    ("load_global_data", load_global_data),
    ("use_cpu_map", use_cpu_map),
    ("load_extension", load_extension),
];

const DELEGATE_ANY: &[(&CStr, &CStr)] = &[
    (c"delegate_cmds", c"any"),
    (c"delegate_maps", c"any"),
    (c"delegate_progs", c"any"),
    (c"delegate_attachs", c"any"),
];

/// Returns whether the kernel supports BPF tokens, which were added in 6.9:
/// <https://github.com/torvalds/linux/commit/35f96de04>.
fn token_supported() -> bool {
    KernelVersion::current().unwrap() >= KernelVersion::new(6, 9, 0)
}

/// Returns `expected` on kernels with BPF token support, and the error older
/// kernels return when the parent creates the child's bpffs instance otherwise.
fn in_user_namespace(expected: Result<(), Errno>) -> Result<(), Errno> {
    if token_supported() {
        expected
    } else {
        // bpffs supports user namespaces since 6.9, along with BPF tokens:
        // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/inode.c#L1092.
        Err(Errno::EPERM)
    }
}

fn syscall_fd(ret: libc::c_long) -> Result<OwnedFd, Errno> {
    let fd = Errno::result(ret)?;
    let fd = RawFd::try_from(fd).map_err(|_overflow| Errno::EBADF)?;
    // SAFETY: the syscall returned a new file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fsopen_bpf() -> Result<OwnedFd, Errno> {
    syscall_fd(unsafe { libc::syscall(libc::SYS_fsopen, c"bpf".as_ptr(), libc::FSOPEN_CLOEXEC) })
}

fn fsconfig(
    fs_fd: BorrowedFd<'_>,
    cmd: libc::c_uint,
    key: Option<&CStr>,
    value: Option<&CStr>,
) -> Result<(), Errno> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fs_fd.as_raw_fd(),
            cmd,
            key.map_or(std::ptr::null(), CStr::as_ptr),
            value.map_or(std::ptr::null(), CStr::as_ptr),
            0,
        )
    };
    Errno::result(ret).map(drop)
}

/// Sets the delegation options of a bpffs context, then creates and mounts it.
///
/// Returns a file descriptor for the root directory of the detached mount.
fn mount_bpffs(fs_fd: BorrowedFd<'_>, options: &[(&CStr, &CStr)]) -> Result<OwnedFd, Errno> {
    for (key, value) in options {
        fsconfig(fs_fd, libc::FSCONFIG_SET_STRING, Some(key), Some(value))?;
    }
    fsconfig(fs_fd, libc::FSCONFIG_CMD_CREATE, None, None)?;
    let mnt_fd = syscall_fd(unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            fs_fd.as_raw_fd(),
            libc::FSMOUNT_CLOEXEC,
            0,
        )
    })?;
    // `fsmount` returns an `O_PATH` file descriptor, which `BPF_TOKEN_CREATE` rejects.
    openat(
        mnt_fd,
        c".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
}

fn send_fd(sock: BorrowedFd<'_>, fd: BorrowedFd<'_>) -> Result<(), Errno> {
    let fds = [fd.as_raw_fd()];
    sendmsg::<()>(
        sock.as_raw_fd(),
        &[IoSlice::new(&[0])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .map(drop)
}

fn recv_fd(sock: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let mut buf = [0];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg_buf = nix::cmsg_space!(RawFd);
    let msg = recvmsg::<()>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg
            && let [fd] = fds.as_slice()
        {
            // SAFETY: the kernel installed a new file descriptor for us.
            return Ok(unsafe { OwnedFd::from_raw_fd(*fd) });
        }
    }
    Err(Errno::EBADMSG)
}

/// Writes `contents` to the file at `path` with async-signal-safe system calls only.
fn write_file_raw(path: &CStr, contents: &[u8]) -> io::Result<()> {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let ret = unsafe { libc::write(fd, contents.as_ptr().cast(), contents.len()) };
    let error = io::Error::last_os_error();
    unsafe {
        libc::close(fd);
    }
    if ret < 0 { Err(error) } else { Ok(()) }
}

/// Runs the operation named by `CHILD_OP_ENV` when re-executed by
/// `with_userns_bpffs`, and does nothing otherwise.
#[test]
fn userns_child() {
    let Some(op) = env::var_os(CHILD_OP_ENV) else {
        return;
    };
    let (_, op) = CHILD_OPS.iter().find(|(name, _)| op == *name).unwrap();
    // SAFETY: the parent passes the socket at this file descriptor.
    let sock = unsafe { OwnedFd::from_raw_fd(CHILD_SOCK_FD) };

    let fs_fd = fsopen_bpf().unwrap();
    send_fd(sock.as_fd(), fs_fd.as_fd()).unwrap();
    // The parent closes the socket if it can't mount the bpffs instance.
    let Ok(bpffs) = recv_fd(sock.as_fd()) else {
        return;
    };
    // 0 encodes success, so encode `Errno::UnknownErrno` (0) as -1.
    let result: i32 = match op(bpffs) {
        Ok(()) => 0,
        Err(errno) => match errno as i32 {
            0 => -1,
            errno => errno,
        },
    };
    nix::unistd::write(&sock, &result.to_ne_bytes()).unwrap();
}

/// Runs the child operation `op` in new user and mount namespaces, on a bpffs
/// instance owned by the new user namespace and mounted with the delegation
/// `options`.
fn with_userns_bpffs(options: &[(&CStr, &CStr)], op: &str) -> Result<(), Errno> {
    let (parent_sock, child_sock) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .unwrap();
    let child_sock_fd = child_sock.as_raw_fd();

    // Unlike the path of the test binary, which may be in a directory the new user
    // namespace can't access, `/proc/self/exe` doesn't need a path walk.
    let mut command = Command::new("/proc/self/exe");
    command
        .args(["tests::token::userns_child", "--exact", "--nocapture"])
        .env(CHILD_OP_ENV, op)
        .stdout(Stdio::null());
    // SAFETY: the closure only makes async-signal-safe system calls.
    unsafe {
        command.pre_exec(move || {
            // The new mount namespace is owned by the new user namespace, in which the child
            // has all capabilities, so it can create a bpffs context and later a token.
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                return Err(io::Error::last_os_error());
            }
            // The child only keeps these capabilities across `execve` if it is root in the
            // new user namespace: https://man7.org/linux/man-pages/man7/user_namespaces.7.html.
            write_file_raw(c"/proc/self/uid_map", b"0 0 1")?;
            write_file_raw(c"/proc/self/setgroups", b"deny")?;
            write_file_raw(c"/proc/self/gid_map", b"0 0 1")?;
            if libc::dup2(child_sock_fd, CHILD_SOCK_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            // `dup2` keeps `FD_CLOEXEC` when both file descriptors are the same.
            if libc::fcntl(CHILD_SOCK_FD, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(child_sock);

    let fs_fd = recv_fd(parent_sock.as_fd()).unwrap();
    let bpffs = match mount_bpffs(fs_fd.as_fd(), options) {
        Ok(bpffs) => bpffs,
        Err(errno) => {
            drop(parent_sock);
            let status = child.wait().unwrap();
            assert!(status.success(), "child failed: {status}");
            return Err(errno);
        }
    };
    send_fd(parent_sock.as_fd(), bpffs.as_fd()).unwrap();

    let mut result = [0; size_of::<i32>()];
    let read = nix::unistd::read(parent_sock.as_fd(), &mut result).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "child failed: {status}");
    assert_eq!(read, result.len());
    match i32::from_ne_bytes(result) {
        0 => Ok(()),
        errno => Err(Errno::from_raw(errno)),
    }
}

/// Returns the OS error at the root of `err`, printing `err` to help debugging.
fn errno(err: &(dyn Error + 'static)) -> Errno {
    eprintln!("{err:?}");
    let mut source = Some(err);
    while let Some(err) = source {
        if let Some(raw) = err
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
        {
            return Errno::from_raw(raw);
        }
        source = err.source();
    }
    Errno::UnknownErrno
}

fn create_token(bpffs: OwnedFd) -> Result<(), Errno> {
    BpfToken::create(bpffs, 0)
        .map(drop)
        .map_err(|err| errno(&err))
}

fn create_token_with_flags(bpffs: OwnedFd) -> Result<(), Errno> {
    BpfToken::create(bpffs, 1)
        .map(drop)
        .map_err(|err| errno(&err))
}

/// Loads an XDP program, which requires `CAP_NET_ADMIN`. The child only holds it
/// in its user namespace, so loading always goes through the token, whatever
/// `kernel.unprivileged_bpf_disabled` allows unprivileged processes to do.
fn load_xdp(mut bpf: Ebpf) -> Result<(), Errno> {
    let prog: &mut Xdp = bpf.program_mut("pass").unwrap().try_into().unwrap();
    prog.load().map_err(|err| errno(&err))
}

fn load_pass_with_token(bpffs: OwnedFd) -> Result<(), Errno> {
    let token = BpfToken::create(bpffs, 0).map_err(|err| errno(&err))?;
    let bpf = EbpfLoader::new()
        .token(&token)
        .load(crate::PASS)
        .map_err(|err| errno(&err))?;
    load_xdp(bpf)
}

fn load_pass_without_token(_bpffs: OwnedFd) -> Result<(), Errno> {
    let bpf = Ebpf::load(crate::PASS).map_err(|err| errno(&err))?;
    load_xdp(bpf)
}

/// Loads an object whose global variables and BTF are only usable when the
/// kernel features are probed through the token.
fn load_global_data(bpffs: OwnedFd) -> Result<(), Errno> {
    let token = BpfToken::create(bpffs, 0).map_err(|err| errno(&err))?;
    let mut bpf = EbpfLoader::new()
        .token(&token)
        .load(crate::VARIABLES_RELOC)
        .map_err(|err| errno(&err))?;
    // Aya skips global data maps when it believes the kernel doesn't support them.
    for name in [".bss", ".data", ".rodata"] {
        if bpf.map(name).is_none() {
            eprintln!("missing global data map {name}");
            return Err(Errno::ENOENT);
        }
    }
    let prog: &mut Xdp = bpf
        .program_mut("variables_reloc")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().map_err(|err| errno(&err))
}

/// Uses a map whose layout depends on kernel features probed through the token.
fn use_cpu_map(bpffs: OwnedFd) -> Result<(), Errno> {
    let token = BpfToken::create(bpffs, 0).map_err(|err| errno(&err))?;
    let mut bpf = EbpfLoader::new()
        .token(&token)
        .load(crate::CPU_MAP)
        .map_err(|err| errno(&err))?;
    let mut cpus = CpuMap::try_from(bpf.take_map("CPUS").unwrap()).map_err(|err| errno(&err))?;
    cpus.set(0, 2048, None, 0).map_err(|err| errno(&err))?;
    let value = cpus.get(0, 0).map_err(|err| errno(&err))?;
    if value.queue_size != 2048 {
        eprintln!("unexpected CPU map value {value:?}");
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Loads an extension, whose target's BTF is looked up through the token.
fn load_extension(bpffs: OwnedFd) -> Result<(), Errno> {
    let token = BpfToken::create(bpffs, 0).map_err(|err| errno(&err))?;
    let mut bpf = EbpfLoader::new()
        .token(&token)
        .load(crate::MAIN)
        .map_err(|err| errno(&err))?;
    let pass: &mut Xdp = bpf.program_mut("xdp_pass").unwrap().try_into().unwrap();
    pass.load().map_err(|err| errno(&err))?;
    let target = pass.fd().unwrap().try_clone().map_err(|err| errno(&err))?;

    let mut bpf = EbpfLoader::new()
        .token(&token)
        .extension("xdp_drop")
        .load(crate::EXT)
        .map_err(|err| errno(&err))?;
    let drop_: &mut Extension = bpf.program_mut("xdp_drop").unwrap().try_into().unwrap();
    drop_.load(target, "xdp_pass").map_err(|err| errno(&err))
}

#[test_log::test]
fn create_in_user_namespace() {
    assert_eq!(
        with_userns_bpffs(&[(c"delegate_cmds", c"any")], "create_token"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn create_with_unknown_flags_fails() {
    // No flags are defined yet, so any flag is rejected:
    // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/syscall.c#L5614-L5616.
    assert_eq!(
        with_userns_bpffs(&[(c"delegate_cmds", c"any")], "create_token_with_flags"),
        in_user_namespace(Err(Errno::EINVAL))
    );
}

#[test_log::test]
fn create_without_delegation_fails() {
    // A token can only be created from a bpffs instance that delegates something:
    // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/token.c#L165-L172.
    assert_eq!(
        with_userns_bpffs(&[], "create_token"),
        in_user_namespace(Err(Errno::ENOENT))
    );
}

#[test_log::test]
fn create_in_init_user_namespace_fails() {
    let fs_fd = fsopen_bpf().unwrap();
    let bpffs = mount_bpffs(fs_fd.as_fd(), &[(c"delegate_cmds", c"any")]).unwrap();
    let expected = if token_supported() {
        // Tokens can't be created in the initial user namespace:
        // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/token.c#L159-L163.
        Errno::EOPNOTSUPP
    } else {
        // Older kernels reject the unknown `BPF_TOKEN_CREATE` command:
        // https://github.com/torvalds/linux/blob/e8f897f4a/kernel/bpf/syscall.c#L5551-L5553.
        Errno::EINVAL
    };
    assert_eq!(create_token(bpffs), Err(expected));
}

#[test_log::test]
fn load_with_token() {
    assert_eq!(
        with_userns_bpffs(DELEGATE_ANY, "load_pass_with_token"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn load_without_token_fails() {
    assert_eq!(
        with_userns_bpffs(DELEGATE_ANY, "load_pass_without_token"),
        in_user_namespace(Err(Errno::EPERM))
    );
}

#[test_log::test]
fn load_global_data_with_token() {
    assert_eq!(
        with_userns_bpffs(DELEGATE_ANY, "load_global_data"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn load_with_least_privilege_delegation() {
    // Delegate what the object needs (XDP programs and the global data array maps) plus what
    // Aya's feature probes need: socket filters without an expected attach type, which the
    // kernel checks as attach type 0 (`BPF_CGROUP_INET_INGRESS`).
    let delegation: &[(&CStr, &CStr)] = &[
        (c"delegate_cmds", c"btf_load:map_create:prog_load"),
        (c"delegate_maps", c"array"),
        (c"delegate_progs", c"socket_filter:xdp"),
        (c"delegate_attachs", c"cgroup_inet_ingress:xdp"),
    ];
    assert_eq!(
        with_userns_bpffs(delegation, "load_global_data"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn cpu_map_with_token() {
    assert_eq!(
        with_userns_bpffs(DELEGATE_ANY, "use_cpu_map"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn load_extension_with_token() {
    let expected = if KernelVersion::current().unwrap() >= KernelVersion::new(6, 15, 0) {
        Ok(())
    } else {
        // `BPF_BTF_GET_FD_BY_ID` accepts a token since 6.15, and older kernels reject the
        // token's attribute: https://github.com/torvalds/linux/blob/0ff41df1c/kernel/bpf/syscall.c#L5146-L5170.
        Err(Errno::EINVAL)
    };
    assert_eq!(
        with_userns_bpffs(DELEGATE_ANY, "load_extension"),
        in_user_namespace(expected)
    );
}
