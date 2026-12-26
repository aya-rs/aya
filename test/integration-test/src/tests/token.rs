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
    ffi::{CStr, CString},
    fs,
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd},
        unix::{ffi::OsStrExt as _, process::CommandExt as _},
    },
    process::{Command, Stdio},
};

use aya::{
    maps::MapType,
    programs::{CgroupSkbAttachType, ProgramType},
    sys::SyscallError,
    token::{BpfCommand, BpfToken, BpffsDelegation, create_bpffs_context, mount_delegated_bpffs},
    util::KernelVersion,
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat},
    mount::{MntFlags, umount2},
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

/// Opens the root directory of a detached bpffs mount.
///
/// `fsmount(2)` returns an `O_PATH` file descriptor, which `BPF_TOKEN_CREATE` rejects.
fn open_root(mount: OwnedFd) -> Result<OwnedFd, Errno> {
    openat(
        mount,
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

    let fs_fd = create_bpffs_context().unwrap();
    send_fd(sock.as_fd(), fs_fd.as_fd()).unwrap();
    // The parent closes the socket if it can't mount the bpffs instance.
    let Ok(mount) = recv_fd(sock.as_fd()) else {
        return;
    };
    let bpffs = open_root(mount).unwrap();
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
/// instance owned by the new user namespace and mounted with `delegation`.
fn with_userns_bpffs(delegation: &BpffsDelegation, op: &str) -> Result<(), Errno> {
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
    let mount = match mount_delegated_bpffs(fs_fd, delegation) {
        Ok(mount) => mount,
        Err(err) => {
            drop(parent_sock);
            let status = child.wait().unwrap();
            assert!(status.success(), "child failed: {status}");
            return Err(errno(&err));
        }
    };
    send_fd(parent_sock.as_fd(), mount.as_fd()).unwrap();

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

fn errno(err: &SyscallError) -> Errno {
    let SyscallError { call: _, io_error } = err;
    Errno::from_raw(io_error.raw_os_error().unwrap())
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

#[test_log::test]
fn create_in_user_namespace() {
    assert_eq!(
        with_userns_bpffs(BpffsDelegation::default().all_commands(), "create_token"),
        in_user_namespace(Ok(()))
    );
}

#[test_log::test]
fn create_with_unknown_flags_fails() {
    // No flags are defined yet, so any flag is rejected:
    // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/syscall.c#L5614-L5616.
    assert_eq!(
        with_userns_bpffs(
            BpffsDelegation::default().all_commands(),
            "create_token_with_flags"
        ),
        in_user_namespace(Err(Errno::EINVAL))
    );
}

#[test_log::test]
fn create_without_delegation_fails() {
    // A token can only be created from a bpffs instance that delegates something:
    // https://github.com/torvalds/linux/blob/a38297e3f/kernel/bpf/token.c#L165-L172.
    assert_eq!(
        with_userns_bpffs(&BpffsDelegation::default(), "create_token"),
        in_user_namespace(Err(Errno::ENOENT))
    );
}

#[test_log::test]
fn create_in_init_user_namespace_fails() {
    let mount = mount_delegated_bpffs(
        create_bpffs_context().unwrap(),
        BpffsDelegation::default().all_commands(),
    )
    .unwrap();
    let bpffs = open_root(mount).unwrap();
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

/// Attaches a detached bpffs mount and returns its super block options.
fn bpffs_options(mount: BorrowedFd<'_>) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
    let ret = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    Errno::result(ret).unwrap();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    // The caller still holds the mount file descriptor.
    umount2(dir.path(), MntFlags::MNT_DETACH).unwrap();

    // https://docs.kernel.org/filesystems/proc.html#proc-pid-mountinfo-information-about-mounts
    let mount_point = dir.path().to_str().unwrap();
    let line = mountinfo
        .lines()
        .find(|line| line.split(' ').nth(4) == Some(mount_point))
        .unwrap();
    line.rsplit(' ').next().unwrap().to_owned()
}

/// Mounts a bpffs instance with `delegation` and checks that the kernel reports
/// the `expected` delegation options.
fn assert_delegation_options(delegation: &BpffsDelegation, expected: &[&str]) {
    let mount = mount_delegated_bpffs(create_bpffs_context().unwrap(), delegation).unwrap();
    let options = bpffs_options(mount.as_fd());
    if token_supported() {
        for expected in expected {
            assert!(
                options.split(',').any(|option| option == *expected),
                "{expected} not in {options}"
            );
        }
    } else {
        // Older kernels ignore the delegation options, which they don't know:
        // https://github.com/torvalds/linux/blob/e8f897f4a/kernel/bpf/inode.c#L661-L674.
        assert!(!options.contains("delegate_"), "{options}");
    }
}

#[test_log::test]
fn delegation_options() {
    let mut delegation = BpffsDelegation::default();
    delegation
        .command(BpfCommand::BPF_MAP_CREATE)
        .command(BpfCommand::BPF_PROG_LOAD)
        .map_type(MapType::Array)
        .program_type(ProgramType::SocketFilter)
        .attach_type(CgroupSkbAttachType::Ingress);
    assert_delegation_options(
        &delegation,
        &[
            "delegate_cmds=map_create:prog_load",
            "delegate_maps=array",
            "delegate_progs=socket_filter",
            "delegate_attachs=cgroup_inet_ingress",
        ],
    );
}

#[test_log::test]
fn delegation_options_any() {
    let mut delegation = BpffsDelegation::default();
    delegation
        .all_commands()
        .all_map_types()
        .all_program_types()
        .all_attach_types();
    assert_delegation_options(
        &delegation,
        &[
            "delegate_cmds=any",
            "delegate_maps=any",
            "delegate_progs=any",
            "delegate_attachs=any",
        ],
    );
}
