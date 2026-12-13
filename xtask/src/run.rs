#![allow(clippy::print_stdout, reason = "xtask is a CLI tool")]
#![allow(clippy::print_stderr, reason = "xtask is a CLI tool")]
#![allow(clippy::use_debug, reason = "debug output aids troubleshooting")]

use std::{
    collections::BTreeSet,
    env,
    ffi::{OsStr, OsString},
    fmt::{Arguments, Write as _},
    fs::{self, File, OpenOptions},
    future,
    io::{self, BufWriter, Write},
    iter, mem,
    num::NonZeroUsize,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use cargo_metadata::{Artifact, CompilerMessage, Message, Target};
use clap::{Parser, ValueEnum};
use futures::{StreamExt as _, future::Either, stream};
use nix::sys::stat::{Mode, SFlag};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWriteExt as _};
use walkdir::WalkDir;
use xtask::{AYA_BUILD_INTEGRATION_BPF, Errors, libbpf_sys_env};

use crate::{
    alpine::download_alpine_kernel_packages,
    http::HttpClient,
    kernel_package::KernelPackage,
    ubuntu_mainline::{self, download_ubuntu_mainline_kernel_packages},
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KernelArchitecture {
    Amd64,
    Arm64,
    Armhf,
    X86,
}

struct GitHubLogGroup;

impl GitHubLogGroup {
    fn new(title: Arguments<'_>) -> Option<Self> {
        if env::var_os("GITHUB_ACTIONS").is_none_or(|value| value != "true") {
            return None;
        }

        println!("::group::{title}");
        Some(Self)
    }
}

impl Drop for GitHubLogGroup {
    fn drop(&mut self) {
        println!("::endgroup::");
    }
}

#[derive(Parser)]
enum Environment {
    /// Runs the integration tests locally.
    Local {
        /// The command used to wrap your application.
        #[clap(short, long, default_value = "sudo -E")]
        runner: String,
    },
    /// Runs the integration tests in a VM.
    VM {
        /// The cache directory in which to store intermediate artifacts.
        #[clap(long)]
        cache_dir: PathBuf,

        /// Architecture to resolve kernel version arguments for. x86 kernels
        /// come from Alpine Linux and the others from Ubuntu Mainline.
        #[clap(long, value_enum)]
        kernel_arch: KernelArchitecture,

        /// Kernel versions such as 5.15 or 6.6.
        #[clap(required = true, value_name = "VERSION")]
        kernels: Vec<String>,

        /// The number of VMs to run at once. Defaults to all of them.
        #[clap(short, long)]
        jobs: Option<NonZeroUsize>,
    },
}

const INTEGRATION_TEST_PACKAGE: &str = "integration-test";

const AYA_BUILD_TARGET_DIR: &str = "AYA_BUILD_TARGET_DIR";

#[derive(Parser)]
pub(crate) struct Options {
    #[clap(subcommand)]
    environment: Environment,

    /// The package whose tests to build and run.
    #[clap(short = 'p', long, global = true, default_value = INTEGRATION_TEST_PACKAGE)]
    package: String,

    /// Arguments to pass to your application.
    #[clap(global = true, last = true)]
    run_args: Vec<OsString>,
}

pub(crate) async fn build<F>(target: Option<&str>, f: F) -> Result<Vec<(String, PathBuf)>>
where
    F: FnOnce(&mut Command) -> &mut Command,
{
    // Always use rust-lld in case we're cross-compiling.
    let mut cargo = Command::new("cargo");
    cargo.args(["build", "--message-format=json"]);
    if let Some(target) = target {
        cargo.args(["--target", target]);
    }
    f(&mut cargo);
    let mut cargo = tokio::process::Command::from(cargo);

    let mut cargo_child = cargo
        .stdout(Stdio::piped())
        // Don't leave cargo running if we bail out early.
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn {cargo:?}"))?;

    let mut stdout = Lines::new(tokio::io::BufReader::new(
        cargo_child.stdout.take().unwrap(),
    ));
    let mut executables = Vec::new();
    while let Some(line) = stdout
        .next_line()
        .await
        .context("failed to read cargo output")?
    {
        for message in Message::parse_stream(line) {
            #[expect(clippy::collapsible_match, reason = "better captures intent")]
            match message.context("valid JSON")? {
                Message::CompilerArtifact(Artifact {
                    executable,
                    target: Target { name, .. },
                    ..
                }) => {
                    if let Some(executable) = executable {
                        executables.push((name, executable.into()));
                    }
                }
                Message::CompilerMessage(CompilerMessage { message, .. }) => {
                    if let Some(rendered) = message.rendered {
                        print!("{rendered}");
                    }
                }
                Message::TextLine(line) => {
                    println!("{line}");
                }
                _ => {}
            }
        }
    }

    let status = cargo_child
        .wait()
        .await
        .with_context(|| format!("failed to wait for {cargo:?}"))?;
    if status.code() != Some(0) {
        bail!("{cargo:?} failed: {status:?}")
    }
    Ok(executables)
}

/// Magic bytes of a newc archive, according to the [initramfs buffer format][initramfs-format]
/// specification.
///
/// [initramfs-format]: https://github.com/torvalds/linux/blob/v7.1/Documentation/driver-api/early-userspace/buffer-format.rst
const NEWC_MAGIC: &[u8] = b"070701";

/// Length of the newc header, according to the [initramfs buffer format][initramfs-format]
/// specification.
///
/// The 13 numeric fields contain 32-bit values, but they are not stored as four-byte binary
/// integers. Each value is encoded as exactly eight ASCII hexadecimal bytes. Eight hexadecimal
/// digits cover the full range of a `u32`; using a `u64` could produce more than eight digits and
/// violate the fixed-width format. The header is therefore the six-byte magic followed by 13
/// eight-byte fields.
///
/// [initramfs-format]: https://github.com/torvalds/linux/blob/v7.1/Documentation/driver-api/early-userspace/buffer-format.rst
const NEWC_HEADER_LEN: u64 =
    // Magic bytes.
    6 +
        // 13 fields encoded as eight ASCII hexadecimal bytes:
        //
        // * inode
        // * mode
        // * UID
        // * GID
        // * nlink
        // * mtime
        // * file_size
        // * dev_major
        // * dev_minor
        // * rdev_major
        // * rdev_minor
        // * name_len
        // * checksum
        //
        // See `CpioArchiveBuilder::append` for details about the purpose of these fields.
        13 * 8;

struct CpioArchiveBuilder<W: Write> {
    current_inode: u32,
    inner: W,
}

impl<W: Write> CpioArchiveBuilder<W> {
    const fn new(inner: W) -> Self {
        Self {
            current_inode: 0,
            inner,
        }
    }

    /// Adds a new entry to this archive. The `name` must be relative to the
    /// root (it must not start with `/`). The `nlink` parameter sets the number
    /// of hard links for the entry.
    fn append(
        &mut self,
        name: &[u8],
        file_type: SFlag,
        mode: Mode,
        mtime: u32,
        source: Option<&Path>,
        nlink: u32,
    ) -> Result<()> {
        fn write_padding<W: Write>(writer: &mut W, len: u64) -> Result<()> {
            const ZEROES: [u8; 3] = [0; 3];

            let padding = ((4 - (len % 4)) % 4) as usize;
            writer.write_all(&ZEROES[..padding])?;
            Ok(())
        }

        let Self {
            current_inode,
            inner,
        } = self;

        let name_len = name
            .len()
            // `namesize` attribute in cpio header needs to include the null byte.
            .checked_add(1)
            .ok_or_else(|| {
                anyhow!(
                    "adding a null byte to name `{}` with length {} overflows",
                    OsStr::from_bytes(name).display(),
                    name.len()
                )
            })?;
        let name_len_u32 = u32::try_from(name_len)
            .with_context(|| format!("name length {name_len} does not fit in u32"))?;
        let file_size = if let Some(source) = &source {
            let file_size = fs::metadata(source)
                .with_context(|| format!("failed to get metadata for {}", source.display()))?
                .len();
            u32::try_from(file_size)
                .with_context(|| format!("cpio file size {file_size} does not fit in `u32`"))?
        } else {
            0
        };
        inner.write_all(NEWC_MAGIC)?;
        write!(inner, "{current_inode:08x}")?;
        write!(inner, "{:08x}", file_type.bits() | mode.bits())?;
        // UID and GID, 0 represents `root`.
        write!(inner, "{:08x}", 0)?;
        write!(inner, "{:08x}", 0)?;
        write!(inner, "{nlink:08x}")?;
        write!(inner, "{mtime:08x}")?;
        write!(inner, "{file_size:08x}")?;
        // dev_major/dev_minor: file device number (0 for initramfs files).
        write!(inner, "{:08x}", 0)?;
        write!(inner, "{:08x}", 0)?;
        // rdev_major/rdev_minor: device node number (0 for regular files/directories).
        write!(inner, "{:08x}", 0)?;
        write!(inner, "{:08x}", 0)?;
        write!(inner, "{name_len_u32:08x}")?;
        // Checksum; actual value not required anymore in newc cpio format.
        write!(inner, "{:08x}", 0)?;
        inner.write_all(name)?;
        inner.write_all(b"\0")?;
        write_padding(inner, NEWC_HEADER_LEN + name_len as u64)?;
        if let Some(source) = source {
            let mut src_file = File::open(source)
                .with_context(|| format!("failed to open {}", source.display()))?;
            let copied = io::copy(&mut src_file, inner)?;
            if copied != u64::from(file_size) {
                bail!(
                    "cpio size mismatch for {}: header={} bytes, copied={} bytes",
                    source.display(),
                    file_size,
                    copied
                );
            }
            write_padding(inner, copied)?;
        }

        *current_inode = current_inode.checked_add(1).with_context(|| {
            format!(
                "`CpioArchiveBuilder` does not support adding more than {} entries",
                u32::MAX
            )
        })?;

        Ok(())
    }

    /// Adds a directory to this archive. The `path` must be relative to the
    /// root (it must not start with `/`).
    fn append_dir<P>(&mut self, path: P, mode: Mode, mtime: u32) -> Result<()>
    where
        P: AsRef<Path>,
    {
        self.append(
            path.as_ref().as_os_str().as_encoded_bytes(),
            SFlag::S_IFDIR,
            mode,
            mtime,
            None,
            // Directories have two hard links - `.` and `..`.
            2,
        )
    }

    /// Adds a file to this archive, using the contents of `source`. The `path`
    /// must be relative against the root (it must not start from `/`).
    fn append_file<P, S>(&mut self, path: P, source: S, mode: Mode, mtime: u32) -> Result<()>
    where
        P: AsRef<Path>,
        S: AsRef<Path>,
    {
        self.append(
            path.as_ref().as_os_str().as_encoded_bytes(),
            SFlag::S_IFREG,
            mode,
            mtime,
            Some(source.as_ref()),
            // Create the file with only one hard link.
            1,
        )
    }

    /// Adds a trailer entry to this archive. The trailer entry must be the
    /// last one.
    fn append_trailer(&mut self) -> Result<()> {
        self.append(b"TRAILER!!!", SFlag::empty(), Mode::empty(), 0, None, 1)
    }
}

/// Build and run the project.
pub(crate) async fn run(opts: Options, workspace_root: &Path, target_dir: &Path) -> Result<()> {
    let Options {
        environment,
        package,
        run_args,
    } = opts;

    type Binary = (String, PathBuf);

    // integration-test's build script builds its eBPF programs with a nested
    // cargo. By default that build lives in the build script's `OUT_DIR`, so
    // each profile builds it separately, and caches that drop workspace
    // packages' build scripts, such as rust-cache's, drop it too. Build it in
    // the workspace's target directory instead.
    let aya_build_target_dir = &target_dir.join("aya-build");
    let binaries = async |package: &str,
                          target: Option<&str>,
                          envs: &[(&OsStr, &OsStr)]|
           -> Result<[(&'static str, Vec<Binary>); 2]> {
        let build_profile = |profile| {
            build(target, move |cmd| {
                if package == INTEGRATION_TEST_PACKAGE {
                    cmd.env(AYA_BUILD_INTEGRATION_BPF, "true")
                        .env(AYA_BUILD_TARGET_DIR, aya_build_target_dir);
                    libbpf_sys_env(workspace_root, cmd);
                }
                cmd.envs(envs.iter().copied()).args([
                    "--package",
                    package,
                    "--tests",
                    "--profile",
                    profile,
                ])
            })
        };
        // The profiles build into separate directories, so they can build at
        // once.
        let (dev, release) = tokio::try_join!(build_profile("dev"), build_profile("release"))?;
        Ok([("dev", dev), ("release", release)])
    };

    // Use --test-threads=1 to prevent tests from interacting with shared
    // kernel state due to the lack of inter-test isolation.
    let default_args = ["--test-threads=1"];
    let run_args = default_args
        .iter()
        .map(OsStr::new)
        .chain(run_args.iter().map(OsString::as_os_str));

    match environment {
        Environment::Local { runner } => {
            let mut args = runner.trim().split_terminator(' ');
            let runner = args.next().ok_or_else(|| anyhow!("no first argument"))?;

            let binaries = binaries(&package, None, &[]).await?;

            let mut failures = String::new();
            for (profile, binaries) in binaries {
                for (name, binary) in binaries {
                    let mut cmd = Command::new(runner);
                    cmd.args(args.clone())
                        .arg(binary)
                        .args(run_args.clone())
                        .env("RUST_BACKTRACE", "1")
                        .env("RUST_LOG", "debug");

                    println!("{profile}:{name} running {cmd:?}");

                    let status = cmd
                        .status()
                        .with_context(|| format!("failed to run {cmd:?}"))?;
                    if status.code() != Some(0) {
                        writeln!(&mut failures, "{profile}:{name} failed: {status:?}")
                            .context("String write failed")?
                    }
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(anyhow!("failures:\n{failures}"))
            }
        }
        Environment::VM {
            cache_dir,
            kernel_arch,
            kernels,
            jobs,
        } => {
            // The user has asked us to run the tests on a VM. This is involved; strap in.
            //
            // We resolve and unpack kernels for the requested architecture
            // while we build the init program and our test
            // binaries for that architecture, and build an initramfs per kernel and profile
            // containing that profile's test binaries. We're ready to run the VMs, up to `jobs` at
            // a time.
            //
            // We start QEMU with the provided kernel image and the initramfs we built.
            //
            // We consume the output of QEMU, looking for the output of our init program. This is
            // the only way to distinguish success from failure. We batch up the errors across all
            // VM images and report to the user.
            //
            // The end.

            fs::create_dir_all(&cache_dir).context("failed to create cache dir")?;
            let http_client = HttpClient::new()?;

            // Kernels download concurrently, so a repeated version would write
            // the same files.
            let kernels: BTreeSet<_> = kernels.into_iter().collect();
            let extraction_root = tempfile::tempdir().context("tempdir failed")?;
            let ubuntu = |architecture| {
                Either::Left(download_ubuntu_mainline_kernel_packages(
                    &http_client,
                    &cache_dir,
                    extraction_root.path(),
                    architecture,
                    &kernels,
                ))
            };
            let kernel_packages = match kernel_arch {
                KernelArchitecture::Amd64 => ubuntu(ubuntu_mainline::Architecture::Amd64),
                KernelArchitecture::Arm64 => ubuntu(ubuntu_mainline::Architecture::Arm64),
                KernelArchitecture::Armhf => ubuntu(ubuntu_mainline::Architecture::Armhf),
                KernelArchitecture::X86 => Either::Right(download_alpine_kernel_packages(
                    &http_client,
                    &cache_dir,
                    extraction_root.path(),
                    &kernels,
                )),
            };

            // Fixed VM launch configuration for each supported kernel
            // architecture.
            let (guest_arch, machine, cpu, console, target, multiarch, tcg) = match kernel_arch {
                KernelArchitecture::Amd64 => (
                    "x86_64",
                    None,
                    // QEMU's host CPU model is max restricted to KVM and HVF,
                    // so it fails to start when QEMU falls back to TCG:
                    // https://github.com/qemu/qemu/blob/20c0565de/target/i386/host-cpu.c#L172-L186
                    // https://github.com/qemu/qemu/blob/20c0565de/target/i386/cpu.c#L10229-L10233
                    // max enables every feature the accelerator supports:
                    // https://github.com/qemu/qemu/blob/20c0565de/target/i386/cpu.c#L7382-L7395
                    "max",
                    "ttyS0",
                    "x86_64-unknown-linux-musl",
                    "x86_64-linux-gnu",
                    "tcg,thread=single",
                ),
                KernelArchitecture::Arm64 => (
                    "aarch64",
                    Some("virt"),
                    // NB: we'd prefer to write:
                    //
                    // ```
                    // if cfg!(target_arch = "aarch64") {
                    //   "host"
                    // } else {
                    //   "neoverse-n1"
                    // }
                    // ```
                    //
                    // but that only works in the presence of KVM or HVF and
                    // Github arm64 runners do not support nested
                    // virtualization. Since we aren't doing our own KVM/HVF
                    // detection (we let QEMU pick the best accelerator), we
                    // hardcode the emulated cpu.
                    //
                    // We use neoverse-n1 since it's relatively new but not
                    // too new. We used to use "max" and let QEMU pick the
                    // newest available cpu, until one day that triggered a
                    // QEMU bug that broke CI.
                    "neoverse-n1",
                    "ttyAMA0",
                    "aarch64-unknown-linux-musl",
                    "aarch64-linux-gnu",
                    "tcg,thread=single",
                ),
                // No supported runner virtualizes 32-bit ARM guests, so these
                // always run under TCG. Multi-threaded TCG runs each vCPU on
                // its own host thread:
                // https://github.com/qemu/qemu/blob/20c0565de/qemu-options.hx#L294-L300
                // With single-threaded TCG these two-vCPU guests stalled during
                // boot.
                KernelArchitecture::Armhf => (
                    "arm",
                    Some("virt"),
                    // Ubuntu Mainline's armhf generic kernels enable
                    // CONFIG_ARM_LPAE from 6.6 on (see /boot/config-* in their
                    // linux-modules packages), and such kernels do not run on
                    // CPUs without LPAE:
                    // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm/mm/Kconfig#L669-L673
                    // QEMU's cortex-a15 implements the v7 Virtualization
                    // Extensions, which imply LPAE:
                    // https://github.com/qemu/qemu/blob/20c0565de/target/arm/tcg/cpu32.c#L441-L447
                    // https://github.com/qemu/qemu/blob/20c0565de/target/arm/cpu.c#L1504-L1517
                    "cortex-a15",
                    "ttyAMA0",
                    "armv7-unknown-linux-musleabihf",
                    "arm-linux-gnueabihf",
                    "tcg,thread=multi",
                ),
                KernelArchitecture::X86 => (
                    "i386",
                    None,
                    "max",
                    "ttyS0",
                    "i686-unknown-linux-musl",
                    "i386-linux-gnu",
                    "tcg,thread=single",
                ),
            };

            // QEMU aborts with HV_UNSUPPORTED instead of falling back to the
            // next accelerator when Hypervisor.framework is unavailable, as in
            // macOS VMs without nested virtualization, so only offer HVF when
            // the host reports it.
            let hvf = (cfg!(target_os = "macos")
                && Command::new("sysctl")
                    .args(["-n", "kern.hv_support"])
                    .output()
                    .is_ok_and(|Output { status, stdout, .. }| {
                        status.success() && stdout.trim_ascii() == b"1"
                    }))
            .then_some("hvf");

            let test_distro_args = [
                "--package",
                "test-distro",
                "--release",
                "--features",
                "xz2,zstd",
            ];
            let build_tests = async {
                let _github_group =
                    GitHubLogGroup::new(format_args!("Build integration tests for {target}"));

                let test_distro: Vec<(String, PathBuf)> =
                    build(Some(target), |cmd| cmd.args(test_distro_args))
                        .await
                        .context("building test-distro package failed")?;

                // Set up cross compilation.
                //
                // See https://github.com/libbpf/libbpf-sys/issues/137.
                let mut extra;
                let envs: &[_] = if package == INTEGRATION_TEST_PACKAGE {
                    const LIBBPF_SYS_EXTRA_CFLAGS: &str = "LIBBPF_SYS_EXTRA_CFLAGS";
                    extra = OsString::new();
                    extra.push(format!(
                        "-idirafter /usr/include/{multiarch} -idirafter /usr/include",
                    ));
                    if guest_arch == "aarch64" {
                        extra.push(" -mno-outline-atomics");
                    }
                    if let Some(existing) = env::var_os(LIBBPF_SYS_EXTRA_CFLAGS) {
                        extra.push(" ");
                        extra.push(existing);
                    }
                    &[(OsStr::new(LIBBPF_SYS_EXTRA_CFLAGS), extra.as_os_str())]
                } else {
                    &[]
                };

                let binaries = binaries(&package, Some(target), envs).await?;
                anyhow::Ok((test_distro, binaries))
            };
            // Fetch and unpack the kernels while the tests build.
            let (kernel_packages, (test_distro, binaries)) =
                tokio::try_join!(kernel_packages, build_tests)?;

            let mut vms = Vec::new();
            for kernel_package in &kernel_packages {
                let KernelPackage {
                    base,
                    kernel_image,
                    config,
                    modules_dir,
                    system_map,
                } = kernel_package;

                let tmp_dir = tempfile::tempdir().context("tempdir failed")?;

                let initrd_image = tmp_dir.path().join("qemu-initramfs-base.img");
                let initrd_image_file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&initrd_image)
                    .with_context(|| {
                        format!("failed to create {} for writing", initrd_image.display())
                    })?;
                let buffered_file = BufWriter::new(initrd_image_file);
                let mut initrd_archive = CpioArchiveBuilder::new(buffered_file);
                let mtime_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let mtime = u32::try_from(mtime_secs).with_context(|| {
                    format!("cpio supports only `u32` mtimes, got {mtime_secs}")
                })?;
                // Equivalent of 0o644.
                let regular_mode = Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP | Mode::S_IROTH;
                // Equivalent of 0x755.
                let executable_mode =
                    Mode::S_IRWXU | Mode::S_IRGRP | Mode::S_IXGRP | Mode::S_IROTH | Mode::S_IXOTH;
                initrd_archive.append_dir("bin", executable_mode, mtime)?;
                initrd_archive.append_dir("boot", executable_mode, mtime)?;
                initrd_archive.append_file("boot/config", config, regular_mode, mtime)?;
                initrd_archive.append_file("boot/System.map", system_map, regular_mode, mtime)?;
                initrd_archive.append_dir("lib", executable_mode, mtime)?;
                initrd_archive.append_dir("sbin", executable_mode, mtime)?;
                if let Some(name) = config.file_name() {
                    initrd_archive.append_file(
                        Path::new("boot").join(name),
                        config,
                        regular_mode,
                        mtime,
                    )?;
                }
                if let Some(name) = system_map.file_name() {
                    initrd_archive.append_file(
                        Path::new("boot").join(name),
                        system_map,
                        regular_mode,
                        mtime,
                    )?;
                }
                for (name, source) in &test_distro {
                    let path = if name == "init" {
                        PathBuf::from("init")
                    } else {
                        Path::new("sbin").join(name)
                    };
                    initrd_archive.append_file(path, source, executable_mode, mtime)?;
                }

                // At this point we need to make a slight detour!
                // Preparing the `modules.alias` file inside the VM as part of
                // `/init` is slow. It's faster to prepare it here.
                let mut cargo = Command::new("cargo");
                let output = cargo
                    .arg("run")
                    .args(test_distro_args)
                    .args(["--bin", "depmod", "--", "-b"])
                    .arg(modules_dir)
                    .output()
                    .with_context(|| format!("failed to run {cargo:?}"))?;
                let Output { status, .. } = &output;
                if status.code() != Some(0) {
                    bail!("{cargo:?} failed: {output:?}")
                }

                // Now our modules.alias file is built, we can recursively
                // walk the modules directory and add all the files to the
                // initramfs.
                for entry in WalkDir::new(modules_dir) {
                    let entry = entry.context("read_dir failed")?;
                    let path = entry.path();
                    let metadata = entry.metadata().context("metadata failed")?;
                    let out_path = Path::new("lib/modules").join(
                        path.strip_prefix(modules_dir).with_context(|| {
                            format!(
                                "strip prefix {} failed for {}",
                                path.display(),
                                modules_dir.display()
                            )
                        })?,
                    );
                    #[expect(
                        clippy::filetype_is_file,
                        reason = "we only want to copy regular files"
                    )]
                    if metadata.file_type().is_dir() {
                        initrd_archive.append_dir(out_path, executable_mode, mtime)?;
                    } else if metadata.file_type().is_file() {
                        initrd_archive.append_file(out_path, path, regular_mode, mtime)?;
                    }
                }

                // Append the required trailer entry as the last one, then
                // write the initramfs to the output file.
                initrd_archive.append_trailer()?;
                initrd_archive.inner.flush()?;
                drop(initrd_archive);

                // A VM per profile halves the time to the last result, which
                // matters most under TCG, where unoptimized dev binaries run
                // about 2.5x slower than release ones. Each profile's
                // initramfs is the shared one followed by a second archive with
                // that profile's binaries; the kernel unpacks them in order.
                for (profile, binaries) in &binaries {
                    let profile_tmp_dir = tempfile::tempdir().context("tempdir failed")?;
                    let profile_initrd_image = profile_tmp_dir.path().join("qemu-initramfs.img");
                    let _: u64 =
                        fs::copy(&initrd_image, &profile_initrd_image).with_context(|| {
                            format!(
                                "copy({}, {}) failed",
                                initrd_image.display(),
                                profile_initrd_image.display()
                            )
                        })?;
                    let initrd_image_file = OpenOptions::new()
                        .append(true)
                        .open(&profile_initrd_image)
                        .with_context(|| {
                            format!(
                                "failed to open {} for appending",
                                profile_initrd_image.display()
                            )
                        })?;
                    let mut initrd_archive =
                        CpioArchiveBuilder::new(BufWriter::new(initrd_image_file));
                    for (name, binary) in binaries {
                        let out_path = Path::new("bin").join(format!("{profile}-{name}"));
                        initrd_archive.append_file(out_path, binary, executable_mode, mtime)?;
                    }
                    initrd_archive.append_trailer()?;
                    initrd_archive.inner.flush()?;
                    drop(initrd_archive);

                    let mut qemu =
                        tokio::process::Command::new(format!("qemu-system-{guest_arch}"));
                    if let Some(machine) = machine {
                        qemu.args(["-machine", machine]);
                    }
                    qemu.args(["-cpu", cpu]);
                    // Match the Bazel VM runner's software-emulation fallback.
                    for accel in iter::once("kvm").chain(hvf).chain(iter::once(tcg)) {
                        qemu.args(["-accel", accel]);
                    }
                    let console = OsStr::new(console);
                    let mut kernel_args = iter::once(("console", console))
                        .chain(run_args.clone().map(|run_arg| ("init.arg", run_arg)))
                        .enumerate()
                        .fold(OsString::new(), |mut acc, (i, (k, v))| {
                            if i != 0 {
                                acc.push(" ");
                            }
                            acc.push(k);
                            acc.push("=");
                            acc.push(v);
                            acc
                        });
                    // We sometimes see kernel panics containing:
                    //
                    // [    0.064000] Kernel panic - not syncing: IO-APIC + timer doesn't work!  Boot with apic=debug and send a report.  Then try booting with the 'noapic' option.
                    //
                    // Heed the advice and boot with noapic. We don't know why this happens.
                    kernel_args.push(" noapic");
                    // Activate BPF LSM so `#[lsm]` programs actually run their hooks.
                    // Without this, `CONFIG_BPF_LSM=y` kernels still leave `bpf`
                    // out of `/sys/kernel/security/lsm` and LSM tests exercise
                    // only load/attach, missing runtime regressions.
                    kernel_args.push(" lsm=bpf");
                    // Ubuntu Mainline packages can make the initramfs large enough
                    // that 2G fails to unpack it, leaving a broken rootfs.
                    qemu.args(["-no-reboot", "-nographic", "-m", "3072M", "-smp", "2"])
                        .arg("-append")
                        .arg(kernel_args)
                        .arg("-kernel")
                        .arg(kernel_image)
                        .arg("-initrd")
                        .arg(&profile_initrd_image);

                    vms.push((base, *profile, kernel_image, qemu, profile_tmp_dir));
                }
            }

            // With one VM at a time, output streams as it arrives; with more,
            // each VM's output is buffered and printed when it exits so VMs
            // don't interleave.
            let jobs = jobs.map_or(vms.len(), |jobs| jobs.get().min(vms.len()));
            let errors: Vec<_> = stream::iter(vms)
                .map(async |(base, profile, kernel_image, qemu, tmp_dir)| {
                    let result = if jobs == 1 {
                        let _github_group = GitHubLogGroup::new(format_args!(
                            "VM {profile} integration tests on {}",
                            base.display()
                        ));
                        run_vm(qemu, &mut io::stdout(), &mut io::stderr()).await
                    } else {
                        let mut stdout = Vec::new();
                        let mut stderr = Vec::new();
                        let result = run_vm(qemu, &mut stdout, &mut stderr).await;
                        let title =
                            format_args!("VM {profile} integration tests on {}", base.display());
                        let github_group = GitHubLogGroup::new(title);
                        // Outside GitHub Actions there is no group header, so
                        // print the title to show whose output follows.
                        if github_group.is_none() {
                            println!("{title}");
                        }
                        // Like `print!`, panic if the output can't be written.
                        io::stdout()
                            .write_all(&stdout)
                            .expect("failed to write VM stdout");
                        io::stderr()
                            .write_all(&stderr)
                            .expect("failed to write VM stderr");
                        result
                    };
                    // QEMU has exited, so its initramfs can go.
                    drop(tmp_dir);
                    match result {
                        Ok(true) => None,
                        Ok(false) => Some(anyhow!(
                            "VM {profile} binaries failed on {}",
                            kernel_image.display()
                        )),
                        Err(err) => {
                            Some(err.context(format!(
                                "VM {profile} failed on {}",
                                kernel_image.display()
                            )))
                        }
                    }
                })
                .buffer_unordered(jobs)
                .filter_map(future::ready)
                .collect()
                .await;
            if errors.is_empty() {
                Ok(())
            } else {
                Err(Errors::new(errors).into())
            }
        }
    }
}

/// The lines of `reader`, read into a buffer reused across lines.
struct Lines<R> {
    reader: R,
    buf: Vec<u8>,
    /// Whether `buf` holds the line the last call to `next_line` returned.
    returned: bool,
}

impl<R: AsyncBufRead + Unpin> Lines<R> {
    const fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            returned: false,
        }
    }

    /// Returns the next line, including its line ending if it has one, or
    /// `None` at the end of `reader`.
    ///
    /// Unlike `AsyncBufReadExt::read_line`, this is cancel safe: a partial line
    /// read before cancellation stays buffered for the next call.
    async fn next_line(&mut self) -> io::Result<Option<&[u8]>> {
        let Self {
            reader,
            buf,
            returned,
        } = self;
        if mem::replace(returned, false) {
            buf.clear();
        }
        reader.read_until(b'\n', buf).await?;
        if buf.is_empty() {
            return Ok(None);
        }
        *returned = true;
        Ok(Some(buf.as_slice()))
    }
}

/// Runs `qemu` until it exits, writing its output to `stdout` and `stderr`, and
/// returns whether the init program reported success.
async fn run_vm(
    mut qemu: tokio::process::Command,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
) -> Result<bool> {
    const TERMINATE_AFTER_COUNT: &[(&str, usize)] = &[
        ("end Kernel panic", 0),
        ("rcu: RCU grace-period kthread stack dump:", 0),
        ("watchdog: BUG: soft lockup", 1),
    ];

    let mut qemu_child = qemu
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Don't leave QEMU running if we bail out early.
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn {qemu:?}"))?;
    let mut stdin = qemu_child.stdin.take().unwrap();
    let mut qemu_stdout = Lines::new(tokio::io::BufReader::new(qemu_child.stdout.take().unwrap()));
    let mut qemu_stderr = Lines::new(tokio::io::BufReader::new(qemu_child.stderr.take().unwrap()));
    let mut stdout_done = false;
    let mut stderr_done = false;

    let mut counts = [0; TERMINATE_AFTER_COUNT.len()];
    let mut outcome = None;
    loop {
        let (is_stdout, line) = tokio::select! {
            line = qemu_stdout.next_line(), if !stdout_done => {
                let Some(line) = line.context("failed to read from stdout")? else {
                    stdout_done = true;
                    continue;
                };
                (true, line)
            }
            line = qemu_stderr.next_line(), if !stderr_done => {
                let Some(line) = line.context("failed to read from stderr")? else {
                    stderr_done = true;
                    continue;
                };
                (false, line)
            }
            else => break,
        };
        if is_stdout {
            stdout.write_all(line)?;
        } else {
            stderr.write_all(line)?;
        }

        if let Some(i) = TERMINATE_AFTER_COUNT.iter().position(|(marker, _)| {
            line.windows(marker.len())
                .any(|window| window == marker.as_bytes())
        }) {
            counts[i] += 1;

            let (marker, max) = TERMINATE_AFTER_COUNT[i];
            if counts[i] > max {
                writeln!(stdout, "{marker} detected > {max} times; terminating QEMU")?;
                stdin
                    .write_all(&[0x01, b'x'])
                    .await
                    .context("failed to write to stdin")?;
                writeln!(stdout, "waiting for QEMU to terminate")?;
            }
        }

        // The init program will print "init: success" or "init: failure" to indicate
        // the outcome of running the binaries it found in /bin.
        if is_stdout && let Some(line) = line.strip_prefix(b"init: ") {
            let line = line.trim_ascii_end();
            let previous = match line {
                b"success" => outcome.replace(true),
                b"failure" => outcome.replace(false),
                line => bail!("unexpected init output: {}", line.escape_ascii()),
            };
            if let Some(previous) = previous {
                bail!(
                    "multiple exit status: previous={previous:?}, current={}",
                    line.escape_ascii()
                );
            }
        }
    }

    let status = qemu_child
        .wait()
        .await
        .with_context(|| format!("failed to wait for {qemu:?}"))?;
    if status.code() != Some(0) {
        bail!("{qemu:?} failed: {status}")
    }

    outcome.ok_or_else(|| anyhow!("init did not exit"))
}
