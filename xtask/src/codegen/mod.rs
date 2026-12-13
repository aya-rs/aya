mod aya;
mod aya_ebpf_bindings;
mod helpers;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use clap::Parser;

const SUPPORTED_ARCHS: &[Architecture] = &[
    Architecture::Mips,
    Architecture::Mips64,
    Architecture::X86_64,
    Architecture::ARMv7,
    Architecture::AArch64,
    Architecture::RISCV64,
    Architecture::PowerPC64,
    Architecture::S390X,
    Architecture::LoongArch64,
    Architecture::X86,
];

#[derive(Debug, Copy, Clone)]
pub(crate) enum Architecture {
    X86,
    X86_64,
    ARMv7,
    AArch64,
    RISCV64,
    PowerPC64,
    S390X,
    Mips,
    Mips64,
    LoongArch64,
}

impl Architecture {
    pub(crate) const fn supported() -> &'static [Self] {
        SUPPORTED_ARCHS
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AArch64 => "aarch64",
            Self::ARMv7 => "armv7",
            Self::LoongArch64 => "loongarch64",
            Self::Mips => "mips",
            Self::Mips64 => "mips64",
            Self::PowerPC64 => "powerpc64",
            Self::RISCV64 => "riscv64",
            Self::S390X => "s390x",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
        }
    }

    pub(crate) const fn target(self) -> &'static str {
        match self {
            Self::AArch64 => "aarch64-unknown-linux-gnu",
            Self::ARMv7 => "armv7-unknown-linux-gnu",
            Self::LoongArch64 => "loongarch64-unknown-linux-gnu",
            Self::Mips => "mips-unknown-linux-gnu",
            Self::Mips64 => "mips64-unknown-linux-gnuabi64",
            Self::PowerPC64 => "powerpc64le-unknown-linux-gnu",
            Self::RISCV64 => "riscv64-unknown-linux-gnu",
            Self::S390X => "s390x-unknown-linux-gnu",
            Self::X86 => "i686-unknown-linux-gnu",
            Self::X86_64 => "x86_64-unknown-linux-gnu",
        }
    }

    pub(crate) fn sysroot(self, opts: &SysrootOptions) -> &Path {
        let SysrootOptions {
            aarch64_sysroot,
            armv7_sysroot,
            loongarch64_sysroot,
            mips_sysroot,
            mips64_sysroot,
            powerpc64_sysroot,
            riscv64_sysroot,
            s390x_sysroot,
            x86_sysroot,
            x86_64_sysroot,
        } = opts;
        match self {
            Self::AArch64 => aarch64_sysroot,
            Self::ARMv7 => armv7_sysroot,
            Self::LoongArch64 => loongarch64_sysroot,
            Self::Mips => mips_sysroot,
            Self::Mips64 => mips64_sysroot,
            Self::PowerPC64 => powerpc64_sysroot,
            Self::RISCV64 => riscv64_sysroot,
            Self::S390X => s390x_sysroot,
            Self::X86 => x86_sysroot,
            Self::X86_64 => x86_64_sysroot,
        }
    }
}

impl std::str::FromStr for Architecture {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "aarch64" => Self::AArch64,
            "armv7" => Self::ARMv7,
            "loongarch64" => Self::LoongArch64,
            "mips" => Self::Mips,
            "mips64" => Self::Mips64,
            "powerpc64" => Self::PowerPC64,
            "riscv64" => Self::RISCV64,
            "s390x" => Self::S390X,
            "x86" => Self::X86,
            "x86_64" => Self::X86_64,
            _ => return Err("invalid architecture"),
        })
    }
}

impl std::fmt::Display for Architecture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// sysroot options. Default to ubuntu headers installed by the
// libc6-dev-{arm64,armel}-cross packages.
#[derive(Parser)]
#[expect(
    clippy::struct_field_names,
    reason = "the sysroot suffix clarifies the meaning of each field"
)]
pub(crate) struct SysrootOptions {
    #[arg(long, default_value = "/usr/aarch64-linux-gnu/include", action)]
    aarch64_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/arm-linux-gnueabi/include", action)]
    armv7_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/loongarch64-linux-gnu/include", action)]
    loongarch64_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/mips-linux-gnu/include", action)]
    mips_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/mips64-linux-gnuabi64/include", action)]
    mips64_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/powerpc64le-linux-gnu/include", action)]
    powerpc64_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/riscv64-linux-gnu/include", action)]
    riscv64_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/s390x-linux-gnu/include", action)]
    s390x_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/i686-linux-gnu/include", action)]
    x86_sysroot: PathBuf,

    #[arg(long, default_value = "/usr/include/x86_64-linux-gnu", action)]
    x86_64_sysroot: PathBuf,
}

#[derive(Parser)]
pub(crate) struct Options {
    #[clap(flatten)]
    sysroot_options: SysrootOptions,

    #[clap(subcommand)]
    command: Option<Target>,
}

#[derive(clap::Subcommand)]
enum Target {
    #[command(name = "aya")]
    Aya,
    #[command(name = "aya-ebpf-bindings")]
    AyaEbpfBindings,
}

pub(crate) fn codegen(opts: Options, libbpf_dir: &Path) -> Result<()> {
    let Options {
        sysroot_options,
        command,
    } = opts;

    if let Some(command) = command {
        match command {
            Target::Aya => aya::codegen(&sysroot_options, libbpf_dir).context("aya"),
            Target::AyaEbpfBindings => aya_ebpf_bindings::codegen(&sysroot_options, libbpf_dir)
                .context("aya_ebpf_bindings"),
        }
    } else {
        aya::codegen(&sysroot_options, libbpf_dir).context("aya")?;
        aya_ebpf_bindings::codegen(&sysroot_options, libbpf_dir).context("aya_ebpf_bindings")?;
        Ok(())
    }
}
