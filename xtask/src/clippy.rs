use std::{ffi::OsString, iter, path::Path, process::Command};

use anyhow::Result;
use clap::Parser;
use xtask::{exec, libbpf_sys_env};

#[derive(Parser)]
pub(crate) struct Options {
    #[clap(last = true)]
    args: Vec<OsString>,
}

pub(crate) fn run(opts: Options, workspace_root: &Path) -> Result<()> {
    let Options { args } = opts;
    let cargo_args = ["--config", r#"build.warnings="deny""#];

    let ebpf_packages = [
        "aya-ebpf",
        "aya-ebpf-bindings",
        "aya-log-ebpf",
        "integration-ebpf",
    ];

    // Check production targets separately: dev dependencies can make an unused
    // direct dependency appear transitive to Cargo.
    let mut cmd = Command::new("cargo");
    cmd.args(["+nightly", "hack", "check"]);
    cmd.args(cargo_args);
    cmd.args(&args);
    for package in ebpf_packages {
        cmd.args(["--exclude", package]);
    }
    cmd.args(["--workspace", "--feature-powerset"]);
    libbpf_sys_env(workspace_root, &mut cmd);
    exec(&mut cmd)?;

    // Inject the nightly-only provenance lint into crates and doctests without
    // requiring feature gates in crates that also build on stable.
    // The injected gate needs unstable_features allowed during this lint pass;
    // normal builds retain the workspace lint.
    // https://github.com/rust-lang/rust/issues/130351
    let clippy_args = [
        "--allow=unstable_features",
        "-Zcrate-attr=feature(strict_provenance_lints)",
        "--warn=implicit_provenance_casts",
    ];

    // `-C panic=abort` because "unwinding panics are not supported without
    // std"; integration-ebpf contains `#[no_std]` binaries.
    //
    // `-Zpanic_abort_tests` because "building tests with panic=abort is not
    // supported without `-Zpanic_abort_tests`"; Cargo does this automatically
    // when panic=abort is set via profile but we want to preserve unwinding at
    // runtime - here we are just running clippy so we don't care about
    // unwinding behavior.
    //
    // `+nightly` because "the option `Z` is only accepted on the nightly
    // compiler".
    let mut cmd = Command::new("cargo");
    cmd.args(["+nightly", "hack", "clippy"]);
    cmd.args(cargo_args);
    cmd.args(&args);
    for package in ebpf_packages {
        cmd.args(["--exclude", package]);
    }
    cmd.args([
        "--workspace",
        "--all-targets",
        "--feature-powerset",
        "--",
        "-C",
        "panic=abort",
        "-Zpanic_abort_tests",
    ]);
    cmd.args(clippy_args);
    libbpf_sys_env(workspace_root, &mut cmd);
    exec(&mut cmd)?;

    let mut base_rustdocflags =
        String::from("--no-run -Z unstable-options --test-builder clippy-driver");
    for arg in clippy_args.into_iter().chain(iter::once("--deny=warnings")) {
        base_rustdocflags.push_str(" --doctest-build-arg=");
        base_rustdocflags.push_str(arg);
    }
    let mut cmd = Command::new("cargo");
    cmd.args(["+nightly", "hack", "test", "--doc"]);
    cmd.args(cargo_args);
    cmd.args(&args);
    for package in ebpf_packages {
        cmd.args(["--exclude", package]);
    }
    cmd.args(["--workspace", "--feature-powerset"]);
    libbpf_sys_env(workspace_root, &mut cmd);
    cmd.env("RUSTDOCFLAGS", &base_rustdocflags);
    exec(&mut cmd)?;

    for arch in [
        "aarch64",
        "arm",
        "loongarch64",
        "mips",
        "mips64",
        "powerpc64",
        "riscv64",
        "s390x",
        "x86",
        "x86_64",
    ] {
        let rustflags = format!("--cfg bpf_target_arch=\"{arch}\"");

        for target in ["bpfeb-unknown-none", "bpfel-unknown-none"] {
            let mut cmd = Command::new("cargo");
            cmd.args([
                "+nightly",
                "hack",
                "clippy",
                "--target",
                target,
                "-Zbuild-std=core",
                "--feature-powerset",
            ]);
            cmd.args(cargo_args);
            for package in ebpf_packages {
                cmd.args(["--package", package]);
            }
            cmd.arg("--");
            cmd.args(clippy_args);
            libbpf_sys_env(workspace_root, &mut cmd);
            cmd.env("RUSTFLAGS", &rustflags);
            exec(&mut cmd)?;
        }

        let mut cmd = Command::new("cargo");
        cmd.args(["+nightly", "hack", "test", "--doc", "--feature-powerset"]);
        cmd.args(cargo_args);
        cmd.args(&args);
        for package in ebpf_packages {
            cmd.args(["--package", package]);
        }
        libbpf_sys_env(workspace_root, &mut cmd);
        cmd.env("RUSTFLAGS", &rustflags);
        cmd.env("RUSTDOCFLAGS", format!("{base_rustdocflags} {rustflags}"));
        exec(&mut cmd)?;
    }

    Ok(())
}
