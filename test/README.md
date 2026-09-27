# Aya Integration Tests

The aya integration test suite is a set of tests to ensure that
common usage behaviours work on real Linux distros

## Prerequisites

You'll need:

1. `rustup toolchain install nightly`
1. `rustup target add {aarch64,x86_64}-unknown-linux-musl`
1. `cargo install bpf-linker`
1. `libelf-dev` (`libelf-devel` on rpm-based distros)
1. `llvm` (for `llvm-objcopy`)
1. (virtualized only) `qemu`

## Usage

From the root of this repository:

### Native

```bash
cargo xtask integration-test local
```

### Virtualized

```bash
cargo xtask integration-test vm --cache-dir <CACHE_DIR> <KERNEL_ARCHIVES>...
```

### Required feature coverage

We build the kernels for Bazel VM tests from source, so we can enable the
kernel options each test needs. We also test against prebuilt kernels whose
configuration we cannot control. Tests may skip unsupported features on
those kernels.

Use `kernel_args` in Bazel VM test targets to tell tests which features
they must exercise. If a required kernel option is accidentally disabled,
the affected tests should fail instead of silently skipping that coverage.

Linux passes unrecognized `NAME=value` kernel arguments to PID 1 as
environment variables when `NAME` contains no dots. The VM's `/init`
passes these variables on to the test processes.

### Writing an integration test

Tests should follow these guidelines:

- Rust eBPF code should live in `integration-ebpf/${NAME}.rs` and included in
  `integration-ebpf/Cargo.toml` and `integration-test/src/lib.rs` using
  `include_bytes_aligned!`.
- C eBPF code should live in `integration-test/bpf/${NAME}.bpf.c`. It should be
  added to the list of files in `integration-test/build.rs` and the list of
  constants in `integration-test/src/lib.rs` using `include_bytes_aligned!`.
- Tests should be added to `integration-test/tests`.
- You may add a new module, or use an existing one.
- Test functions should not return `anyhow::Result<()>` since this produces
  errors without stack traces. Prefer to `panic!` instead.
