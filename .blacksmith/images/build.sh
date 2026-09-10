#!/usr/bin/env bash

set -euxo pipefail

# libbpf-sys builds elfutils, which needs autopoint.
packages=(autopoint)
if [[ ${INTEGRATION_TEST:-} == 1 ]]; then
  # linux-libc-dev provides kernel UAPI headers for libbpf-sys
  # cross-compilation.
  #
  # llvm provides llvm-objcopy for integration tests.
  #
  # See https://github.com/libbpf/libbpf-sys/issues/137.
  packages+=(
    linux-libc-dev
    liblzma-dev
    llvm
    musl-tools
    qemu-system-arm
    qemu-system-x86
  )
fi

sudo apt-get update
sudo apt-get -y install "${packages[@]}"
