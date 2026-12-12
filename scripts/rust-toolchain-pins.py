#!/usr/bin/env python3

"""Read Aya's Rust toolchain declarations and update them with Buildozer."""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
from pathlib import Path

from rust_toolchains import Channel, Toolchain, read_toolchain, selection_key

TOOLCHAINS = {
    Channel.STABLE: "stable_rust_toolchains",
    Channel.NIGHTLY: "default_rust_toolchains",
}
MODULE = Path("MODULE.bazel").resolve()


def read_pins(text: str) -> dict[Channel, Toolchain]:
    value = json.loads(text)
    if not isinstance(value, dict) or value.keys() != TOOLCHAINS.keys():
        raise ValueError("expected stable and nightly Rust toolchains")
    return {channel: read_toolchain(value[channel], channel) for channel in TOOLCHAINS}


def buildozer(status_label: str, *commands: str) -> str:
    ci_flags = (
        ["--config=ci", f"--build_metadata=COMMIT_STATUS_LABEL={status_label}"]
        if os.environ.get("GITHUB_ACTIONS") == "true"
        else []
    )
    result = subprocess.run(
        [
            "bazel",
            "run",
            *ci_flags,
            "--lockfile_mode=error",
            "@buildifier_prebuilt//:buildozer",
            "--",
            "-f",
            "-",
        ],
        input="\n".join(commands) + "\n",
        check=False,
        stdout=subprocess.PIPE,
        text=True,
    )
    # Buildozer returns 3 when an edit leaves the file unchanged.
    if result.returncode not in (0, 3):
        result.check_returncode()
    return result.stdout


def current_toolchains() -> dict[Channel, str]:
    # Starlark parses as Python, so reading the pins needs no Bazel bootstrap,
    # which takes most of a minute in CI.
    versions: dict[object, object] = {}
    for node in ast.walk(ast.parse(MODULE.read_text(), MODULE)):
        if isinstance(node, ast.Call):
            attributes = {
                keyword.arg: keyword.value.value
                for keyword in node.keywords
                if isinstance(keyword.value, ast.Constant)
            }
            versions[attributes.get("name")] = attributes.get("version")
    current = {}
    for channel, repository in TOOLCHAINS.items():
        version = versions.get(repository)
        if not isinstance(version, str):
            raise TypeError(f"expected a version for {repository} in {MODULE}")
        rust = version.replace("/", "-", 1)
        selection_key(rust, channel)
        current[channel] = rust
    return current


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    current_parser = commands.add_parser("current")
    current_parser.add_argument(
        "channel", choices=[str(channel) for channel in TOOLCHAINS]
    )
    update = commands.add_parser("update")
    update.add_argument("toolchains", type=read_pins)
    arguments = parser.parse_args()

    if arguments.command == "current":
        print(current_toolchains()[Channel(arguments.channel)])
        return

    candidates: dict[Channel, Toolchain] = arguments.toolchains
    current = current_toolchains()
    edits = []
    for channel, candidate in candidates.items():
        previous = current[channel]
        if selection_key(candidate.rust, channel) < selection_key(previous, channel):
            raise ValueError(
                f"Rust {channel} regressed from {previous} to {candidate.rust}"
            )
        if candidate.rust != previous:
            version = candidate.rust.replace("-", "/", 1)
            edits.append(
                f"set version {json.dumps(version)}|{MODULE}:{TOOLCHAINS[channel]}"
            )

    # Validate both channels before asking Buildozer to write the file once.
    if edits:
        buildozer("Update Rust toolchain pins", *edits)


if __name__ == "__main__":
    main()
